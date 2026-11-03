import json
import logging
import os
import ssl
import time
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from uuid import UUID, uuid4


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)

KUBERNETES_API_ROOT = (
    "https://kubernetes.default.svc"
)
EXECUTION_NAMESPACE = "pattern-exec"
DATA_SERVICE_URL = os.environ.get(
    "DATA_SERVICE_INTERNAL_URL",
    "http://data-service.pattern-app.svc.cluster.local:8082",
).rstrip("/")

REACTION_SERVICE_URL = os.environ.get(
    "REACTION_SERVICE_URL",
    "http://reaction-service."
    "pattern-observability.svc.cluster.local:8080",
).rstrip("/")
EXECUTION_TIMEOUT_SECONDS = int(
    os.environ.get("EXECUTION_TIMEOUT_SECONDS", "12")
)
MODULE_EXECUTION_TIMEOUT_SECONDS = int(
    os.environ.get(
        "MODULE_EXECUTION_TIMEOUT_SECONDS",
        "24",
    )
)
WATCHDOG_ALERTED = set()

SERVICE_ACCOUNT_TOKEN_FILE = (
    "/var/run/secrets/kubernetes.io/serviceaccount/token"
)
KUBERNETES_CA_FILE = (
    "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
)


def kubernetes_items(path):
    with open(
        SERVICE_ACCOUNT_TOKEN_FILE,
        encoding="utf-8",
    ) as token_file:
        token = token_file.read().strip()

    request = Request(
        KUBERNETES_API_ROOT + path,
        headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/json",
        },
    )

    context = ssl.create_default_context(
        cafile=KUBERNETES_CA_FILE,
    )

    with urlopen(
        request,
        context=context,
        timeout=15,
    ) as response:
        return json.load(response)["items"]


def get_jobs():
    return kubernetes_items(
        "/apis/batch/v1/namespaces/"
        + EXECUTION_NAMESPACE
        + "/jobs"
    )


def get_pods():
    return kubernetes_items(
        "/api/v1/namespaces/"
        + EXECUTION_NAMESPACE
        + "/pods"
    )


def get_pod_failure_reasons(pods):
    reasons = {}

    for pod in pods:
        metadata = pod.get("metadata", {})
        labels = metadata.get("labels", {})
        job_id = labels.get(
            "security-pattern/job-id"
        )

        if not job_id:
            continue

        statuses = (
            pod.get("status", {})
            .get("initContainerStatuses", [])
        )

        for status in statuses:
            if status.get("name") != "executor":
                continue

            terminated = (
                status.get("state", {})
                .get("terminated")
            )

            if not terminated:
                continue

            message = (
                terminated.get("message")
                or ""
            ).strip()

            if message in {
                "seccomp_socket_denied",
                "cpu_exhaustion_detected",
                "unexpected_network_access",
            }:
                reasons[job_id] = message

    return reasons


def send_reaction(job_id, reason):
    event_id = str(uuid4())

    payload = json.dumps(
        {
            "job_id": job_id,
            "reason": reason,
            "event_id": event_id,
        },
        separators=(",", ":"),
    ).encode("utf-8")

    request = Request(
        REACTION_SERVICE_URL + "/v1/stop",
        data=payload,
        headers={
            "Authorization": (
                "Bearer "
                + os.environ["ALERT_REACTION_TOKEN"]
            ),
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )

    try:
        with urlopen(
            request,
            timeout=15,
        ) as response:
            result = json.load(response)
    except HTTPError as error:
        body = error.read().decode(
            "utf-8",
            errors="replace",
        )
        logging.error(
            "reaction_http_error status=%s body=%s",
            error.code,
            body,
        )
        return False
    except URLError as error:
        logging.error(
            "reaction_unavailable error=%s",
            error.reason,
        )
        return False

    logging.warning(
        "automatic_reaction job_id=%s event_id=%s "
        "status=%s changed=%s executor_deleted=%s",
        job_id,
        event_id,
        result.get("status"),
        result.get("changed"),
        result.get("executor_deleted"),
    )

    return result.get("status") == "stopped"


def inspect_execution_time(jobs):
    present_jobs = set()
    now = datetime.now(timezone.utc)

    for job in jobs:
        metadata = job.get("metadata", {})
        labels = metadata.get("labels", {})

        if labels.get("app") != "isolated-executor":
            continue

        job_id = labels.get("security-pattern/job-id")
        job_name = metadata.get("name")

        if not job_id or not job_name:
            continue

        present_jobs.add(job_id)
        status = job.get("status", {})

        if (
            status.get("succeeded", 0) > 0
            or status.get("failed", 0) > 0
            or status.get("active", 0) < 1
            or job_id in WATCHDOG_ALERTED
        ):
            continue

        started_at = (
            status.get("startTime")
            or metadata.get("creationTimestamp")
        )

        if not started_at:
            continue

        try:
            started = datetime.fromisoformat(
                started_at.replace("Z", "+00:00")
            )
        except ValueError:
            logging.warning(
                "invalid_job_start_time "
                "job_id=%s value=%r",
                job_id,
                started_at,
            )
            continue

        elapsed = (now - started).total_seconds()
        annotations = metadata.get(
            "annotations",
            {},
        )
        content_type = annotations.get(
            "security-pattern/content-type",
            "text/plain",
        )

        if (
            content_type
            == "application/vnd.security-pattern.module+python"
        ):
            execution_limit = (
                MODULE_EXECUTION_TIMEOUT_SECONDS
            )
            stop_reason = (
                "signed_module_time_limit_exceeded"
            )
        else:
            execution_limit = (
                EXECUTION_TIMEOUT_SECONDS
            )
            stop_reason = (
                "execution_time_limit_exceeded"
            )

        if elapsed < execution_limit:
            continue

        logging.warning(
            "execution_timeout_exceeded "
            "job_id=%s job=%s content_type=%s "
            "elapsed=%.3f limit=%d",
            job_id,
            job_name,
            content_type,
            elapsed,
            execution_limit,
        )

        if send_reaction(
            job_id,
            stop_reason,
        ):
            WATCHDOG_ALERTED.add(job_id)

    for job_id in list(WATCHDOG_ALERTED):
        if job_id not in present_jobs:
            WATCHDOG_ALERTED.discard(job_id)


def failed_reason(job):
    for condition in job.get("status", {}).get(
        "conditions",
        [],
    ):
        if (
            condition.get("type") == "Failed"
            and condition.get("status") == "True"
        ):
            return (
                condition.get("reason")
                or "kubernetes_job_failed"
            )

    return None


def record_failed_job(job_id, reason):
    payload = json.dumps(
        {
            "job_id": job_id,
            "reason": reason[:64],
        },
        separators=(",", ":"),
    ).encode("utf-8")

    request = Request(
        DATA_SERVICE_URL + "/v1/jobs/failed/monitor",
        data=payload,
        headers={
            "Authorization": (
                "Bearer "
                + os.environ["DATA_INTERNAL_TOKEN"]
            ),
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )

    try:
        with urlopen(request, timeout=10) as response:
            result = json.load(response)
    except HTTPError as error:
        body = error.read().decode(
            "utf-8",
            errors="replace",
        )
        logging.error(
            "data_service_http_error status=%s body=%s",
            error.code,
            body,
        )
        return False
    except URLError as error:
        logging.error(
            "data_service_unavailable error=%s",
            error.reason,
        )
        return False

    status = result.get("status")

    if status == "recorded":
        logging.warning(
            "failed_job_recorded job_id=%s reason=%s",
            job_id,
            reason,
        )
        return True

    logging.info(
        "failed_job_ignored job_id=%s status=%s",
        job_id,
        status,
    )
    return False


def process_failed_job(job, reason):
    labels = job.get("metadata", {}).get(
        "labels",
        {},
    )
    value = labels.get("security-pattern/job-id")

    if not value:
        return False

    try:
        job_id = str(UUID(value))
    except ValueError:
        logging.warning(
            "invalid_job_id_label value=%r",
            value,
        )
        return False

    return record_failed_job(job_id, reason)


def main():
    logging.info("job_monitor_started")
    last_heartbeat = 0

    while True:
        try:
            jobs = get_jobs()
            inspect_execution_time(jobs)
            pod_reasons = get_pod_failure_reasons(
                get_pods()
            )
            recorded = 0

            for job in jobs:
                labels = (
                    job.get("metadata", {})
                    .get("labels", {})
                )
                job_id = labels.get(
                    "security-pattern/job-id"
                )

                reason = (
                    pod_reasons.get(job_id)
                    or failed_reason(job)
                )

                if (
                    reason
                    and process_failed_job(job, reason)
                ):
                    recorded += 1

            now = time.monotonic()

            if now - last_heartbeat >= 60:
                logging.info(
                    "monitor_heartbeat jobs=%d "
                    "new_failures=%d",
                    len(jobs),
                    recorded,
                )
                last_heartbeat = now

        except Exception:
            logging.exception(
                "monitor_iteration_failed",
            )

        time.sleep(5)


if __name__ == "__main__":
    main()
