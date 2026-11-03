import hashlib
import hmac
import json
import os
import re
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from uuid import UUID

from kube import (
    KubernetesError,
    launch_executor,
    stop_executor,
)
from store import (
    DataServiceUnavailable,
    Rejected as DataServiceRejected,
    mark_job_failed,
    mark_job_stopped,
)


EXPECTED_NODE = "s1"
EXPECTED_POLICY = "ubi195-lab-v1"
MAX_PERMIT_AGE = 30
MAX_BODY = 524288
MAX_SUMMARY_SIZE = 32768

ADMISSION_TOKEN = os.environ["ADMISSION_JOB_MANAGER_TOKEN"]
COLLECTOR_TOKEN = os.environ["COLLECTOR_JOB_MANAGER_TOKEN"]
REACTION_TOKEN = os.environ["REACTION_JOB_MANAGER_TOKEN"]
DATA_API_TOKEN = os.environ["DATA_API_TOKEN"]

DATA_API_URL = (
    "http://data-service."
    "pattern-app.svc.cluster.local:"
    "8080/results"
)


class Rejected(ValueError):
    def __init__(self, reason, status=400):
        super().__init__(reason)
        self.reason = reason
        self.status = status


def verify_permit(admitted):
    expected = {
        "job_id",
        "owner_id",
        "object_sha256",
        "content_type",
        "content",
        "module_key_id",
        "module_signature_verified",
        "permit",
    }
    if type(admitted) is not dict or set(admitted) != expected:
        raise Rejected("invalid_admitted_fields")
    content_type = admitted["content_type"]
    module_key_id = admitted["module_key_id"]
    signature_verified = admitted[
        "module_signature_verified"
    ]

    if content_type == "text/plain":
        if (
            module_key_id is not None
            or signature_verified is not False
        ):
            raise Rejected(
                "unexpected_module_verification"
            )
    elif (
        content_type
        == "application/vnd.security-pattern.module+python"
    ):
        if (
            module_key_id
            != "course-module-signer-v1"
            or signature_verified is not True
        ):
            raise Rejected(
                "module_signature_not_verified"
            )
    else:
        raise Rejected(
            "unsupported_admitted_content_type"
        )

    permit = admitted["permit"]
    if type(permit) is not dict or "digest" not in permit:
        raise Rejected("invalid_permit")
    unsigned = dict(permit)
    supplied_digest = unsigned.pop("digest")
    canonical = json.dumps(
        unsigned,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    expected_digest = hashlib.sha256(canonical).hexdigest()
    if supplied_digest != expected_digest:
        raise Rejected("invalid_permit_digest")
    content_hash = hashlib.sha256(admitted["content"].encode("utf-8")).hexdigest()
    if content_hash != admitted["object_sha256"]:
        raise Rejected("object_changed_after_admission")
    if permit.get("owner_id") != admitted["owner_id"]:
        raise Rejected("permit_owner_mismatch")
    if permit.get("object_sha256") != admitted["object_sha256"]:
        raise Rejected("permit_object_mismatch")
    if permit.get("content_type") != content_type:
        raise Rejected("permit_content_type_mismatch")
    if permit.get("module_key_id") != module_key_id:
        raise Rejected("permit_module_key_mismatch")
    if (
        permit.get("module_signature_verified")
        is not signature_verified
    ):
        raise Rejected(
            "permit_signature_state_mismatch"
        )
    if permit.get("node") != EXPECTED_NODE:
        raise Rejected("permit_node_mismatch")
    if permit.get("policy_version") != EXPECTED_POLICY:
        raise Rejected("permit_policy_mismatch")
    try:
        checked_at = datetime.fromisoformat(permit["checked_at"])
        if checked_at.tzinfo is None:
            raise ValueError
    except (KeyError, TypeError, ValueError) as error:
        raise Rejected("invalid_permit_time") from error
    age = (datetime.now(timezone.utc) - checked_at.astimezone(timezone.utc)).total_seconds()
    if age < -5 or age > MAX_PERMIT_AGE:
        raise Rejected("stale_permit")


def validate_result(body):
    expected = {
        "job_id",
        "owner_id",
        "object_sha256",
        "summary",
    }

    if type(body) is not dict or set(body) != expected:
        raise Rejected("invalid_result_fields")

    if any(type(body[key]) is not str for key in expected):
        raise Rejected("invalid_result_field_type")

    try:
        body["job_id"] = str(UUID(body["job_id"]))
    except ValueError as error:
        raise Rejected("invalid_job_id") from error

    if not body["owner_id"] or len(body["owner_id"]) > 128:
        raise Rejected("invalid_owner")

    if (
        re.fullmatch(
            r"[0-9a-f]{64}",
            body["object_sha256"],
        )
        is None
    ):
        raise Rejected("invalid_object_hash")

    try:
        summary_size = len(
            body["summary"].encode("utf-8")
        )
    except UnicodeError as error:
        raise Rejected(
            "invalid_summary_encoding"
        ) from error

    if summary_size > MAX_SUMMARY_SIZE:
        raise Rejected("result_summary_too_large")

    return body


def forward_result(body):
    payload = json.dumps(
        body,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    request = Request(
        DATA_API_URL,
        data=payload,
        method="POST",
        headers={
            "Authorization":
                "Bearer " + DATA_API_TOKEN,
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )

    try:
        with urlopen(
            request,
            timeout=20,
        ) as response:
            raw = response.read()
            value = json.loads(raw) if raw else {}
            return response.status, value

    except HTTPError as error:
        try:
            value = json.loads(
                error.read().decode("utf-8")
            )
        except (ValueError, UnicodeError):
            value = {
                "error": "data_service_rejected"
            }

        if 400 <= error.code < 500:
            raise Rejected(
                value.get(
                    "error",
                    "data_service_rejected",
                ),
                error.code,
            ) from error

        raise DataServiceUnavailable(
            "data_service_unavailable"
        ) from error

    except (
        URLError,
        TimeoutError,
        OSError,
        ValueError,
    ) as error:
        raise DataServiceUnavailable(
            "data_service_unavailable"
        ) from error


def validate_stop_command(body):
    expected = {
        "job_id",
        "reason",
        "event_id",
    }

    if type(body) is not dict or set(body) != expected:
        raise Rejected("invalid_stop_fields")

    try:
        body["job_id"] = str(UUID(body["job_id"]))
        body["event_id"] = str(UUID(body["event_id"]))
    except (TypeError, ValueError) as error:
        raise Rejected(
            "invalid_stop_identifier"
        ) from error

    reason = body["reason"]

    if (
        not isinstance(reason, str)
        or re.fullmatch(
            r"[A-Za-z0-9_]{1,64}",
            reason,
        )
        is None
    ):
        raise Rejected("invalid_stop_reason")

    return body


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def reply(self, status, value):
        raw = json.dumps(value, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def authenticated(self, expected_token):
        supplied = self.headers.get(
            "Authorization",
            "",
        )
        return hmac.compare_digest(
            supplied,
            "Bearer " + expected_token,
        )

    def read_body(self):
        values = self.headers.get_all("Content-Length") or []
        if len(values) != 1:
            raise Rejected("invalid_content_length")
        size = int(values[0])
        if not 0 < size <= MAX_BODY:
            raise Rejected("invalid_body_size", 413)
        return json.loads(self.rfile.read(size))

    def do_GET(self):
        if self.path == "/healthz":
            self.reply(200, {"status": "ok"})
        else:
            self.reply(404, {"error": "not_found"})

    def do_POST(self):
        if self.path == "/v1/jobs/start":
            if not self.authenticated(
                ADMISSION_TOKEN
            ):
                self.reply(
                    401,
                    {"error": "unauthorized"},
                )
                return

            try:
                admitted = self.read_body()
                verify_permit(admitted)
                executor_name = launch_executor(
                    admitted
                )
            except Rejected as error:
                self.reply(
                    error.status,
                    {"error": error.reason},
                )
                return
            except (
                ValueError,
                UnicodeError,
            ):
                self.reply(
                    400,
                    {"error": "invalid_json"},
                )
                return
            except KubernetesError:
                try:
                    mark_job_failed(
                        admitted["job_id"],
                        admitted["owner_id"],
                        "executor_start_failed",
                    )
                except DataServiceUnavailable:
                    pass

                self.reply(
                    503,
                    {
                        "error":
                            "executor_start_failed"
                    },
                )
                return

            self.reply(
                202,
                {
                    "job_id": admitted["job_id"],
                    "status": "accepted",
                    "executor": executor_name,
                },
            )
            return

        if self.path == "/v1/results":
            if not self.authenticated(
                COLLECTOR_TOKEN
            ):
                self.reply(
                    401,
                    {"error": "unauthorized"},
                )
                return

            try:
                result = validate_result(
                    self.read_body()
                )
                status, value = forward_result(
                    result
                )
            except Rejected as error:
                self.reply(
                    error.status,
                    {"error": error.reason},
                )
            except (
                ValueError,
                UnicodeError,
            ):
                self.reply(
                    400,
                    {"error": "invalid_json"},
                )
            except DataServiceUnavailable:
                self.reply(
                    503,
                    {
                        "error":
                            "data_service_unavailable"
                    },
                )
            else:
                self.reply(status, value)
            return

        if self.path == "/v1/jobs/stop":
            if not self.authenticated(
                REACTION_TOKEN
            ):
                self.reply(
                    401,
                    {"error": "unauthorized"},
                )
                return

            try:
                command = validate_stop_command(
                    self.read_body()
                )

                executor_deleted = stop_executor(
                    command["job_id"]
                )

                result = mark_job_stopped(
                    command["job_id"],
                    command["reason"],
                    command["event_id"],
                )

            except (
                Rejected,
                DataServiceRejected,
            ) as error:
                self.reply(
                    error.status,
                    {"error": error.reason},
                )
                return

            except KubernetesError:
                self.reply(
                    503,
                    {
                        "error":
                            "executor_stop_failed"
                    },
                )
                return

            except DataServiceUnavailable:
                self.reply(
                    503,
                    {
                        "error":
                            "data_service_unavailable"
                    },
                )
                return

            result["executor_deleted"] = (
                executor_deleted
            )
            result["event_id"] = (
                command["event_id"]
            )

            self.reply(200, result)
            return

        self.reply(
            404,
            {"error": "not_found"},
        )

if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
