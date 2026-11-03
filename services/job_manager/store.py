import json
import os
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


BASE_URL = (
    "http://data-service.pattern-app.svc.cluster.local:8082"
)
TOKEN = os.environ["DATA_INTERNAL_TOKEN"]


class Rejected(ValueError):
    def __init__(self, reason, status=400):
        super().__init__(reason)
        self.reason = reason
        self.status = status


class DataServiceUnavailable(RuntimeError):
    pass


def request_json(path, body=None, method="POST"):
    data = None
    headers = {
        "Authorization": "Bearer " + TOKEN,
        "Accept": "application/json",
    }

    if body is not None:
        data = json.dumps(
            body,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        headers["Content-Type"] = "application/json"

    request = Request(
        BASE_URL + path,
        data=data,
        headers=headers,
        method=method,
    )

    try:
        with urlopen(request, timeout=10) as response:
            raw = response.read()
            return json.loads(raw) if raw else {}
    except HTTPError as error:
        try:
            value = json.loads(
                error.read().decode("utf-8")
            )
            reason = value.get("error", "data_service_rejected")
        except (ValueError, UnicodeError):
            reason = "data_service_rejected"

        if 400 <= error.code < 500:
            raise Rejected(reason, error.code) from error

        raise DataServiceUnavailable(
            "data_service_unavailable"
        ) from error
    except (URLError, TimeoutError, OSError, ValueError) as error:
        raise DataServiceUnavailable(
            "data_service_unavailable"
        ) from error


def data_service_healthy():
    request = Request(BASE_URL + "/healthz", method="GET")
    try:
        with urlopen(request, timeout=5) as response:
            return response.status == 200
    except (URLError, TimeoutError, OSError):
        return False


def create_job(body):
    result = request_json("/v1/jobs", body)
    result["content"] = body["content"]
    return result


def record_rejection(reason, owner_id=None):
    request_json(
        "/v1/audit/rejection",
        {
            "reason": reason,
            "owner_id": owner_id,
        },
    )


def mark_job_failed(job_id, owner_id, reason):
    return request_json(
        "/v1/jobs/failed/controller",
        {
            "job_id": job_id,
            "reason": reason,
        },
    )


def mark_job_stopped(job_id, reason, event_id):
    return request_json(
        "/v1/jobs/stopped/controller",
        {
            "job_id": job_id,
            "reason": reason,
            "event_id": event_id,
        },
    )

