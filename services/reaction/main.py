import hmac
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from uuid import UUID


ALERT_TOKEN = os.environ["ALERT_REACTION_TOKEN"]
JOB_MANAGER_TOKEN = os.environ[
    "REACTION_JOB_MANAGER_TOKEN"
]
JOB_MANAGER_URL = (
    "http://job-manager."
    "pattern-app.svc.cluster.local:"
    "8080"
)
MAX_BODY = 16384


class Rejected(ValueError):
    def __init__(self, reason, status=400):
        super().__init__(reason)
        self.reason = reason
        self.status = status


def validate_command(body):
    expected = {
        "job_id",
        "reason",
        "event_id",
    }

    if type(body) is not dict or set(body) != expected:
        raise Rejected("invalid_fields")

    try:
        body["job_id"] = str(UUID(body["job_id"]))
        body["event_id"] = str(UUID(body["event_id"]))
    except (TypeError, ValueError) as error:
        raise Rejected(
            "invalid_identifier"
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
        raise Rejected("invalid_reason")

    return body


def forward_stop(command):
    payload = json.dumps(
        command,
        separators=(",", ":"),
    ).encode("utf-8")

    request = Request(
        JOB_MANAGER_URL + "/v1/jobs/stop",
        data=payload,
        method="POST",
        headers={
            "Authorization":
                "Bearer " + JOB_MANAGER_TOKEN,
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
            return (
                response.status,
                json.loads(raw) if raw else {},
            )

    except HTTPError as error:
        try:
            value = json.loads(
                error.read().decode("utf-8")
            )
        except (ValueError, UnicodeError):
            value = {
                "error":
                    "job_manager_rejected"
            }

        return error.code, value

    except (
        URLError,
        TimeoutError,
        OSError,
        ValueError,
    ):
        return 503, {
            "error": "job_manager_unavailable"
        }


def job_manager_healthy():
    try:
        with urlopen(
            JOB_MANAGER_URL + "/healthz",
            timeout=5,
        ) as response:
            return response.status == 200
    except (
        URLError,
        TimeoutError,
        OSError,
    ):
        return False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def reply(self, status, value):
        raw = json.dumps(
            value,
            separators=(",", ":"),
        ).encode("utf-8")

        self.send_response(status)
        self.send_header(
            "Content-Type",
            "application/json",
        )
        self.send_header(
            "Content-Length",
            str(len(raw)),
        )
        self.send_header(
            "Cache-Control",
            "no-store",
        )
        self.end_headers()
        self.wfile.write(raw)

    def authenticated(self):
        supplied = self.headers.get(
            "Authorization",
            "",
        )
        return hmac.compare_digest(
            supplied,
            "Bearer " + ALERT_TOKEN,
        )

    def read_body(self):
        values = self.headers.get_all(
            "Content-Length"
        ) or []

        if len(values) != 1:
            raise Rejected(
                "invalid_content_length"
            )

        try:
            size = int(values[0])
        except ValueError as error:
            raise Rejected(
                "invalid_content_length"
            ) from error

        if not 0 < size <= MAX_BODY:
            raise Rejected(
                "invalid_body_size",
                413,
            )

        raw = self.rfile.read(size)

        if len(raw) != size:
            raise Rejected("incomplete_body")

        try:
            return json.loads(raw)
        except (ValueError, UnicodeError) as error:
            raise Rejected(
                "invalid_json"
            ) from error

    def do_GET(self):
        if self.path != "/healthz":
            self.reply(
                404,
                {"error": "not_found"},
            )
            return

        if job_manager_healthy():
            self.reply(200, {"status": "ok"})
        else:
            self.reply(
                503,
                {
                    "error":
                        "job_manager_unavailable"
                },
            )

    def do_POST(self):
        if self.path != "/v1/stop":
            self.reply(
                404,
                {"error": "not_found"},
            )
            return

        if not self.authenticated():
            self.reply(
                401,
                {"error": "unauthorized"},
            )
            return

        try:
            command = validate_command(
                self.read_body()
            )
        except Rejected as error:
            self.reply(
                error.status,
                {"error": error.reason},
            )
            return

        status, value = forward_stop(command)
        self.reply(status, value)


if __name__ == "__main__":
    ThreadingHTTPServer(
        ("0.0.0.0", 8080),
        Handler,
    ).serve_forever()
