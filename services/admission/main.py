import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from module_signing import verify_submission
from node_control import NodeControlRejected, bind_permit, require_node_state
from store import (
    DataServiceUnavailable,
    Rejected,
    create_job,
    data_service_healthy,
    mark_job_failed,
    record_rejection,
)


GATEWAY_TOKEN = os.environ["GATEWAY_ADMISSION_TOKEN"]
JOB_MANAGER_TOKEN = os.environ["ADMISSION_JOB_MANAGER_TOKEN"]
JOB_MANAGER_URL = os.environ.get(
    "JOB_MANAGER_URL",
    "http://job-manager.pattern-app.svc.cluster.local:8080",
).rstrip("/")
MAX_BODY = 262144


def job_manager_start(admitted):
    raw = json.dumps(
        admitted,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    request = Request(
        JOB_MANAGER_URL + "/v1/jobs/start",
        data=raw,
        method="POST",
        headers={
            "Authorization": "Bearer " + JOB_MANAGER_TOKEN,
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    try:
        with urlopen(request, timeout=20) as response:
            return response.status, json.load(response)
    except HTTPError as error:
        try:
            value = json.loads(error.read().decode("utf-8"))
        except (ValueError, UnicodeError):
            value = {"error": "job_manager_rejected"}
        return error.code, value
    except (URLError, TimeoutError, OSError, ValueError):
        return 503, {"error": "job_manager_unavailable"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def reply(self, status, value):
        raw = json.dumps(
            value,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def authenticated(self):
        return self.headers.get("Authorization", "") == "Bearer " + GATEWAY_TOKEN

    def read_body(self):
        values = self.headers.get_all("Content-Length") or []
        if len(values) != 1:
            raise Rejected("invalid_content_length")
        try:
            size = int(values[0])
        except ValueError as error:
            raise Rejected("invalid_content_length") from error
        if not 0 < size <= MAX_BODY:
            raise Rejected("invalid_body_size", 413)
        return json.loads(self.rfile.read(size))

    def do_GET(self):
        if self.path == "/healthz" and data_service_healthy():
            self.reply(200, {"status": "ok"})
        elif self.path == "/healthz":
            self.reply(503, {"error": "data_service_unavailable"})
        else:
            self.reply(404, {"error": "not_found"})

    def do_POST(self):
        if not self.authenticated():
            self.reply(401, {"error": "unauthorized"})
            return
        try:
            body = self.read_body()
        except (Rejected, ValueError, UnicodeError) as error:
            reason = getattr(error, "reason", "invalid_json")
            status = getattr(error, "status", 400)
            self.reply(status, {"error": reason})
            return

        if self.path == "/v1/health":
            if data_service_healthy():
                self.reply(200, {"status": "ok"})
            else:
                self.reply(503, {"error": "data_service_unavailable"})
            return

        if self.path == "/v1/rejection":
            try:
                record_rejection(body.get("reason"), body.get("owner_id"))
            except (Rejected, DataServiceUnavailable):
                self.reply(503, {"error": "audit_unavailable"})
            else:
                self.reply(200, {"status": "recorded"})
            return

        if self.path != "/v1/admit":
            self.reply(404, {"error": "not_found"})
            return

        owner_id = body.get("owner_id") if isinstance(body, dict) else None
        try:
            submission = verify_submission(body)
            node_state = require_node_state()
            admitted = create_job(submission["job"])
            admitted.update(
                submission["verification"]
            )
            admitted["permit"] = bind_permit(
                node_state,
                admitted,
            )
        except NodeControlRejected as error:
            try:
                record_rejection(error.reason, owner_id)
            except DataServiceUnavailable:
                pass
            self.reply(503, {"error": error.reason})
            return
        except Rejected as error:
            try:
                record_rejection(error.reason, owner_id)
            except DataServiceUnavailable:
                pass
            self.reply(error.status, {"error": error.reason})
            return
        except DataServiceUnavailable:
            self.reply(503, {"error": "data_service_unavailable"})
            return

        status, value = job_manager_start(admitted)
        if status >= 400:
            try:
                mark_job_failed(
                    admitted["job_id"],
                    admitted["owner_id"],
                    "job_manager_rejected",
                )
            except DataServiceUnavailable:
                pass
        self.reply(status, value)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
