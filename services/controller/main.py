import json
import logging
import os
import ssl
from http.server import BaseHTTPRequestHandler, HTTPServer


from kube import KubernetesError, launch_executor
from node_control import (
    NodeControlRejected,
    bind_permit,
    require_node_state,
)
from store import (
    DataServiceUnavailable,
    Rejected,
    create_job,
    data_service_healthy,
    mark_job_failed,
    record_rejection,
)


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)

ALLOWED_CLIENTS = {"valid-client"}
MAX_REQUEST_SIZE = 262144


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(15)

    def log_message(self, format, *args):
        pass

    def reply(self, status, value):
        raw = json.dumps(value, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)
        self.close_connection = True

    def client_common_name(self):
        certificate = self.connection.getpeercert() or {}
        for group in certificate.get("subject", ()):
            for name, value in group:
                if name == "commonName":
                    return value
        return None

    def authenticated_owner(self):
        common_name = self.client_common_name()
        if common_name in ALLOWED_CLIENTS:
            return common_name
        return None

    def audit_rejection(self, reason, owner_id=None):
        try:
            record_rejection(reason, owner_id)
        except DataServiceUnavailable:
            logging.error(
                "rejection_audit_unavailable reason=%s",
                reason,
            )

    def do_GET(self):
        if self.path != "/healthz":
            self.reply(404, {"error": "not_found"})
            return

        if data_service_healthy():
            self.reply(200, {"status": "ok"})
        else:
            self.reply(503, {"error": "data_service_unavailable"})

    def do_POST(self):
        owner_id = self.authenticated_owner()
        if owner_id is None:
            self.audit_rejection("invalid_client_identity")
            self.reply(403, {"error": "invalid_client_identity"})
            return

        if self.path != "/jobs":
            self.audit_rejection("unknown_endpoint")
            self.reply(404, {"error": "not_found"})
            return

        if self.headers.get("Transfer-Encoding") is not None:
            self.audit_rejection("unsupported_transfer_encoding")
            self.reply(400, {"error": "unsupported_transfer_encoding"})
            return

        lengths = self.headers.get_all("Content-Length") or []
        if len(lengths) != 1:
            self.audit_rejection("invalid_content_length")
            self.reply(400, {"error": "invalid_content_length"})
            return

        content_type = self.headers.get("Content-Type", "")
        if content_type.split(";")[0].strip().lower() != "application/json":
            self.audit_rejection("json_required")
            self.reply(415, {"error": "json_required"})
            return

        try:
            size = int(lengths[0])
            if not 0 < size <= MAX_REQUEST_SIZE:
                self.audit_rejection("invalid_body_size")
                self.reply(413, {"error": "invalid_body_size"})
                return

            raw = self.rfile.read(size)
            if len(raw) != size:
                self.audit_rejection("incomplete_body")
                self.reply(400, {"error": "incomplete_body"})
                return

            body = json.loads(raw)
        except (ValueError, UnicodeError):
            self.audit_rejection("invalid_json")
            self.reply(400, {"error": "invalid_json"})
            return
        except TimeoutError:
            self.audit_rejection("request_timeout")
            self.reply(408, {"error": "request_timeout"})
            return

        if type(body) is not dict:
            self.audit_rejection("invalid_fields", owner_id)
            self.reply(400, {"error": "invalid_fields"})
            return

        if "owner_id" in body:
            self.audit_rejection("identity_in_request_body", owner_id)
            self.reply(400, {"error": "identity_in_request_body"})
            return

        admitted_body = dict(body)
        admitted_body["owner_id"] = owner_id

        try:
            node_state = require_node_state()
        except NodeControlRejected as error:
            self.audit_rejection(error.reason, owner_id)
            self.reply(503, {"error": error.reason})
            return

        try:
            admitted = create_job(admitted_body)
        except Rejected as error:
            self.audit_rejection(error.reason, owner_id)
            self.reply(error.status, {"error": error.reason})
            return
        except DataServiceUnavailable:
            logging.exception("database_operation_failed")
            self.reply(503, {"error": "database_unavailable"})
            return

        admitted["permit"] = bind_permit(
            node_state,
            admitted,
        )

        try:
            executor_name = launch_executor(admitted)
        except KubernetesError:
            logging.exception(
                "executor_start_failed job_id=%s",
                admitted["job_id"],
            )
            try:
                mark_job_failed(
                    admitted["job_id"],
                    admitted["owner_id"],
                    "executor_start_failed",
                )
            except DataServiceUnavailable:
                logging.exception(
                    "failed_to_mark_job_failed job_id=%s",
                    admitted["job_id"],
                )

            self.reply(503, {"error": "executor_start_failed"})
            return

        logging.info(
            "job_started job_id=%s executor=%s",
            admitted["job_id"],
            executor_name,
        )
        self.reply(
            202,
            {
                "job_id": admitted["job_id"],
                "status": "accepted",
                "executor": executor_name,
            },
        )


if __name__ == "__main__":
    server = HTTPServer(("0.0.0.0", 8080), Handler)

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(
        certfile="/tls/tls.crt",
        keyfile="/tls/tls.key",
    )
    context.load_verify_locations(cafile="/tls/ca.crt")
    context.verify_mode = ssl.CERT_REQUIRED

    server.socket = context.wrap_socket(
        server.socket,
        server_side=True,
    )
    server.serve_forever()
