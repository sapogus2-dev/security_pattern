import json
import os
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


ADMISSION_URL = os.environ.get(
    "ADMISSION_URL",
    "http://admission.pattern-app.svc.cluster.local:8080",
).rstrip("/")
ADMISSION_TOKEN = os.environ["GATEWAY_ADMISSION_TOKEN"]
ALLOWED_CLIENTS = {"valid-client"}
MAX_REQUEST_SIZE = 262144


def admission_request(path, body):
    raw = json.dumps(
        body,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    request = Request(
        ADMISSION_URL + path,
        data=raw,
        method="POST",
        headers={
            "Authorization": "Bearer " + ADMISSION_TOKEN,
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    try:
        with urlopen(request, timeout=20) as response:
            value = json.load(response)
            return response.status, value
    except HTTPError as error:
        try:
            value = json.loads(error.read().decode("utf-8"))
        except (ValueError, UnicodeError):
            value = {"error": "admission_rejected"}
        return error.code, value
    except (URLError, TimeoutError, OSError, ValueError):
        return 503, {"error": "admission_unavailable"}


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(15)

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

    def audit_rejection(self, reason, owner_id=None):
        admission_request(
            "/v1/rejection",
            {"reason": reason, "owner_id": owner_id},
        )

    def do_GET(self):
        if self.path != "/healthz":
            self.reply(404, {"error": "not_found"})
            return
        status, value = admission_request("/v1/health", {})
        self.reply(status, value)

    def do_POST(self):
        common_name = self.client_common_name()
        if common_name not in ALLOWED_CLIENTS:
            self.audit_rejection("invalid_client_identity")
            self.reply(403, {"error": "invalid_client_identity"})
            return

        if self.path != "/jobs":
            self.audit_rejection("unknown_endpoint", common_name)
            self.reply(404, {"error": "not_found"})
            return

        if self.headers.get("Transfer-Encoding") is not None:
            self.audit_rejection("unsupported_transfer_encoding", common_name)
            self.reply(400, {"error": "unsupported_transfer_encoding"})
            return

        lengths = self.headers.get_all("Content-Length") or []
        if len(lengths) != 1:
            self.audit_rejection("invalid_content_length", common_name)
            self.reply(400, {"error": "invalid_content_length"})
            return

        media_type = self.headers.get("Content-Type", "")
        if media_type.split(";")[0].strip().lower() != "application/json":
            self.audit_rejection("json_required", common_name)
            self.reply(415, {"error": "json_required"})
            return

        try:
            size = int(lengths[0])
            if not 0 < size <= MAX_REQUEST_SIZE:
                raise ValueError("invalid_body_size")
            raw = self.rfile.read(size)
            if len(raw) != size:
                raise ValueError("incomplete_body")
            body = json.loads(raw)
        except (ValueError, UnicodeError):
            self.audit_rejection("invalid_json", common_name)
            self.reply(400, {"error": "invalid_json"})
            return
        except TimeoutError:
            self.audit_rejection("request_timeout", common_name)
            self.reply(408, {"error": "request_timeout"})
            return

        if type(body) is not dict or "owner_id" in body:
            self.audit_rejection("invalid_fields", common_name)
            self.reply(400, {"error": "invalid_fields"})
            return

        request_body = dict(body)
        request_body["owner_id"] = common_name
        status, value = admission_request("/v1/admit", request_body)
        self.reply(status, value)


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", 8080), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain("/tls/tls.crt", "/tls/tls.key")
    context.load_verify_locations(cafile="/tls/ca.crt")
    context.verify_mode = ssl.CERT_REQUIRED
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
