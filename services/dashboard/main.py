import json
import os
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


INDEX_FILE = "/app/index.html"

DATA_SERVICE_INTERNAL_URL = os.environ.get(
    "DATA_SERVICE_INTERNAL_URL",
    "http://data-service.pattern-app.svc.cluster.local:8082",
).rstrip("/")

COMPONENTS = {
    "audit_bus": (
        "http://audit-bus.pattern-observability.svc.cluster.local:"
        "8222/healthz"
    ),
}


def check_component(url):
    try:
        with urlopen(url, timeout=3) as response:
            return response.status == 200
    except (URLError, TimeoutError, OSError):
        return False


def check_tcp(host, port):
    try:
        with socket.create_connection(
            (host, port),
            timeout=3,
        ):
            return True
    except OSError:
        return False


def load_state():
    request = Request(
        DATA_SERVICE_INTERNAL_URL + "/v1/dashboard",
        headers={
            "Authorization": (
                "Bearer "
                + os.environ["DATA_INTERNAL_TOKEN"]
            ),
            "Accept": "application/json",
        },
    )

    with urlopen(request, timeout=5) as response:
        state = json.load(response)

    state["components"] = {
        "database": True,
        "data_service": True,
        "job_controller": check_tcp(
            "job-controller.pattern-app.svc.cluster.local",
            8080,
        ),
        "audit_bus": check_component(
            COMPONENTS["audit_bus"],
        ),
    }

    return state


def internal_api_healthy():
    try:
        with urlopen(
            DATA_SERVICE_INTERNAL_URL + "/healthz",
            timeout=5,
        ) as response:
            return response.status == 200
    except (URLError, TimeoutError, OSError):
        return False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def write_headers(
        self,
        status,
        content_type,
        length,
    ):
        self.send_response(status)
        self.send_header(
            "Content-Type",
            content_type,
        )
        self.send_header(
            "Content-Length",
            str(length),
        )
        self.send_header(
            "Cache-Control",
            "no-store",
        )
        self.send_header(
            "X-Content-Type-Options",
            "nosniff",
        )
        self.send_header(
            "X-Frame-Options",
            "DENY",
        )
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self' 'unsafe-inline'; "
            "connect-src 'self'",
        )
        self.end_headers()

    def send_json(self, status, value):
        raw = json.dumps(
            value,
            ensure_ascii=False,
            default=str,
            separators=(",", ":"),
        ).encode("utf-8")

        self.write_headers(
            status,
            "application/json; charset=utf-8",
            len(raw),
        )
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/":
            with open(
                INDEX_FILE,
                "rb",
            ) as index_file:
                raw = index_file.read()

            self.write_headers(
                200,
                "text/html; charset=utf-8",
                len(raw),
            )
            self.wfile.write(raw)
            return

        if self.path == "/healthz":
            if internal_api_healthy():
                self.send_json(
                    200,
                    {"status": "ok"},
                )
            else:
                self.send_json(
                    503,
                    {
                        "status":
                            "data_service_unavailable"
                    },
                )
            return

        if self.path == "/api/state":
            try:
                state = load_state()
            except HTTPError as error:
                self.send_json(
                    503,
                    {
                        "error": "data_service_error",
                        "status": error.code,
                    },
                )
            except (
                URLError,
                TimeoutError,
                OSError,
                ValueError,
            ):
                self.send_json(
                    503,
                    {
                        "error":
                            "data_service_unavailable"
                    },
                )
            else:
                self.send_json(200, state)
            return

        self.send_json(
            404,
            {"error": "not_found"},
        )


if __name__ == "__main__":
    ThreadingHTTPServer(
        ("0.0.0.0", 8080),
        Handler,
    ).serve_forever()
