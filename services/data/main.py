import hmac
import json
import logging
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

import psycopg

from audit_events import record_denial
from store import Rejected, connect_db, save_result

logging.basicConfig(level=logging.INFO)
TOKEN = os.environ["DATA_API_TOKEN"].encode()
if not TOKEN:
    raise RuntimeError("DATA_API_TOKEN is empty")

MAX_BODY = 262144


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(10)

    def log_message(self, format, *args):
        # Не записываем заголовки, ключи и содержимое запросов.
        pass

    def reply(self, status, value):
        raw = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)
        self.close_connection = True

    def deny(self, status, reason, body=None):
        try:
            record_denial(reason, body)
        except psycopg.Error:
            logging.error("rejection_audit_unavailable reason=%s", reason)
        self.reply(status, {"error": reason})

    def do_GET(self):
        if self.path != "/healthz":
            self.reply(404, {"error": "not_found"})
            return
        try:
            with connect_db() as conn:
                conn.execute("SELECT 1")
            self.reply(200, {"status": "ok"})
        except psycopg.Error:
            self.reply(503, {"error": "database_unavailable"})

    def do_POST(self):
        if self.path != "/results":
            self.reply(404, {"error": "not_found"})
            return

        supplied = self.headers.get("Authorization", "").encode()
        if not hmac.compare_digest(supplied, b"Bearer " + TOKEN):
            self.deny(401, "unauthorized")
            return

        if self.headers.get("Transfer-Encoding") is not None:
            self.deny(400, "unsupported_transfer_encoding")
            return

        lengths = self.headers.get_all("Content-Length") or []
        if len(lengths) != 1:
            self.deny(400, "invalid_content_length")
            return

        content_type = self.headers.get("Content-Type", "")
        if content_type.split(";")[0].strip().lower() != "application/json":
            self.deny(415, "json_required")
            return

        try:
            size = int(lengths[0])
            if not 0 < size <= MAX_BODY:
                self.deny(413, "invalid_body_size")
                return
            raw = self.rfile.read(size)
            if len(raw) != size:
                self.deny(400, "incomplete_body")
                return
            body = json.loads(raw)
        except (ValueError, UnicodeError):
            self.deny(400, "invalid_json")
            return
        except TimeoutError:
            self.deny(408, "request_timeout")
            return

        try:
            result = save_result(body)
        except Rejected as exc:
            self.deny(409, str(exc), body)
        except psycopg.Error:
            logging.error("database_operation_failed")
            self.reply(503, {"error": "database_unavailable"})
        else:
            self.reply(200, result)


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
