import hashlib
import hmac
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse
from uuid import UUID, uuid4

import psycopg
from psycopg.types.json import Jsonb

from store import connect_db


CONTROLLER_TOKEN = os.environ["CONTROLLER_DATA_TOKEN"].encode()
MONITOR_TOKEN = os.environ["MONITOR_DATA_TOKEN"].encode()
DASHBOARD_TOKEN = os.environ["DASHBOARD_DATA_TOKEN"].encode()
MAX_BODY = 262144
REASON_PATTERN = re.compile(r"^[A-Za-z0-9_]{1,64}$")


class Rejected(ValueError):
    def __init__(self, reason, status=400):
        super().__init__(reason)
        self.reason = reason
        self.status = status


def add_event(
    conn,
    event_type,
    decision,
    source,
    job_id=None,
    owner_id=None,
    reason=None,
):
    event_id = str(uuid4())
    event = {
        "event_id": event_id,
        "source": source,
        "event_type": event_type,
        "decision": decision,
    }

    if job_id:
        event["job_id"] = job_id
    if owner_id:
        event["owner_id"] = owner_id
    if reason:
        event["reason"] = reason

    conn.execute(
        "INSERT INTO audit_outbox "
        "(aggregate_type, aggregate_id, event_type, payload) "
        "VALUES (%s, %s, %s, %s)",
        (
            "job" if job_id else "request",
            job_id or event_id,
            event_type,
            Jsonb(event),
        ),
    )


def create_job(body):
    expected = {"owner_id", "content_type", "content"}
    if type(body) is not dict or set(body) != expected:
        raise Rejected("invalid_fields")

    if any(type(body[key]) is not str for key in expected):
        raise Rejected("invalid_field_type")

    owner_id = body["owner_id"]
    if not owner_id or len(owner_id) > 128:
        raise Rejected("invalid_owner")

    content_type = body["content_type"].strip().lower()
    supported_types = {
        "text/plain",
        "application/vnd.security-pattern.module+python",
    }
    if content_type not in supported_types:
        raise Rejected("unsupported_content_type", 415)

    try:
        raw = body["content"].encode("utf-8")
    except UnicodeError as error:
        raise Rejected("invalid_encoding") from error

    if not raw:
        raise Rejected("empty_object")

    object_hash = hashlib.sha256(raw).hexdigest()
    job_id = str(uuid4())

    with connect_db() as conn:
        rule = conn.execute(
            "SELECT max_object_size, allowed_types "
            "FROM processing_rules "
            "WHERE enabled = TRUE "
            "ORDER BY rule_id LIMIT 1"
        ).fetchone()

        if rule is None:
            raise Rejected("no_active_processing_rule", 503)

        max_size, allowed_types = rule

        if content_type not in allowed_types:
            raise Rejected("content_type_denied", 415)

        if len(raw) > max_size:
            raise Rejected("object_too_large", 413)

        conn.execute(
            "INSERT INTO jobs "
            "(job_id, owner_id, status, object_sha256) "
            "VALUES (%s, %s, 'result_check', %s)",
            (job_id, owner_id, object_hash),
        )

        add_event(
            conn,
            event_type="job_admitted",
            decision="allowed",
            source="data-service",
            job_id=job_id,
            owner_id=owner_id,
        )

    return {
        "job_id": job_id,
        "owner_id": owner_id,
        "object_sha256": object_hash,
    }


def record_rejection(body):
    if type(body) is not dict:
        raise Rejected("invalid_fields")

    reason = body.get("reason")
    owner_id = body.get("owner_id")

    if not isinstance(reason, str):
        raise Rejected("invalid_reason")

    if REASON_PATTERN.fullmatch(reason) is None:
        reason = "unspecified_rejection"

    if owner_id is not None:
        if not isinstance(owner_id, str) or len(owner_id) > 128:
            owner_id = None

    with connect_db() as conn:
        add_event(
            conn,
            event_type="admission_rejected",
            decision="denied",
            source="job-controller",
            owner_id=owner_id,
            reason=reason,
        )

    return {"status": "recorded"}


def mark_failed(body, caller):
    expected = {"job_id", "reason"}
    if type(body) is not dict or set(body) != expected:
        raise Rejected("invalid_fields")

    try:
        job_id = str(UUID(body["job_id"]))
    except (TypeError, ValueError) as error:
        raise Rejected("invalid_job_id") from error

    reason = body["reason"]
    if not isinstance(reason, str):
        raise Rejected("invalid_reason")

    if REASON_PATTERN.fullmatch(reason) is None:
        reason = "execution_failure"

    source = (
        "job-monitor"
        if caller == "monitor"
        else "job-controller"
    )
    event_type = (
        "execution_failed"
        if caller == "monitor"
        else "job_start_failed"
    )

    with connect_db() as conn:
        row = conn.execute(
            "SELECT owner_id, status FROM jobs "
            "WHERE job_id = %s FOR UPDATE",
            (job_id,),
        ).fetchone()

        if row is None:
            raise Rejected("job_not_found", 404)

        owner_id, current_status = row

        if current_status == "completed":
            return {
                "job_id": job_id,
                "status": "completed",
                "changed": False,
            }

        if current_status != "failed":
            conn.execute(
                "UPDATE jobs SET status = 'failed', "
                "updated_at = CURRENT_TIMESTAMP "
                "WHERE job_id = %s",
                (job_id,),
            )

            add_event(
                conn,
                event_type=event_type,
                decision="denied",
                source=source,
                job_id=job_id,
                owner_id=owner_id,
                reason=reason,
            )

        return {
            "job_id": job_id,
            "status": "failed",
            "changed": current_status != "failed",
        }


def mark_stopped(body):
    expected = {
        "job_id",
        "reason",
        "event_id",
    }

    if type(body) is not dict or set(body) != expected:
        raise Rejected("invalid_fields")

    try:
        job_id = str(UUID(body["job_id"]))
        event_id = str(UUID(body["event_id"]))
    except (TypeError, ValueError) as error:
        raise Rejected("invalid_identifier") from error

    reason = body["reason"]

    if not isinstance(reason, str):
        raise Rejected("invalid_reason")

    if REASON_PATTERN.fullmatch(reason) is None:
        reason = "reaction_stop"

    with connect_db() as conn:
        row = conn.execute(
            "SELECT owner_id, status FROM jobs "
            "WHERE job_id = %s FOR UPDATE",
            (job_id,),
        ).fetchone()

        if row is None:
            raise Rejected(
                "job_not_found",
                404,
            )

        owner_id, current_status = row

        if current_status == "completed":
            return {
                "job_id": job_id,
                "status": "completed",
                "changed": False,
            }

        if current_status == "stopped":
            return {
                "job_id": job_id,
                "status": "stopped",
                "changed": False,
            }

        conn.execute(
            "UPDATE jobs SET status = 'stopped', "
            "updated_at = CURRENT_TIMESTAMP "
            "WHERE job_id = %s",
            (job_id,),
        )

        event = {
            "event_id": event_id,
            "source": "reaction-service",
            "event_type": "execution_stopped",
            "decision": "denied",
            "reason": reason,
            "job_id": job_id,
            "owner_id": owner_id,
        }

        conn.execute(
            "INSERT INTO audit_outbox "
            "(aggregate_type, aggregate_id, "
            "event_type, payload) "
            "VALUES ('job', %s, "
            "'execution_stopped', %s)",
            (
                job_id,
                Jsonb(event),
            ),
        )

        return {
            "job_id": job_id,
            "status": "stopped",
            "changed": True,
        }


def dashboard_state():
    with connect_db() as conn:
        status_rows = conn.execute(
            "SELECT status, count(*) "
            "FROM jobs GROUP BY status ORDER BY status"
        ).fetchall()

        job_rows = conn.execute(
            "SELECT j.job_id::text, j.owner_id, j.status, "
            "j.object_sha256, j.created_at, j.updated_at, "
            "(r.job_id IS NOT NULL) AS has_result "
            "FROM jobs j "
            "LEFT JOIN documents r "
            "ON r.job_id = j.job_id "
            "ORDER BY j.created_at DESC LIMIT 25"
        ).fetchall()

        event_rows = conn.execute(
            "SELECT event_id, event_type, delivered, "
            "created_at, payload "
            "FROM audit_outbox "
            "ORDER BY event_id DESC LIMIT 40"
        ).fetchall()

    statuses = {
        status: count
        for status, count in status_rows
    }

    jobs = [
        {
            "job_id": row[0],
            "owner_id": row[1],
            "status": row[2],
            "object_sha256": row[3],
            "created_at": row[4],
            "updated_at": row[5],
            "has_result": row[6],
        }
        for row in job_rows
    ]

    events = [
        {
            "event_id": row[0],
            "event_type": row[1],
            "delivered": row[2],
            "created_at": row[3],
            "payload": row[4],
        }
        for row in event_rows
    ]

    return {
        "statuses": statuses,
        "total_jobs": sum(statuses.values()),
        "jobs": jobs,
        "events": events,
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def send_json(self, status, value):
        raw = json.dumps(
            value,
            ensure_ascii=False,
            default=str,
            separators=(",", ":"),
        ).encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def authenticated_as(self, caller):
        supplied = self.headers.get("Authorization", "").encode()
        tokens = {
            "controller": CONTROLLER_TOKEN,
            "monitor": MONITOR_TOKEN,
            "dashboard": DASHBOARD_TOKEN,
        }
        expected = tokens.get(caller)

        if expected is None:
            return False

        return hmac.compare_digest(
            supplied,
            b"Bearer " + expected,
        )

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

        raw = self.rfile.read(size)
        if len(raw) != size:
            raise Rejected("incomplete_body")

        try:
            return json.loads(raw)
        except (ValueError, UnicodeError) as error:
            raise Rejected("invalid_json") from error

    def do_GET(self):
        path = urlparse(self.path).path

        if path == "/healthz":
            try:
                with connect_db() as conn:
                    conn.execute("SELECT 1")
                self.send_json(200, {"status": "ok"})
            except psycopg.Error:
                self.send_json(
                    503,
                    {"error": "database_unavailable"},
                )
            return

        if path == "/v1/dashboard":
            if not self.authenticated_as("dashboard"):
                self.send_json(
                    401,
                    {"error": "unauthorized"},
                )
                return

            try:
                result = dashboard_state()
            except psycopg.Error:
                self.send_json(
                    503,
                    {"error": "database_unavailable"},
                )
            else:
                self.send_json(200, result)
            return

        self.send_json(404, {"error": "not_found"})

    def do_POST(self):
        path = urlparse(self.path).path

        if path == "/v1/jobs":
            caller = "controller"
            operation = create_job
        elif path == "/v1/audit/rejection":
            caller = "controller"
            operation = record_rejection
        elif path == "/v1/jobs/failed/controller":
            caller = "controller"
            operation = lambda body: mark_failed(body, "controller")
        elif path == "/v1/jobs/failed/monitor":
            caller = "monitor"
            operation = lambda body: mark_failed(body, "monitor")
        elif path == "/v1/jobs/stopped/controller":
            caller = "controller"
            operation = mark_stopped
        else:
            self.send_json(404, {"error": "not_found"})
            return

        if not self.authenticated_as(caller):
            self.send_json(401, {"error": "unauthorized"})
            return

        try:
            body = self.read_body()
            result = operation(body)
        except Rejected as error:
            self.send_json(error.status, {"error": error.reason})
        except psycopg.Error:
            self.send_json(503, {"error": "database_unavailable"})
        else:
            self.send_json(200, result)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8082), Handler).serve_forever()
