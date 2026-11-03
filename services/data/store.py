import hashlib
import json
import os
import re
from uuid import UUID, uuid4

import psycopg
from psycopg.types.json import Jsonb


class Rejected(ValueError):
    pass


def connect_db():
    return psycopg.connect(
        host=os.environ["DB_HOST"],
        port=os.environ.get("DB_PORT", "5432"),
        dbname=os.environ["DB_NAME"],
        user=os.environ["DB_USER"],
        password=os.environ["DB_PASSWORD"],
        connect_timeout=5,
        options="-c statement_timeout=10000 -c lock_timeout=5000",
    )


def save_result(body):
    expected = {"job_id", "owner_id", "object_sha256", "summary"}
    if type(body) is not dict or set(body) != expected:
        raise Rejected("invalid_fields")

    if any(type(body[key]) is not str for key in expected):
        raise Rejected("invalid_field_type")

    try:
        job_id = str(UUID(body["job_id"]))
    except ValueError as exc:
        raise Rejected("invalid_job_id") from exc

    owner_id = body["owner_id"]
    if not owner_id or len(owner_id) > 128:
        raise Rejected("invalid_owner")

    object_hash = body["object_sha256"]
    if re.fullmatch(r"[0-9a-f]{64}", object_hash) is None:
        raise Rejected("invalid_object_hash")

    try:
        summary_size = len(body["summary"].encode("utf-8"))
    except UnicodeError as exc:
        raise Rejected("invalid_encoding") from exc

    if summary_size > 32768:
        raise Rejected("result_too_large")

    result = {
        "job_id": job_id,
        "owner_id": owner_id,
        "object_sha256": object_hash,
        "summary": body["summary"],
    }
    encoded = json.dumps(
        result, sort_keys=True, ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    result_hash = hashlib.sha256(encoded).hexdigest()

    with connect_db() as conn:
        job = conn.execute(
            "SELECT owner_id, object_sha256, status "
            "FROM jobs WHERE job_id = %s FOR UPDATE",
            (job_id,),
        ).fetchone()

        if job is None:
            raise Rejected("job_not_found")
        if job[0] != owner_id:
            raise Rejected("owner_mismatch")
        if job[1] != object_hash:
            raise Rejected("object_mismatch")

        existing = conn.execute(
            "SELECT result_data, result_sha256 "
            "FROM documents WHERE job_id = %s",
            (job_id,),
        ).fetchone()

        if existing is not None:
            if existing[0] != result or existing[1] != result_hash:
                raise Rejected("result_conflict")
            if job[2] != "completed":
                raise Rejected("inconsistent_job_state")
            return {"job_id": job_id, "status": "completed",
                    "repeated": True}

        if job[2] != "result_check":
            raise Rejected("job_not_ready_for_result")

        conn.execute(
            "INSERT INTO documents "
            "(job_id, result_data, result_sha256) VALUES (%s, %s, %s)",
            (job_id, Jsonb(result), result_hash),
        )

        conn.execute(
            "UPDATE jobs SET status = 'completed', "
            "updated_at = CURRENT_TIMESTAMP WHERE job_id = %s",
            (job_id,),
        )

        event = {
            "event_id": str(uuid4()),
            "source": "data-service",
            "event_type": "result_saved",
            "decision": "allowed",
            "job_id": job_id,
            "owner_id": owner_id,
        }
        conn.execute(
            "INSERT INTO audit_outbox "
            "(aggregate_type, aggregate_id, event_type, payload) "
            "VALUES (%s, %s, %s, %s)",
            ("job", job_id, "result_saved", Jsonb(event)),
        )

    return {"job_id": job_id, "status": "completed",
            "repeated": False}
