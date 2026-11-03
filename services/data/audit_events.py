import re
from uuid import UUID, uuid4

from psycopg.types.json import Jsonb

from store import connect_db


REASON_PATTERN = re.compile(r"^[a-z0-9_]{1,64}$")


def record_denial(reason, body=None):
    if not isinstance(reason, str) or REASON_PATTERN.fullmatch(reason) is None:
        reason = "unspecified_rejection"

    event_id = str(uuid4())
    event = {
        "event_id": event_id,
        "source": "data-service",
        "event_type": "request_rejected",
        "decision": "denied",
        "reason": reason,
    }

    job_id = None
    if isinstance(body, dict):
        candidate_job = body.get("job_id")
        if isinstance(candidate_job, str):
            try:
                job_id = str(UUID(candidate_job))
                event["job_id"] = job_id
            except ValueError:
                pass

        owner_id = body.get("owner_id")
        if isinstance(owner_id, str) and 0 < len(owner_id) <= 128:
            event["owner_id"] = owner_id

    aggregate_id = job_id or event_id

    with connect_db() as conn:
        conn.execute(
            "INSERT INTO audit_outbox "
            "(aggregate_type, aggregate_id, event_type, payload) "
            "VALUES (%s, %s, %s, %s)",
            ("request", aggregate_id, "request_rejected", Jsonb(event)),
        )

    return event_id
