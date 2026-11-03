import asyncio
import hashlib
import json
import logging
import os
import sqlite3

import nats
from nats.errors import TimeoutError as NatsTimeoutError

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)

ALLOWED_FIELDS = {
    "event_id", "source", "event_type", "decision",
    "job_id", "owner_id", "reason", "timestamp",
}


def open_database():
    db = sqlite3.connect("/data/audit.sqlite3")
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=FULL")
    db.execute("""
        CREATE TABLE IF NOT EXISTS events (
            event_id TEXT PRIMARY KEY,
            payload_sha256 TEXT NOT NULL,
            payload TEXT NOT NULL,
            received_at TEXT NOT NULL DEFAULT (
                strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
            )
        )
    """)
    db.commit()
    return db


def save_event(db, raw):
    if len(raw) > 65536:
        raise ValueError("event_too_large")

    event = json.loads(raw)
    if not isinstance(event, dict):
        raise ValueError("event_must_be_object")

    if not set(event).issubset(ALLOWED_FIELDS):
        raise ValueError("unexpected_fields")

    for field in ("event_id", "source", "event_type"):
        value = event.get(field)
        if not isinstance(value, str) or not value or len(value) > 128:
            raise ValueError("invalid_required_field")

    for value in event.values():
        if not isinstance(value, str) or len(value) > 4096:
            raise ValueError("invalid_field_value")

    payload = json.dumps(
        event, ensure_ascii=False, sort_keys=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()

    with db:
        existing = db.execute(
            "SELECT payload_sha256 FROM events WHERE event_id = ?",
            (event["event_id"],),
        ).fetchone()

        if existing:
            if existing[0] != digest:
                raise ValueError("event_id_content_conflict")
            return False

        db.execute(
            "INSERT INTO events(event_id, payload_sha256, payload) "
            "VALUES (?, ?, ?)",
            (event["event_id"], digest, payload),
        )
    return True


async def main():
    db = open_database()
    nc = await nats.connect(
        servers=[os.environ["NATS_URL"]],
        user=os.environ["NATS_USER"],
        password=os.environ["NATS_PASSWORD"],
        inbox_prefix=b"_INBOX.auditor",
        max_reconnect_attempts=-1,
        reconnect_time_wait=2,
    )

    js = nc.jetstream()
    subscription = await js.pull_subscribe_bind(
        stream="AUDIT",
        durable="writer",
        inbox_prefix=b"_INBOX.auditor.",
    )
    logging.info("audit_started")

    try:
        while True:
            try:
                messages = await subscription.fetch(1, timeout=5)
            except NatsTimeoutError:
                continue

            for message in messages:
                try:
                    inserted = save_event(db, message.data)
                except (ValueError, UnicodeError):
                    logging.error("invalid_event_not_acknowledged")
                    await message.nak(delay=60)
                    continue
                except sqlite3.Error:
                    logging.error("storage_error_not_acknowledged")
                    raise

                await message.ack_sync(timeout=5)
                logging.info(
                    "event_saved" if inserted else "duplicate_confirmed"
                )
    finally:
        db.close()
        await nc.close()


if __name__ == "__main__":
    asyncio.run(main())
