import asyncio
import json
import logging
import os

import nats
import psycopg
from nats.errors import Error as NatsError

from store import connect_db

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)


async def deliver_one(js):
    with connect_db() as conn:
        row = conn.execute(
            "SELECT event_id, payload FROM audit_outbox "
            "WHERE delivered = FALSE ORDER BY event_id "
            "LIMIT 1 FOR UPDATE SKIP LOCKED"
        ).fetchone()

        if row is None:
            return False

        row_id, event = row
        event_id = event.get("event_id")
        if not isinstance(event_id, str) or not event_id:
            raise ValueError("invalid_outbox_event_id")

        payload = json.dumps(
            event, ensure_ascii=False, sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

        # Ждём подтверждения сохранения от JetStream.
        await js.publish(
            "audit.events.data",
            payload,
            headers={"Nats-Msg-Id": event_id},
            timeout=5,
        )

        conn.execute(
            "UPDATE audit_outbox SET delivered = TRUE "
            "WHERE event_id = %s",
            (row_id,),
        )

    logging.info("outbox_event_delivered")
    return True


async def main():
    nc = await nats.connect(
        servers=[os.environ["NATS_URL"]],
        user=os.environ["NATS_USER"],
        password=os.environ["NATS_PASSWORD"],
        inbox_prefix=b"_INBOX.publisher",
        max_reconnect_attempts=-1,
        reconnect_time_wait=2,
    )
    js = nc.jetstream()
    logging.info("outbox_started")

    try:
        while True:
            try:
                sent = await deliver_one(js)
            except (psycopg.Error, NatsError, TimeoutError):
                logging.warning("delivery_failed_retrying")
                await asyncio.sleep(5)
                continue
            except (ValueError, TypeError):
                logging.error("invalid_outbox_event")
                raise

            if not sent:
                await asyncio.sleep(2)
    finally:
        await nc.close()


if __name__ == "__main__":
    asyncio.run(main())
