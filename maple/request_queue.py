"""Recover abandoned Slack receipts. Sweepers never execute customer work."""

import asyncio
from contextlib import asynccontextmanager
import os
import json

from .receipt_storage import SLACK_DELIVERY_ATTEMPTS, StaleAttempt
from .slack_ingress import extract

BATCH = 100
INTERVAL = 30


async def check_queue(db, expected):
    actual = await db.fetchval("SELECT queue_id::text FROM maple_slack_receipts.delivery_pause WHERE singleton")
    if not expected or actual != expected:
        raise ValueError("Slack queue mismatch. Keep the original receipt database during handoff.")


async def sweep(db):
    """One bounded statement. Independent servers can sweep the same database."""
    return await db.fetch("""
        WITH expired AS (
            SELECT sequence FROM maple_slack_receipts.requests
            WHERE state='inflight' AND lease_until IS NOT NULL AND lease_until <= now()
            ORDER BY lease_until,sequence LIMIT $1 FOR UPDATE SKIP LOCKED
        )
        UPDATE maple_slack_receipts.requests r SET state='uncertain',lease_until=NULL,
            failure_due=CASE WHEN r.attempt >= $2 THEN now() END
        FROM expired e WHERE r.sequence=e.sequence RETURNING r.event_id,r.attempt
    """, BATCH, SLACK_DELIVERY_ATTEMPTS)


async def renew(receipts, event, attempt):
    async with receipts._operation() as db:
        if not await db.fetchval("""
            UPDATE maple_slack_receipts.requests SET lease_until=now()+interval '90 seconds'
            WHERE event_id=$1 AND attempt=$2 AND state='inflight' AND lease_until>now()
            RETURNING true
        """, event, attempt):
            raise StaleAttempt("Slack processing lease was lost")


@asynccontextmanager
async def heartbeat(receipts, event, attempt):
    """A failed renewal cancels the processing task. Never cancel an active DB write on normal exit."""
    done = asyncio.Event()

    async def beat():
        while not done.is_set():
            try:
                await asyncio.wait_for(done.wait(), 20)
            except TimeoutError:
                await renew(receipts, event, attempt)

    try:
        async with asyncio.TaskGroup() as group:
            group.create_task(beat())
            try:
                yield
            finally:
                done.set()
    except ExceptionGroup as errors:
        # Retain the transport's specific retry signal when only one operation failed.
        if len(errors.exceptions) == 1:
            raise errors.exceptions[0] from None
        raise


async def notify_exhausted(service):
    """Only the intake owner handles Slack. Retry the status reaction, never the work."""
    ack = service.acknowledgements
    if not ack or await service.pause_status():
        return
    async with service.receipts._operation() as db:
        rows = await db.fetch("""
            WITH due AS (
                SELECT sequence FROM maple_slack_receipts.requests
                WHERE state='uncertain' AND failure_due IS NOT NULL AND failure_due<=now()
                ORDER BY failure_due,sequence LIMIT 10 FOR UPDATE SKIP LOCKED
            )
            UPDATE maple_slack_receipts.requests r SET failure_due=now()+interval '5 minutes'
            FROM due, maple_slack_receipts.observations o
            WHERE r.sequence=due.sequence AND o.sequence=r.first_observation
            RETURNING r.event_id,o.raw_frame
        """)
    for row in rows:
        request = extract(bytes(row["raw_frame"]),team_id=service.team_id,bot_id=service.bot_id)
        if not request or request.command:
            continue
        try:
            principal = await ack.identity(request)
            if not await ack.reactions.fail_receipt(request=request, principal=principal):
                continue
        except Exception as error:
            await service._record("failure_reaction_error", user_id=request.user_id, error=error)
            continue
        async with service.receipts._operation() as db:
            await db.execute("""UPDATE maple_slack_receipts.requests SET failure_due=NULL
                                WHERE event_id=$1 AND state='uncertain'""", row["event_id"])


async def maintain(service):
    while True:
        async with service.receipts._operation() as db:
            rows = await sweep(db)
        from . import task_queue
        await task_queue.sweep(service.receipts, audit=service.audit)
        if len(rows) < BATCH:
            snapshot = await task_queue.metrics(service.receipts)
            if snapshot:
                await service.audit.record("worker_queue_metrics", json.dumps(snapshot).encode())
        # Also recover missed wakes, including work reclaimed on a different server.
        if service._wake:
            service._wake()
        await asyncio.sleep(0 if len(rows) == BATCH else INTERVAL)


async def failures(service):
    # Slack rate limits must never delay the database sweep.
    while True:
        await notify_exhausted(service)
        await asyncio.sleep(INTERVAL)


async def run_once(secret):
    """Optional extra sweepers need database access only, never a Slack connection."""
    import asyncpg
    from .postgres_config import postgres_dsn
    from .trusted_secret import read_secret

    db = await asyncpg.connect(postgres_dsn(read_secret(secret), allow_insecure_loopback_fixture=False), timeout=10, command_timeout=15)
    try:
        await check_queue(db, os.environ.get("MAPLE_SLACK_QUEUE_ID"))
        print(len(await sweep(db)))
    finally:
        await db.close()


if __name__ == "__main__":
    import sys
    asyncio.run(run_once(sys.argv[1]))
