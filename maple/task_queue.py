"""PostgreSQL-backed interactive worker admission. No compute is held while queued."""

import asyncio
from contextlib import asynccontextmanager
from datetime import timedelta
import json
import math
import os
import uuid

from .scheduled_actions import lock_schedules, stopped


BURST = int(os.getenv("MAPLE_QUEUE_BURST", "10"))
RATE = float(os.getenv("MAPLE_QUEUE_RATE", "1"))
if BURST < 1 or not math.isfinite(RATE) or not 0 < RATE <= 1_000_000:
    raise ValueError("Queue burst and rate must be positive")
_INTERVAL = timedelta(seconds=1 / RATE)
_MAX_ATTEMPTS = 4
_LIVE = "state IN ('running','dispatching')"
_OWNER = "(team,person,principal,channel,thread,source,key)=($1,$2,$3,$4,$5,$6,$7)"


async def _event(db, row, before, reason, **details):
    # The receipt journal is authoritative even if the separate audit relay is offline.
    payload = dict(task=row["id"], previous=before, state=row["state"], reason=reason,
                   attempt=row["attempt"], burst=BURST, per_second=RATE,
                   lease=str(row["lease"]) if row["lease"] else None,
                   eligible=row["due"].isoformat(), **details)
    scope = tuple(row[k] for k in ("team","person","principal","channel","thread","source"))
    sequence = await db.fetchval("""
        INSERT INTO maple_slack_receipts.actions(team,person,principal,channel,thread,source,kind,key,payload)
        VALUES ($1,$2,$3,$4,$5,$6,'task',$7,$8) RETURNING sequence
    """, *scope, f"{row['id']}:{row['attempt']}:{row['state']}", json.dumps(payload))
    await db.execute("INSERT INTO maple_task_queue.audit_pending VALUES ($1)", sequence)
    return dict(sequence=sequence, scope=scope, **payload)


async def _report(receipts, audit, events):
    if not audit or not events:
        return
    for event in events:
        await audit.record("maple_action_task", json.dumps(event).encode())
    async with receipts._operation() as db:
        await db.execute("DELETE FROM maple_task_queue.audit_pending WHERE sequence=ANY($1::bigint[])",
                         [e["sequence"] for e in events])


async def replay_audit(receipts, audit):
    """Replay committed observations, never the underlying work. Sequence is the stable event ID."""
    async with receipts._operation() as db:
        rows = await db.fetch("""
            SELECT a.* FROM maple_task_queue.audit_pending p
            JOIN maple_slack_receipts.actions a USING(sequence)
            WHERE a.team=$1 AND a.kind='task' ORDER BY sequence LIMIT 100
        """, receipts.team_id)
    await _report(receipts, audit, [
        dict(sequence=r["sequence"], scope=[r[k] for k in ("team","person","principal","channel","thread","source")],
             **json.loads(r["payload"])) for r in rows])
    return len(rows)


async def lookup(log, key):
    async with log.receipts._operation() as db:
        return await db.fetchval(f"SELECT id FROM maple_task_queue.tasks WHERE {_OWNER}",
                                 *log.scope, log.source, key)


async def enqueue(log, key, name, args):
    async with log.receipts._operation() as db, db.transaction():
        await lock_schedules(db, log)
        if await stopped(db, log):
            return None
        row = await db.fetchrow("""
            INSERT INTO maple_task_queue.tasks(team,person,principal,channel,thread,source,key,name,args)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT DO NOTHING RETURNING *
        """, *log.scope, log.source, key, name, json.dumps(args, allow_nan=False))
        if not row:
            return await db.fetchval(f"SELECT id FROM maple_task_queue.tasks WHERE {_OWNER}",
                                     *log.scope, log.source, key)
        await db.execute("""
            INSERT INTO maple_task_queue.owners(team,person) VALUES ($1,$2)
            ON CONFLICT(team,person) DO UPDATE SET pending=true
        """, *log.scope[:2])
        event = await _event(db, row, None, "submitted")
    await _report(log.receipts, log.audit, [event])
    return row["id"]


async def _occupancy(db, team):
    await db.execute("SELECT pg_advisory_xact_lock(hashtextextended($1,1))", team)
    interactive = await db.fetchval(f"SELECT count(*) FROM maple_task_queue.tasks WHERE team=$1 AND {_LIVE}", team)
    await db.execute("DELETE FROM maple_task_queue.scheduled_slots WHERE team=$1 AND lease_until<=now()", team)
    scheduled = await db.fetchval("SELECT count(*) FROM maple_task_queue.scheduled_slots WHERE team=$1", team)
    return interactive, scheduled


async def reserve_schedule(receipts, sequence, limit):
    async with receipts._operation() as db, db.transaction():
        if sum(await _occupancy(db, receipts.team_id)) >= limit:
            return None
        return await db.fetchval("""
            INSERT INTO maple_task_queue.scheduled_slots VALUES ($1,$2,$3,now()+interval '90 seconds')
            ON CONFLICT DO NOTHING RETURNING lease
        """, receipts.team_id, sequence, uuid.uuid4())


async def release_schedule(receipts, sequence, lease):
    async with receipts._operation() as db:
        await db.execute("DELETE FROM maple_task_queue.scheduled_slots WHERE team=$1 AND sequence=$2 AND lease=$3",
                         receipts.team_id, sequence, lease)


async def claim(receipts, *, capacity, exclude=(), audit=None, reserved=0):
    """Rotate eligible owners. Only claims serialize, never the work itself."""
    team = receipts.team_id
    async with receipts._operation() as db, db.transaction():
        interactive, scheduled = await _occupancy(db, team)
        busy = interactive + max(0, scheduled - reserved)
        if busy >= capacity:
            return None
        row = await db.fetchrow("""
            SELECT item.*,o.raw_frame FROM maple_task_queue.owners u
            CROSS JOIN LATERAL (
                SELECT t.*,r.first_observation
                FROM maple_task_queue.tasks t
                JOIN maple_slack_receipts.requests r ON r.event_id=t.source AND r.state='confirmed'
                WHERE (t.team,t.person)=(u.team,u.person) AND t.state='queued' AND t.due<=now()
                  AND NOT EXISTS (
                    SELECT FROM maple_task_queue.tasks p
                    WHERE (p.team,p.person,p.channel,p.thread)=(t.team,t.person,t.channel,t.thread)
                      AND p.id<t.id AND p.state IN ('queued','running','dispatching'))
                  AND NOT EXISTS (SELECT FROM jsonb_array_elements($2::jsonb) e
                    WHERE (e->>0,e->>1,e->>2)=(t.person,t.channel,t.thread))
                ORDER BY t.id LIMIT 1 FOR UPDATE OF t SKIP LOCKED
            ) item
            JOIN maple_slack_receipts.observations o ON o.sequence=item.first_observation
            WHERE u.team=$1 AND u.pending AND u.eligible<=now()
              AND EXISTS (SELECT FROM maple_slack_receipts.delivery_pause WHERE singleton AND NOT paused)
              AND NOT EXISTS (SELECT FROM maple_slack_receipts.user_delivery_pause
                              WHERE user_id=u.person AND paused)
            ORDER BY u.last_claim NULLS FIRST,u.person LIMIT 1
        """, team, json.dumps(list(exclude)))
        if not row:
            return None
        claimed = await db.fetchrow("""
            UPDATE maple_task_queue.tasks SET state='running',attempt=attempt+1,
              lease=$2,lease_until=now()+interval '90 seconds' WHERE id=$1 RETURNING *
        """, row["id"], uuid.uuid4())
        # GCRA token bucket. Charge the first claim of a request only, across all replicas.
        charge = claimed["attempt"] == 1 and not await db.fetchval("""
            SELECT EXISTS (SELECT FROM maple_task_queue.tasks
              WHERE source=$1 AND id<>$2 AND attempt>0)
        """, claimed["source"], claimed["id"])
        due = await db.fetchval("""
            UPDATE maple_task_queue.owners u SET last_claim=clock_timestamp(),
              next_slot=greatest(now(),next_slot)+$3::interval,
              eligible=greatest(now(),next_slot)+$3::interval-$4::interval,
              pending=EXISTS (SELECT FROM maple_task_queue.tasks t
                WHERE t.team=u.team AND t.person=u.person AND t.state='queued')
            WHERE team=$1 AND person=$2 RETURNING eligible
        """, team, claimed["person"], _INTERVAL if charge else timedelta(0),
             _INTERVAL * (BURST - 1))
        event = await _event(db, claimed, "queued", "claimed",
                             charged=charge, next_eligible=due.isoformat())
    await _report(receipts, audit, [event])
    return dict(dict(claimed), args=json.loads(claimed["args"]), raw_frame=bytes(row["raw_frame"]))


async def dispatching(receipts, task, *, audit=None):
    """Fence submission. Once marked, even a lost lease must never blindly repeat the effect."""
    async with receipts._operation() as db, db.transaction():
        row = await db.fetchrow("""
            UPDATE maple_task_queue.tasks SET state='dispatching'
            WHERE id=$1 AND lease=$2 AND state='running' AND lease_until>clock_timestamp()
            RETURNING *
        """, task["id"], task["lease"])
        if not row:
            return False
        event = await _event(db, row, "running", "submission")
    await _report(receipts, audit, [event])
    return True


async def _finish(db, row, state, reason):
    if state == "retry":
        if row["state"] == "dispatching":
            state = "uncertain"
        else:
            state = "dead" if row["attempt"] >= _MAX_ATTEMPTS else "queued"
    if state == "queued":
        await db.execute("UPDATE maple_task_queue.owners SET pending=true WHERE team=$1 AND person=$2",
                         row["team"], row["person"])
    changed = await db.fetchrow("""
        UPDATE maple_task_queue.tasks SET state=$2, lease=NULL, lease_until=NULL,
            due=CASE WHEN $2='queued' THEN now()+$3::interval ELSE due END
        WHERE id=$1 RETURNING *
    """, row["id"], state, timedelta(seconds=2 ** row["attempt"]))
    return await _event(db, changed, row["state"], reason)


async def finish(receipts, task, state="done", reason="", *, audit=None):
    if state not in ("done", "retry", "uncertain", "cancelled", "dead"):
        raise ValueError("Unsupported task outcome")
    async with receipts._operation() as db, db.transaction():
        row = await db.fetchrow("""
            SELECT * FROM maple_task_queue.tasks WHERE id=$1 AND lease=$2
                AND lease_until>clock_timestamp() FOR UPDATE
        """, task["id"], task["lease"])
        if not row:
            return False
        event = await _finish(db, row, state, reason or state)
    await _report(receipts, audit, [event])
    return True


async def sweep(receipts, *, audit=None):
    async with receipts._operation() as db, db.transaction():
        expired = await db.fetch(f"""
            SELECT * FROM maple_task_queue.tasks WHERE team=$1 AND {_LIVE}
              AND lease_until<=now() ORDER BY lease_until LIMIT 100 FOR UPDATE SKIP LOCKED
        """, receipts.team_id)
        events = [await _finish(db, row, "retry", "lease_expired") for row in expired]
    await _report(receipts, audit, events)
    return len(events)


async def cancel(log):
    """Only cancel personal work covered by the existing stop-all cutoff."""
    total = 0
    while True:
        async with log.receipts._operation() as db, db.transaction():
            await lock_schedules(db, log)
            rows = await db.fetch("""
                SELECT t.* FROM maple_task_queue.tasks t
                JOIN maple_slack_receipts.actions a USING (team,person,principal,channel,thread,source)
                WHERE (t.team,t.person,t.principal,t.channel)=($1,$2,$3,$4)
                  AND t.state IN ('queued','running') AND a.kind='user'
                  AND a.sequence < (SELECT max(sequence) FROM maple_slack_receipts.actions
                         WHERE (team,person,principal,channel)=($1,$2,$3,$4) AND kind='cancel_all')
                ORDER BY t.id LIMIT 100 FOR UPDATE OF t
            """, *log.scope[:4])
            events = [await _finish(db, row, "cancelled", "stop_all") for row in rows]
        await _report(log.receipts, log.audit, events)
        total += len(events)
        if len(events)<100:
            return total


@asynccontextmanager
async def heartbeat(receipts, task, *, scheduled=False):
    done = asyncio.Event()

    async def renew():
        while not done.is_set():
            try:
                await asyncio.wait_for(done.wait(), 20)
            except TimeoutError:
                async with receipts._operation() as db:
                    if scheduled:
                        ok = await db.fetchval("""
                            UPDATE maple_task_queue.scheduled_slots SET lease_until=now()+interval '90 seconds'
                            WHERE team=$1 AND sequence=$2 AND lease=$3 AND lease_until>now() RETURNING true
                        """, receipts.team_id, task["id"], task["lease"])
                    else:
                        ok = await db.fetchval("""
                            UPDATE maple_task_queue.tasks SET lease_until=now()+interval '90 seconds'
                            WHERE id=$1 AND lease=$2 AND lease_until>now() RETURNING true
                        """, task["id"], task["lease"])
                if not ok:
                    raise RuntimeError("Worker task lease lost")

    async with asyncio.TaskGroup() as group:
        group.create_task(renew())
        try:
            yield
        finally:
            done.set()


async def metrics(receipts):
    async with receipts._operation() as db:
        rows = await db.fetch("""
            SELECT state,count(*) AS tasks,extract(epoch FROM now()-min(created_at))::float AS oldest_seconds
            FROM maple_task_queue.tasks WHERE team=$1 AND state NOT IN ('done','cancelled') GROUP BY state
        """, receipts.team_id)
    return {r["state"]: {"tasks": r["tasks"], "oldest_seconds": r["oldest_seconds"]} for r in rows}
