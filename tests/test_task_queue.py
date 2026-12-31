"""Exercise the real PostgreSQL task protocol with isolated, synthetic queue records."""

import asyncio
from contextlib import asynccontextmanager
from datetime import timedelta
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit
from uuid import uuid4

from maple import task_queue as q
from maple.postgres_bootstrap import queue_grants


class Receipts:
    team_id = "t"

    def __init__(self, db):
        self.db = db

    @asynccontextmanager
    async def _operation(self):
        yield self.db


@unittest.skipUnless(os.environ.get("MAPLE_TEST_PG_ADMIN"), "Disposable local PostgreSQL required")
class TaskQueueTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import asyncpg
        url = os.environ["MAPLE_TEST_PG_ADMIN"]
        if urlsplit(url).hostname not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError("Local fixture required")
        admin = await asyncpg.connect(url)
        self.addAsyncCleanup(admin.close)
        name = "tasks_" + uuid4().hex
        await admin.execute(f'CREATE ROLE "{name}" NOLOGIN')
        self.addAsyncCleanup(admin.execute, f'DROP ROLE "{name}"')
        await admin.execute(f'CREATE DATABASE "{name}"')
        self.addAsyncCleanup(admin.execute, f'DROP DATABASE "{name}"')
        self.db = await asyncpg.connect(url, database=name)
        self.addAsyncCleanup(self.db.close)
        other = await asyncpg.connect(url, database=name)
        self.addAsyncCleanup(other.close)
        for file in ("slack-receipts", "action-log", "task-queue"):
            path = Path(__file__).resolve().parents[1] / "config" / f"{file}-postgres.sql"
            await self.db.execute(path.read_text())
        # Match InkBox's limited grants on the two schemas used by this protocol.
        await self.db.execute(queue_grants(f'"{name}"'))
        await self.db.execute(f'''
            GRANT USAGE ON SCHEMA maple_slack_receipts TO "{name}";
            GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA maple_slack_receipts TO "{name}";
            GRANT USAGE ON ALL SEQUENCES IN SCHEMA maple_slack_receipts TO "{name}";
            GRANT UPDATE(state,attempt,lease_until,failure_due) ON maple_slack_receipts.requests TO "{name}";
        ''')
        for connection in (self.db, other):
            await connection.execute(f'SET ROLE "{name}"')
        self.receipts, self.other = Receipts(self.db), Receipts(other)

    async def submit(self, source="a", person="u", thread="thread", confirmed=True):
        frame = await self.db.fetchval("""
            INSERT INTO maple_slack_receipts.observations(event_id,raw_frame)
            VALUES ($1,$2) RETURNING sequence
        """, source, b"frame")
        await self.db.execute("""
            INSERT INTO maple_slack_receipts.requests(event_id,payload_sha256,first_observation,state)
            VALUES ($1,'digest',$2,$3)
        """, source, frame, "confirmed" if confirmed else "inflight")
        log = SimpleNamespace(receipts=self.receipts, source=source, audit=None,
                              scope=("t", person, person+"@example.org", "ch", thread))
        await self.db.execute("""
            INSERT INTO maple_slack_receipts.actions(team,person,principal,channel,thread,source,kind,key,payload)
            VALUES ($1,$2,$3,$4,$5,$6,'user',$6,'{}')
        """, *log.scope, source)
        log.id = await q.enqueue(log, "call", "delegate", {"task":source})
        return log

    async def test_combined_capacity_across_consumers(self):
        await self.submit()
        await self.submit("b", thread="another")
        job = await q.reserve_schedule(self.receipts, 1, 2)
        self.assertTrue(job)
        self.assertIsNone(await q.reserve_schedule(self.other, 1, 2))
        task = await q.claim(self.other, capacity=1, reserved=1)
        self.assertIsNotNone(task)
        self.assertIsNone(await q.reserve_schedule(self.receipts, 2, 2))
        self.assertIsNone(await q.claim(self.receipts, capacity=1, reserved=1))
        await q.finish(self.other, task)
        borrowed = await q.reserve_schedule(self.other, 2, 2)
        self.assertTrue(borrowed)
        self.assertIsNone(await q.claim(self.receipts, capacity=1, reserved=1))
        await q.release_schedule(self.receipts, 1, job)
        self.assertIsNotNone(await q.claim(self.receipts, capacity=1, reserved=1))
        await self.db.execute("UPDATE maple_task_queue.scheduled_slots SET lease_until=now()")
        self.assertTrue(await q.reserve_schedule(self.receipts, 2, 2))

    async def test_catch_up_after_audit_interruption_without_dispatch(self):
        from unittest.mock import AsyncMock
        log = await self.submit()
        audit = AsyncMock()
        audit.record.side_effect = OSError("relay unavailable")
        with self.assertRaises(OSError):
            await q.replay_audit(self.other, audit)
        audit.record.side_effect = None
        self.assertEqual(await q.replay_audit(self.receipts, audit), 1)
        self.assertEqual(await q.replay_audit(self.other, audit), 0)
        self.assertEqual(audit.record.await_args_list[0], audit.record.await_args_list[1])
        self.assertEqual(await self.db.fetchval("SELECT attempt FROM maple_task_queue.tasks WHERE id=$1", log.id), 0)

    async def test_storage_refusal_and_lost_enqueue_response(self):
        import asyncpg
        from unittest.mock import AsyncMock

        log = await self.submit()
        async with self.db.transaction(readonly=True):
            with self.assertRaises(asyncpg.ReadOnlySQLTransactionError):
                await q.enqueue(log, "next", "delegate", {"task": "next"})
        self.assertIsNone(await q.lookup(log, "next"))
        log.audit = AsyncMock()
        log.audit.record.side_effect = OSError("relay unavailable after commit")
        with self.assertRaises(OSError):
            await q.enqueue(log, "next", "delegate", {"task": "next"})
        stored = await q.lookup(log, "next")
        self.assertIsNotNone(stored)
        self.assertEqual(await q.enqueue(log, "next", "delegate", {"task": "next"}), stored)
        self.assertEqual(await self.db.fetchval(
            "SELECT count(*) FROM maple_task_queue.tasks WHERE key='next' AND attempt=0"), 1)

    async def test_repeated_submission_and_competing_consumers(self):
        a = await self.submit()
        self.assertEqual(await q.enqueue(a,"call","delegate",{"task":"a"}), a.id)
        self.assertEqual(await q.lookup(a,"call"), a.id)
        await self.submit("b", thread="other")
        claimed = await asyncio.gather(*(q.claim(r, capacity=1) for r in (self.receipts,self.other)))
        self.assertEqual(sum(x is not None for x in claimed), 1)
        task = next(filter(None,claimed))
        self.assertEqual(task["raw_frame"], b"frame")
        self.assertEqual(task["args"], {"task":"a"})
        async with q.heartbeat(self.receipts, task):
            self.assertTrue(await q.dispatching(self.receipts,task))
            self.assertFalse(await q.dispatching(self.other,task))
        self.assertTrue(await q.finish(self.receipts,task))
        self.assertFalse(await q.finish(self.other,task))
        self.assertEqual((await q.metrics(self.receipts))["queued"]["tasks"], 1)

    async def test_fifo_fairness_and_confirmation(self):
        await self.submit(confirmed=False)
        await self.submit("b")
        await self.submit("c", thread="other")
        await self.submit("d", person="v")
        first = await q.claim(self.receipts,capacity=2)
        self.assertEqual(first["source"], "c")
        await self.db.execute("UPDATE maple_slack_receipts.requests SET state='confirmed'")
        self.assertEqual((await q.claim(self.other,capacity=2))["person"],"v")
        await q.finish(self.receipts,first)
        self.assertIsNone(await q.claim(self.receipts,capacity=3,exclude=[("u","ch","thread")]))
        self.assertEqual((await q.claim(self.receipts,capacity=3))["source"],"a")
        self.assertIsNone(await q.claim(self.other,capacity=4))

    async def test_lease_loss_and_ambiguous_submission(self):
        await self.submit()
        first = await q.claim(self.receipts,capacity=1)
        expire = "UPDATE maple_task_queue.tasks SET lease_until=now()-interval '1 second' WHERE lease IS NOT NULL"
        await self.db.execute(expire)
        self.assertEqual(await q.sweep(self.other),1)
        self.assertFalse(await q.dispatching(self.receipts,first))
        await self.db.execute("UPDATE maple_task_queue.tasks SET due=now()")
        next_task = await q.claim(self.other,capacity=1)
        self.assertEqual(next_task["attempt"],2)
        self.assertFalse(await q.finish(self.receipts,first))
        self.assertTrue(await q.dispatching(self.other,next_task))
        await self.db.execute(expire)
        await q.sweep(self.receipts)
        self.assertIsNone(await q.claim(self.receipts,capacity=1))
        self.assertIn("uncertain",await q.metrics(self.receipts))

    async def test_stop_scope_and_backoff(self):
        log = await self.submit()
        await self.submit("b",person="v")
        await self.db.execute("""
            INSERT INTO maple_slack_receipts.actions(team,person,principal,channel,thread,source,kind,key,payload)
            VALUES ($1,$2,$3,$4,$5,'stop','cancel_all','stop','{}')
        """,*log.scope)
        self.assertEqual(await q.cancel(log),1)
        self.assertIsNone(await q.enqueue(log,"late","delegate",{}))
        for i in range(4):
            await self.db.execute("UPDATE maple_task_queue.tasks SET due=now()")
            task = await q.claim(self.receipts,capacity=1)
            self.assertEqual(task["source"],"b")
            await q.finish(self.receipts,task,"retry")
            self.assertIsNone(await q.claim(self.receipts,capacity=1))
        self.assertIn("dead",await q.metrics(self.receipts))

    async def test_per_account_throttle(self):
        await self.submit()
        await self.submit("b",thread="another")
        with patch.object(q, "BURST", 1), patch.object(q, "_INTERVAL", timedelta(minutes=10)):
            await q.claim(self.receipts,capacity=2)
            self.assertIsNone(await q.claim(self.other,capacity=2))
        self.assertEqual(await self.db.fetchval("""
            SELECT attempt FROM maple_task_queue.tasks WHERE source='b'
        """), 0)

    async def test_durable_backlog_and_history(self):
        log = await self.submit()
        await self.db.execute("""
            INSERT INTO maple_task_queue.tasks(team,person,principal,channel,thread,source,key,name,args)
            SELECT team,person,principal,channel,thread,source,'k'||n,name,args
            FROM maple_task_queue.tasks CROSS JOIN generate_series(1,9999) n
        """)
        task = await q.claim(self.other, capacity=1)
        self.assertEqual(task["id"], log.id)
        await q.dispatching(self.other, task)
        await q.finish(self.other, task, "retry", "lost_reply")
        self.assertEqual((await q.metrics(self.receipts))["queued"]["tasks"], 9999)
        events = await self.db.fetch("""
            SELECT payload->>'state' AS state FROM maple_slack_receipts.actions
            WHERE kind='task' ORDER BY sequence
        """)
        self.assertEqual([r["state"] for r in events], ["queued","running","dispatching","uncertain"])

    async def test_default_burst_and_refill_timestamp(self):
        # Read the persisted deadline rather than relying on process timing.
        for i in range(10):
            await self.submit(str(i))
        with patch.object(q, "BURST", 10), patch.object(q, "_INTERVAL", timedelta(minutes=10)):
            for i in range(10):
                task = await q.claim(self.receipts,capacity=1)
                self.assertEqual(task["source"],str(i))
                if i == 0:
                    # Both fields are written using transaction time, independent
                    # of the action record's later clock_timestamp().
                    first_claim = task["lease_until"] - timedelta(seconds=90)
                await q.finish(self.receipts,task)
        eligible = await self.db.fetchval("SELECT eligible FROM maple_task_queue.owners")
        self.assertEqual(eligible - first_claim, timedelta(minutes=10))
