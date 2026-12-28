"""Slack receipt acknowledgements precede classification."""

import asyncio
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from maple.audit_latch import AuditLatch
from maple.slack_receipt_acknowledgement import SlackReceiptAcknowledgements
from maple.slack_receipts import SlackReceipts
from test_slack_delivery import frame


class ReceiptAcknowledgementTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.rows = []
        self.overflow_audited = asyncio.Event()
        self.receipts = SlackReceipts(root / "receipts")
        self.addCleanup(self.receipts.close)

        class Audit:
            async def record(inner, kind, raw):
                self.rows.append((kind, json.loads(raw)))
                if kind == "slack_receipt_reaction_queue_full":
                    self.overflow_audited.set()

        async def verify(request):
            return "owner@example.org"

        self.started = asyncio.Event()
        self.release = asyncio.Event()
        self.calls = []
        self.fail = False

        class Reactions:
            async def apply_receipt(inner, *, request, principal, still_eligible):
                self.assertTrue(await still_eligible())
                self.started.set()
                await self.release.wait()
                if self.fail:
                    raise OSError("Slack unavailable")
                self.calls.append((request.message_ts, principal))

        self.acknowledgements = SlackReceiptAcknowledgements(
            self.receipts, verify, Reactions(), AuditLatch(Audit()))
        consumer = asyncio.create_task(self.acknowledgements.run())

        async def stop():
            consumer.cancel()
            await asyncio.gather(consumer, return_exceptions=True)

        self.addAsyncCleanup(stop)

    async def test_intake_acknowledges_the_original_message_once_before_routing(self):
        request = self.receipts.ingest(frame("one", "What is the capital of France?"),
                                       team_id="T1", bot_id="B1")
        self.acknowledgements.offer(request)
        await asyncio.wait_for(self.started.wait(), 1)
        self.acknowledgements.offer(request)
        routing = asyncio.create_task(self.acknowledgements.before_routing(request))
        await asyncio.sleep(0)
        self.assertFalse(routing.done())
        self.release.set()
        await asyncio.wait_for(routing, 1)
        await self.acknowledgements.before_routing(request)
        self.assertEqual(self.calls, [(request.message_ts, "owner@example.org")])

    async def test_recovered_message_can_continue_after_a_reaction_failure(self):
        request = self.receipts.ingest(frame("one", "Hi Maple"), team_id="T1", bot_id="B1")
        self.fail = True
        self.release.set()
        await asyncio.wait_for(self.acknowledgements.before_routing(request), 1)
        self.assertEqual(self.calls, [])
        self.assertIn(("slack_receipt_reaction_error", {
            "event_id": request.event_id, "type": "OSError"}), self.rows)

    async def test_timeout_releases_classification_without_waiting_for_slack(self):
        request = self.receipts.ingest(frame("timeout", "Could you help me?"),
                                       team_id="T1", bot_id="B1")
        loop = asyncio.get_running_loop()
        received_at = loop.time()
        self.acknowledgements.offer(request, received_at=received_at)
        await asyncio.wait_for(self.started.wait(), 1)
        await asyncio.wait_for(self.acknowledgements.before_routing(request), 2)
        elapsed = loop.time() - received_at
        self.assertGreaterEqual(elapsed, 0.99)
        self.assertFalse(self.release.is_set())
        self.assertEqual(self.calls, [])

    async def test_overflow_skips_only_the_reaction_and_is_audited(self):
        first = self.receipts.ingest(frame("first", "Hello"), team_id="T1", bot_id="B1")
        overflow = self.receipts.ingest(frame("overflow", "Another question"),
                                        team_id="T1", bot_id="B1")
        acknowledgements = SlackReceiptAcknowledgements(
            self.receipts, self.acknowledgements.identity, self.acknowledgements.reactions,
            self.acknowledgements.audit, queue_limit=1)
        self.assertTrue(acknowledgements.offer(first))
        consumer = asyncio.create_task(acknowledgements.run())
        try:
            await asyncio.wait_for(self.started.wait(), 1)
            self.assertFalse(acknowledgements.offer(overflow))
            await asyncio.wait_for(acknowledgements.before_routing(overflow), 0.25)
            self.assertEqual(self.receipts.retained_request(overflow.event_id)["raw_frame"],
                             overflow.raw_envelope)
            self.release.set()
            await asyncio.wait_for(self.overflow_audited.wait(), 1)
            self.assertIn(("slack_receipt_reaction_queue_full", {"skipped": 1}), self.rows)
            self.assertEqual(len(self.calls), 1)
        finally:
            consumer.cancel()
            await asyncio.gather(consumer, return_exceptions=True)

    async def test_queue_wait_does_not_use_attempt_budget(self):
        request = self.receipts.ingest(frame("queued", "Hello"), team_id="T1", bot_id="B1")
        acknowledgements = SlackReceiptAcknowledgements(
            self.receipts, self.acknowledgements.identity, self.acknowledgements.reactions,
            self.acknowledgements.audit)
        acknowledgements.offer(request, received_at=asyncio.get_running_loop().time() - 20)
        self.release.set()
        consumer = asyncio.create_task(acknowledgements.run())
        try:
            await asyncio.wait_for(self.started.wait(), 1)
            self.assertEqual(self.calls, [(request.message_ts, "owner@example.org")])
        finally:
            consumer.cancel()
            await asyncio.gather(consumer, return_exceptions=True)

    async def test_timeouts_requeue_behind_new_work_and_stop_after_four_attempts(self):
        first = self.receipts.ingest(frame("timed", "Hello"), team_id="T1", bot_id="B1")
        second = self.receipts.ingest(frame("next", "Next question"), team_id="T1", bot_id="B1")
        calls = []
        started, fail = asyncio.Event(), asyncio.Event()
        finished = asyncio.Event()

        async def identity(request):
            calls.append(request.event_id)
            if request.event_id == first.event_id:
                started.set()
                await fail.wait()
                await asyncio.Future()
            return "owner@example.org"

        class Audit:
            async def record(inner, kind, raw):
                row = json.loads(raw)
                self.rows.append((kind, row))
                if kind == "slack_receipt_reaction_timeout" and not row["retry"]:
                    finished.set()

        self.release.set()
        acknowledgements = SlackReceiptAcknowledgements(
            self.receipts, identity, self.acknowledgements.reactions, AuditLatch(Audit()), queue_limit=2)
        with (patch("maple.slack_receipt_acknowledgement.RECEIPT_REACTION_CONCURRENCY", 1),
              patch("maple.slack_receipt_acknowledgement.REACTION_ATTEMPT_SECONDS", 0.05)):
            consumer = asyncio.create_task(acknowledgements.run())
            try:
                acknowledgements.offer(first)
                await asyncio.wait_for(started.wait(), 1)
                acknowledgements.offer(second)
                fail.set()
                await asyncio.wait_for(finished.wait(), 2)
                self.assertEqual(calls, [first.event_id, second.event_id] + [first.event_id] * 3)
                timeouts = [row for kind, row in self.rows if kind == "slack_receipt_reaction_timeout"]
                self.assertEqual([(row["timeout_seconds"], row["retry"]) for row in timeouts],
                                 [(0.05, True)] * 3 + [(0.05, False)])
            finally:
                consumer.cancel()
                await asyncio.gather(consumer, return_exceptions=True)
