"""Coordinate retained Slack messages and fail closed on intake failure."""

import asyncio
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

from aiohttp import WSMessage, WSMsgType

from maple.audit_journal import AuditJournal, AuditUnavailable
from maple.agent import InputDeferred
from maple.slack_coordination import SlackCoordinator
from maple.slack_delivery import DeliveryUnavailable, SlackDelivery
from maple.slack_receipts import SlackReceipts
from maple.slack_socket import IntakeFailed, SocketIntake


def frame(event_id, text):
    return json.dumps({"type": "events_api", "envelope_id": "E" + event_id, "payload": {
        "team_id": "T1", "event_id": event_id, "event": {"type": "message", "channel_type": "im",
        "user": "U1", "channel": "D1", "ts": "1.0", "text": text}}})


class Client:
    def __init__(self):
        self.on_message_listeners, self.message_listeners, self.socket_mode_request_listeners = [], [], []
        self.receivers, self.acks = [], []
        self.closed = False

    async def connect(self):
        pass

    async def close(self):
        self.closed = True
        for task in self.receivers:
            task.cancel()
        await asyncio.gather(*self.receivers, return_exceptions=True)

    async def send_socket_mode_response(self, response):
        self.acks.append(response)

    def emit(self, raw):
        task = asyncio.create_task(self.on_message_listeners[0](WSMessage(WSMsgType.TEXT, raw, None)))
        self.receivers.append(task)
        return task


class Worker:
    def __init__(self):
        self.messages = []
        self.received = asyncio.Queue()
        self.fail_once = False

    async def send(self, text, correlation):
        self.messages.append(text)
        if self.fail_once:
            self.fail_once = False
            raise TimeoutError("worker response uncertain")
        await self.received.put(text)
        return {"turn": {"id": "fixture-turn"}}


class FixtureDelivery(SlackDelivery):
    """Model the coordinator's retained-message interface without the retired chat route."""

    async def deliver_next(self):
        async with self.lock:
            if self.failed:
                raise DeliveryUnavailable("Fixture stopped")
            try:
                rows = self.receipts.pending()
                if not rows or self.paused or self.receipts.delivery_paused():
                    return False
                event, frame = rows[0]
                await self.audit.record("fixture_attempt", frame)
                attempt = self.receipts.begin(event)
            except Exception:
                self.failed = True
                raise
            try:
                await self.worker.send(json.loads(frame)["payload"]["event"]["text"], event)
            except BaseException:
                self.receipts.uncertain(event, attempt)
                raise
            self.receipts.confirm(event, attempt)
            return True


class SlackCoordinatorTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = self.enterContext(tempfile.TemporaryDirectory())
        root = Path(self.temporary)
        self.audit = AuditJournal(root / "audit")
        self.receipts = SlackReceipts(root / "receipts")
        self.client, self.worker = Client(), Worker()
        self.intake = SocketIntake(self.client, self.receipts, self.audit, team_id="T1", bot_id="B1")

        async def verify(_):
            return "owner@example.org"

        self.delivery = FixtureDelivery(self.receipts, self.audit, verify, self.worker, team_id="T1", bot_id="B1",
                                      principal="owner@example.org")
        self.coordinator = SlackCoordinator(self.intake, self.delivery, self.audit, retry_delay=0.01)

    async def asyncTearDown(self):
        self.receipts.close()
        await self.audit.close()

    async def test_recovery_and_new_arrival_wake_delivery(self):
        self.receipts.ingest(frame("one", "before restart").encode(), team_id="T1", bot_id="B1")
        task = asyncio.create_task(self.coordinator.run())
        try:
            await self.coordinator.supervisor.connected.wait()
            self.assertEqual(await asyncio.wait_for(self.worker.received.get(), 3), "before restart")
            await self.client.emit(frame("two", "new original"))
            self.assertEqual(await asyncio.wait_for(self.worker.received.get(), 3), "new original")
            self.assertEqual(self.worker.messages, ["before restart", "new original"])
            self.assertEqual(self.client.acks, [{"envelope_id": "Etwo"}])
        finally:
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.assertTrue(self.client.closed)

    async def test_event_handler_receives_frame_after_socket_ack(self):
        seen=[]
        notified = asyncio.Event()
        async def notify(raw):
            seen.append((raw,list(self.client.acks)))
            notified.set()
        self.coordinator.set_event_notify(notify)
        task=asyncio.create_task(self.coordinator.run())
        try:
            await self.coordinator.supervisor.connected.wait()
            raw=frame('event','hello')
            await self.client.emit(raw)
            await asyncio.wait_for(notified.wait(), 3)
            self.assertEqual(seen,[(raw.encode(),[{'envelope_id':'Eevent'}])])
            self.assertEqual(await asyncio.wait_for(self.worker.received.get(),3),'hello')
            with self.assertRaises(ValueError): self.coordinator.set_event_notify(notify)
        finally:
            task.cancel()
            with self.assertRaises(asyncio.CancelledError): await task

    async def test_pause_waits_for_submission_and_retains_new_slack_until_resume(self):
        entered,release=asyncio.Event(),asyncio.Event()
        original_send=self.worker.send
        async def blocked(text,correlation):
            entered.set()
            await release.wait()
            return await original_send(text,correlation)
        self.worker.send=blocked
        task=asyncio.create_task(self.coordinator.run())
        try:
            await self.coordinator.supervisor.connected.wait()
            await self.client.emit(frame('one','already submitting'))
            await asyncio.wait_for(entered.wait(),3)
            pause=asyncio.create_task(self.coordinator.pause_delivery())
            await asyncio.sleep(.05)
            self.assertFalse(pause.done())
            release.set()
            await asyncio.wait_for(pause,3)
            self.assertEqual(await self.worker.received.get(),'already submitting')
            await self.client.emit(frame('two','retained during pause'))
            await asyncio.sleep(.05)
            self.assertEqual(self.worker.messages,['already submitting'])
            self.assertEqual(self.client.acks,[{'envelope_id':'Eone'},{'envelope_id':'Etwo'}])
            self.assertEqual(len(self.receipts.pending()),1)
            await self.coordinator.resume_delivery()
            self.assertEqual(await asyncio.wait_for(self.worker.received.get(),3),'retained during pause')
            self.assertEqual(len(self.receipts.pending()),0)
            kinds=[row[0] for row in self.audit.db.execute('SELECT kind FROM observations ORDER BY sequence')]
            self.assertIn('slack_delivery_paused',kinds)
            self.assertIn('slack_delivery_resume_requested',kinds)
            transitions=self.audit.db.execute("SELECT kind,raw FROM observations WHERE kind IN "
                                              "('slack_delivery_paused','slack_delivery_resume_requested') ORDER BY sequence")
            self.assertEqual([(kind,json.loads(raw)['principal']) for kind,raw in transitions],
                             [('slack_delivery_paused','owner@example.org'),('slack_delivery_resume_requested','owner@example.org')])
        finally:
            release.set(); task.cancel(); await asyncio.gather(task,return_exceptions=True)

    async def test_pause_or_resume_audit_failure_fences_delivery(self):
        with patch.object(self.audit,'record',new=AsyncMock(side_effect=OSError('audit unavailable'))):
            with self.assertRaises(OSError): await self.delivery.pause()
        self.assertTrue(self.delivery.paused)
        with self.assertRaises(DeliveryUnavailable): await self.delivery.resume()
        with self.assertRaises(DeliveryUnavailable): await self.delivery.deliver_next()

        self.receipts.close()
        self.receipts=SlackReceipts(Path(self.temporary)/'receipts')
        self.delivery=FixtureDelivery(self.receipts,self.audit,self.delivery.verify,self.worker,
                                    team_id='T1',bot_id='B1',principal='owner@example.org')
        self.assertFalse(await self.delivery.deliver_next())
        await self.delivery.pause()
        with patch.object(self.audit,'record',new=AsyncMock(side_effect=OSError('audit unavailable'))):
            with self.assertRaises(OSError): await self.delivery.resume()
        self.assertTrue(self.delivery.paused)
        with self.assertRaises(DeliveryUnavailable): await self.delivery.deliver_next()

    async def test_uncertain_submission_retries_without_a_new_frame(self):
        self.receipts.ingest(frame("one", "unchanged").encode(), team_id="T1", bot_id="B1")
        self.worker.fail_once = True
        task = asyncio.create_task(self.coordinator.run())
        try:
            self.assertEqual(await asyncio.wait_for(self.worker.received.get(), 3), "unchanged")
            self.assertEqual(self.worker.messages, ["unchanged"] * 2)
            kinds = [row[0] for row in self.audit.db.execute("SELECT kind FROM observations ORDER BY sequence")]
            self.assertIn("worker_delivery_error", kinds)
        finally:
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task

    async def test_repeated_terminal_deferrals_use_a_five_second_retry_floor(self):
        self.receipts.ingest(frame('one','queued').encode(),team_id='T1',bot_id='B1')
        async def deferred(*_): raise InputDeferred('input was not attempted')
        self.worker.send=deferred
        delays=[]
        async def stop_after_two(delay):
            delays.append(delay)
            if len(delays)==2: raise asyncio.CancelledError
        with patch('maple.slack_coordination.asyncio.sleep',new=stop_after_two):
            with self.assertRaises(asyncio.CancelledError): await self.coordinator._deliver()
        self.assertEqual(delays,[5.0,5.0])
        self.assertEqual(len(self.receipts.pending()),1)

    async def test_intake_audit_failure_closes_socket_without_ack(self):
        task = asyncio.create_task(self.coordinator.run())
        await self.coordinator.supervisor.connected.wait()
        self.audit.db.close()
        self.client.emit(frame("one", "unrecorded"))
        with self.assertRaises(IntakeFailed):
            await asyncio.wait_for(task, 3)
        self.assertTrue(self.client.closed)
        self.assertEqual(self.client.acks, [])
        self.assertEqual(self.worker.messages, [])

    async def test_components_must_share_audit_and_receipts(self):
        with self.assertRaises(ValueError):
            SlackCoordinator(self.intake, self.delivery, object())
        with self.assertRaises(ValueError):
            SlackCoordinator(self.intake, self.delivery, self.audit, retry_delay=float("nan"))

    async def test_delivery_audit_failure_stops_the_socket_and_retains_work(self):
        self.receipts.ingest(frame("one", "retained").encode(), team_id="T1", bot_id="B1")
        self.audit.db.close()
        with self.assertRaises(AuditUnavailable):
            await asyncio.wait_for(self.coordinator.run(), 3)
        self.assertTrue(self.client.closed)
        self.assertEqual(self.worker.messages, [])
        self.assertEqual(len(self.receipts.pending()), 1)

    async def test_shutdown_during_submission_retains_uncertain_attempt(self):
        self.receipts.ingest(frame("one", "retained").encode(), team_id="T1", bot_id="B1")
        entered = asyncio.Event()

        async def blocked(*_):
            entered.set()
            await asyncio.Event().wait()

        self.worker.send = blocked
        task = asyncio.create_task(self.coordinator.run())
        await asyncio.wait_for(entered.wait(), 3)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertEqual(len(self.receipts.pending()), 1)
        self.assertTrue(self.client.closed)

    async def test_socket_close_failure_is_not_hidden_by_shutdown(self):
        async def fail_close():
            raise OSError("cannot close socket")

        self.client.close = fail_close
        task = asyncio.create_task(self.coordinator.run())
        await self.coordinator.supervisor.connected.wait()
        task.cancel()
        with self.assertRaisesRegex(OSError, "cannot close socket"):
            await task

    async def test_receipt_lookup_and_attempt_failures_stop_socket(self):
        self.receipts.ingest(frame("one", "retained").encode(), team_id="T1", bot_id="B1")
        for method in ("pending", "begin"):
            original = getattr(self.receipts, method)

            def fail(*_, **__):
                raise OSError("receipt unavailable")

            setattr(self.receipts, method, fail)
            try:
                with self.subTest(method=method), self.assertRaisesRegex(OSError, "receipt unavailable"):
                    await asyncio.wait_for(self.coordinator.run(), 3)
                self.assertTrue(self.client.closed)
                self.assertTrue(self.delivery.failed)
                self.assertEqual(self.worker.messages, [])
                kinds = [row[0] for row in self.audit.db.execute("SELECT kind FROM observations ORDER BY sequence")]
                self.assertIn("worker_delivery_error", kinds)
            finally:
                setattr(self.receipts, method, original)
            # A fresh supervisor represents a restarted service after a fatal
            # receipt error; the retained request stays in the same store.
            self.client = Client()
            self.intake = SocketIntake(self.client, self.receipts, self.audit, team_id="T1", bot_id="B1")
            self.delivery = FixtureDelivery(self.receipts, self.audit, self.delivery.verify, self.worker,
                                          team_id="T1", bot_id="B1", principal="owner@example.org")
            self.coordinator = SlackCoordinator(self.intake, self.delivery, self.audit, retry_delay=0.01)


if __name__ == "__main__":
    unittest.main()
