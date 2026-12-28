"""First-party checks for durable, audited Slack acknowledgement ordering."""

import asyncio
import json
from pathlib import Path
import tempfile
import unittest

from aiohttp import WSMessage, WSMsgType

from maple.audit_journal import AuditJournal
from maple.slack_receipts import SlackReceipts
from maple.slack_socket import IntakeFailed, SocketIntake


def message(text="original"):
    frame = {"type": "events_api", "envelope_id": "E1", "payload": {
        "team_id": "T1", "event_id": "Ev1", "event": {"type": "message", "channel_type": "im",
        "user": "U1", "channel": "D1", "ts": "123.45", "text": text}}}
    return WSMessage(WSMsgType.TEXT, json.dumps(frame, ensure_ascii=False), None)


class Audit:
    def __init__(self, fail=None):
        self.records, self.fail = [], fail

    async def record(self, kind, raw):
        if kind == self.fail:
            raise OSError("fixture audit outage")
        self.records.append((kind, raw))


class Client:
    def __init__(self, receipts):
        self.receipts, self.acks = receipts, []

    async def send_socket_mode_response(self, body):
        if not self.receipts.pending():
            raise AssertionError("ACK preceded durable receipt")
        self.acks.append(body)


class SocketIntakeTest(unittest.IsolatedAsyncioTestCase):
    async def test_local_journal_and_receipts_are_committed_before_ack(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            receipts = SlackReceipts(root / "receipts")
            audit = AuditJournal(root / "audit")

            class CheckingClient(Client):
                async def send_socket_mode_response(self, body):
                    kinds = [row[0] for row in audit.db.execute("SELECT kind FROM observations ORDER BY sequence")]
                    self_kinds = ["slack_frame", "slack_receipt_outcome", "slack_ack_request"]
                    if kinds != self_kinds:
                        raise AssertionError("ACK preceded the local audit records")
                    await super().send_socket_mode_response(body)

            try:
                client = CheckingClient(receipts)
                incoming = message("original sensitive input")
                intake = SocketIntake(client, receipts, audit, team_id="T1", bot_id="B1")
                await intake.on_message(incoming)
                rows = audit.db.execute("SELECT kind, raw FROM observations ORDER BY sequence").fetchall()
                self.assertEqual(rows[0], ("slack_frame", incoming.data.encode()))
                self.assertEqual(rows[-1], ("slack_ack_outcome", b"null"))
                self.assertEqual(client.acks, [{"envelope_id": "E1"}])
            finally:
                receipts.close()
                await audit.close()

    async def test_records_raw_input_and_ack_before_sending(self):
        with tempfile.TemporaryDirectory() as temporary:
            receipts = SlackReceipts(Path(temporary) / "inkbox")
            try:
                audit, client = Audit(), Client(receipts)
                intake = SocketIntake(client, receipts, audit, team_id="T1", bot_id="B1")
                incoming = message("  sensitive-looking Ω\nexact  ")
                request = await intake.on_message(incoming)
                self.assertEqual(request.text, "  sensitive-looking Ω\nexact  ")
                self.assertEqual(client.acks, [{"envelope_id": "E1"}])
                self.assertEqual(audit.records, [("slack_frame", incoming.data.encode()),
                    ("slack_receipt_outcome", b"null"),
                    ("slack_ack_request", b'{"envelope_id": "E1"}'), ("slack_ack_outcome", b"null")])
            finally:
                receipts.close()

    async def test_audit_or_receipt_failure_prevents_ack(self):
        class BrokenReceipts:
            def ingest(self, *args, **kwargs):
                raise OSError("fixture disk outage")

        class RecordingClient:
            def __init__(self):
                self.acks = []

            async def send_socket_mode_response(self, body):
                self.acks.append(body)

        for audit, receipts in ((Audit(fail="slack_frame"), BrokenReceipts()), (Audit(), BrokenReceipts())):
            client = RecordingClient()
            intake = SocketIntake(client, receipts, audit, team_id="T1", bot_id="B1")
            with self.assertRaises(IntakeFailed):
                await intake.on_message(message())
            self.assertEqual(client.acks, [])
            with self.assertRaises(IntakeFailed):
                await intake.on_message(message())

    async def test_ack_outcome_audit_failure_stops_intake_after_possible_ack(self):
        with tempfile.TemporaryDirectory() as temporary:
            receipts = SlackReceipts(Path(temporary) / "inkbox")
            try:
                client = Client(receipts)
                intake = SocketIntake(client, receipts, Audit(fail="slack_ack_outcome"), team_id="T1", bot_id="B1")
                with self.assertRaises(IntakeFailed):
                    await intake.on_message(message())
                self.assertEqual(client.acks, [{"envelope_id": "E1"}])
                self.assertIsNotNone(intake.failure)
                self.assertEqual(receipts.pending()[0][0], "event:Ev1")
            finally:
                receipts.close()

    async def test_reset_during_ack_preserves_receipt_and_next_message(self):
        class ReconnectingClient(Client):
            async def send_socket_mode_response(self, body):
                if not self.acks:
                    self.acks.append(body)
                    raise ConnectionResetError("Cannot write to closing transport")
                await super().send_socket_mode_response(body)

        with tempfile.TemporaryDirectory() as temporary:
            receipts = SlackReceipts(Path(temporary) / "inkbox")
            self.addCleanup(receipts.close)
            client = ReconnectingClient(receipts)
            audit = Audit()
            intake = SocketIntake(client, receipts, audit, team_id="T1", bot_id="B1")
            first = await intake.on_message(message())
            self.assertEqual(first.event_id, "event:Ev1")
            self.assertIsNone(intake.failure)
            self.assertEqual(json.loads(audit.records[-1][1])["type"], "ConnectionResetError")
            await intake.on_message(message())  # redelivery after a lost ACK
            follow = json.loads(message("Actually, compare the other two.").data)
            follow["envelope_id"] = "E2"
            follow["payload"]["event_id"] = "Ev2"
            follow["payload"]["event"].update(ts="124.00", thread_ts="123.45")
            second = await intake.on_message(WSMessage(WSMsgType.TEXT, json.dumps(follow), None))
            self.assertEqual(first.thread_ts, second.thread_ts)
            self.assertEqual([key for key,_ in receipts.pending()], ["event:Ev1","event:Ev2"])
            self.assertEqual([a["envelope_id"] for a in client.acks], ["E1","E1","E2"])
            self.assertEqual(audit.records[-1], ("slack_ack_outcome", b"null"))

            failing = SocketIntake(ReconnectingClient(receipts), receipts, Audit(fail="slack_ack_outcome"),
                                   team_id="T1", bot_id="B1")
            with self.assertRaises(IntakeFailed):
                await failing.on_message(message())
            self.assertIsNotNone(failing.failure)

    async def test_ack_failure_is_recorded_and_intake_stops(self):
        class OfflineClient:
            async def send_socket_mode_response(self, body):
                raise OSError("connection lost")

        with tempfile.TemporaryDirectory() as temporary:
            receipts = SlackReceipts(Path(temporary) / "inkbox")
            try:
                audit = Audit()
                intake = SocketIntake(OfflineClient(), receipts, audit, team_id="T1", bot_id="B1")
                with self.assertRaises(IntakeFailed):
                    await intake.on_message(message())
                self.assertEqual(json.loads(audit.records[-1][1]), {"type": "OSError", "message": "connection lost"})
                self.assertEqual(receipts.pending()[0][0], "event:Ev1")
            finally:
                receipts.close()

    async def test_cancellation_after_ack_latches_failure(self):
        class BlockingAudit(Audit):
            def __init__(self):
                super().__init__()
                self.reached_outcome = asyncio.Event()

            async def record(self, kind, raw):
                if kind == "slack_ack_outcome":
                    self.reached_outcome.set()
                    await asyncio.Event().wait()
                await super().record(kind, raw)

        with tempfile.TemporaryDirectory() as temporary:
            receipts = SlackReceipts(Path(temporary) / "inkbox")
            try:
                client, audit = Client(receipts), BlockingAudit()
                intake = SocketIntake(client, receipts, audit, team_id="T1", bot_id="B1")
                task = asyncio.create_task(intake.on_message(message()))
                await asyncio.wait_for(audit.reached_outcome.wait(), 3)
                self.assertEqual(client.acks, [{"envelope_id": "E1"}])
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
                self.assertIsNotNone(intake.failure)
                with self.assertRaises(IntakeFailed):
                    await intake.on_message(message())
            finally:
                receipts.close()

    async def test_hello_frame_is_recorded_without_ack(self):
        with tempfile.TemporaryDirectory() as temporary:
            receipts = SlackReceipts(Path(temporary) / "inkbox")
            try:
                audit, client = Audit(), Client(receipts)
                intake = SocketIntake(client, receipts, audit, team_id="T1", bot_id="B1")
                await intake.on_message(WSMessage(WSMsgType.TEXT, '{"type":"hello"}', None))
                self.assertEqual(client.acks, [])
                self.assertEqual(audit.records, [("slack_frame", b'{"type":"hello"}'),
                                                 ("slack_receipt_outcome", b"null")])
            finally:
                receipts.close()
