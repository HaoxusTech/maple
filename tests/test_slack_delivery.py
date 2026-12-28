"""Slack receipt ownership, native controls and thread-scoped message delivery."""

import asyncio
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

import test_slack_receipts_postgres as pg
from maple.slack_shared_delivery import SharedSlackDelivery
from maple.thread_turn import ThreadTurn
from maple.audit_journal import AuditJournal
from maple.agent import ControlRefused
from maple.public_read_request import _EXPLICIT_READ_REQUEST
from maple.slack_delivery import DeliveryUnavailable, SlackDelivery
from maple.slack_ingress import InvalidIngress, control_operation, extract, verify_sender
from maple.slack_receipts import SlackReceipts
from maple.worker_transport import WorkerClient, WorkerServer


def frame(event, text):
    return json.dumps({"type": "events_api", "envelope_id": "E" + event, "payload": {
        "team_id": "T1", "event_id": event, "event": {"type": "message", "channel_type": "im",
        "user": "U1", "channel": "D1", "ts": "123.45", "text": text}}}, ensure_ascii=False).encode()


def command_frame(event, command, text='', user='U1'):
    return json.dumps({'type':'slash_commands', 'envelope_id':'E'+event, 'payload':{
        'team_id':'T1', 'trigger_id':event, 'user_id':user, 'channel_id':'D1',
        'command':command, 'text':text, 'response_url':'https://example.invalid/private'}}).encode()


class Worker:
    def __init__(self):
        self.controls = []
        self.fail = False

    async def control(self, operation, correlation):
        self.controls.append((operation, correlation))
        if self.fail: raise TimeoutError('control response missing')
        return 'Native control completed.'


class ExplicitReadRequestTest(unittest.TestCase):
    def test_explicit_public_link_reads_use_the_worker_path(self):
        for text in (
            "Please read <https://example.org/quarterly.htm|the quarterly filing> and report revenue.",
            "Could you open https://example.org/investors and summarize the latest results?",
        ):
            with self.subTest(text=text):
                self.assertIsNotNone(_EXPLICIT_READ_REQUEST.match(text))


    def test_general_questions_and_quoted_requests_use_chat_routing(self):
        for text in ("Why does the date of the longest night vary?",
                     "How do I read the workspace README?",
                     'Translate "Read the workspace README" into French.',
                     "Read the text I pasted above.",
                     'Translate "Read https://example.org/report" into French.'):
            with self.subTest(text=text):
                self.assertIsNone(_EXPLICIT_READ_REQUEST.match(text))


class SlackDeliveryTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = self.enterContext(tempfile.TemporaryDirectory())
        root = Path(self.temporary)
        self.receipts = SlackReceipts(root / "receipts")
        self.audit = AuditJournal(root / "audit")
        self.worker = Worker()

        async def verify(request):
            if request.user_id != "U1":
                raise ValueError("unverified")
            return "owner@example.org"

        self.delivery = SlackDelivery(self.receipts, self.audit, verify, self.worker, team_id="T1", bot_id="B1",
                                      principal="owner@example.org")

    async def asyncTearDown(self):
        self.receipts.close()
        await self.audit.close()

    async def test_missing_control_outcome_store_is_rejected_before_delivery(self):
        with self.assertRaises(ValueError):
            SlackDelivery(object(),self.audit,self.delivery.verify,self.worker,team_id='T1',bot_id='B1',
                          principal='owner@example.org')
        self.assertEqual(self.worker.controls,[])

    async def test_pause_survives_receipt_owner_restart_until_resumed(self):
        await self.delivery.pause()
        self.receipts.close()
        self.receipts=SlackReceipts(Path(self.temporary)/'receipts')
        self.delivery=SlackDelivery(self.receipts,self.audit,self.delivery.verify,self.worker,
                                    team_id='T1',bot_id='B1',principal='owner@example.org')
        lock = asyncio.Lock()
        self.assertTrue(await self.delivery.pause_status())
        self.assertEqual(await self.delivery.reserve_terminal(lock), "paused")
        await self.delivery.resume()
        self.assertEqual(await self.delivery.reserve_terminal(lock), "admitted")
        self.assertEqual(await self.delivery.reserve_terminal(lock), "busy")
        lock.release()

    async def test_pause_does_not_detach_an_existing_terminal(self):
        lock = asyncio.Lock()
        self.assertEqual(await self.delivery.reserve_terminal(lock), "admitted")
        await self.delivery.pause()
        self.assertEqual(await self.delivery.terminal_admission_status(lock),
                         {"paused": True, "terminal_active": True})
        lock.release()
        self.assertEqual(await self.delivery.reserve_terminal(lock), "paused")

    async def test_pause_audit_failure_fences_terminal_admission(self):
        with patch.object(self.audit, "record", side_effect=OSError()):
            with self.assertRaises(OSError):
                await self.delivery.pause()
        with self.assertRaises(DeliveryUnavailable):
            await self.delivery.reserve_terminal(asyncio.Lock())

    async def test_app_authored_message_requires_a_verified_human(self):
        class Users:
            async def users_info(self, *, user):
                return {'user': {'id': user, 'team_id': 'T1', 'is_email_confirmed': True,
                                 'is_bot': user == 'U2', 'profile': {'email': 'owner@example.org'}}}

        async def verify(request):
            return await verify_sender(request, Users(), expected_email='owner@example.org', bot_id='B1')

        bot = json.loads(frame('bot', 'When is the next train?'))
        bot['payload']['event'].update(user='U2', bot_id='BOTHER')
        human = json.loads(frame('human', 'When is my train?'))
        human['payload']['event'].update(bot_id='BUSERAPP', app_id='A1', ts='123.46')
        with self.assertRaises(InvalidIngress):
            await verify(extract(json.dumps(bot).encode(), team_id="T1", bot_id="B1"))
        request = extract(json.dumps(human).encode(), team_id="T1", bot_id="B1")
        self.assertEqual(await verify(request), self.delivery.principal)

    async def control(self, event):
        key = "command:" + event
        raw = self.receipts.retained_request(key)["raw_frame"]
        request = extract(raw, team_id="T1", bot_id="B1")
        operation = control_operation(request)
        self.assertIsNotNone(operation)
        return await self.delivery._control(request, operation, await self.delivery.verify(request),
                                            self.receipts.begin(key), event)

    def reopen(self):
        self.receipts.close()
        self.receipts = SlackReceipts(Path(self.temporary) / "receipts")
        self.delivery.receipts = self.receipts

    async def test_slash_controls_retain_their_audited_outcomes(self):
        for event, command in (('new','/new'),('session','/session'),('stop','/stop')):
            self.receipts.ingest(command_frame(event,command),team_id='T1',bot_id='B1')
            await self.control(event)
        self.assertEqual([operation for operation,_ in self.worker.controls],['clear','clear','stop'])
        self.assertEqual(self.receipts.pending(),[])
        records = [json.loads(raw) for kind,raw in self.audit.db.execute(
            "SELECT kind,raw FROM observations WHERE kind='worker_control_request' ORDER BY sequence")]
        self.assertEqual([row['command'] for row in records],['/new','/session','/stop'])
        self.assertNotIn('response_url',json.dumps(records))
        outcomes=self.receipts.control_outcomes()
        self.assertEqual([row['event_id'] for row in outcomes],['command:new','command:session','command:stop'])
        self.assertEqual([row['operation'] for row in outcomes],['clear','clear','stop'])
        self.assertTrue(all(row['status']=='completed' and row['result_raw']==b'Native control completed.'
                            for row in outcomes))
        self.assertEqual([row['raw_frame'] for row in outcomes],
                         [command_frame('new','/new'),command_frame('session','/session'),command_frame('stop','/stop')])

    async def test_control_uncertainty_retries_and_unrecognized_commands_are_retained(self):
        self.receipts.ingest(command_frame('unsupported','/unknown'),team_id='T1',bot_id='B1')
        self.receipts.ingest(command_frame('extra','/new','additional request'),team_id='T1',bot_id='B1')
        self.receipts.ingest(command_frame('stop','/stop'),team_id='T1',bot_id='B1')
        self.worker.fail = True
        with self.assertRaises(TimeoutError):
            await self.control("stop")
        self.assertEqual(self.receipts.control_outcomes(), [])
        self.reopen()
        self.worker.fail = False
        await self.control("stop")
        self.assertEqual([operation for operation,_ in self.worker.controls],['stop','stop'])
        self.assertEqual([row['event_id'] for row in self.receipts.control_outcomes()],['command:stop'])
        for _, raw in self.receipts.pending():
            self.assertIsNone(control_operation(extract(raw, team_id="T1", bot_id="B1")))
        self.assertEqual([event for event,_ in self.receipts.pending()],['command:unsupported','command:extra'])

    async def test_cancelled_control_remains_uncertain(self):
        self.receipts.ingest(command_frame('stop','/stop'),team_id='T1',bot_id='B1')
        entered = asyncio.Event()

        async def blocked(*_):
            entered.set()
            await asyncio.Event().wait()

        self.worker.control = blocked
        task = asyncio.create_task(self.control('stop'))
        await asyncio.wait_for(entered.wait(), 2)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.reopen()
        state = self.receipts.db.execute(
            "SELECT state FROM requests WHERE event_id='command:stop'").fetchone()[0]
        self.assertEqual(state, 'uncertain')
        self.assertEqual(self.receipts.control_outcomes(), [])
        self.assertEqual([event for event,_ in self.receipts.pending()], ['command:stop'])

    async def test_unconfirmed_control_refusal_remains_uncertain_and_stops_delivery(self):
        self.receipts.ingest(command_frame('new','/new'),team_id='T1',bot_id='B1')

        async def refuse(*_):
            raise ControlRefused('Native work is active.')

        def fail_confirmation(*_, **__):
            raise OSError('receipt store unavailable')

        self.worker.control = refuse
        self.receipts.confirm_control = fail_confirmation
        with self.assertRaisesRegex(OSError, 'receipt store unavailable'):
            await self.control('new')
        self.reopen()
        state = self.receipts.db.execute(
            "SELECT state FROM requests WHERE event_id='command:new'").fetchone()[0]
        self.assertEqual(state, 'uncertain')
        self.assertEqual(self.receipts.control_outcomes(), [])
        with self.assertRaises(DeliveryUnavailable):
            await self.delivery.pause_status()

    async def test_control_result_with_unusual_unicode_is_retained_without_retry(self):
        self.receipts.ingest(command_frame('stop','/stop'),team_id='T1',bot_id='B1')
        async def control(*_): return 'exact \ud800 result'
        self.worker.control=control
        self.assertTrue(await self.control('stop'))
        result=self.receipts.control_outcomes()[0]['result_raw']
        self.assertEqual(result,'exact \ud800 result'.encode('utf-8','surrogatepass'))
        self.assertEqual(self.receipts.pending(),[])

    async def test_busy_new_is_confirmed_refused_so_later_stop_can_run(self):
        class BusyNative:
            def __init__(self): self.operations=[]
            async def send(self,text,correlation): return {'turn':{'id':'fixture'}}
            async def clear(self):
                self.operations.append('clear')
                raise ControlRefused('Native work is active; no key was sent.')
            async def stop(self): self.operations.append('stop'); return 'Stop requested.'
        native=BusyNative(); path=Path(self.temporary)/'busy-worker.sock'
        server=await WorkerServer(native).listen(path)
        try:
            self.delivery.worker=WorkerClient(path,self.audit)
            self.receipts.ingest(command_frame('new','/new'),team_id='T1',bot_id='B1')
            self.receipts.ingest(command_frame('stop','/stop'),team_id='T1',bot_id='B1')
            await self.control('new')
            await self.control('stop')
            self.assertEqual(native.operations,['clear','stop']); self.assertEqual(self.receipts.pending(),[])
            outcomes=self.receipts.control_outcomes()
            self.assertEqual([(row['status'],row['result_raw']) for row in outcomes],
                [('refused',b'Native work is active; no key was sent.'),('completed',b'Stop requested.')])
            self.receipts.close(); self.receipts=SlackReceipts(Path(self.temporary)/'receipts')
            self.assertEqual(self.receipts.control_outcomes(),outcomes)
            kinds=[kind for kind,_ in self.audit.db.execute('SELECT kind,raw FROM observations ORDER BY sequence')]
            self.assertEqual(kinds.count('worker_control_refused'),1)
            self.assertEqual(kinds.count('worker_control_result'),1)
        finally:
            server.close(); await server.wait_closed()

    async def test_verified_commands_cross_the_real_worker_transport(self):
        class Native:
            def __init__(self): self.operations = []
            async def send(self, text, correlation): return {'turn':{'id':'fixture'}}
            async def clear(self): self.operations.append('clear'); return 'Cleared.'
            async def stop(self): self.operations.append('stop'); return 'Stopped.'
        native = Native(); path = Path(self.temporary)/'worker.sock'
        server = await WorkerServer(native).listen(path)
        try:
            self.delivery.worker = WorkerClient(path,self.audit)
            self.receipts.ingest(command_frame('new','/new'),team_id='T1',bot_id='B1')
            self.receipts.ingest(command_frame('stop','/stop'),team_id='T1',bot_id='B1')
            await self.control('new')
            await self.control('stop')
            self.assertEqual(native.operations,['clear','stop'])
            self.assertEqual(self.receipts.pending(),[])
            kinds = [row[0] for row in self.audit.db.execute('SELECT kind FROM observations ORDER BY sequence')]
            self.assertEqual(kinds.count('worker_transport_request'),2)
            self.assertEqual(kinds.count('worker_control_result'),2)
        finally:
            server.close(); await server.wait_closed()


@unittest.skipUnless(os.environ.get("MAPLE_TEST_PG_ADMIN"), "Requires disposable PostgreSQL")
class SharedMessageTest(unittest.IsolatedAsyncioTestCase):
    _open = pg.PostgresSlackReceiptsTest._open
    _cleanup_postgres = pg.PostgresSlackReceiptsTest._cleanup_postgres

    async def asyncSetUp(self):
        await pg.PostgresSlackReceiptsTest.asyncSetUp(self)
        principal = "owner@example.org"
        self.receipts = self.store.scope(principal=principal, user_id="U1")
        self.worker = AsyncMock()
        self.worker.path = __file__
        self.worker.session_identity.return_value = "native"
        self.worker.send.return_value = {"turnId": "first"}
        delivery = SimpleNamespace(principal=principal, lock=asyncio.Lock(), receipts=self.receipts,
                                   native_sessions=AsyncMock(), session_ledger=AsyncMock(), worker=self.worker)
        service = SimpleNamespace(coordinator=SimpleNamespace(delivery=delivery, audit=pg.Audit()),
                                  composer=Path(__file__), sandbox_uid=os.getuid())
        self.turn = ThreadTurn(service, None, None, None)
        self.turn.started = True
        self.host = SimpleNamespace(acknowledgements=None, identity=AsyncMock(), plugin_manifest=None)
        self.host.identity.resolve.return_value = (principal, "U1")

    async def message(self, key, text):
        raw = frame(key, text)
        await self.store.ingest(raw, team_id="T1", bot_id="B1")
        return extract(raw, team_id="T1", bot_id="B1")

    async def route(self, request):
        async def delegate(path, uid, event, log, effect):
            await effect("delegate", "delegate", {"task": event["text"]})
        with patch("maple.thread_turn.run_turn", delegate):
            await SharedSlackDelivery._handle_message(self.host, self.turn, request, verified=False)

    async def test_files_links_and_followups_reach_the_same_worker_unchanged(self):
        texts = [
            "Can you put our choir expenses in a spreadsheet?",
            "Please save it without attaching it here.",
            "Can you check the figures against <https://example.org/trip?year=2026&amp;month=4|our report>?",
            "What did we spend on train tickets?",
        ]
        for i, text in enumerate(texts, 1):
            request = await self.message(str(i), text)
            await self.route(request)
            self.turn.delivery.session_ledger.record_user_message.assert_awaited_with(request.event_id, text)
        calls = self.worker.send.await_args_list
        self.assertEqual([call.kwargs["expected_session"] for call in calls], ["native"] * len(texts))
        payloads = [json.loads(call.args[0]) for call in calls]
        self.assertEqual([p["original_message"] for p in payloads], texts)
        self.assertEqual([p["request_id"] for p in payloads], ["u-0001", "u-0002", "u-0003", "u-0004"])
        self.assertEqual(await self.receipts.pending(), [])

    async def test_different_principal_cannot_reach_worker(self):
        request = await self.message("one", "How much did we spend on the trip?")
        self.host.identity.resolve.return_value = ("other@example.org", "U1")
        with self.assertRaises(DeliveryUnavailable):
            await self.route(request)
        self.worker.send.assert_not_awaited()
        self.assertEqual((await self.receipts.pending())[0][0], request.event_id)

    async def test_verification_failure_retains_request(self):
        request = await self.message("one", "Did the tickets arrive?")
        self.host.identity.resolve.side_effect = InvalidIngress("sender refused")
        with self.assertRaises(InvalidIngress):
            await self.route(request)
        self.worker.send.assert_not_awaited()
        self.assertEqual((await self.receipts.pending())[0][0], request.event_id)

    async def test_ledger_failure_prevents_submission(self):
        request = await self.message("one", "Can you check my receipt?")
        self.turn.delivery.session_ledger.record_user_message.side_effect = OSError()
        with self.assertRaises(OSError):
            await self.route(request)
        self.worker.send.assert_not_awaited()
        self.assertEqual((await self.receipts.pending())[0][0], request.event_id)

    async def test_timeout_retains_the_request_without_an_immediate_resend(self):
        request = await self.message("one", "Can you check my receipt?")
        self.worker.send.side_effect = TimeoutError()
        with self.assertRaises(TimeoutError):
            await self.route(request)
        self.worker.send.assert_awaited_once()
        self.assertEqual((await self.receipts.pending())[0][0], request.event_id)
        self.assertFalse(self.turn.turns)

    async def test_missing_native_turn_does_not_confirm_the_request(self):
        request = await self.message("one", "Can you find the invoice?")
        self.worker.send.return_value = {}
        with self.assertRaises(KeyError):
            await self.route(request)
        self.assertEqual((await self.receipts.pending())[0][0], request.event_id)
        self.assertFalse(self.turn.turns)

    async def test_cancelled_message_is_uncertain_after_reopen(self):
        request = await self.message("one", "Did the travel agency send my tickets?")
        self.worker.send.side_effect = asyncio.CancelledError()
        with self.assertRaises(asyncio.CancelledError):
            await self.route(request)
        self.worker.send.assert_awaited_once()
        await self.store.close()
        self.store = await self._open()
        row = await self.store.retained_request(request.event_id)
        self.assertEqual(row["state"], "uncertain")
        self.assertEqual((await self.store.pending())[0][0], request.event_id)

    async def test_paused_delivery_keeps_new_input_until_resumed(self):
        request = await self.message("one", "Can you find the invoice?")
        await self.store.set_delivery_paused(True)
        await self.route(request)
        self.worker.send.assert_not_awaited()
        self.assertEqual((await self.receipts.pending())[0][0], request.event_id)
        await self.store.set_delivery_paused(False)
        await self.route(request)
        self.worker.send.assert_awaited_once()
        self.assertEqual(await self.receipts.pending(), [])
