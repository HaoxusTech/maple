"""Select Slack question interactions without trusting their identity."""

import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from aiohttp import WSMessage, WSMsgType
from maple.audit_latch import AuditLatch
from maple.receipt_storage import StaleAttempt
from maple.slack_ingress import InvalidIngress
from maple.slack_interaction import extract_interaction
from maple.slack_receipts import SlackReceipts
from maple.slack_socket import SocketIntake


def frame(kind='block_actions'):
    payload={'type':kind,'team':{'id':'T1'},'user':{'id':'U1'}}
    if kind=='block_actions': payload.update(trigger_id='123.456.fixture',actions=[
        {'type':'button','action_id':'native_question','value':'worker-event'}],channel={'id':'D1'},message={'ts':'123.45'})
    else: payload['view']={'id':'V1','callback_id':'native_answers','private_metadata':'worker-event',
                          'state':{'values':{'0':{'answer':{'type':'plain_text_input','value':'answer'}}}}}
    return json.dumps({'type':'interactive','envelope_id':'E1','payload':payload}).encode()


class SlackInteractionTest(unittest.TestCase):
    def test_button_and_submission_have_stable_distinct_ids(self):
        button=extract_interaction(frame(),team_id='T1',bot_id='B1')
        submission=extract_interaction(frame('view_submission'),team_id='T1',bot_id='B1')
        self.assertEqual((button.event_id,button.kind,button.user_id),
                         ('interaction:action:123.456.fixture','block_actions','U1'))
        self.assertNotIn('123.456.fixture',repr(button))
        self.assertEqual((submission.event_id,submission.kind),('interaction:view:V1','view_submission'))
        self.assertNotIn('answer',repr(submission))

    def test_unrelated_interactions_are_ignored_and_bad_workspace_is_refused(self):
        raw=json.loads(frame()); raw['payload']['actions'][0]['action_id']='another_action'
        self.assertIsNone(extract_interaction(json.dumps(raw).encode(),team_id='T1',bot_id='B1'))
        raw=json.loads(frame()); raw['payload']['team']['id']='T2'
        with self.assertRaises(InvalidIngress): extract_interaction(json.dumps(raw).encode(),team_id='T1',bot_id='B1')
        raw=json.loads(frame()); raw['payload']['user']['id']='B1'
        with self.assertRaises(InvalidIngress): extract_interaction(json.dumps(raw).encode(),team_id='T1',bot_id='B1')


class InteractionReceiptTest(unittest.IsolatedAsyncioTestCase):
    async def test_question_notice_recovers_uncertain_attempt_and_requires_confirmed_thread(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'receipts'; receipts=SlackReceipts(path)
            try:
                receipts.ingest(frame(),team_id='T1',bot_id='B1')
                event_id=receipts.pending_interactions()[0][1]; attempt=receipts.begin_interaction(event_id)
                receipts.finish_question_outcome(event_id,attempt,status='expired',reason='expired')
                row=receipts.pending_question_notices()[0]
                self.assertEqual((row['interaction_id'],row['status'],row['raw_frame']),(event_id,'expired',frame()))
                self.assertEqual(receipts.begin_question_notice(event_id),1)
                receipts.close(); receipts=SlackReceipts(path)
                self.assertEqual(receipts.pending_question_notices()[0]['interaction_id'],event_id)
                second=receipts.begin_question_notice(event_id); self.assertEqual(second,2)
                result={'decision':True,'delivered':True,'ts':'123.46','thread':'unconfirmed',
                        'fidelity':'exact','request_id':'review-1'}
                with self.assertRaises(ValueError): receipts.finish_question_notice(event_id,second,result)
                receipts.finish_question_notice(event_id,second,{**result,'thread':'confirmed'})
                self.assertEqual(receipts.pending_question_notices(),[])
                with self.assertRaises(StaleAttempt): receipts.begin_question_notice(event_id)
            finally: receipts.close()

    async def test_question_outcome_and_confirmation_are_atomic_and_immutable(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'receipts'; receipts=SlackReceipts(path)
            try:
                receipts.ingest(frame('view_submission'),team_id='T1',bot_id='B1')
                event_id=receipts.pending_interactions()[0][1]; attempt=receipts.begin_interaction(event_id)
                with self.assertRaises(ValueError):
                    receipts.finish_question_outcome(event_id,attempt,status='expired',reason='wrong kind')
                receipts.db.execute("CREATE TRIGGER fail_outcome BEFORE INSERT ON question_outcomes "
                                    "BEGIN SELECT RAISE(ABORT,'fixture'); END")
                with self.assertRaises(sqlite3.IntegrityError):
                    receipts.finish_question_outcome(event_id,attempt,status='rejected',reason='invalid answer')
                self.assertEqual(receipts.db.execute('SELECT state FROM interactions').fetchone()[0],'inflight')
                receipts.db.execute('DROP TRIGGER fail_outcome')
                receipts.finish_question_outcome(event_id,attempt,status='rejected',reason='invalid answer')
                with self.assertRaises(sqlite3.IntegrityError): receipts.db.execute('DELETE FROM question_outcomes')
                receipts.close(); receipts=SlackReceipts(path)
                self.assertEqual(receipts.question_outcome(event_id),{'interaction_id':event_id,'attempt':1,
                    'status':'rejected','reason':'invalid answer'})
                self.assertEqual(receipts.pending_interactions(),[])
            finally: receipts.close()

    async def test_receipt_precedes_ack_and_uncertain_answer_is_never_replayed(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'receipts'; receipts=SlackReceipts(path)
            class Audit:
                async def record(_,kind,raw): pass
            class Client:
                async def send_socket_mode_response(_,payload):
                    self.assertEqual(len(receipts.pending_interactions()),1)
                    self.assertEqual(payload,{'envelope_id':'E1'})
            try:
                intake=SocketIntake(Client(),receipts,AuditLatch(Audit()),team_id='T1',bot_id='B1')
                raw=frame('view_submission')
                await intake.on_message(WSMessage(WSMsgType.TEXT,raw.decode(),None))
                page=receipts.pending_interactions()
                self.assertEqual((page[0][1],page[0][2],page[0][4]),('interaction:view:V1','received',raw))
                attempt=receipts.begin_interaction(page[0][1])
                receipts.close(); receipts=SlackReceipts(path)
                page=receipts.pending_interactions()
                self.assertEqual((page[0][2],page[0][3]),('uncertain',attempt))
                recovered=receipts.question_outcome(page[0][1])
                self.assertEqual(recovered['status'],'uncertain')
                self.assertIn('before retrying',recovered['reason'])
                with self.assertRaises(StaleAttempt): receipts.begin_interaction(page[0][1])
                with self.assertRaises(StaleAttempt): receipts.reconcile_interaction(page[0][1],attempt+1)
                receipts.reconcile_interaction(page[0][1],attempt)
                self.assertEqual(receipts.pending_interactions(),[])
            finally: receipts.close()

    async def test_duplicate_interaction_is_retained_once_for_processing(self):
        with tempfile.TemporaryDirectory() as temporary:
            receipts=SlackReceipts(Path(temporary)/'receipts')
            try:
                raw=frame(); receipts.ingest(raw,team_id='T1',bot_id='B1')
                duplicate=json.loads(raw); duplicate['envelope_id']='E2'
                receipts.ingest(json.dumps(duplicate).encode(),team_id='T1',bot_id='B1')
                self.assertEqual(len(receipts.pending_interactions()),1)
                self.assertEqual(receipts.db.execute('SELECT count(*) FROM observations').fetchone()[0],2)
            finally: receipts.close()

    async def test_pending_interaction_prevents_inactivity_preservation(self):
        with tempfile.TemporaryDirectory() as temporary:
            receipts=SlackReceipts(Path(temporary)/'receipts')
            try:
                receipts.ingest(frame(),team_id='T1',bot_id='B1')
                receipts.db.execute('UPDATE conversation_activity SET last_ns=0 WHERE singleton=1')
                self.assertIsNone(receipts.begin_inactive_preservation(threshold_ns=1))
                event_id=receipts.pending_interactions()[0][1]
                attempt=receipts.begin_interaction(event_id)
                receipts.finish_interaction(event_id,attempt,confirmed=True)
                self.assertIsNotNone(receipts.begin_inactive_preservation(threshold_ns=1))
            finally: receipts.close()

    async def test_only_before_effect_view_deferral_can_be_requeued(self):
        with tempfile.TemporaryDirectory() as temporary:
            receipts=SlackReceipts(Path(temporary)/'receipts')
            try:
                receipts.ingest(frame('view_submission'),team_id='T1',bot_id='B1')
                event_id=receipts.pending_interactions()[0][1]
                first=receipts.begin_interaction(event_id); receipts.defer_interaction(event_id,first)
                self.assertEqual(receipts.pending_interactions()[0][2:4],('received',1))
                second=receipts.begin_interaction(event_id); receipts.finish_interaction(event_id,second,confirmed=False)
                with self.assertRaises(StaleAttempt): receipts.defer_interaction(event_id,second)
                with self.assertRaises(StaleAttempt): receipts.begin_interaction(event_id)
                with self.assertRaises(ValueError): receipts.defer_interaction('interaction:action:trigger',1)
            finally: receipts.close()

    async def test_confirmed_view_binding_is_atomic_immutable_and_recoverable(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'receipts'; receipts=SlackReceipts(path)
            try:
                receipts.ingest(frame(),team_id='T1',bot_id='B1')
                event_id=receipts.pending_interactions()[0][1]
                attempt=receipts.begin_interaction(event_id)
                options={'view_id':'V1','worker_event_id':'worker-event','principal':'owner@example.org',
                         'user_id':'U1','team_id':'T1','bot_id':'B1','channel':'D1',
                         'thread_ts':'100.00','message_ts':'123.45','request_id':'review-1','view_sha256':'a'*64}
                with self.assertRaises(ValueError):
                    receipts.confirm_interaction_view(event_id,attempt,**{**options,'worker_event_id':'wrong'})
                with self.assertRaises(ValueError):
                    receipts.confirm_interaction_view(event_id,attempt,**{**options,'view_sha256':'invalid'})
                self.assertIsNone(receipts.question_view('V1'))
                receipts.db.execute("CREATE TRIGGER fail_view BEFORE INSERT ON question_views "
                                    "BEGIN SELECT RAISE(ABORT,'fixture'); END")
                with self.assertRaises(sqlite3.IntegrityError):
                    receipts.confirm_interaction_view(event_id,attempt,**options)
                self.assertEqual(receipts.db.execute('SELECT state FROM interactions').fetchone()[0],'inflight')
                receipts.db.execute('DROP TRIGGER fail_view')
                receipts.confirm_interaction_view(event_id,attempt,**options)
                with self.assertRaises(StaleAttempt): receipts.confirm_interaction_view(event_id,attempt,**options)
                with self.assertRaises(sqlite3.IntegrityError): receipts.db.execute('DELETE FROM question_views')
                receipts.close(); receipts=SlackReceipts(path)
                view=receipts.question_view('V1')
                self.assertEqual((view['interaction_id'],view['worker_event_id'],view['request_id']),
                                 (event_id,'worker-event','review-1'))
                self.assertEqual(view['view_sha256'],'a'*64)
                self.assertEqual(receipts.pending_interactions(),[])
            finally: receipts.close()
