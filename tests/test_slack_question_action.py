"""Question clicks must match a retained, verified and confirmed Slack post."""

import base64
import json
from pathlib import Path
import tempfile
import unittest

from maple.audit_latch import AuditLatch
from maple.slack_ingress import InvalidIngress
from maple.slack_question import question_content
from maple.slack_question_action import resolve_question_action
from maple.slack_receipts import SlackReceipts
from test_slack_reply_targets import frame as message_frame


class Audit:
    def __init__(self): self.rows=[]; self.fail=False
    async def record(self,kind,raw):
        if self.fail: raise OSError('audit unavailable')
        self.rows.append((kind,json.loads(raw)))


class ActionTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.raw_audit=Audit(); self.audit=AuditLatch(self.raw_audit)
        self.receipts=SlackReceipts(self.root/'receipts')
        self.raw=message_frame('one','123.45')
        request=self.receipts.ingest(self.raw,team_id='T1',bot_id='B1')
        attempt=self.receipts.begin(request.event_id)
        self.receipts.confirm_bound(request.event_id,attempt,principal='owner@example.org',
                                    correlation='fixture',result={'turnId':'turn-1'})
        self.event={'id':'prompt-1','event':{'type':'native_prompt','turn_id':'turn-1','prompt':{
            'token':'a'*32,'method':'item/tool/requestUserInput','params':{'threadId':'thread-1','turnId':'turn-1',
                'questions':[{'id':'q1','header':'Choice','question':'Which?'}]}}}}
        class Inbox:
            audit=self.audit; principal='owner@example.org'; complete=False
            def get(_,event_id): return self.event if event_id=='prompt-1' else None
            def has_completion(_,turn): return _.complete
        class Outbox:
            audit=self.audit; principal='owner@example.org'; team_id='T1'; bot_id='B1'
            async def confirmed_reply(_,event_id,channel,thread):
                if not _.allowed: return None
                return {'payload':{'question':_.question,'worker_event_id':'prompt-1',
                    'event_ids':['event:one'],'text':question_content(self.event['event'],'prompt-1')['text'],
                    'raw_envelope_base64':base64.b64encode(self.raw).decode()},
                    'result':{'ts':'456.78','thread':'confirmed'}}
            allowed=True; question=True
        class Verify:
            audit=self.audit; principal='owner@example.org'; actor='owner@example.org'
            async def __call__(_,interaction): return _.actor
        self.inbox=Inbox(); self.outbox=Outbox(); self.verify=Verify()

    async def asyncTearDown(self): self.receipts.close()

    def retain(self,*,user='U1',timestamp='456.78',thread='123.45',value='prompt-1'):
        frame={'type':'interactive','envelope_id':'E2','payload':{'type':'block_actions',
            'team':{'id':'T1'},'user':{'id':user},'trigger_id':'trigger.fixture',
            'channel':{'id':'D1'},'message':{'ts':timestamp,'thread_ts':thread},
            'actions':[{'type':'button','action_id':'native_question','value':value}]}}
        self.receipts.ingest(json.dumps(frame).encode(),team_id='T1',bot_id='B1')
        return self.receipts.pending_interactions()[0]

    async def resolve(self,row):
        return await resolve_question_action(row,self.receipts,self.inbox,self.outbox,self.verify,self.audit,
                                             principal='owner@example.org',team_id='T1',bot_id='B1')

    async def test_confirmed_question_click_resolves_to_a_slack_native_modal(self):
        action=await self.resolve(self.retain())
        self.assertEqual((action.worker_event_id,action.channel,action.thread_ts,action.message_ts),
                         ('prompt-1','D1','123.45','456.78'))
        self.assertEqual(action.view['private_metadata'],'prompt-1')
        self.assertNotIn('trigger.fixture',repr(action)); self.assertNotIn('a'*32,repr(action))
        self.assertEqual(self.raw_audit.rows[-1][0],'slack_question_action_resolved')

    async def test_unconfirmed_post_stale_turn_and_different_actor_are_rejected(self):
        row=self.retain(); self.outbox.allowed=False
        with self.assertRaises(ValueError): await self.resolve(row)
        self.outbox.allowed=True; self.outbox.question=False
        with self.assertRaises(ValueError): await self.resolve(row)
        self.outbox.question=True; self.inbox.complete=None
        with self.assertRaises(ValueError): await self.resolve(row)
        self.inbox.complete=True
        with self.assertRaises(ValueError): await self.resolve(row)
        self.inbox.complete=False; self.verify.actor='other@example.org'
        with self.assertRaises(InvalidIngress): await self.resolve(row)
        self.verify.actor='owner@example.org'; self.raw_audit.fail=True
        with self.assertRaises(OSError): await self.resolve(row)

    async def test_claimed_click_cannot_be_resolved_again(self):
        row=self.retain(); self.receipts.begin_interaction(row[1])
        with self.assertRaises(ValueError): await self.resolve(row)

    async def test_wrong_message_and_wrong_slack_user_do_not_resolve(self):
        with self.assertRaises(ValueError): await self.resolve(self.retain(timestamp='999.99'))
        self.receipts.close(); self.receipts=SlackReceipts(self.root/'other-receipts')
        request=self.receipts.ingest(self.raw,team_id='T1',bot_id='B1')
        attempt=self.receipts.begin(request.event_id)
        self.receipts.confirm_bound(request.event_id,attempt,principal='owner@example.org',
                                    correlation='fixture',result={'turnId':'turn-1'})
        with self.assertRaises(InvalidIngress): await self.resolve(self.retain(user='U2'))
