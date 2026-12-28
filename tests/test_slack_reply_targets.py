"""Resolve retained turn bindings without trusting worker-chosen destinations."""

import base64
import json
from pathlib import Path
import tempfile
import unittest

from maple.audit_latch import AuditLatch
from maple.slack_receipts import SlackReceipts
from maple.slack_reply_targets import resolve_targets


def frame(event, timestamp, thread=None):
    message = {'type':'message', 'channel_type':'im', 'user':'U1', 'channel':'D1',
               'ts':timestamp, 'text':'original '+event}
    if thread is not None: message['thread_ts'] = thread
    return json.dumps({'type':'events_api', 'envelope_id':'E'+event, 'payload':{
        'team_id':'T1','event_id':event,'event':message}}, ensure_ascii=True).encode()


class Audit:
    def __init__(self): self.rows, self.fail = [], False
    async def record(self, kind, raw):
        if self.fail: raise OSError('audit failed')
        self.rows.append((kind,json.loads(raw)))


class Verify:
    def __init__(self, audit): self.audit, self.principal, self.calls = audit, 'owner@example.org', []
    async def __call__(self, request):
        self.calls.append(request.event_id)
        return self.principal


class ReplyTargetsTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.receipts = SlackReceipts(Path(self.tmp)/'receipts')
        self.raw = Audit(); self.audit = AuditLatch(self.raw); self.verify = Verify(self.audit)
        self.event = {'id':'observation-1','event':{'type':'final_answer','turn_id':'turn-1','text':'answer Ω'}}

    async def asyncTearDown(self): self.receipts.close()

    def bind(self, event, timestamp, thread=None):
        self.receipts.ingest(frame(event,timestamp,thread),team_id='T1',bot_id='B1')
        attempt = self.receipts.begin('event:'+event)
        self.receipts.confirm_bound('event:'+event, attempt, principal='owner@example.org',
                                    correlation='correlation-'+event, result={'turnId':'turn-1'})

    async def resolve(self, **overrides):
        args = {'principal':'owner@example.org','team_id':'T1','bot_id':'B1'}; args.update(overrides)
        return await resolve_targets(self.receipts,self.event,self.audit,self.verify,**args)

    async def test_distinct_threads_and_same_thread_steering_are_verified_and_audited(self):
        self.bind('one','1.01'); self.bind('two','1.02','1.01'); self.bind('three','1.03')
        targets = await self.resolve()
        self.assertEqual([(target.request.thread_ts,target.event_ids) for target in targets],
                         [('1.01',('event:one','event:two')),('1.03',('event:three',))])
        self.assertEqual(self.verify.calls, ['event:one'])
        self.assertEqual(self.raw.rows[-1][0], 'slack_reply_targets')
        self.assertEqual(self.raw.rows[-1][1]['targets'][0]['event_ids'], ['event:one','event:two'])

    async def test_prompt_targets_use_verified_turn_bindings_and_matching_wire(self):
        self.bind('one','1.01')
        params={'threadId':'thread-1','turnId':'turn-1','questions':[{'id':'q1','question':'Which?'}]}
        wire=json.dumps({'id':7,'method':'item/tool/requestUserInput','params':params}).encode()
        prompt={'token':'a'*32,'method':'item/tool/requestUserInput','params':params}
        self.event={'id':'prompt-1','event':{'type':'native_prompt','turn_id':'turn-1','prompt':prompt,
                                          'native_wire_base64':base64.b64encode(wire).decode()}}
        targets=await self.resolve()
        self.assertEqual([(target.request.thread_ts,target.event_ids) for target in targets],
                         [('1.01',('event:one',))])
        self.assertEqual(self.verify.calls,['event:one'])
        self.event['event']['native_wire_base64']=base64.b64encode(b'{"id":7,"method":"wrong","params":{}}').decode()
        with self.assertRaises(ValueError): await self.resolve()

    async def test_prompt_without_a_valid_turn_or_token_has_no_destination(self):
        self.bind('one','1.01')
        prompt={'token':'bad','method':'item/tool/requestUserInput',
                'params':{'threadId':'thread-1','turnId':'turn-1'}}
        self.event={'id':'prompt-1','event':{'type':'native_prompt','turn_id':'turn-1','prompt':prompt}}
        with self.assertRaises(ValueError): await self.resolve()
        prompt['token']='a'*32; self.event['event']['turn_id']=None
        with self.assertRaises(ValueError): await self.resolve()
        for invalid in ('bad\x00id','surrogate-\ud800','x'*257):
            prompt['params']['turnId']=invalid; self.event['event']['turn_id']=invalid
            with self.subTest(invalid=invalid), self.assertRaises(ValueError): await self.resolve()

    async def test_no_binding_returns_empty_and_other_principal_cannot_resolve(self):
        self.bind('one','1.01')
        self.assertEqual(await self.resolve(principal='other@example.org'), ())
        self.assertEqual(self.verify.calls, [])
        self.assertEqual(self.raw.rows, [])
        self.audit.failed = True
        with self.assertRaises(OSError): await self.resolve(principal='other@example.org')

    async def test_sender_or_audit_failure_returns_no_targets(self):
        self.bind('one','1.01'); self.verify.principal = 'different@example.org'
        with self.assertRaises(ValueError): await self.resolve()
        self.assertEqual(self.raw.rows, [])
        self.verify.principal = 'owner@example.org'; self.raw.fail = True
        with self.assertRaises(OSError): await self.resolve()
        self.assertTrue(self.audit.failed)

    async def test_mismatched_retained_frame_and_unbounded_results_are_rejected(self):
        class Fake:
            def __init__(self, rows): self.rows = rows
            def bindings(self, *args, **kwargs): return self.rows
        row = ('event:wrong',1,'correlation',frame('one','1.01'))
        with self.assertRaises(ValueError):
            await resolve_targets(Fake([row]),self.event,self.audit,self.verify,
                                  principal='owner@example.org',team_id='T1',bot_id='B1')
        with self.assertRaises(ValueError):
            await resolve_targets(Fake([row]*1000),self.event,self.audit,self.verify,
                                  principal='owner@example.org',team_id='T1',bot_id='B1')
