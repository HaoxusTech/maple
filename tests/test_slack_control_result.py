"""A control reply must come from the matching verified retained command."""

import asyncio
import json
from pathlib import Path
import tempfile
import unittest

from maple.audit_latch import AuditLatch
from maple.receipt_storage import StaleAttempt, control_reply_outcome
from maple.slack_control_reply_supervision import SlackControlReplySupervisor
from maple.slack_control_result import resolve_control_result
from maple.slack_receipts import SlackReceipts
from maple.slack_reply_outbox import SlackReplyOutbox


def outcome():
    raw=json.dumps({'type':'slash_commands','envelope_id':'E1','payload':{
        'team_id':'T1','trigger_id':'one','user_id':'U1','channel_id':'D1',
        'command':'/stop','text':'','response_url':'https://example.invalid/private'}}).encode()
    return {'sequence':1,'event_id':'command:one','attempt':2,'principal':'owner@example.org',
            'operation':'stop','correlation':'correlation','status':'refused',
            'result_raw':'Cannot stop now.'.encode(),'raw_frame':raw}


class ControlResultTest(unittest.IsolatedAsyncioTestCase):
    async def resolve(self,row,verify=None):
        async def owner(_): return 'owner@example.org'
        return await resolve_control_result(row,verify or owner,principal='owner@example.org',
                                            team_id='T1',bot_id='B1')

    async def test_preserves_result_and_rechecks_the_original_sender(self):
        calls=[]
        async def verify(request):
            calls.append(request.user_id)
            return 'owner@example.org'
        request,text=await self.resolve(outcome(),verify)
        self.assertEqual(calls,['U1'])
        self.assertEqual(request.channel_id,'D1')
        self.assertEqual(text,'Cannot stop now.')

    async def test_mismatched_retained_context_fails_closed(self):
        for key,value in (('event_id','command:other'),('principal','other@example.org'),
                          ('operation','clear'),('attempt',True),('status','unknown'),
                          ('result_raw',b'\xed\xa0\x80')):
            row=outcome(); row[key]=value
            with self.subTest(key=key), self.assertRaises(ValueError):
                await self.resolve(row)
        row=outcome(); raw=json.loads(row['raw_frame']); raw['payload']['channel_id']='C1'
        row['raw_frame']=json.dumps(raw).encode()
        with self.assertRaises(ValueError): await self.resolve(row)
        async def wrong_principal(_): return 'other@example.org'
        with self.assertRaises(ValueError): await self.resolve(outcome(),wrong_principal)

    async def test_empty_refusal_gets_a_user_readable_notice(self):
        row=outcome(); row['result_raw']=b''
        _,text=await self.resolve(row)
        self.assertEqual(text,'Control refused.')

    async def test_reply_thread_evidence_matches_the_source_type(self):
        result={'decision':True,'delivered':True,'ts':'1.2','thread':'confirmed',
                'fidelity':'exact','request_id':'review'}
        self.assertEqual(control_reply_outcome('event:one',1,result)[0],'delivered')
        with self.assertRaises(ValueError): control_reply_outcome('command:one',1,result)
        result['thread']='not_applicable'
        self.assertEqual(control_reply_outcome('command:one',1,result)[0],'delivered')
        with self.assertRaises(ValueError): control_reply_outcome('event:one',1,result)
        result['thread']='unconfirmed'
        with self.assertRaises(ValueError): control_reply_outcome('event:one',1,result)


class ControlDeliveryTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.receipts=SlackReceipts(root/'receipts')
        class Audit:
            async def record(_,kind,raw): pass
        self.audit=AuditLatch(Audit())
        self.outbox=SlackReplyOutbox(root/'outbox',self.audit,principal='owner@example.org',team_id='T1',bot_id='B1')
        row=outcome(); self.request=self.receipts.ingest(row['raw_frame'],team_id='T1',bot_id='B1')
        attempt=self.receipts.begin(self.request.event_id)
        self.receipts.confirm_control(self.request.event_id,attempt,principal=row['principal'],operation=row['operation'],
            correlation=row['correlation'],status=row['status'],result=row['result_raw'].decode())
        class Verify:
            audit=self.audit; principal='owner@example.org'; team_id='T1'; bot_id='B1'
            async def __call__(_,request): return _.principal
        class Reply:
            audit=self.audit; team_id='T1'; rate_limiter=self.outbox
            def __init__(_): _.calls=[]; _.fail=False
            async def post_control(_,**kwargs):
                _.calls.append(kwargs)
                if _.fail: raise TimeoutError('Slack response lost')
                return {'decision':True,'delivered':True,'ts':'1.2','thread':'not_applicable',
                        'fidelity':'exact','request_id':'review'}
        self.reply=Reply()
        self.supervisor=SlackControlReplySupervisor(self.receipts,Verify(),self.reply,self.outbox,self.audit,
            principal='owner@example.org',team_id='T1',bot_id='B1')

    async def asyncTearDown(self):
        self.receipts.close(); self.outbox.close()

    async def test_verified_result_is_posted_once_and_retained(self):
        page=self.receipts.pending_control_replies()
        await self.supervisor.deliver(page[0])
        self.assertEqual(self.receipts.pending_control_replies(),[])
        self.assertEqual(self.reply.calls[0]['text'],'Cannot stop now.')
        self.assertEqual(self.reply.calls[0]['status'],'refused')
        self.assertEqual(self.reply.calls[0]['request'].event_id,'command:one')
        with self.assertRaises(StaleAttempt): await self.supervisor.deliver(page[0])
        self.assertEqual(len(self.reply.calls),1)

    async def test_unconfirmed_attempt_survives_reopen_without_claiming_delivery(self):
        page=self.receipts.pending_control_replies()
        first=self.receipts.begin_control_reply(page[0]['event_id'])
        self.receipts.close(); self.receipts=SlackReceipts(Path(self.receipts.directory))
        self.supervisor.receipts=self.receipts
        self.assertEqual(len(self.receipts.pending_control_replies()),1)
        with self.assertRaises(StaleAttempt):
            self.receipts.finish_control_reply(page[0]['event_id'],first,{'decision':False,'reason':'late'})
        await self.supervisor.deliver(page[0])
        row=self.receipts.db.execute('SELECT state,attempt,outcome FROM control_reply_delivery').fetchone()
        self.assertEqual(row[:2],('delivered',2))
        self.assertEqual(json.loads(row[2])['thread'],'not_applicable')

    async def test_failed_post_is_uncertain_and_can_retry(self):
        page=self.receipts.pending_control_replies(); self.reply.fail=True
        with self.assertRaises(TimeoutError): await self.supervisor.deliver(page[0])
        self.assertEqual(self.receipts.pending_control_replies(),[])
        self.receipts.db.execute('UPDATE control_reply_delivery SET retry_after_ns=0')
        self.reply.fail=False
        await self.supervisor.deliver(self.receipts.pending_control_replies()[0])
        self.assertEqual(len(self.reply.calls),2)

    async def test_cancellation_during_reply_cleanup_is_not_lost(self):
        row=self.receipts.pending_control_replies()[0]; self.reply.fail=True
        entered=asyncio.Event()
        async def blocked(*args,**kwargs):
            entered.set()
            await asyncio.Event().wait()
        self.receipts.uncertain_control_reply=blocked
        task=asyncio.create_task(self.supervisor.deliver(row))
        await asyncio.wait_for(entered.wait(),2)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError): await task
        directory=Path(self.receipts.directory)
        self.receipts.close(); self.receipts=SlackReceipts(directory)
        state=self.receipts.db.execute('SELECT state FROM control_reply_delivery').fetchone()[0]
        self.assertEqual(state,'uncertain')
        self.assertEqual(len(self.reply.calls),1)
