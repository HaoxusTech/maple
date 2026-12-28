"""Question notices require a current source and retain uncertain deliveries."""

import asyncio
import json
from types import SimpleNamespace

from aiohttp import web

from maple.slack_reply import SlackReply
from maple.slack_question import UnsupportedQuestion, question_content
from maple.slack_question_supervision import SlackQuestionSupervisor
from test_mediation import CheckBox, Loader

from maple.slack_ingress import InvalidIngress
from maple.agent import ControlRefused, UncertainDelivery
from maple.slack_question_answer import SlackQuestionAnswer
from maple.slack_question_notice_supervision import SlackQuestionNoticeSupervisor
from test_slack_question_notice_source import NoticeSourceTest


class NoticeSupervisorTest(NoticeSourceTest):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.outbox.dispatch_lock=asyncio.Lock(); self.outbox.rate_limit_failed=False
        outer=self
        class Reply:
            audit=outer.audit; rate_limiter=outer.outbox; result={
                'decision':True,'delivered':True,'ts':'456.79','thread':'confirmed',
                'fidelity':'exact','request_id':'notice-review'}
            def __init__(_): _.calls=[]
            async def post_question_notice(_,*,notice,principal):
                _.calls.append((notice,principal)); return _.result
        self.reply=Reply()
        self.notices=SlackQuestionNoticeSupervisor(self.receipts,self.inbox,self.outbox,self.verify,self.reply,self.audit,
            principal='owner@example.org',team_id='T1',bot_id='B1')

    def pending_notice(self):
        row=self.retain(); attempt=self.receipts.begin_interaction(row[1])
        self.receipts.finish_question_outcome(row[1],attempt,status='expired',reason='expired')
        return self.receipts.pending_question_notices()[0]

    async def test_retired_git_submission_is_rejected_and_its_notice_reaches_original_thread(self):
        row=await self.make_submission(value='APPROVE')
        saved=await self.outbox.confirmed_reply('prompt-1','D1','123.45')
        self.event['event']['prompt']['params']['questions'][0]['id']='maple_local_git_review'
        async def original_post(event_id,channel,thread):
            self.assertEqual((event_id,channel,thread),('prompt-1','D1','123.45'))
            return saved
        self.outbox.confirmed_reply=original_post
        native_calls=[]
        class Worker:
            audit=self.audit
            async def answer(_,token,answers,correlation):
                native_calls.append(answers)
                raise AssertionError('A retired Git approval must never reach the worker')
        sender=SlackQuestionAnswer(self.receipts,self.inbox,self.outbox,self.verify,Worker(),self.audit,
            principal='owner@example.org',team_id='T1',bot_id='B1')
        async def no_form(*args,**kwargs): raise AssertionError('Retired form must not open')
        async def close(): pass
        click=SimpleNamespace(audit=self.audit,receipts=self.receipts,principal='owner@example.org',
            team_id='T1',bot_id='B1',verify=self.verify,open=no_form,modal=SimpleNamespace(close=close),
            inbox=self.inbox,outbox=self.outbox)
        supervisor=SlackQuestionSupervisor(self.receipts,click,sender,self.audit,
            principal='owner@example.org',team_id='T1',bot_id='B1')
        await supervisor.scan(kind='view_submission')
        self.assertEqual(self.receipts.pending_interactions(),[])
        pending=self.receipts.pending_question_notices()[0]
        self.assertEqual(pending['status'],'rejected')
        self.assertIn('GitHub',pending['reason'])
        with self.assertRaises(UnsupportedQuestion): question_content(self.event['event'],'prompt-1')
        calls=[]
        async def endpoint(request):
            payload=await request.json(); calls.append(payload)
            return web.json_response({'ok':True,'channel':'D1','ts':'456.79',
                'message':{'text':payload['text'],'thread_ts':payload['thread_ts']}})
        app=web.Application(); app.router.add_post('/api/chat.postMessage',endpoint)
        runner=web.AppRunner(app); await runner.setup()
        try:
            site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
            port=site._server.sockets[0].getsockname()[1]
            async def pace(*args,**kwargs): pass
            self.outbox.pace_channel=pace
            async def unexpected_rate_limit(*args,**kwargs):
                raise AssertionError('The success fixture must not report a rate limit')
            self.outbox.observe_rate_limit=unexpected_rate_limit
            reply=SlackReply(self.audit,Loader(self.audit),CheckBox(),team_id='T1',token='xoxb-fixture',
                endpoint=f'http://127.0.0.1:{port}/api/chat.postMessage',allow_loopback_fixture=True,
                rate_limiter=self.outbox)
            notices=SlackQuestionNoticeSupervisor(self.receipts,self.inbox,self.outbox,self.verify,reply,self.audit,
                principal='owner@example.org',team_id='T1',bot_id='B1')
            await notices.deliver(pending)
            self.assertEqual(self.receipts.pending_question_notices(),[])
            self.assertEqual(len(calls),1)
            self.assertEqual((calls[0]['channel'],calls[0]['thread_ts']),('D1','123.45'))
            self.assertIn('GitHub',calls[0]['text'])
            self.assertNotIn('blocks',calls[0])
            self.assertEqual(native_calls,[])
            await supervisor.scan(kind='view_submission')
            self.assertEqual(len(calls),1)
        finally:
            await runner.cleanup()

    async def test_notice_delivery_is_confirmed_after_reviewed_send(self):
        row=self.pending_notice(); await self.notices.deliver(row)
        self.assertEqual(len(self.reply.calls),1); self.assertEqual(self.receipts.pending_question_notices(),[])
        self.assertTrue(any(kind=='slack_question_notice_outcome' for kind,_ in self.raw_audit.rows))

    async def test_unconfirmed_thread_is_uncertain_and_not_presented_as_delivered(self):
        row=self.pending_notice(); self.reply.result={**self.reply.result,'thread':'unconfirmed'}
        with self.assertRaises(ValueError): await self.notices.deliver(row)
        state=self.receipts.db.execute('SELECT state FROM question_notice_delivery').fetchone()[0]
        self.assertEqual(state,'uncertain')

    async def test_cancellation_during_notice_cleanup_is_not_lost(self):
        row=self.pending_notice(); entered=asyncio.Event()
        self.reply.result={**self.reply.result,'thread':'unconfirmed'}
        async def blocked(*args,**kwargs):
            entered.set()
            await asyncio.Event().wait()
        self.receipts.uncertain_question_notice=blocked
        task=asyncio.create_task(self.notices.deliver(row))
        await asyncio.wait_for(entered.wait(),2)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError): await task
        self.receipts.close(); self.receipts=type(self.receipts)(self.root/'receipts')
        state=self.receipts.db.execute('SELECT state FROM question_notice_delivery').fetchone()[0]
        self.assertEqual(state,'uncertain')
        self.assertEqual(len(self.reply.calls),1)

    async def test_wrong_actor_cannot_trigger_notice(self):
        row=self.pending_notice(); self.verify.actor='other@example.org'
        with self.assertRaises(InvalidIngress): await self.notices.deliver(row)
        self.assertEqual(self.reply.calls,[]); self.assertEqual(len(self.receipts.pending_question_notices()),1)

    async def test_refused_native_answer_is_available_to_its_notice(self):
        row=await self.make_submission(); audit=self.audit
        class Worker:
            async def answer(self,token,answers,correlation): raise ControlRefused('Question is stale.')
        worker=Worker(); worker.audit=audit
        sender=SlackQuestionAnswer(self.receipts,self.inbox,self.outbox,self.verify,worker,audit,
                                   principal='owner@example.org',team_id='T1',bot_id='B1')
        self.assertEqual((await sender.submit(row))['status'],'refused')
        await self.notices.deliver(self.receipts.pending_question_notices()[0])
        notice=self.reply.calls[0][0]
        self.assertEqual((notice.status,notice.reason),('refused','Question is stale.'))

    async def test_uncertain_answer_notice_does_not_clear_the_uncertain_interaction(self):
        row=await self.make_submission(); audit=self.audit
        class Worker:
            async def answer(self,token,answers,correlation): raise UncertainDelivery('unconfirmed')
        worker=Worker(); worker.audit=audit
        sender=SlackQuestionAnswer(self.receipts,self.inbox,self.outbox,self.verify,worker,audit,
                                   principal='owner@example.org',team_id='T1',bot_id='B1')
        with self.assertRaises(UncertainDelivery): await sender.submit(row)
        await self.notices.deliver(self.receipts.pending_question_notices()[0])
        self.assertEqual(self.reply.calls[0][0].status,'uncertain')
        self.assertEqual(self.receipts.pending_interactions()[0][2],'uncertain')
