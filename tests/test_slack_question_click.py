"""A question click is opened once and its reviewed view is retained."""

import asyncio
import json
import time
import unittest

from aiohttp import web
from maple.mediation import EffectUncertain
from maple.slack_question import question_view_digest
from maple.slack_question_click import SlackQuestionClick
from maple.slack_question_modal import SlackQuestionModal
from test_mediation import CheckBox, Loader
from test_slack_question_action import ActionTest


class ClickTest(ActionTest):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.gate=CheckBox(); self.calls=[]; self.delay=0
        async def endpoint(request):
            body=await request.json(); self.calls.append(body)
            if self.delay: await asyncio.sleep(self.delay)
            view=json.loads(json.dumps(body['view'])); view.update(id='V1',team_id='T1')
            return web.json_response({'ok':True,'view':view})
        app=web.Application(); app.router.add_post('/api/views.open',endpoint)
        self.runner=web.AppRunner(app); await self.runner.setup()
        site=web.TCPSite(self.runner,'127.0.0.1',0); await site.start()
        port=site._server.sockets[0].getsockname()[1]
        self.modal=SlackQuestionModal(self.audit,Loader(self.audit),self.gate,team_id='T1',token='xoxb-fixture',
            endpoint=f'http://127.0.0.1:{port}/api/views.open',allow_loopback_fixture=True)
        self.click=SlackQuestionClick(self.receipts,self.inbox,self.outbox,self.verify,self.modal,self.audit,
            principal='owner@example.org',team_id='T1',bot_id='B1')

    async def asyncTearDown(self):
        await self.runner.cleanup()
        await super().asyncTearDown()

    async def test_confirmed_click_binds_exact_reviewed_view_and_cannot_replay(self):
        row=self.retain()
        result=await self.click.open(row,deadline=time.monotonic()+2)
        self.assertEqual(result,{'status':'confirmed','view_id':'V1'})
        view=self.receipts.question_view('V1')
        self.assertEqual(view['view_sha256'],question_view_digest(self.calls[0]['view']))
        self.assertEqual(view['interaction_id'],row[1]); self.assertEqual(self.receipts.pending_interactions(),[])
        with self.assertRaises(ValueError): await self.click.open(row,deadline=time.monotonic()+2)
        self.assertEqual(len(self.calls),1)

    async def test_denied_review_does_not_open_a_modal_or_leave_an_inflight_click(self):
        self.gate.raw=b'{"decision":false,"explaination":"fixture denial","mutating":true}'
        row=self.retain(); result=await self.click.open(row,deadline=time.monotonic()+2)
        self.assertEqual(result,{'status':'denied','reason':'fixture denial'})
        self.assertEqual(self.calls,[]); self.assertEqual(self.receipts.pending_interactions(),[])
        self.assertEqual(self.receipts.question_outcome(row[1])['reason'],'fixture denial')

    async def test_timeout_after_request_fences_the_trigger(self):
        # Allow normal source/audit setup before the request; the server still
        # outlasts the real trigger deadline, so the effect remains uncertain.
        self.delay=3; row=self.retain()
        with self.assertRaises(EffectUncertain): await self.click.open(row,deadline=time.monotonic()+2)
        self.assertEqual(len(self.calls),1)
        self.assertEqual(self.receipts.pending_interactions()[0][2],'uncertain')
        self.assertEqual(self.receipts.question_outcome(row[1])['status'],'uncertain')
        self.assertIsNone(self.receipts.question_view('V1'))

    async def test_binding_failure_after_modal_is_uncertain(self):
        row=self.retain()
        def fail(*args,**kwargs): raise OSError('database unavailable')
        self.receipts.confirm_interaction_view=fail
        with self.assertRaises(OSError): await self.click.open(row,deadline=time.monotonic()+2)
        self.assertEqual(len(self.calls),1)
        self.assertEqual(self.receipts.pending_interactions()[0][2],'uncertain')

    async def test_cancellation_during_uncertainty_cleanup_is_not_lost(self):
        row=self.retain(); entered=asyncio.Event()
        def fail(*args,**kwargs): raise OSError('fixture binding unavailable')
        async def blocked(*args,**kwargs):
            entered.set()
            await asyncio.Event().wait()
        self.receipts.confirm_interaction_view=fail
        self.receipts.uncertain_question_outcome=blocked
        task=asyncio.create_task(self.click.open(row,deadline=time.monotonic()+2))
        await asyncio.wait_for(entered.wait(),2)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError): await task
        self.receipts.close(); self.receipts=type(self.receipts)(self.root/'receipts')
        self.assertEqual(self.receipts.pending_interactions()[0][2:4],('uncertain',1))
        self.assertEqual(len(self.calls),1)

    async def test_cancellation_during_fallback_cleanup_is_not_lost(self):
        row=self.retain(); entered=asyncio.Event()
        def fail(*args,**kwargs): raise OSError('fixture binding unavailable')
        async def unavailable(*args,**kwargs): raise OSError('fixture outcome unavailable')
        async def blocked(*args,**kwargs):
            entered.set()
            await asyncio.Event().wait()
        self.receipts.confirm_interaction_view=fail
        self.receipts.uncertain_question_outcome=unavailable
        self.receipts.finish_interaction=blocked
        task=asyncio.create_task(self.click.open(row,deadline=time.monotonic()+2))
        await asyncio.wait_for(entered.wait(),2)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError): await task
        self.receipts.close(); self.receipts=type(self.receipts)(self.root/'receipts')
        self.assertEqual(self.receipts.pending_interactions()[0][2:4],('uncertain',1))
        self.assertEqual(len(self.calls),1)

    async def test_expired_trigger_is_never_used(self):
        row=self.retain()
        with self.assertRaises(ValueError): await self.click.open(row,deadline=time.monotonic()-1)
        self.assertEqual(self.calls,[])


if __name__=='__main__': unittest.main()
