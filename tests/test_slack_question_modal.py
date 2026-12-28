"""Governed Slack modal opens use a one-shot trigger and bounded deadline."""

import asyncio
import json
import time
import unittest

from aiohttp import web
from maple.audit_latch import AuditLatch
from maple.mediation import EffectUncertain
from maple.slack_question import question_content, question_view_digest
from maple.slack_question_action import QuestionAction
from maple.slack_question_modal import SlackQuestionModal
from test_mediation import CheckBox, Loader
from test_model_relay import Audit
from test_slack_question import prompt


class ModalTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.raw=Audit(); self.audit=AuditLatch(self.raw); self.gate=CheckBox(); self.calls=[]
        self.change=None; self.delay=0
        async def endpoint(request):
            body=await request.json(); self.calls.append(body)
            if self.delay: await asyncio.sleep(self.delay)
            view=json.loads(json.dumps(body['view'])); view.update(id='V1',team_id='T1')
            if self.change: self.change(view)
            return web.json_response({'ok':True,'view':view})
        app=web.Application(); app.router.add_post('/api/views.open',endpoint)
        self.runner=web.AppRunner(app); await self.runner.setup()
        site=web.TCPSite(self.runner,'127.0.0.1',0); await site.start()
        port=site._server.sockets[0].getsockname()[1]
        self.sender=SlackQuestionModal(self.audit,Loader(self.audit),self.gate,team_id='T1',token='xoxb-fixture',
            endpoint=f'http://127.0.0.1:{port}/api/views.open',allow_loopback_fixture=True)
        view=question_content(prompt(),'prompt-1')['view']
        self.action=QuestionAction('interaction:action:trigger','prompt-1','D1','123.45','456.78',
                                   'owner@example.org','U1','trigger',view)

    async def asyncTearDown(self): await self.runner.cleanup()

    async def test_approved_modal_binds_exact_view_and_returns_confirmed_id(self):
        result=await self.sender.open(self.action,deadline=time.monotonic()+2)
        self.assertTrue(result['decision']); self.assertEqual(result['view_id'],'V1')
        self.assertEqual(result['view_sha256'],question_view_digest(self.action.view))
        self.assertEqual(self.calls,[{'trigger_id':'trigger','view':self.action.view}])
        bound=json.loads(self.gate.material[-1].bound.request)
        self.assertEqual(bound['view'],self.action.view); self.assertEqual(bound['channel'],'D1')
        self.assertNotIn('xoxb-fixture',repr(self.raw.rows))
        self.assertLess([kind for kind,_ in self.raw.rows].index('checkbox_decision'),
                        [kind for kind,_ in self.raw.rows].index('slack_modal_http_request'))

    async def test_long_question_is_reviewed_and_sent_complete_in_the_modal(self):
        event=prompt()
        body='synthetic review line\n'*200
        event['prompt']['params']['questions']=[{'id':'q1','header':'Review','question':body}]
        content=question_content(event,'prompt-1')
        self.assertLessEqual(len(content['text']),1024)
        sections=[item['text']['text'] for item in content['view']['blocks'] if item['type']=='section']
        self.assertGreater(len(sections),1)
        self.assertEqual(''.join(sections),'Review\n'+body)
        self.action=QuestionAction('interaction:action:trigger','prompt-1','D1','123.45','456.78',
                                   'owner@example.org','U1','trigger',content['view'])
        result=await self.sender.open(self.action,deadline=time.monotonic()+2)
        self.assertTrue(result['decision'])
        self.assertEqual(self.calls[0]['view'],content['view'])
        self.assertEqual(json.loads(self.gate.material[-1].bound.request)['view'],content['view'])

    async def test_changed_later_section_is_not_confirmed_by_slack(self):
        event=prompt()
        event['prompt']['params']['questions']=[{'id':'q1','header':'Review','question':'x'*2000+'\n'+'y'*2000}]
        view=question_content(event,'prompt-1')['view']
        self.action=QuestionAction('interaction:action:trigger','prompt-1','D1','123.45','456.78',
                                   'owner@example.org','U1','trigger',view)
        self.change=lambda actual:actual['blocks'][1]['text'].__setitem__('text','changed')
        with self.assertRaises(EffectUncertain): await self.sender.open(self.action,deadline=time.monotonic()+2)

    async def test_denial_and_changed_modal_do_not_claim_success(self):
        self.gate.raw=b'{"decision":false,"explaination":"fixture denial","mutating":true}'
        result=await self.sender.open(self.action,deadline=time.monotonic()+2)
        self.assertFalse(result['decision']); self.assertEqual(self.calls,[])
        self.gate.raw=b'{"decision":true,"explaination":"allowed","mutating":true}'
        self.change=lambda view:view['blocks'][0]['text'].__setitem__('text','changed')
        with self.assertRaises(EffectUncertain): await self.sender.open(self.action,deadline=time.monotonic()+2)
        self.assertEqual(len(self.calls),1)

    async def test_modal_accepts_slacks_escaped_plain_text_without_losing_unicode(self):
        event=prompt(); event['prompt']['params']['questions'][0]['header']='Test \U0001f642 & <x>'
        event['prompt']['params']['questions'][0]['question']='Choose A & B.'
        view=question_content(event,'prompt-1')['view']
        self.action=QuestionAction('interaction:action:trigger','prompt-1','D1','123.45','456.78',
                                   'owner@example.org','U1','trigger',view)
        self.assertFalse(view['blocks'][0]['text']['emoji'])
        self.assertFalse(view['blocks'][1]['label']['emoji'])
        def escape_view(actual):
            for item in (actual['blocks'][0]['text'],actual['blocks'][1]['label']):
                item['text']=item['text'].replace('&','&amp;').replace('<','&lt;').replace('>','&gt;')
        self.change=escape_view
        result=await self.sender.open(self.action,deadline=time.monotonic()+2)
        self.assertTrue(result['decision']); self.assertEqual(result['view_sha256'],question_view_digest(view))

    async def test_expired_and_slow_review_never_replay_the_trigger(self):
        with self.assertRaises(ValueError): await self.sender.open(self.action,deadline=time.monotonic()-1)
        with self.assertRaises(ValueError): await self.sender.open(self.action,deadline=time.monotonic()+4)
        async def slow(_): await asyncio.Event().wait()
        self.gate.review=slow
        with self.assertRaises(EffectUncertain): await self.sender.open(self.action,deadline=time.monotonic()+.05)
        self.assertEqual(self.calls,[])

    async def test_timeout_after_slack_receives_request_is_uncertain_and_not_replayed(self):
        self.delay=.5
        with self.assertRaises(EffectUncertain): await self.sender.open(self.action,deadline=time.monotonic()+.1)
        self.assertEqual(len(self.calls),1)
        self.assertTrue(self.audit.failed)

    async def test_wrong_workspace_response_is_not_a_confirmed_modal(self):
        self.change=lambda view:view.__setitem__('team_id','T2')
        with self.assertRaises(EffectUncertain): await self.sender.open(self.action,deadline=time.monotonic()+2)

    async def test_stalled_ingress_audit_is_bounded_before_slack_request(self):
        original=self.raw.record
        async def stall(kind,raw):
            if kind=='slack_modal_ingress': await asyncio.Event().wait()
            return await original(kind,raw)
        self.raw.record=stall
        with self.assertRaises(EffectUncertain):
            await asyncio.wait_for(self.sender.open(self.action,deadline=time.monotonic()+.05),1)
        self.assertEqual(self.calls,[]); self.assertTrue(self.audit.failed)

    async def test_stalled_outcome_audit_is_bounded_after_slack_request(self):
        original=self.raw.record
        async def stall(kind,raw):
            if kind=='slack_modal_outcome': await asyncio.Event().wait()
            return await original(kind,raw)
        self.raw.record=stall
        with self.assertRaises(EffectUncertain):
            await asyncio.wait_for(self.sender.open(self.action,deadline=time.monotonic()+.1),1)
        self.assertEqual(len(self.calls),1); self.assertTrue(self.audit.failed)

    async def test_stalled_cancellation_cleanup_cannot_start_a_late_modal(self):
        release=asyncio.Event(); started=asyncio.Event()
        async def slow_review(_):
            started.set()
            try: await asyncio.Event().wait()
            except asyncio.CancelledError:
                await release.wait()
                return b'{"decision":true,"explaination":"late","mutating":true}'
        self.gate.review=slow_review
        task=asyncio.create_task(self.sender.open(self.action,deadline=time.monotonic()+.08))
        await asyncio.wait_for(started.wait(),1)
        with self.assertRaises(EffectUncertain): await asyncio.wait_for(task,1)
        self.assertTrue(self.audit.failed); self.assertEqual(self.calls,[])
        release.set()
        async with asyncio.timeout(1):
            while self.sender.pending: await asyncio.sleep(.01)
        self.assertEqual(self.calls,[])

    async def test_stalled_cancellation_audit_does_not_extend_the_deadline(self):
        original=self.raw.record; cleanup_started=asyncio.Event()
        async def stall(kind,raw):
            if kind=='checkbox_failure':
                cleanup_started.set(); await asyncio.Event().wait()
            return await original(kind,raw)
        async def slow_review(_): await asyncio.Event().wait()
        self.raw.record=stall; self.gate.review=slow_review
        with self.assertRaises(EffectUncertain):
            await asyncio.wait_for(self.sender.open(self.action,deadline=time.monotonic()+.05),1)
        async with asyncio.timeout(1):
            while self.sender.pending: await asyncio.sleep(.01)
        self.assertFalse(cleanup_started.is_set())
        self.assertTrue(self.audit.failed); self.assertEqual(self.calls,[])

    async def test_bounded_close_reports_cancellation_resistant_cleanup(self):
        release=asyncio.Event()
        async def stubborn(_):
            while not release.is_set():
                try: await release.wait()
                except asyncio.CancelledError: continue
            return b'{"decision":true,"explaination":"late","mutating":true}'
        self.gate.review=stubborn
        with self.assertRaises(EffectUncertain): await self.sender.open(self.action,deadline=time.monotonic()+.05)
        with self.assertRaises(RuntimeError): await self.sender.close(timeout=.05)
        release.set()
        await self.sender.close(timeout=1)
        self.assertEqual(self.calls,[])

    async def test_caller_cancellation_fences_late_review(self):
        release=asyncio.Event(); started=asyncio.Event()
        async def slow_review(_):
            started.set()
            try: await asyncio.Event().wait()
            except asyncio.CancelledError:
                await release.wait()
                return b'{"decision":true,"explaination":"late","mutating":true}'
        self.gate.review=slow_review
        task=asyncio.create_task(self.sender.open(self.action,deadline=time.monotonic()+2))
        await asyncio.wait_for(started.wait(),1); task.cancel()
        with self.assertRaises(asyncio.CancelledError): await asyncio.wait_for(task,1)
        self.assertTrue(self.audit.failed); release.set()
        await self.sender.close(timeout=1)
        self.assertEqual(self.calls,[])
