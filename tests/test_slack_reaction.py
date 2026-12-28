"""Exercise real governed reaction HTTP calls against a local Slack fixture."""

import asyncio
from dataclasses import replace
import json
import unittest
from aiohttp import web

from maple.audit_latch import AuditLatch
from maple.mediation import EffectUncertain, ReviewUnavailable
from maple.slack_ingress import SlackRequest
from maple.slack_reaction import SlackReaction
from maple.slack_receipt_acknowledgement import SlackReceiptAcknowledgements
from test_mediation import CheckBox, Loader
from test_model_relay import Audit


class SlackReactionTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.writer=Audit(); self.audit=AuditLatch(self.writer); self.gate=CheckBox()
        self.calls=[]; self.result={'ok':True}; self.status=200
        self.hold_timestamp = None
        self.entered, self.release = asyncio.Event(), asyncio.Event()

        async def endpoint(request):
            payload = await request.json()
            self.calls.append((request.path,payload,request.headers.get('Authorization')))
            if payload['timestamp'] == self.hold_timestamp:
                self.entered.set()
                await self.release.wait()
            return web.json_response(self.result,status=self.status)
        app=web.Application(); app.router.add_post('/api/reactions.add',endpoint)
        app.router.add_post('/api/reactions.remove',endpoint)
        self.runner=web.AppRunner(app); await self.runner.setup()
        site=web.TCPSite(self.runner,'127.0.0.1',0); await site.start()
        port=site._server.sockets[0].getsockname()[1]
        self.sender=SlackReaction(self.audit,Loader(self.audit),self.gate,team_id='T1',
            token='xoxb-fixture-secret',reply_endpoint=f'http://127.0.0.1:{port}/api/chat.postMessage',
            allow_loopback_fixture=True)
        self.request=SlackRequest('E1','event:1','T1','U1','D1','hello',b'frame',
                                  thread_ts='123.45',message_ts='124.56')

    async def asyncTearDown(self): await self.runner.cleanup()

    async def apply(self,action='add',name='eyes'):
        return await self.sender.apply(request=self.request,principal='owner@example.org',
            worker_event_id='worker-1',turn_id='turn-1',action=action,name=name)

    async def test_allowed_reaction_is_bound_to_the_original_message_and_audited(self):
        self.assertTrue(await self.apply())
        path,payload,authorization=self.calls[0]
        self.assertEqual((path,payload),('/api/reactions.add',{'channel':'D1','timestamp':'124.56','name':'eyes'}))
        self.assertEqual(authorization,'Bearer xoxb-fixture-secret')
        bound=json.loads(self.gate.material[0].bound.request)
        self.assertEqual((bound['event_id'],bound['worker_event_id'],bound['turn_id']),
                         ('event:1','worker-1','turn-1'))
        kinds=[kind for kind,_ in self.writer.rows]
        self.assertLess(kinds.index('checkbox_decision'),kinds.index('slack_reaction_http_request'))
        self.assertIn('slack_reaction_http_response',kinds)
        self.assertNotIn('xoxb-fixture-secret',repr(self.writer.rows))

    async def test_denial_and_invalid_context_make_no_slack_call(self):
        self.gate.raw=b'{"decision":false,"explaination":"fixture denial","mutating":true}'
        self.assertFalse(await self.apply()); self.assertEqual(self.calls,[])
        with self.assertRaises(ValueError): await self.apply(name='arbitrary')
        self.assertEqual(self.calls,[])

    async def test_idempotent_replays_confirm_existing_effect(self):
        self.result={'ok':False,'error':'already_reacted'}
        self.assertTrue(await self.apply())
        self.result={'ok':False,'error':'no_reaction'}
        self.assertTrue(await self.apply('remove'))
        self.assertEqual(len(self.gate.material),2)

    async def test_queued_indicator_uses_receipt_provenance_and_skips_stale_receipts(self):
        async def yes(): return True
        async def no(): return False
        self.assertIsNone(await self.sender.apply_receipt(request=self.request,principal='owner@example.org',
                                                          still_eligible=no))
        self.assertEqual(self.calls,[])
        self.assertTrue(await self.sender.apply_receipt(request=self.request,principal='owner@example.org',
                                                        still_eligible=yes))
        operation=json.loads(self.gate.material[-1].bound.request)
        self.assertEqual(operation['source'],'slack_receipt')
        self.assertNotIn('turn_id',operation); self.assertNotIn('worker_event_id',operation)

    async def test_failed_receipt_replaces_eyes_without_claiming_a_reply(self):
        async def yes(): return True
        source = dict(request=self.request, principal='owner@example.org')
        await self.sender.apply_receipt(**source, still_eligible=yes)
        await self.sender.fail_receipt(**source)
        actions = [json.loads(item.bound.request) for item in self.gate.material]
        self.assertEqual([(a['action'], a['name']) for a in actions],
                         [('add', 'eyes'), ('add', 'x'), ('remove', 'eyes')])

    async def test_silent_chat_decision_clears_eyes_and_prevents_late_retries(self):
        async def yes(): return True
        source = dict(request=self.request, principal='owner@example.org')
        await self.sender.apply_receipt(**source, still_eligible=yes)
        await self.sender.finish_silent(**source)
        await self.sender.apply_receipt(**source, still_eligible=yes)
        actions = [json.loads(item.bound.request) for item in self.gate.material]
        self.assertEqual([(a['action'], a['name']) for a in actions],
                         [('add', 'eyes'), ('remove', 'eyes')])

    async def test_receipt_and_worker_share_one_confirmed_eyes_reaction(self):
        async def yes(): return True
        self.assertTrue(await self.sender.apply_receipt(request=self.request,principal='owner@example.org',
                                                        still_eligible=yes))
        queued,worker=await asyncio.gather(
            self.sender.apply_receipt(request=self.request,principal='owner@example.org',still_eligible=yes),
            self.apply())
        self.assertTrue(queued); self.assertTrue(worker)
        self.assertEqual(len(self.calls),1); self.assertEqual(len(self.gate.material),1)
        self.assertEqual(sum(kind=='slack_reaction_duplicate' for kind,_ in self.writer.rows),2)
        self.assertTrue(await self.apply('remove','eyes'))
        self.assertTrue(await self.apply())
        self.assertEqual([path for path,_,_ in self.calls],
                         ['/api/reactions.add','/api/reactions.remove','/api/reactions.add'])
        self.assertEqual(len(self.gate.material),3)

    async def test_denied_or_unconfirmed_eyes_is_not_remembered(self):
        self.gate.raw=b'{"decision":false,"explaination":"fixture denial","mutating":true}'
        self.assertFalse(await self.apply())
        self.gate.raw=b'{"decision":true,"explaination":"","mutating":true}'
        self.result={'ok':False,'error':'not_allowed'}
        with self.assertRaises(EffectUncertain): await self.apply()
        self.result={'ok':True}
        self.assertTrue(await self.apply())
        self.assertEqual(len(self.gate.material),3)
        self.assertEqual(len(self.calls),2)

    async def test_confirmed_eyes_does_not_cross_principals(self):
        self.assertTrue(await self.apply())
        self.assertTrue(await self.sender.apply(request=self.request,principal='other@example.org',
            worker_event_id='worker-2',turn_id='turn-2',action='add',name='eyes'))
        self.assertEqual(len(self.gate.material),2)
        self.assertEqual(len(self.calls),2)

    async def test_reaction_review_and_audit_use_the_verified_source_session(self):
        thread='00000000-0000-4000-8000-000000000001'
        class Ledger:
            audit=self.audit; principal='owner@example.org'; team_id='T1'
            async def review_session_for_reply(inner,sources):
                self.assertEqual(sources,['event:1'])
                return thread
        self.sender=SlackReaction(self.audit,Loader(self.audit),self.gate,team_id='T1',
            token='xoxb-fixture-secret',reply_endpoint=self.sender.base+'chat.postMessage',
            allow_loopback_fixture=True,session_ledger=Ledger())
        self.assertTrue(await self.apply())
        self.assertEqual(self.gate.material[0].native_session_id,thread)
        for kind,raw in self.writer.rows:
            if kind in ('agent_request','checkbox_decision','effect_result'):
                self.assertEqual(raw['native_session_id'],thread)
        with self.assertRaises(ValueError):
            await self.sender.apply(request=self.request,principal='other@example.org',
                worker_event_id='worker-2',turn_id='turn-2',action='add',name='eyes')

    async def test_session_change_during_reaction_review_prevents_slack_call(self):
        class Ledger:
            audit=self.audit; principal='owner@example.org'; team_id='T1'; calls=0
            async def review_session_for_reply(inner,sources):
                inner.calls+=1
                return ('00000000-0000-4000-8000-000000000001' if inner.calls==1
                        else '00000000-0000-4000-8000-000000000002')
        self.sender=SlackReaction(self.audit,Loader(self.audit),self.gate,team_id='T1',
            token='xoxb-fixture-secret',reply_endpoint=self.sender.base+'chat.postMessage',
            allow_loopback_fixture=True,session_ledger=Ledger())
        with self.assertRaises(ReviewUnavailable): await self.apply()
        self.assertEqual(self.calls,[])
        self.assertIn('effect_not_applied',[kind for kind,_ in self.writer.rows])

    async def test_unavailable_source_session_defers_without_review_or_slack_call(self):
        class Ledger:
            audit=self.audit; principal='owner@example.org'; team_id='T1'
            async def review_session_for_reply(inner,sources): raise ValueError('No verified source')
        self.sender=SlackReaction(self.audit,Loader(self.audit),self.gate,team_id='T1',
            token='xoxb-fixture-secret',reply_endpoint=self.sender.base+'chat.postMessage',
            allow_loopback_fixture=True,session_ledger=Ledger())
        with self.assertRaises(ValueError): await self.apply()
        self.assertEqual(self.calls,[]); self.assertEqual(self.gate.material,[])

    async def test_interruption_replaces_eyes_and_prevents_a_late_receipt(self):
        await self.apply()
        await self.apply(name='black_square_for_stop')
        await self.apply()
        self.assertEqual([(path, body['name']) for path, body, _ in self.calls], [
            ('/api/reactions.add', 'eyes'),
            ('/api/reactions.add', 'black_square_for_stop'),
            ('/api/reactions.remove', 'eyes'),
        ])

    async def test_queued_and_completed_indicators_are_serialized(self):
        entered,release=asyncio.Event(),asyncio.Event(); review=self.gate.review
        async def delayed(material):
            if not entered.is_set(): entered.set(); await release.wait()
            return await review(material)
        async def yes(): return True
        self.gate.review=delayed
        queued=asyncio.create_task(self.sender.apply_receipt(request=self.request,principal='owner@example.org',
                                                             still_eligible=yes))
        complete=None
        try:
            await asyncio.wait_for(entered.wait(),3)
            other_sender=SlackReaction(self.audit,Loader(self.audit),self.gate,team_id='T1',
                token='xoxb-fixture-secret',reply_endpoint=self.sender.base+'chat.postMessage',
                allow_loopback_fixture=True,lifecycle=self.sender.lifecycle)
            complete=asyncio.create_task(other_sender.apply_chat_completion(
                request=self.request,principal='owner@example.org',reply_job_id='reply-one'))
            await asyncio.sleep(.05); self.assertFalse(complete.done())
            release.set()
            self.assertTrue(await asyncio.wait_for(queued,3)); self.assertTrue(await asyncio.wait_for(complete,3))
            self.assertEqual([(path,body['name']) for path,body,_ in self.calls],
                             [('/api/reactions.add','eyes'),('/api/reactions.add','speech_balloon'),
                              ('/api/reactions.remove','eyes')])
            self.assertIsNone(await self.sender.apply_receipt(request=self.request,principal='owner@example.org',
                                                               still_eligible=yes))
            self.assertEqual(len(self.calls),3)
        finally:
            release.set()
            for task in (queued,complete):
                if task is not None and not task.done(): task.cancel(); await asyncio.gather(task,return_exceptions=True)

    async def test_slow_reaction_does_not_block_routing_of_another_receipt(self):
        self.request = replace(self.request, raw_envelope=b'{"type":"events_api","payload":{}}')
        second = replace(self.request, event_id='event:2', message_ts='125.56')
        self.hold_timestamp = self.request.message_ts

        class Receipts:
            def retained_request(inner, event_id):
                return {'raw_frame': self.request.raw_envelope}

        async def identity(request):
            return 'owner@example.org'

        acknowledgements = SlackReceiptAcknowledgements(Receipts(), identity, self.sender, self.audit)
        consumer = asyncio.create_task(acknowledgements.run())
        try:
            acknowledgements.offer(self.request)
            await asyncio.wait_for(self.entered.wait(), 2)
            await asyncio.wait_for(acknowledgements.before_routing(second), 1)
            self.assertFalse(self.release.is_set())
            self.assertEqual([payload['timestamp'] for _, payload, _ in self.calls],
                             ['124.56', '125.56'])
            self.release.set()
            await asyncio.wait_for(acknowledgements.before_routing(self.request), 2)
        finally:
            self.release.set()
            consumer.cancel()
            await asyncio.gather(consumer, return_exceptions=True)

    async def test_failure_cross_replaces_eyes_after_confirmation(self):
        self.assertTrue(await self.apply())
        self.assertTrue(await self.apply(name='x'))
        self.assertEqual([(path,body['name']) for path,body,_ in self.calls],
                         [('/api/reactions.add','eyes'),('/api/reactions.add','x'),
                          ('/api/reactions.remove','eyes')])

    async def test_unconfirmed_terminal_reaction_preserves_eyes(self):
        self.assertTrue(await self.apply())
        self.result={'ok':False,'error':'not_allowed'}
        with self.assertRaises(EffectUncertain):
            await self.apply(name='speech_balloon')
        self.assertEqual([path for path,_,_ in self.calls], ['/api/reactions.add','/api/reactions.add'])

    async def test_other_errors_are_uncertain_and_rate_limit_defers_retries(self):
        self.result={'ok':False,'error':'not_allowed'}
        with self.assertRaises(EffectUncertain): await self.apply()
        self.status=429
        with self.assertRaises(EffectUncertain): await self.apply()
        with self.assertRaises(ReviewUnavailable): await self.apply()
        self.assertEqual(len(self.calls),2)
