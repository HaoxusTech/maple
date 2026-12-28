"""Governed Slack thread replies against a loopback fixture."""

import asyncio
import base64
from html import escape
import json
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock

from maple.thread_turn import ThreadTurn

from aiohttp import web

from maple.audit_latch import AuditLatch
from maple.mediation import EffectNotApplied, EffectUncertain, ReviewUnavailable
from maple.slack_ingress import SlackRequest
from maple.slack_reply import SlackReply
from maple.slack_presentation import MAX_VISIBLE_CHARS, TRUNCATED_REPLY_NOTICE, safe_preview, visible_length
from maple.slack_reply_outbox import SlackReplyOutbox
from maple.slack_question import question_content
from maple.slack_question_notice_source import QuestionNotice
from test_mediation import CheckBox, Loader
from test_model_relay import Audit


class SlackReplyTest(unittest.IsolatedAsyncioTestCase):
    def test_signed_numbers_and_units_survive_notification_fallback(self):
        from maple.slack_presentation import needs_safe_fallback
        text = "It’s −2°C, feels like −7°C. Tonight’s low is −4°C. The high is 4°C."
        self.assertFalse(needs_safe_fallback(text))
        self.assertIn("−7°C", safe_preview(text + " 🌧" * 20, "…"))


    async def asyncSetUp(self):
        self.writer=Audit(); self.audit=AuditLatch(self.writer); self.gate=CheckBox(); self.calls=[]; self.paths=[]
        self.status=200; self.body=None; self.disconnect=False
        async def endpoint(request):
            incoming=await request.read(); self.calls.append((incoming,request.headers.get('Authorization')))
            self.paths.append(request.path)
            if self.disconnect:
                response=web.StreamResponse(status=200); response.content_length=1000; await response.prepare(request)
                await response.write(b'{"ok":'); request.transport.abort(); return response
            raw=self.body if self.body is not None else json.dumps({'ok':True,'channel':'D1','ts':'456.78',
                  'message':{'text':json.loads(incoming)['text'],'thread_ts':'123.45'}}).encode()
            return web.Response(status=self.status,body=raw, headers=getattr(self, "headers", {}))
        app=web.Application(); app.router.add_post('/api/chat.postMessage',endpoint)
        app.router.add_post('/api/chat.update',endpoint)
        self.runner=web.AppRunner(app); await self.runner.setup()
        site=web.TCPSite(self.runner,'127.0.0.1',0); await site.start()
        port=site._server.sockets[0].getsockname()[1]
        self.endpoint=f'http://127.0.0.1:{port}/api/chat.postMessage'
        self.reply=self.make_reply()
        self.request=SlackRequest('E1','event:1','T1','U1','D1','original',b'frame',thread_ts='123.45')

    def make_reply(self):
        return SlackReply(self.audit,Loader(self.audit),self.gate,team_id='T1',token='xoxb-fixture-secret',
                          endpoint=self.endpoint,allow_loopback_fixture=True)

    async def asyncTearDown(self): await self.runner.cleanup()

    async def post(self):
        return await self.reply.post(request=self.request,principal='owner@example.org',
                                     text='  reply Ω\nwith xoxb-user-pasted  ',justification=b'answer the request')

    async def test_known_unsent_retry_uses_same_text_and_channel_limiter(self):
        owner = SimpleNamespace(service=SimpleNamespace(sender=self.reply), principal="owner@example.org")
        self.status = 429
        self.headers = {"Retry-After": "1"}
        async def observe(headers):
            self.status = 200
        limiter = AsyncMock()
        limiter.observe_rate_limit.side_effect = observe
        self.reply.rate_limiter = limiter
        result = await ThreadTurn.deliver(owner, self.request, "a", "Saved")
        self.assertEqual(result["fidelity"], "exact")
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(self.calls[0], self.calls[1])
        limiter.observe_rate_limit.assert_awaited_once()
        self.assertEqual(limiter.pace_channel.await_count, 4)

    async def test_rate_limit_longer_than_remaining_turn_finishes_unsent(self):
        owner = SimpleNamespace(service=SimpleNamespace(sender=self.reply), principal="owner@example.org")
        self.status = 429
        self.headers = {"Retry-After": "300"}
        self.reply.rate_limiter = AsyncMock()
        deadline = asyncio.get_running_loop().time() + 180
        async with asyncio.timeout(5):
            result = await ThreadTurn.deliver(owner, self.request, "a", "Saved", deadline=deadline)
        self.assertEqual(result, {"delivery_failed": True, "delivered": False, "exhausted": False,
                                  "attempts": 1, "reason": "deadline"})
        self.assertEqual(len(self.calls), 1)
        self.reply.rate_limiter.observe_rate_limit.assert_awaited_once()

    async def test_review_retry_and_exhaustion_do_not_post_twice(self):
        owner = SimpleNamespace(service=SimpleNamespace(sender=self.reply), principal="owner@example.org")
        review = self.gate.review
        async def transient(*args, **kwargs):
            self.gate.review = review
            return b"invalid"
        self.gate.review = transient
        result = await ThreadTurn.deliver(owner, self.request, "a", "Saved")
        self.assertEqual(result["fidelity"], "exact")
        self.assertEqual(len(self.calls), 1)
        self.gate.raw = b"invalid"
        result = await ThreadTurn.deliver(owner, self.request, "b", "Another answer")
        self.assertEqual(result, {"delivery_failed": True, "delivered": False, "exhausted": True,
                                  "attempts": 4, "reason": "ReviewUnavailable"})
        self.assertEqual(len(self.calls), 1)

    async def test_reply_limit_covers_boundaries_unicode_and_slack_escaping(self):
        for text,shortened in (('x'*1023,False),('x'*1024,False),('x'*1025,True),
                               ('🙂'*1025,True),('&'*300,True),
                               ('<tag>'*300,True)):
            with self.subTest(size=len(text),shortened=shortened):
                result=await self.reply.post(request=self.request,principal='owner@example.org',text=text)
                sent=json.loads(self.calls[-1][0])['text']
                self.assertLessEqual(visible_length(sent),MAX_VISIBLE_CHARS)
                self.assertEqual(result['fidelity'],'preview' if shortened else 'exact')
                self.assertEqual(sent.endswith(TRUNCATED_REPLY_NOTICE),shortened)
                self.assertEqual(json.loads(self.gate.material[-1].bound.request)['text'],sent)

    async def test_emoji_answer_keeps_the_full_block_and_a_bounded_fallback(self):
        for count in (9,20,1024):
            answer='🙂'*count
            fallback=' '.join(safe_preview(answer,' [Some characters are omitted from this notification.]')
                              .splitlines()).replace('\t',' ').strip()
            section={'type':'rich_text_section','elements':[
                {'type':'emoji','name':'slightly_smiling_face','unicode':'1f642'} for _ in range(count)]}
            message={'thread_ts':'123.45','text':fallback,
                     'blocks':[{'type':'rich_text','elements':[section]}]}
            self.body=json.dumps({'ok':True,'channel':'D1','ts':'456.78','message':message}).encode()
            for operation in ('post','update'):
                with self.subTest(count=count,operation=operation):
                    kwargs={'request':self.request,'principal':'owner@example.org','text':answer}
                    if operation=='update': kwargs['anchor']=self.anchor()
                    result=await getattr(self.reply,operation)(**kwargs)
                    sent=json.loads(self.calls[-1][0]); reviewed=json.loads(self.gate.material[-1].bound.request)
                    self.assertEqual(result['fidelity'],'exact')
                    self.assertLessEqual(visible_length(sent['text']),MAX_VISIBLE_CHARS)
                    self.assertEqual(sent['blocks'][0]['elements'][0]['elements'][0]['text'],answer)
                    self.assertEqual((reviewed['text'],reviewed['blocks']),(sent['text'],sent['blocks']))
                    self.assertNotIn(TRUNCATED_REPLY_NOTICE,sent['text'])

        for change in ('fallback','block','missing'):
            altered=json.loads(json.dumps(message))
            if change=='fallback': altered['text']='incorrect fallback'
            if change=='block': altered['blocks'][0]['elements'][0]['elements'].pop()
            if change=='missing': del altered['blocks']
            self.body=json.dumps({'ok':True,'channel':'D1','ts':'456.78','message':altered}).encode()
            result=await self.reply.post(request=self.request,principal='owner@example.org',text=answer)
            self.assertNotEqual(result['fidelity'],'exact')
        self.body=json.dumps({'ok':True,'channel':'D1','ts':'456.78','message':message,
                              'response_metadata':{'warnings':['message_truncated']}}).encode()
        result=await self.reply.post(request=self.request,principal='owner@example.org',text=answer)
        self.assertEqual(result['fidelity'],'truncated')

    async def test_emoji_answer_confirms_escaped_fallback_and_mixed_text(self):
        answer=('Ready <OK> & 🙂\n')*10
        fallback=' '.join(safe_preview(answer,' [Some characters are omitted from this notification.]')
                          .splitlines()).replace('\t',' ').strip()
        elements=[]
        for index,part in enumerate(answer.split('🙂')):
            if part: elements.append({'type':'text','text':part})
            if index<10: elements.append({'type':'emoji','name':'slightly_smiling_face','unicode':'1f642'})
        message={'thread_ts':'123.45','text':escape(fallback,quote=False),
                 'blocks':[{'type':'rich_text','elements':[{'type':'rich_text_section','elements':elements}]}]}
        self.body=json.dumps({'ok':True,'channel':'D1','ts':'456.78','message':message}).encode()
        result=await self.reply.post(request=self.request,principal='owner@example.org',text=answer)
        sent=json.loads(self.calls[-1][0])
        self.assertEqual(result['fidelity'],'exact')
        self.assertIn('Ready <OK> &',sent['text'])
        self.assertNotIn('\n',sent['text'])
        self.assertLessEqual(visible_length(sent['text']),MAX_VISIBLE_CHARS)
        self.assertEqual(sent['blocks'][0]['elements'][0]['elements'][0]['text'],answer)

    async def test_question_notice_is_reviewed_with_its_exact_outcome_provenance(self):
        notice=QuestionNotice('interaction:view:V1',2,'rejected','invalid answer','worker-1',self.request,('event:1',))
        result=await self.reply.post_question_notice(notice=notice,principal='owner@example.org')
        self.assertTrue(result['delivered']); self.assertEqual(result['thread'],'confirmed')
        operation=json.loads(self.gate.material[-1].bound.request)
        self.assertIn('Reason: invalid answer',operation['text'])
        self.assertEqual(operation['provenance'],{'worker_event_id':'worker-1','event_ids':['event:1'],
            'question_interaction_id':'interaction:view:V1','outcome_attempt':2,'outcome_status':'rejected'})
        self.assertEqual(json.loads(self.calls[0][0])['thread_ts'],'123.45')

    async def test_long_question_notice_explains_that_the_reason_was_shortened(self):
        notice=QuestionNotice('interaction:view:V1',1,'refused','a'*4000,'worker-1',self.request,('event:1',))
        await self.reply.post_question_notice(notice=notice,principal='owner@example.org')
        text=json.loads(self.calls[0][0])['text']
        self.assertIn('full reason is retained in the audit record',text)
        self.assertLessEqual(len(text),1024)

    async def test_approved_reply_is_bound_to_original_thread_and_audited(self):
        result=await self.post(); self.assertTrue(result['decision']); self.assertTrue(result['delivered'])
        self.assertEqual(result['ts'],'456.78'); self.assertEqual(result['thread'],'confirmed')
        self.assertEqual(result['fidelity'],'exact'); self.assertTrue(result['request_id'])
        body,authorization=self.calls[0]
        self.assertEqual(json.loads(body),{'channel':'D1','thread_ts':'123.45','text':'  reply Ω\nwith xoxb-user-pasted  ',
            'parse':'none','mrkdwn':False,'unfurl_links':False,'unfurl_media':False,'unfurl_app_links':False})
        self.assertEqual(authorization,'Bearer xoxb-fixture-secret')
        bound=json.loads(self.gate.material[0].bound.request)
        self.assertEqual(bound['destination'],self.endpoint); self.assertEqual(bound['thread_ts'],'123.45')
        self.assertEqual(bound['text'],'  reply Ω\nwith xoxb-user-pasted  ')
        self.assertEqual(self.gate.material[0].bound.justification,b'answer the request')
        rows={kind:row for kind,row in self.writer.rows}
        self.assertEqual(bound['ingress_id'],rows['slack_reply_ingress']['ingress_id'])
        self.assertEqual(bound['ingress_id'],rows['slack_reply_http_request']['ingress_id'])
        self.assertEqual(result['request_id'],rows['slack_reply_http_request']['request_id'])
        self.assertEqual(result['fidelity'],rows['slack_reply_outcome']['fidelity'])
        self.assertEqual(base64.b64decode(rows['slack_reply_http_request']['raw_base64']),body)
        self.assertEqual(json.loads(base64.b64decode(rows['slack_reply_http_response']['raw_base64']))['ts'],'456.78')
        self.assertNotIn('xoxb-fixture-secret',repr(self.writer.rows))
        self.assertLess([kind for kind,_ in self.writer.rows].index('checkbox_decision'),
                        [kind for kind,_ in self.writer.rows].index('slack_reply_http_request'))

    async def test_configured_terminal_card_is_reviewed_and_contains_no_private_grant(self):
        self.reply=SlackReply(self.audit,Loader(self.audit),self.gate,team_id='T1',token='xoxb-fixture-secret',
            endpoint=self.endpoint,allow_loopback_fixture=True,terminal_origin='https://terminal.example',
            terminal_session_id='owner')
        await self.post()
        body=json.loads(self.calls[-1][0]); reviewed=json.loads(self.gate.material[-1].bound.request)
        self.assertEqual(body['metadata'],reviewed['metadata'])
        entity=body['metadata']['entities'][0]
        self.assertEqual(entity['url'],'https://terminal.example/terminal/owner')
        self.assertEqual(entity['external_ref'],{'id':'owner','type':'maple-session'})
        self.assertNotIn('preview_url',entity['entity_payload']['attributes']['full_size_preview'])
        self.assertNotIn('#',entity['url'])

    async def test_markdown_is_opt_in_reviewed_and_keeps_accessible_fallback(self):
        with self.assertRaises(ValueError):
            await self.reply.post(request=self.request,principal='owner@example.org',text='**bold**',markdown=True)
        self.reply.markdown=True
        await self.reply.post(request=self.request,principal='owner@example.org',text='**bold**',markdown=True)
        operation=json.loads(self.gate.material[-1].bound.request)
        body=json.loads(self.calls[-1][0])
        self.assertEqual(body['text'],'**bold**')
        self.assertEqual(body['blocks'],[{'type':'markdown','text':'**bold**'}])
        self.assertEqual(operation['blocks'],body['blocks'])
        self.assertEqual(operation['text'],body['text'])

    async def test_long_markdown_reply_is_a_bounded_incomplete_preview(self):
        self.reply.markdown=True
        result=await self.reply.post(request=self.request,principal='owner@example.org',text='x'*12000,markdown=True)
        body=json.loads(self.calls[-1][0])
        self.assertEqual(len(body['text']),1024)
        self.assertNotIn('blocks',body)
        self.assertIn('[Truncated; the full response was not delivered.]',body['text'])
        self.assertEqual(result['fidelity'],'preview')

    async def test_markdown_error_is_uncertain_and_does_not_fall_back_automatically(self):
        self.reply.markdown=True
        self.body=b'{"ok":false,"error":"invalid_blocks"}'
        with self.assertRaises(EffectUncertain):
            await self.reply.post(request=self.request,principal='owner@example.org',text='**bold**',markdown=True)
        self.assertEqual(len(self.calls),1)

    async def test_denied_markdown_never_reaches_slack(self):
        self.reply.markdown=True
        self.gate.raw=b'{"decision":false,"explaination":"fixture denial","mutating":true}'
        result=await self.reply.post(request=self.request,principal='owner@example.org',text='**bold**',markdown=True)
        self.assertFalse(result['decision'])
        self.assertEqual(json.loads(self.gate.material[-1].bound.request)['blocks'][0]['text'],'**bold**')
        self.assertEqual(self.calls,[])

    def control(self,*,channel='D1',command='/stop',text=''):
        return SlackRequest('E1','command:one','T1','U1',channel,text,b'frame',command=command)

    async def test_control_outcome_is_reviewed_and_posted_to_the_original_dm(self):
        self.body=json.dumps({'ok':True,'channel':'D1','ts':'456.78',
                              'message':{'text':'Stopped.'}}).encode()
        result=await self.reply.post_control(request=self.control(),principal='owner@example.org',text='Stopped.',
                                             attempt=2,correlation='fixture',status='completed')
        self.assertTrue(result['delivered']); self.assertEqual(result['thread'],'not_applicable')
        body=json.loads(self.calls[0][0])
        self.assertEqual(body['channel'],'D1'); self.assertEqual(body['text'],'Stopped.')
        self.assertNotIn('thread_ts',body)
        operation=json.loads(self.gate.material[-1].bound.request)
        self.assertIsNone(operation['thread_ts'])
        self.assertEqual(operation['provenance'],{'control_event_id':'command:one','attempt':2,
                                                   'correlation':'fixture','status':'completed'})
        self.assertNotIn('worker_event_id',operation['provenance'])

    async def test_control_outcome_denial_and_invalid_context_never_post(self):
        self.gate.raw=b'{"decision":false,"explaination":"fixture denial","mutating":true}'
        result=await self.reply.post_control(request=self.control(),principal='owner@example.org',text='Stopped.',
                                             attempt=1,correlation='fixture',status='refused')
        self.assertFalse(result['decision']); self.assertEqual(self.calls,[])
        for request in (self.control(channel='C1'),self.control(command='/unknown'),
                        self.control(text='extra'),self.request):
            with self.assertRaises(ValueError):
                await self.reply.post_control(request=request,principal='owner@example.org',text='Stopped.',
                                              attempt=1,correlation='fixture',status='completed')
        with self.assertRaises(ValueError):
            await self.reply.post_control(request=self.control(),principal='owner@example.org',text='bad \ud800',
                                          attempt=1,correlation='fixture',status='completed')
        self.assertEqual(self.calls,[])

    async def test_control_outcome_unconfirmed_slack_response_is_uncertain(self):
        self.body=b'{"ok":true,"channel":"D2","ts":"456.78"}'
        with self.assertRaises(EffectUncertain):
            await self.reply.post_control(request=self.control(),principal='owner@example.org',text='Stopped.',
                                          attempt=1,correlation='fixture',status='completed')

    async def test_control_outcome_rejects_a_response_in_an_unexpected_thread(self):
        self.body=b'{"ok":true,"channel":"D1","ts":"456.78","message":{"thread_ts":"123.45"}}'
        with self.assertRaises(EffectUncertain):
            await self.reply.post_control(request=self.control(),principal='owner@example.org',text='Stopped.',
                                          attempt=1,correlation='fixture',status='completed')

    async def test_historical_dm_control_outcome_is_posted_in_the_originating_thread(self):
        request=SlackRequest('E1','event:1','T1','U1','D1',' !StOp ',b'frame',
                             thread_ts='123.45',message_ts='234.56')
        self.body=b'{"ok":true,"channel":"D1","ts":"456.78","message":{"thread_ts":"123.45","text":"Stopped."}}'
        result=await self.reply.post_control(request=request,principal='owner@example.org',text='Stopped.',
                                             attempt=1,correlation='fixture',status='completed',historical_dm=True)
        self.assertEqual(result['thread'],'confirmed')
        self.assertEqual(json.loads(self.calls[0][0])['thread_ts'],'123.45')

    def question(self):
        return {'type':'native_prompt','turn_id':'turn-1','prompt':{'token':'a'*32,
            'method':'item/tool/requestUserInput','params':{'threadId':'thread-1','turnId':'turn-1',
                'questions':[{'id':'q1','header':'Choice','question':'Which option?',
                              'options':[{'label':'A','description':'First'}]}]}}}

    async def test_question_post_reviews_and_confirms_original_thread_and_button(self):
        event=self.question(); content=question_content(event,'worker-1')
        blocks=json.loads(json.dumps(content['blocks']))
        for index,block in enumerate(blocks): block['block_id']='generated-'+str(index)
        self.body=json.dumps({'ok':True,'channel':'D1','ts':'456.78','message':{
            'thread_ts':'123.45','text':content['text'],'blocks':blocks}}).encode()
        result=await self.reply.post_question(request=self.request,principal='owner@example.org',event=event,
                                               worker_event_id='worker-1',event_ids=['event:1'])
        self.assertTrue(result['delivered']); self.assertEqual(result['thread'],'confirmed')
        sent=json.loads(self.calls[0][0]); self.assertEqual(sent['blocks'],content['blocks'])
        self.assertEqual(sent['text'],content['text']); self.assertNotIn('a'*32,repr(sent))
        reviewed=json.loads(self.gate.material[-1].bound.request)
        self.assertEqual(reviewed['blocks'],content['blocks'])
        self.assertEqual(reviewed['provenance'],{'worker_event_id':'worker-1','event_ids':['event:1']})

    async def test_question_confirms_slacks_normalized_fallback_and_emoji(self):
        event=self.question(); question=event['prompt']['params']['questions'][0]
        question['header']='Test \U0001f642 & <x>'; question['question']='Check \U0001f389.'
        content=question_content(event,'worker-1')
        blocks=json.loads(json.dumps(content['blocks']))
        blocks[0]['block_id']='generated'
        blocks[0]['elements'][0]['elements']=[
            {'type':'text','text':'Test '}, {'type':'emoji','name':'slightly_smiling_face','unicode':'1f642'},
            {'type':'text','text':' & <x>\nCheck '}, {'type':'emoji','name':'tada','unicode':'1f389'},
            {'type':'text','text':'.\n- A: First'}]
        message={'thread_ts':'123.45','text':'Test :slightly_smiling_face: &amp; &lt;x&gt; Check :tada:. - A: First',
                 'blocks':blocks}
        def respond(value):
            self.body=json.dumps({'ok':True,'channel':'D1','ts':'456.78','message':value}).encode()
        respond(message)
        result=await self.reply.post_question(request=self.request,principal='owner@example.org',event=event,
                                               worker_event_id='worker-1',event_ids=['event:1'])
        self.assertEqual((result['thread'],result['fidelity']),('confirmed','exact'))
        for change in ('fallback','emoji','content','button','truncated'):
            value=json.loads(json.dumps(message))
            if change=='fallback': value['text']='different'
            if change=='emoji': value['blocks'][0]['elements'][0]['elements'][1]['unicode']='1f600'
            if change=='content': value['blocks'][0]['elements'][0]['elements'][0]['text']='Changed '
            if change=='button': value['blocks'][-1]['elements'][0]['value']='other'
            respond(value)
            if change=='truncated':
                self.body=json.dumps({'ok':True,'channel':'D1','ts':'456.78','message':value,
                                      'response_metadata':{'warnings':['message_truncated']}}).encode()
            with self.subTest(change=change),self.assertRaises(EffectUncertain):
                await self.reply.post_question(request=self.request,principal='owner@example.org',event=event,
                                               worker_event_id='worker-1',event_ids=['event:1'])

    async def test_question_confirms_literal_and_encoded_control_entities(self):
        event=self.question(); question=event['prompt']['params']['questions'][0]
        question['header']='Literal &amp; and &lt;'
        question['question']='Choose &gt; or actual & < >?'
        content=question_content(event,'worker-1')
        message={'thread_ts':'123.45','text':content['text'],'blocks':content['blocks']}
        encoded=content['text'].replace('&','&amp;').replace('<','&lt;').replace('>','&gt;')
        for fallback in (content['text'],content['text'].replace('\n',' '),encoded,encoded.replace('\n',' ')):
            with self.subTest(fallback=fallback):
                message['text']=fallback
                self.body=json.dumps({'ok':True,'channel':'D1','ts':'456.78','message':message}).encode()
                result=await self.reply.post_question(request=self.request,principal='owner@example.org',event=event,
                                                       worker_event_id='worker-1',event_ids=['event:1'])
                self.assertEqual((result['thread'],result['fidelity']),('confirmed','exact'))
        message['text']=content['text'].replace('&amp;','&')
        self.body=json.dumps({'ok':True,'channel':'D1','ts':'456.78','message':message}).encode()
        with self.assertRaises(EffectUncertain):
            await self.reply.post_question(request=self.request,principal='owner@example.org',event=event,
                                           worker_event_id='worker-1',event_ids=['event:1'])

    async def test_question_denial_and_unconfirmed_content_never_claim_delivery(self):
        event=self.question(); self.gate.raw=b'{"decision":false,"explaination":"fixture denial","mutating":true}'
        denied=await self.reply.post_question(request=self.request,principal='owner@example.org',event=event,
                                               worker_event_id='worker-1',event_ids=['event:1'])
        self.assertFalse(denied['decision']); self.assertEqual(self.calls,[])
        self.gate.raw=b'{"decision":true,"explaination":"allowed","mutating":true}'
        content=question_content(event,'worker-1')
        self.body=json.dumps({'ok':True,'channel':'D1','ts':'456.78','message':{
            'thread_ts':'123.45','text':content['text']}}).encode()
        with self.assertRaises(EffectUncertain):
            await self.reply.post_question(request=self.request,principal='owner@example.org',event=event,
                                           worker_event_id='worker-1',event_ids=['event:1'])
        self.assertEqual(len(self.calls),1)

    async def test_unsupported_question_notice_requires_review_and_confirmed_thread(self):
        event=self.question(); event['prompt']['params']['questions'][0]['isSecret']=True
        self.gate.raw=b'{"decision":false,"explaination":"fixture denial","mutating":true}'
        denied=await self.reply.post_question_unavailable(request=self.request,principal='owner@example.org',event=event,
                                                          worker_event_id='worker-1',event_ids=['event:1'])
        self.assertFalse(denied['decision']); self.assertEqual(self.calls,[])
        self.gate.raw=b'{"decision":true,"explaination":"allowed","mutating":true}'
        self.body=b'{"ok":true,"channel":"D1","ts":"456.78","message":{"text":"changed"}}'
        with self.assertRaises(EffectUncertain):
            await self.reply.post_question_unavailable(request=self.request,principal='owner@example.org',event=event,
                                                        worker_event_id='worker-1',event_ids=['event:1'])
        with self.assertRaises(ValueError):
            await self.reply.post_question_unavailable(request=self.request,principal='owner@example.org',
                event=self.question(),worker_event_id='worker-1',event_ids=['event:1'])

    async def test_question_rejects_changed_button_and_missing_thread_evidence(self):
        event=self.question(); content=question_content(event,'worker-1')
        for variant in ('button','thread'):
            blocks=json.loads(json.dumps(content['blocks']))
            message={'text':content['text'],'thread_ts':'123.45','blocks':blocks}
            if variant=='button': blocks[-1]['elements'][0]['value']='another-event'
            if variant=='thread': del message['thread_ts']
            self.body=json.dumps({'ok':True,'channel':'D1','ts':'456.78','message':message}).encode()
            with self.subTest(variant=variant),self.assertRaises(EffectUncertain):
                await self.reply.post_question(request=self.request,principal='owner@example.org',event=event,
                                               worker_event_id='worker-1',event_ids=['event:1'])

    async def test_denial_invalid_decision_and_audit_failure_never_post(self):
        self.gate.raw=b'{"decision":false,"explaination":"fixture denial","mutating":true}'
        result=await self.post(); self.assertIs(result['decision'],False)
        self.gate.raw=b'invalid'
        with self.assertRaises(ReviewUnavailable): await self.post()
        self.gate.raw=b'{"decision":true,"explaination":"allowed","mutating":true}'
        self.writer.fail='effect_intent'
        with self.assertRaises(OSError): await self.post()
        self.assertEqual(self.calls,[]); self.assertTrue(self.audit.failed)

    async def test_review_binds_worker_observation_and_all_source_events(self):
        provenance={'worker_event_id':'worker-1','event_ids':('event:1','event:2')}
        result=await self.reply.post(request=self.request,principal='owner@example.org',text='reply',
                                     justification=b'agent reason',provenance=provenance)
        self.assertTrue(result['delivered'])
        bound=json.loads(self.gate.material[0].bound.request)
        self.assertEqual(bound['provenance'],{'worker_event_id':'worker-1','event_ids':['event:1','event:2']})
        ingress=next(row for kind,row in self.writer.rows if kind=='slack_reply_ingress')
        self.assertEqual(ingress['provenance'],bound['provenance'])
        self.assertEqual(self.gate.material[0].bound.justification,b'agent reason')

    async def test_invalid_provenance_never_reaches_review_or_slack(self):
        for provenance in ({'worker_event_id':'worker-1','event_ids':['event:other']},
                           {'worker_event_id':'worker-1','event_ids':['event:1','event:1']},
                           {'worker_event_id':'','event_ids':['event:1']},
                           {'worker_event_id':'worker-1','event_ids':['event:1'],'extra':True}):
            with self.assertRaises(ValueError):
                await self.reply.post(request=self.request,principal='owner@example.org',text='reply',
                                      justification=b'reason',provenance=provenance)
        self.assertEqual(self.calls,[]); self.assertEqual(self.gate.material,[])

    async def test_slack_error_is_uncertain_because_an_effect_may_have_occurred(self):
        for error in ('not_in_channel','internal_error','fatal_error'):
            self.body=json.dumps({'ok':False,'error':error}).encode()
            with self.assertRaises(EffectUncertain): await self.post()

    async def test_changed_or_truncated_reply_is_not_claimed_exact(self):
        self.body=b'{"ok":true,"channel":"D1","ts":"456.78","message":{"text":"changed"}}'
        self.assertEqual((await self.post())['fidelity'],'changed')
        self.body=b'{"ok":true,"channel":"D1","ts":"456.78","response_metadata":{"warnings":["message_truncated"]}}'
        self.assertEqual((await self.post())['fidelity'],'truncated')
        self.body=b'{"ok":true,"channel":"D1","ts":"456.78"}'
        self.assertEqual((await self.post())['fidelity'],'unconfirmed')

    async def test_plain_final_confirms_slack_control_character_escapes(self):
        cases=(('cd /tmp && python3 -m unittest\n<done>',
                'cd /tmp &amp;&amp; python3 -m unittest\n&lt;done&gt;'),
               ('literal &amp; remains literal', 'literal &amp;amp; remains literal'))
        for text,observed in cases:
            self.body=json.dumps({'ok':True,'channel':'D1','ts':'456.78',
                'message':{'thread_ts':'123.45','text':observed}}).encode()
            for operation in ('post','update'):
                with self.subTest(text=text,operation=operation):
                    kwargs={'request':self.request,'principal':'owner@example.org','text':text}
                    if operation=='update': kwargs['anchor']=self.anchor()
                    result=await getattr(self.reply,operation)(**kwargs)
                    self.assertEqual((result['thread'],result['fidelity']),('confirmed','exact'))

    async def test_plain_final_never_confirms_changed_or_truncated_escaped_text(self):
        text='one && two <three>'
        for observed,warnings,expected in [('one &amp;&amp; two &lt;other&gt;',[],'changed'),
                                           ('one &amp;&amp; two &lt;three&gt;',['message_truncated'],'truncated')]:
            self.body=json.dumps({'ok':True,'channel':'D1','ts':'456.78',
                'message':{'thread_ts':'123.45','text':observed},
                'response_metadata':{'warnings':warnings}}).encode()
            result=await self.reply.update(request=self.request,principal='owner@example.org',
                                           text=text,anchor=self.anchor())
            self.assertEqual(result['fidelity'],expected)

    async def test_emoji_and_control_escapes_are_checked_together(self):
        text='Ready & \U0001f389'
        message={'thread_ts':'123.45','text':'Ready &amp; :tada:',
            'blocks':[{'type':'rich_text','elements':[{'type':'rich_text_section','elements':[
                {'type':'text','text':'Ready & '},{'type':'emoji','name':'tada','unicode':'1f389'}]}]}]}
        self.body=json.dumps({'ok':True,'channel':'D1','ts':'456.78','message':message}).encode()
        result=await self.reply.post(request=self.request,principal='owner@example.org',text=text)
        self.assertEqual(result['fidelity'],'exact')

    async def test_emoji_with_literal_entity_accepts_raw_and_escaped_fallback(self):
        text='Literal &amp; \U0001f389'
        message={'thread_ts':'123.45','blocks':[{'type':'rich_text','elements':[
            {'type':'rich_text_section','elements':[{'type':'text','text':'Literal &amp; '},
                {'type':'emoji','name':'tada','unicode':'1f389'}]}]}]}
        for fallback in ('Literal &amp; :tada:','Literal &amp;amp; :tada:'):
            message['text']=fallback
            self.body=json.dumps({'ok':True,'channel':'D1','ts':'456.78','message':message}).encode()
            result=await self.reply.post(request=self.request,principal='owner@example.org',text=text)
            self.assertEqual(result['fidelity'],'exact',fallback)

    async def test_markdown_blocks_are_not_confirmed_from_escaped_fallback_alone(self):
        self.reply.markdown=True
        self.body=json.dumps({'ok':True,'channel':'D1','ts':'456.78',
            'message':{'thread_ts':'123.45','text':'**one &amp; two**'}}).encode()
        result=await self.reply.update(request=self.request,principal='owner@example.org',
            text='**one & two**',anchor=self.anchor(),markdown=True)
        self.assertEqual(result['fidelity'],'changed')

    async def test_slack_unicode_emoji_alias_preserves_answer_fidelity(self):
        response={'ok':True,'channel':'D1','ts':'456.78','message':{
            'thread_ts':'123.45','text':'Done :tada:','blocks':[{'type':'rich_text','block_id':'generated',
                'elements':[{'type':'rich_text_section','elements':[{'type':'text','text':'Done '},
                    {'type':'emoji','name':'tada','unicode':'1f389'}]}]}]}}
        self.body=json.dumps(response).encode()
        for operation in ('post','update'):
            with self.subTest(operation=operation):
                kwargs={'request':self.request,'principal':'owner@example.org','text':'Done 🎉'}
                if operation=='update': kwargs['anchor']=self.anchor()
                result=await getattr(self.reply,operation)(**kwargs)
                self.assertEqual((result['thread'],result['fidelity']),('confirmed','exact'))
        returned=next(row for kind,row in self.writer.rows if kind=='slack_reply_http_response')
        self.assertEqual(json.loads(base64.b64decode(returned['raw_base64'])),response)
        self.assertEqual([row['comparison'] for kind,row in self.writer.rows if kind=='slack_reply_outcome'],
                         ['slack_emoji_alias','slack_generated_answer'])





    async def test_unicode_final_requires_complete_generated_text_and_unquoted_section(self):
        answer=('x'*600)+' <result> & \U0001f642'
        message={'thread_ts':'123.45','text':('x'*600)+' &lt;result&gt; &amp; :slightly_smiling_face:',
            'blocks':[{'type':'rich_text','block_id':'fixture','elements':[
                {'type':'rich_text_section','elements':[{'type':'text','text':('x'*600)+' <result> & '},
                    {'type':'emoji','name':'slightly_smiling_face','unicode':'1f642'}]}]}]}
        self.body=json.dumps({'ok':True,'channel':'D1','ts':'456.78','message':message}).encode()
        result=await self.reply.update(request=self.request,principal='owner@example.org',
                                       text=answer,anchor=self.anchor())
        self.assertEqual((result['thread'],result['fidelity']),('confirmed','exact'))
        sent=json.loads(self.calls[-1][0]); reviewed=json.loads(self.gate.material[-1].bound.request)
        self.assertNotIn('text',sent); self.assertNotIn('text',reviewed)
        self.assertEqual(sent['blocks'],reviewed['blocks'])
        self.assertEqual(sent['blocks'][0]['elements'][0],
                         {'type':'rich_text_section','elements':[{'type':'text','text':answer}]})
        self.assertEqual(sent['ts'],'456.78')
        self.assertEqual([row['comparison'] for kind,row in self.writer.rows if kind=='slack_reply_outcome'],
                         ['slack_generated_answer'])

        variants=[]
        value=json.loads(json.dumps(message)); value['text']='truncated'; variants.append(value)
        value=json.loads(json.dumps(message)); value['blocks'][0]['elements'][0]['elements'][0]['text']='changed'; variants.append(value)
        value=json.loads(json.dumps(message)); value['blocks'][0]['elements'][0]['type']='rich_text_quote'; variants.append(value)
        value=json.loads(json.dumps(message)); del value['blocks']; variants.append(value)
        for value in variants:
            self.body=json.dumps({'ok':True,'channel':'D1','ts':'456.78','message':value}).encode()
            result=await self.reply.update(request=self.request,principal='owner@example.org',
                                           text=answer,anchor=self.anchor())
            self.assertNotEqual(result['fidelity'],'exact')
        self.body=json.dumps({'ok':True,'channel':'D1','ts':'456.78','message':message,
                              'response_metadata':{'warnings':['message_truncated']}}).encode()
        result=await self.reply.update(request=self.request,principal='owner@example.org',
                                       text=answer,anchor=self.anchor())
        self.assertEqual(result['fidelity'],'truncated')

    async def test_long_update_reviews_the_bounded_preview_before_post(self):
        self.gate.raw=b'{"decision":false,"explaination":"fixture denial","mutating":true}'
        for length in (5000,40001):
            result=await self.reply.update(request=self.request,principal='owner@example.org',
                                           text='x'*length,anchor=self.anchor())
            self.assertFalse(result['decision']); self.assertEqual(self.calls,[])
            reviewed=json.loads(self.gate.material[-1].bound.request)
            self.assertLessEqual(len(reviewed['text']),1024)
            self.assertIn('[Truncated; the full response was not delivered.]',reviewed['text'])
        self.assertEqual(len(self.gate.material),2)

    async def test_short_unicode_update_preserves_literal_text_with_markdown_enabled(self):
        self.reply.markdown=True
        text='Caf\u00e9 **note**'
        block={'type':'rich_text','elements':[{'type':'rich_text_section',
               'elements':[{'type':'text','text':text}]}]}
        self.body=json.dumps({'ok':True,'channel':'D1','ts':'456.78',
                              'message':{'thread_ts':'123.45','text':text,'blocks':[block]}}).encode()
        result=await self.reply.update(request=self.request,principal='owner@example.org',
                                       text=text,anchor=self.anchor(),markdown=True)
        self.assertEqual(result['fidelity'],'exact')
        sent=json.loads(self.calls[-1][0]); reviewed=json.loads(self.gate.material[-1].bound.request)
        self.assertNotIn('text',sent); self.assertEqual(sent['blocks'],[block])
        self.assertEqual(reviewed['blocks'],sent['blocks'])

    async def test_emoji_alias_requires_matching_complete_rich_text(self):
        response={'ok':True,'channel':'D1','ts':'456.78','message':{
            'thread_ts':'123.45','text':'Done :tada:','blocks':[{'type':'rich_text','elements':[
                {'type':'rich_text_section','elements':[{'type':'text','text':'Done '},
                    {'type':'emoji','name':'tada','unicode':'1f389'}]}]}]}}
        variants=[]
        def variant(): return json.loads(json.dumps(response))
        for code in ('1f600','110000','d800','invalid',None):
            value=variant(); emoji=value['message']['blocks'][0]['elements'][0]['elements'][1]
            if code is None: del emoji['unicode']
            else: emoji['unicode']=code
            variants.append(value)
        value=variant(); value['message']['text']='Done :different:'; variants.append(value)
        value=variant(); value['message']['blocks'][0]['elements'][0]['elements'][0]['text']='Changed '; variants.append(value)
        value=variant(); value['message']['blocks'].append({'type':'divider'}); variants.append(value)
        value=variant(); value['message']['blocks'][0]['elements'][0]['elements'][0]['style']={'bold':True}; variants.append(value)
        for value in variants:
            with self.subTest(response=value):
                self.body=json.dumps(value).encode()
                result=await self.reply.post(request=self.request,principal='owner@example.org',text='Done 🎉')
                self.assertEqual(result['fidelity'],'changed')
        response['response_metadata']={'warnings':['message_truncated']}
        self.body=json.dumps(response).encode()
        result=await self.reply.post(request=self.request,principal='owner@example.org',text='Done 🎉')
        self.assertEqual(result['fidelity'],'truncated')

    async def test_slack_emoji_alias_can_represent_a_unicode_sequence(self):
        self.body=json.dumps({'ok':True,'channel':'D1','ts':'456.78','message':{
            'thread_ts':'123.45','text':':+1::skin-tone-4:','blocks':[{'type':'rich_text','elements':[
                {'type':'rich_text_section','elements':[{'type':'emoji','name':'+1::skin-tone-4',
                                                          'unicode':'1f44d-1f3fd'}]}]}]}}).encode()
        result=await self.reply.post(request=self.request,principal='owner@example.org',text='👍🏽')
        self.assertEqual(result['fidelity'],'exact')

    async def test_slack_emoji_alias_can_return_skin_tone_as_a_separate_field(self):
        response={'ok':True,'channel':'D1','ts':'456.78','message':{
            'thread_ts':'123.45','text':':+1::skin-tone-4:','blocks':[{'type':'rich_text','elements':[
                {'type':'rich_text_section','elements':[{'type':'emoji','name':'+1',
                    'unicode':'1f44d-1f3fd','skin_tone':4}]}]}]}}
        self.body=json.dumps(response).encode()
        result=await self.reply.post(request=self.request,principal='owner@example.org',text='\U0001f44d\U0001f3fd')
        self.assertEqual(result['fidelity'],'exact')
        for tone in (True,1,3,7,'4'):
            response['message']['blocks'][0]['elements'][0]['elements'][0]['skin_tone']=tone
            self.body=json.dumps(response).encode()
            result=await self.reply.post(request=self.request,principal='owner@example.org',text='\U0001f44d\U0001f3fd')
            with self.subTest(tone=tone): self.assertEqual(result['fidelity'],'changed')

    async def test_slack_emoji_alias_must_match_the_unicode_skin_tone(self):
        response={'ok':True,'channel':'D1','ts':'456.78','message':{
            'thread_ts':'123.45','text':':+1::skin-tone-3:','blocks':[{'type':'rich_text','elements':[
                {'type':'rich_text_section','elements':[{'type':'emoji','name':'+1::skin-tone-3',
                    'unicode':'1f44d-1f3fd'}]}]}]}}
        self.body=json.dumps(response).encode()
        result=await self.reply.post(request=self.request,principal='owner@example.org',text='\U0001f44d\U0001f3fd')
        self.assertEqual(result['fidelity'],'changed')

    async def test_overlong_reply_is_reviewed_as_a_bounded_incomplete_preview(self):
        text='x'*40001
        result=await self.reply.post(request=self.request,principal='owner@example.org',text=text,justification=b'reason')
        self.assertTrue(result['decision']); self.assertEqual(result['fidelity'],'preview')
        self.assertEqual(len(self.calls),1)
        sent=json.loads(self.calls[0][0])['text']
        self.assertLessEqual(len(sent),1024)
        self.assertIn('[Truncated; the full response was not delivered.]',sent)
        self.assertEqual(json.loads(self.gate.material[0].bound.request)['text'],sent)
        self.assertEqual(next(row for kind,row in self.writer.rows if kind=='slack_reply_ingress')['text'],sent)

    async def test_ambiguous_or_interrupted_response_is_uncertain(self):
        for status,body,disconnect in [(500,b'failure',False),
                (200,b'{"ok":true,"channel":"D2","ts":"456.78"}',False),
                (200,b'{"ok":true,"channel":"D1","ts":"456.78","message":{"thread_ts":"other"}}',False),
                (200,b'{"ok":true,"ok":true}',False),(200,None,True)]:
            self.status,self.body,self.disconnect=status,body,disconnect
            with self.assertRaises(EffectUncertain): await self.post()
        partial=next(row for kind,row in self.writer.rows if kind=='slack_reply_http_response_partial')
        self.assertEqual(base64.b64decode(partial['raw_base64']),b'{"ok":')
        self.assertEqual(len(self.calls),5); self.assertEqual(len(self.gate.material),5)

    async def test_post_effect_audit_failure_is_uncertain_and_latches(self):
        self.writer.fail='slack_reply_http_response'
        with self.assertRaises(EffectUncertain): await self.post()
        self.assertEqual(len(self.calls),1); self.assertTrue(self.audit.failed)
        self.writer.fail=None
        with self.assertRaises(OSError): await self.post()
        self.assertEqual(len(self.calls),1)

    async def test_final_outcome_audit_failure_is_uncertain(self):
        self.writer.fail='slack_reply_outcome'
        with self.assertRaises(EffectUncertain): await self.post()
        self.assertEqual(len(self.calls),1); self.assertTrue(self.audit.failed)
        self.assertTrue(any(kind=='effect_result' for kind,_ in self.writer.rows))

    async def test_cancelled_final_outcome_does_not_keep_supervisor_running(self):
        started=asyncio.Event(); release=asyncio.Event(); record=self.writer.record
        async def delayed(kind,raw):
            if kind=='slack_reply_outcome': started.set(); await release.wait()
            return await record(kind,raw)
        self.writer.record=delayed
        task=asyncio.create_task(self.post())
        await asyncio.wait_for(started.wait(),3); task.cancel(); release.set()
        with self.assertRaises(asyncio.CancelledError): await asyncio.wait_for(task,3)
        self.assertEqual(len(self.calls),1); self.assertFalse(self.audit.failed)
        self.assertTrue(any(kind=='slack_reply_outcome' for kind,_ in self.writer.rows))

    async def test_reply_refuses_untrusted_context_and_unapproved_http_endpoint(self):
        wrong=SlackRequest('E1','event:1','T2','U1','D1','original',b'frame',thread_ts='123.45')
        with self.assertRaises(ValueError):
            await self.reply.post(request=wrong,principal='owner@example.org',text='reply',justification=b'reason')
        with self.assertRaises(ValueError):
            SlackReply(self.audit,Loader(self.audit),self.gate,team_id='T1',token='xoxb-fixture',
                       endpoint='http://example.org/api/chat.postMessage',allow_loopback_fixture=True)
        self.assertEqual(self.calls,[])

    def anchor(self):
        return {'event_id':'event:1','channel':'D1','thread_ts':'123.45','ts':'456.78',
                'request_id':'original-review','thread':'confirmed'}

    async def test_update_is_reviewed_for_the_exact_confirmed_anchor(self):
        result=await self.reply.update(request=self.request,principal='owner@example.org',text='new progress',
                                       anchor=self.anchor())
        self.assertTrue(result['decision']); self.assertEqual((result['ts'],result['thread'],result['fidelity']),
                                                               ('456.78','confirmed','exact'))
        self.assertEqual(self.paths,['/api/chat.update'])
        body,auth=self.calls[0]
        self.assertEqual(json.loads(body),{'channel':'D1','ts':'456.78','text':'new progress',
                                           'parse':'none','as_user':True})
        bound=json.loads(self.gate.material[0].bound.request)
        self.assertEqual(bound['anchor'],self.anchor()); self.assertEqual(bound['text'],'new progress')
        self.assertEqual(auth,'Bearer xoxb-fixture-secret')
        kinds=[kind for kind,_ in self.writer.rows]
        self.assertLess(kinds.index('checkbox_decision'),kinds.index('slack_reply_http_request'))
        self.assertNotIn('xoxb-fixture-secret',repr(self.writer.rows))

    async def test_update_rejects_an_untrusted_or_mismatched_anchor(self):
        for anchor in (None,{},self.anchor()|{'channel':'D2'},self.anchor()|{'event_id':'event:other'},
                       self.anchor()|{'thread_ts':'999.01'},self.anchor()|{'ts':'bad'},
                       self.anchor()|{'thread':'unconfirmed'}):
            with self.assertRaises(ValueError):
                await self.reply.update(request=self.request,principal='owner@example.org',text='progress',anchor=anchor)
        self.assertEqual(self.calls,[]); self.assertEqual(self.gate.material,[])

    async def test_update_captures_anchor_before_awaiting_audit(self):
        entered=asyncio.Event(); release=asyncio.Event(); record=self.writer.record
        async def delayed(kind,raw):
            if kind=='slack_reply_ingress': entered.set(); await release.wait()
            return await record(kind,raw)
        self.writer.record=delayed
        anchor=self.anchor()
        task=asyncio.create_task(self.reply.update(request=self.request,principal='owner@example.org',
                                                   text='progress',anchor=anchor))
        await asyncio.wait_for(entered.wait(),2)
        anchor['ts']='999.00'; release.set()
        self.assertTrue((await task)['decision'])
        self.assertEqual(json.loads(self.calls[0][0])['ts'],'456.78')

    async def test_update_denial_and_mismatched_slack_response_are_not_confirmed(self):
        self.gate.raw=b'{"decision":false,"explaination":"fixture denial","mutating":true}'
        result=await self.reply.update(request=self.request,principal='owner@example.org',text='progress',anchor=self.anchor())
        self.assertFalse(result['decision']); self.assertEqual(self.calls,[])
        self.gate.raw=b'{"decision":true,"explaination":"fixture allow","mutating":true}'
        self.body=b'{"ok":true,"channel":"D1","ts":"999.00","text":"progress"}'
        with self.assertRaises(EffectUncertain):
            await self.reply.update(request=self.request,principal='owner@example.org',text='progress',anchor=self.anchor())

    async def test_ambiguous_length_error_and_final_length_error_remain_uncertain(self):
        for body,text in ((b'{"ok":false,"error":"msg_too_long","ts":"456.78"}','progress'),
                                   (b'{"ok":false,"error":"msg_too_long"}','x'*5000)):
            self.body=body
            with self.assertRaises(EffectUncertain):
                await self.reply.update(request=self.request,principal='owner@example.org',
                    text=text,anchor=self.anchor())

    async def test_update_accepts_slack_top_level_text_when_message_is_absent(self):
        self.body=b'{"ok":true,"channel":"D1","ts":"456.78","text":"progress"}'
        result=await self.reply.update(request=self.request,principal='owner@example.org',text='progress',anchor=self.anchor())
        self.assertEqual((result['thread'],result['fidelity']),('confirmed','exact'))

    async def test_update_marks_an_over_limit_answer_incomplete(self):
        result=await self.reply.update(request=self.request,principal='owner@example.org',text='a'*4000,anchor=self.anchor())
        self.assertTrue(result['decision']); self.assertEqual(result['fidelity'],'preview')
        self.assertLessEqual(len(json.loads(self.calls[0][0])['text']),1024)

    async def test_update_result_audit_failure_is_uncertain_and_latches(self):
        self.writer.fail='slack_reply_http_response'
        with self.assertRaises(EffectUncertain):
            await self.reply.update(request=self.request,principal='owner@example.org',text='progress',anchor=self.anchor())
        self.assertTrue(self.audit.failed); self.assertEqual(len(self.calls),1)
        self.writer.fail=None
        with self.assertRaises(OSError):
            await self.reply.update(request=self.request,principal='owner@example.org',text='progress',anchor=self.anchor())
        self.assertEqual(len(self.calls),1)

    async def test_update_rate_limit_is_recorded_before_response_body(self):
        with tempfile.TemporaryDirectory() as directory:
            outbox=SlackReplyOutbox(Path(directory)/'outbox',self.audit,principal='owner@example.org',
                                    team_id='T1',bot_id='B1')
            try:
                sender=SlackReply(self.audit,Loader(self.audit),self.gate,team_id='T1',token='xoxb-fixture-secret',
                                  endpoint=self.endpoint,allow_loopback_fixture=True,rate_limiter=outbox)
                self.status=429
                with self.assertRaises(EffectNotApplied):
                    await sender.update(request=self.request,principal='owner@example.org',text='progress',anchor=self.anchor())
                kinds=[kind for kind,_ in self.writer.rows]
                self.assertLess(kinds.index('slack_reply_rate_limit'),kinds.index('slack_reply_http_response'))
                self.assertEqual(next(row for kind,row in self.writer.rows if kind=='slack_reply_rate_limit')['method'],
                                 'chat.update')
            finally:
                outbox.close()


if __name__=='__main__': unittest.main()
