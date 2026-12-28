"""First-party tests for the worker observation transport."""

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from maple.audit_latch import AuditLatch
from maple.live import _NativeParameters
from maple.model_limits import MAX_REQUEST_BYTES
from maple.worker_event_inbox import WorkerEventInbox
from maple.worker_events import (WorkerEventClient, WorkerEventServer, _governance_project, _project,
                                 is_incomplete_response, is_incomplete_tool_observation,
                                 is_lifecycle_observation, is_native_user_observation)
from maple.worker_transport import _write


class Audit:
    def __init__(self): self.rows, self.fail = [], None
    async def record(self, kind, raw):
        if self.fail == kind: raise OSError('audit unavailable')
        self.rows.append((kind, json.loads(raw)))


class Worker:
    def __init__(self): self.events = asyncio.Queue()


@unittest.skipUnless(hasattr(asyncio, 'start_unix_server'), 'Unix sockets required')
class WorkerEventsTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(self.tmp) / 'events.sock'
        self.worker, self.raw = Worker(), Audit()
        self.audit = AuditLatch(self.raw)
        self.source = WorkerEventServer(self.worker)
        self.server = await self.source.listen(self.path)
        self.client = WorkerEventClient(self.path, self.audit, principal='owner@example.test')

    async def asyncTearDown(self):
        self.server.close(); await self.server.wait_closed()

    async def test_exact_final_and_lifecycle_are_audited_before_ack(self):
        self.worker.events.put_nowait(('item/reasoning/summaryTextDelta', {'delta':'hidden'}))
        self.worker.events.put_nowait(('item/completed', {'turnId':'turn-1', 'item':{
            'type':'agentMessage', 'phase':'final_answer', 'text':'  answer Ω\n'}}))
        first = await self.client.next()
        self.assertEqual(first['event'], {'type':'final_answer', 'turn_id':'turn-1', 'text':'  answer Ω\n'})
        observed = [json.loads(base64.b64decode(row['raw_base64'])) for kind, row in self.raw.rows
                    if kind == 'worker_event_response']
        self.assertEqual(observed, [first])
        self.assertEqual(self.raw.rows[-1][1]['principal'], 'owner@example.test')
        self.assertNotIn('hidden', repr(self.raw.rows))
        self.assertEqual(await self.client.next(), first)
        await self.client.ack(first['id'])
        await self.client.ack(first['id'])  # An ack response may have been lost.
        self.worker.events.put_nowait(('turn/completed', {'turn':{'id':'turn-1','status':'completed'}}))
        second = await self.client.next()
        self.assertEqual(second['event'], {'type':'turn/completed','turn_id':'turn-1','status':'completed'})
        self.assertNotEqual(second['id'], first['id'])
        await self.client.ack(first['id'])  # An old retry must not clear the new event.
        self.assertEqual(await self.client.next(), second)

    async def test_audit_failure_prevents_observation_or_ack(self):
        self.worker.events.put_nowait(('turn/started', {'turn':{'id':'one'}}))
        self.raw.fail = 'worker_event_response'
        with self.assertRaises(OSError): await self.client.next()
        self.assertTrue(self.audit.failed)
        with self.assertRaises(OSError): await self.client.ack('one')
        replacement = WorkerEventClient(self.path, AuditLatch(Audit()), principal='owner@example.test')
        self.assertEqual((await replacement.next())['event']['turn_id'], 'one')

    async def test_oversized_final_is_retained_as_incomplete_and_next_event_survives(self):
        from maple.worker_event_spool import WorkerEventSpool
        spool_path=Path(self.tmp)/'spool'
        spool=WorkerEventSpool(spool_path)
        self.source.spool=spool
        inbox=WorkerEventInbox(Path(self.tmp)/'inbox',self.audit,principal='owner@example.test')
        self.addCleanup(inbox.close)
        text='Ω'*200000
        self.worker.events.put_nowait(('item/completed',{'turnId':'large-turn','item':{
            'type':'agentMessage','phase':'final_answer','text':text}}))
        observed=await self.client.next()
        self.assertTrue(is_incomplete_response(observed['event']))
        original={'id':observed['id'],'event':{'type':'final_answer','turn_id':'large-turn','text':text}}
        raw=json.dumps(original,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()
        self.assertEqual(observed['event']['bytes'],len(raw))
        self.assertEqual(observed['event']['sha256'],hashlib.sha256(raw).hexdigest())
        # The spool retains the bounded marker until it is acknowledged.
        spool.close()
        recovered=WorkerEventSpool(spool_path)
        self.addCleanup(recovered.close)
        self.source.spool=recovered
        self.assertEqual(recovered.pending,observed)
        self.assertEqual(await inbox.receive(self.client),observed)
        self.assertFalse(inbox.has_final('large-turn'))
        self.assertFalse(self.source.failed.is_set())
        self.worker.events.put_nowait(('item/completed',{'turnId':'next-turn','item':{
            'type':'agentMessage','phase':'final_answer','text':'normal'}}))
        following=await inbox.receive(self.client)
        self.assertEqual(following['event']['text'],'normal')
        self.assertTrue(inbox.has_final('next-turn'))

    async def test_invalid_projected_event_fails_pipeline_instead_of_disappearing(self):
        self.worker.events.put_nowait(('item/completed',{'threadId':'thread-1','turnId':'turn-1',
            'item':{'type':'commandExecution','id':'command-1','value':float('nan')}}))
        with self.assertRaises(EOFError):
            await asyncio.wait_for(self.client.next(),3)
        self.assertTrue(self.source.failed.is_set())

    async def test_large_native_wire_becomes_scoped_incomplete_tool_marker(self):
        from maple.worker_event_spool import WorkerEventSpool
        spool=WorkerEventSpool(Path(self.tmp)/'tool-spool'); self.addCleanup(spool.close)
        self.source.spool=spool
        inbox=WorkerEventInbox(Path(self.tmp)/'tool-inbox',self.audit,principal='owner@example.test')
        self.addCleanup(inbox.close)
        params={'threadId':'thread-1','turnId':'turn-1','item':{
            'type':'commandExecution','id':'command-1','aggregatedOutput':'Ω'*150000}}
        wire=json.dumps({'method':'item/completed','params':params},ensure_ascii=False)
        native=_NativeParameters(params,wire)
        self.worker.events.put_nowait(('item/completed',native))
        observed=await inbox.receive(self.client)
        self.assertTrue(is_incomplete_tool_observation(observed['event']))
        self.assertEqual((observed['event']['thread_id'],observed['event']['turn_id']),('thread-1','turn-1'))
        self.assertEqual((observed['event']['item_id'],observed['event']['item_type']),('command-1','commandExecution'))
        original={'id':observed['id'],'event':_project('item/completed',native)}
        raw=json.dumps(original,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()
        self.assertEqual(observed['event']['bytes'],len(raw))
        self.assertEqual(observed['event']['sha256'],hashlib.sha256(raw).hexdigest())
        self.assertFalse(self.source.failed.is_set())
        self.worker.events.put_nowait(('turn/completed',{'turn':{'id':'turn-1','status':'completed'}}))
        following=await inbox.receive(self.client)
        self.assertEqual(following['event']['type'],'turn/completed')

    async def test_oversized_native_input_does_not_block_later_events(self):
        from maple.worker_event_spool import WorkerEventSpool
        spool=WorkerEventSpool(Path(self.tmp)/'input-spool'); self.addCleanup(spool.close)
        self.source.spool=spool
        inbox=WorkerEventInbox(Path(self.tmp)/'input-inbox',self.audit,principal='owner@example.test')
        self.addCleanup(inbox.close)
        params={'threadId':'thread-1','turnId':'turn-1','item':{
            'type':'userMessage','id':'user-1','content':[{'type':'text','text':'Ω'*150000}]}}
        wire=json.dumps({'method':'item/completed','params':params},ensure_ascii=False)
        native=_NativeParameters(params,wire)
        self.worker.events.put_nowait(('item/completed',native))
        observed=await asyncio.wait_for(inbox.receive(self.client),3)
        marker=observed['event']
        self.assertEqual((marker['type'],marker['thread_id'],marker['turn_id'],marker['item_id']),
                         ('native_user_input_incomplete','thread-1','turn-1','user-1'))
        original={'id':observed['id'],'event':_project('item/completed',native)}
        raw=json.dumps(original,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()
        self.assertEqual((marker['bytes'],marker['sha256']),(len(raw),hashlib.sha256(raw).hexdigest()))
        self.assertFalse(self.source.failed.is_set())
        self.worker.events.put_nowait(('item/completed',{'turnId':'turn-1','item':{
            'type':'agentMessage','phase':'final_answer','text':'normal response'}}))
        self.assertEqual((await inbox.receive(self.client))['event']['text'],'normal response')

    async def test_oversized_mismatched_native_input_wire_fails_closed(self):
        params={'threadId':'thread-1','turnId':'turn-1','item':{
            'type':'userMessage','id':'user-1','content':[{'type':'text','text':'Ω'*200000}]}}
        wire=json.dumps({'method':'item/completed','params':{'threadId':'different'}})
        self.worker.events.put_nowait(('item/completed',_NativeParameters(params,wire)))
        with self.assertRaises(EOFError): await asyncio.wait_for(self.client.next(),3)
        self.assertTrue(self.source.failed.is_set())

    async def test_oversized_native_question_yields_bounded_notice_and_allows_next_event(self):
        from maple.worker_event_spool import WorkerEventSpool
        spool=WorkerEventSpool(Path(self.tmp)/'question-spool'); self.addCleanup(spool.close)
        self.source.spool=spool
        inbox=WorkerEventInbox(Path(self.tmp)/'question-inbox',self.audit,principal='owner@example.test')
        self.addCleanup(inbox.close)
        prompt={'token':'a'*32,'method':'item/tool/requestUserInput',
                'params':{'threadId':'thread-1','turnId':'turn-1','questions':[
                    {'id':'q1','header':'Choice','question':'Ω'*150000,'options':[]}]}}
        wire=json.dumps({'id':7,'method':prompt['method'],'params':prompt['params']},ensure_ascii=False)
        native=_NativeParameters(prompt,wire)
        self.worker.events.put_nowait(('maple/prompt',native))
        observed=await asyncio.wait_for(inbox.receive(self.client),3)
        marker=observed['event']
        self.assertEqual((marker['type'],marker['thread_id'],marker['turn_id']),
                         ('native_prompt_incomplete','thread-1','turn-1'))
        original={'id':observed['id'],'event':_project('maple/prompt',native)}
        raw=json.dumps(original,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()
        self.assertEqual((marker['bytes'],marker['sha256']),(len(raw),hashlib.sha256(raw).hexdigest()))
        self.assertNotIn('token',marker)
        self.assertFalse(self.source.failed.is_set())
        self.worker.events.put_nowait(('item/completed',{'turnId':'turn-1','item':{
            'type':'agentMessage','phase':'final_answer','text':'normal response'}}))
        self.assertEqual((await inbox.receive(self.client))['event']['text'],'normal response')

    async def test_oversized_native_question_with_mismatched_wire_fails_closed(self):
        prompt={'token':'a'*32,'method':'item/tool/requestUserInput',
                'params':{'threadId':'thread-1','turnId':'turn-1','questions':[
                    {'id':'q1','header':'Choice','question':'Ω'*200000,'options':[]}]}}
        wire=json.dumps({'id':7,'method':prompt['method'],'params':{'threadId':'different'}})
        self.worker.events.put_nowait(('maple/prompt',_NativeParameters(prompt,wire)))
        with self.assertRaises(EOFError): await asyncio.wait_for(self.client.next(),3)
        self.assertTrue(self.source.failed.is_set())

    async def test_oversized_other_native_prompt_is_not_mislabeled_as_a_question(self):
        from maple.worker_event_spool import WorkerEventSpool
        spool=WorkerEventSpool(Path(self.tmp)/'other-prompt-spool'); self.addCleanup(spool.close)
        self.source.spool=spool
        inbox=WorkerEventInbox(Path(self.tmp)/'other-prompt-inbox',self.audit,principal='owner@example.test')
        self.addCleanup(inbox.close)
        prompt={'token':'a'*32,'method':'item/otherPrompt',
                'params':{'threadId':'thread-1','turnId':'turn-1','detail':'Ω'*200000}}
        wire=json.dumps({'id':7,'method':prompt['method'],'params':prompt['params']},ensure_ascii=False)
        native=_NativeParameters(prompt,wire)
        self.worker.events.put_nowait(('maple/prompt',native))
        observed=await asyncio.wait_for(inbox.receive(self.client),3)
        marker=observed['event']
        self.assertEqual((marker['type'],marker['thread_id'],marker['turn_id'],marker['kind']),
                         ('native_prompt_incomplete','thread-1','turn-1','other'))
        original={'id':observed['id'],'event':_project('maple/prompt',native)}
        raw=json.dumps(original,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()
        self.assertEqual((marker['bytes'],marker['sha256']),(len(raw),hashlib.sha256(raw).hexdigest()))
        self.assertNotIn('token',marker)
        self.assertFalse(self.source.failed.is_set())
        self.worker.events.put_nowait(('item/completed',{'turnId':'turn-1','item':{
            'type':'agentMessage','phase':'final_answer','text':'normal response'}}))
        self.assertEqual((await inbox.receive(self.client))['event']['text'],'normal response')

    async def test_oversized_other_native_prompt_with_mismatched_wire_fails_closed(self):
        prompt={'token':'a'*32,'method':'item/otherPrompt',
                'params':{'threadId':'thread-1','turnId':'turn-1','detail':'Ω'*200000}}
        wire=json.dumps({'id':7,'method':prompt['method'],'params':{'threadId':'different'}})
        self.worker.events.put_nowait(('maple/prompt',_NativeParameters(prompt,wire)))
        with self.assertRaises(EOFError): await asyncio.wait_for(self.client.next(),3)
        self.assertTrue(self.source.failed.is_set())

    async def test_oversized_governance_event_still_fails_closed(self):
        source=WorkerEventServer(self.worker,governance_mode=True)
        path=Path(self.tmp)/'governance.sock'
        server=await source.listen(path)
        try:
            client=WorkerEventClient(path,self.audit,principal='owner@example.test')
            self.worker.events.put_nowait(('item/completed',{'turnId':'review-turn','item':{
                'type':'agentMessage','phase':'final_answer','text':'Ω'*200000}}))
            with self.assertRaises(EOFError):
                await asyncio.wait_for(client.next(),3)
            self.assertTrue(source.failed.is_set())
        finally:
            server.close(); await server.wait_closed()

    async def test_oversized_mismatched_native_tool_wire_fails_closed(self):
        params={'threadId':'thread-1','turnId':'turn-1','item':{
            'type':'commandExecution','id':'command-1','aggregatedOutput':'Ω'*200000}}
        wire=json.dumps({'method':'item/completed','params':{'threadId':'different'}})
        self.worker.events.put_nowait(('item/completed',_NativeParameters(params,wire)))
        with self.assertRaises(EOFError):
            await asyncio.wait_for(self.client.next(),3)
        self.assertTrue(self.source.failed.is_set())
        self.assertFalse(is_incomplete_tool_observation({'type':'tool_activity_incomplete','turn_id':'turn',
            'thread_id':'thread','method':[],'item_id':'item','item_type':'commandExecution',
            'bytes':1048577,'sha256':'a'*64}))
        self.assertFalse(is_incomplete_tool_observation({'type':'tool_activity_incomplete','turn_id':'turn',
            'thread_id':'thread','method':'item/completed','item_id':'item','item_type':[],
            'bytes':1048577,'sha256':'a'*64}))

    async def test_large_tool_delta_and_diff_retain_available_identity(self):
        common={'threadId':'thread-1','turnId':'turn-1'}
        cases=(('item/commandExecution/outputDelta',{**common,'itemId':'item-1','delta':'Ω'*200000},'item-1'),
               ('turn/diff/updated',{**common,'diff':'Ω'*200000},None))
        for method,params,item_id in cases:
            self.worker.events.put_nowait((method,params))
            observed=await self.client.next()
            self.assertTrue(is_incomplete_tool_observation(observed['event']))
            self.assertEqual(observed['event']['item_id'],item_id)
            self.assertIsNone(observed['event']['item_type'])
            await self.client.ack(observed['id'])

    async def test_known_native_failures_are_retained_without_provider_text(self):
        private='fixture private provider text'
        size_message=(f'unexpected status 413 Payload Too Large: Maple cannot send a model request larger than '
                      f'{MAX_REQUEST_BYTES} bytes. Use native context compaction or reduce the input before continuing. '
                      f'Check whether earlier actions completed before retrying., url: http://127.0.0.1:1234/v1/responses {private}')
        size_info={'httpConnectionFailed':{'httpStatusCode':413}}
        subscription=('stream disconnected before completion: The ChatGPT user has reached their Subscription Sharing '
                      'usage limit. Ask the user to try again after their usage limit resets or use an API key instead.')
        cases=(
            ('failed',{'message':subscription,'codexErrorInfo':'other'},None),
            ('completed',{'message':subscription,'codexErrorInfo':'other'},None),
            ('failed',{'message':subscription+private,'codexErrorInfo':'other'},None),
            ('failed',{'message':subscription,'codexErrorInfo':'rateLimitExceeded'},None),
            ('failed',{'message':'Unrelated '+subscription,'codexErrorInfo':'other'},None),
            ('failed',{'message':private,'codexErrorInfo':'usageLimitExceeded'},'usage_limit'),
            ('failed',{'message':size_message,'codexErrorInfo':size_info},'request_too_large'),
            ('failed',{'message':private,'codexErrorInfo':size_info},'request_too_large'),
            ('failed',{'message':size_message,'codexErrorInfo':{'httpConnectionFailed':{'httpStatusCode':429}}},None),
            ('failed',{'message':size_message,'codexErrorInfo':{'httpConnectionFailed':{'httpStatusCode':'413'}}},None),
            ('completed',{'message':size_message,'codexErrorInfo':size_info},None),
            ('failed',{'message':private,'codexErrorInfo':'rateLimitExceeded'},None),
            ('failed',{'message':None,'codexErrorInfo':'usageLimitExceeded'},'usage_limit'),
            ('failed',{'message':private,'codexErrorInfo':{'usageLimitExceeded':None}},None),
            ('completed',{'message':private,'codexErrorInfo':'usageLimitExceeded'},None),
        )
        for index,(status,error,reason) in enumerate(cases):
            params={'turn':{'id':f'turn-{index}','status':status,'error':error}}
            self.worker.events.put_nowait(('turn/completed',params))
            observed=await self.client.next(); event=observed['event']
            self.assertTrue(is_lifecycle_observation(event))
            self.assertEqual(event.get('failure_reason'),reason)
            self.assertNotIn(private,json.dumps(event))
            self.assertNotIn('failure_reason',_governance_project('turn/completed',params))
            await self.client.ack(observed['id'])
        for kind,row in self.raw.rows:
            if kind=='worker_event_response':
                self.assertNotIn(private,base64.b64decode(row['raw_base64']).decode())
        self.assertFalse(is_lifecycle_observation({'type':'turn/completed','turn_id':'one',
                                                   'status':'failed','failure_reason':'unknown'}))
        self.assertFalse(is_lifecycle_observation({'type':'turn/completed','turn_id':'one',
                                                   'status':'completed','failure_reason':'usage_limit'}))

    async def test_structured_overload_is_retained_without_provider_message(self):
        private='private provider detail'
        for status,info,message,expected in (
                ('failed','serverOverloaded',private,'model_overloaded'),
                ('completed','serverOverloaded',private,None),
                ('failed',{'serverOverloaded':None},private,None),
                ('failed',{'httpConnectionFailed':{'httpStatusCode':503}},private,None),
                ('failed','serverOverloaded',None,'model_overloaded'),
                ('failed','internalServerError',private,None)):
            params={'turn':{'id':'turn-overload','status':status,
                            'error':{'message':message,'codexErrorInfo':info}}}
            self.worker.events.put_nowait(('turn/completed',params))
            observed=await self.client.next()
            self.assertTrue(is_lifecycle_observation(observed['event']))
            self.assertEqual(observed['event'].get('failure_reason'),expected)
            self.assertNotIn(private,json.dumps(observed))
            self.assertNotIn('failure_reason',_governance_project('turn/completed',params))
            await self.client.ack(observed['id'])

    @unittest.skipUnless(os.environ.get('MAPLE_TEST_CODEX_BINARY'),'Set the pinned Codex fixture binary')
    async def test_pinned_codex_projects_a_real_usage_limit_event(self):
        from aiohttp import web
        from maple.live import NativeSession

        async def limited(request):
            await request.read()
            return web.json_response({'error':{'type':'usage_limit_reached','plan_type':'pro'}},status=429)
        app=web.Application(); app.router.add_post('/v1/responses',limited)
        runner=web.AppRunner(app,access_log=None); await runner.setup()
        site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
        port=site._server.sockets[0].getsockname()[1]
        root=Path(self.tmp); home=root/'native-home'; work=root/'native-work'
        home.mkdir(mode=0o700); work.mkdir()
        (home/'config.toml').write_text('model_provider = "maple"\nmodel = "offline-test"\n'
            '[model_providers.maple]\nname = "Maple"\n'
            +f'base_url = "http://127.0.0.1:{port}/v1"\nwire_api = "responses"\n'
            'requires_openai_auth = false\n'
            +f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n',encoding='utf-8')
        binary=Path(os.environ['MAPLE_TEST_CODEX_BINARY']).resolve(strict=True)
        session=NativeSession(binary,work,root/'native-state',home,
            environment={'HOME':str(root),'PATH':str(binary.parent)+':/usr/bin:/bin','LANG':'C.UTF-8'})
        server=None
        try:
            await session.start()
            path=root/'native-events.sock'
            server=await WorkerEventServer(session).listen(path)
            client=WorkerEventClient(path,self.audit,principal='owner@example.test')
            await session.send('synthetic question','fixture-correlation')
            async with asyncio.timeout(60):
                while True:
                    observed=await client.next(); await client.ack(observed['id'])
                    if observed['event']['type']=='turn/completed': break
            self.assertEqual(observed['event']['status'],'failed')
            self.assertEqual(observed['event']['failure_reason'],'usage_limit')
        finally:
            if server is not None: server.close(); await server.wait_closed()
            await session.close(); await runner.cleanup()

    @unittest.skipUnless(os.environ.get('MAPLE_TEST_CODEX_BINARY'),'Set the pinned Codex fixture binary')
    async def test_pinned_codex_projects_a_streamed_subscription_limit(self):
        from aiohttp import web
        from maple.live import NativeSession

        message=('The ChatGPT user has reached their Subscription Sharing usage limit. '
                 'Ask the user to try again after their usage limit resets or use an API key instead.')
        async def limited(request):
            await request.read()
            event={'type':'response.failed','sequence_number':0,'response':{
                'id':'resp_fixture','object':'response','created_at':1,'model':'offline-test',
                'status':'failed','output':[],'error':{'code':'invalid_request_error','message':message}}}
            return web.Response(body=('event: response.failed\ndata: '+json.dumps(event)+'\n\n'
                                      'data: [DONE]\n\n').encode(),content_type='text/event-stream')
        app=web.Application(); app.router.add_post('/v1/responses',limited)
        runner=web.AppRunner(app,access_log=None); await runner.setup()
        site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
        port=site._server.sockets[0].getsockname()[1]
        root=Path(self.tmp); home=root/'stream-home'; work=root/'stream-work'
        home.mkdir(mode=0o700); work.mkdir()
        (home/'config.toml').write_text('model_provider = "maple"\nmodel = "offline-test"\n'
            '[model_providers.maple]\nname = "Maple"\n'
            +f'base_url = "http://127.0.0.1:{port}/v1"\nwire_api = "responses"\n'
            'requires_openai_auth = false\nstream_max_retries = 0\n'
            +f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n',encoding='utf-8')
        binary=Path(os.environ['MAPLE_TEST_CODEX_BINARY']).resolve(strict=True)
        session=NativeSession(binary,work,root/'stream-state',home,
            environment={'HOME':str(root),'PATH':str(binary.parent)+':/usr/bin:/bin','LANG':'C.UTF-8'})
        server=None
        try:
            await session.start()
            path=root/'stream-events.sock'
            server=await WorkerEventServer(session).listen(path)
            client=WorkerEventClient(path,self.audit,principal='owner@example.test')
            await session.send('synthetic question','fixture-correlation')
            async with asyncio.timeout(60):
                while True:
                    observed=await client.next(); await client.ack(observed['id'])
                    if observed['event']['type']=='turn/completed': break
            self.assertEqual(observed['event']['status'],'failed')
            self.assertNotIn('failure_reason',observed['event'])
            self.assertNotIn(message,json.dumps(observed))
        finally:
            if server is not None: server.close(); await server.wait_closed()
            await session.close(); await runner.cleanup()

    async def test_completed_commentary_and_partial_answer_are_projected_as_progress(self):
        self.worker.events.put_nowait(('item/reasoning/summaryTextDelta', {'delta':'hidden reasoning'}))
        self.worker.events.put_nowait(('item/completed', {'turnId':'one', 'item':{
            'type':'agentMessage', 'phase':'commentary', 'text':'Checking the files.'}}))
        self.worker.events.put_nowait(('item/completed', {'turnId':'one', 'item':{
            'type':'agentMessage', 'phase':'partial_answer', 'text':'Here is the first result.'}}))
        self.worker.events.put_nowait(('item/completed', {'turnId':'one', 'item':{
            'type':'agentMessage', 'phase':'final_answer', 'text':'Done.'}}))
        progress = await self.client.next()
        self.assertEqual(progress['event'],{'type':'progress','turn_id':'one','text':'Checking the files.'})
        await self.client.ack(progress['id'])
        progress = await self.client.next()
        self.assertEqual(progress['event'],{'type':'progress','turn_id':'one','text':'Here is the first result.'})
        await self.client.ack(progress['id'])
        self.assertEqual((await self.client.next())['event'],{'type':'final_answer','turn_id':'one','text':'Done.'})
        self.assertNotIn('hidden reasoning',repr(self.raw.rows))

    async def test_wrong_ack_does_not_remove_pending(self):
        self.worker.events.put_nowait(('turn/started', {'turn':{'id':'one'}}))
        event = await self.client.next()
        with self.assertRaises(EOFError): await self.client.ack('wrong')
        self.assertEqual(await self.client.next(), event)

    async def test_probe_does_not_wait_behind_an_idle_event_poll(self):
        pending=asyncio.create_task(self.client.next())
        try:
            async with asyncio.timeout(2):
                while not self.source.lock.locked(): await asyncio.sleep(.01)
            await asyncio.wait_for(self.client.probe(),1)
            self.assertFalse(pending.done())
        finally:
            pending.cancel(); await asyncio.gather(pending,return_exceptions=True)

    async def test_probe_audits_request_and_response_in_one_record(self):
        await self.client.probe()
        self.assertEqual([kind for kind,_ in self.raw.rows],['worker_event_response'])
        row=self.raw.rows[0][1]
        self.assertEqual(json.loads(base64.b64decode(row['probe_request']['raw_base64'])),{'operation':'probe'})
        self.assertEqual(json.loads(base64.b64decode(row['raw_base64'])),{'ready':True})

    async def test_probe_metadata_records_both_sides_without_raw_payloads(self):
        client=WorkerEventClient(self.path,self.audit,principal='owner@example.test',audit_capture='metadata-v1')
        await client.probe()
        self.assertEqual([kind for kind,_ in self.raw.rows],['worker_event_response'])
        row=self.raw.rows[0][1]
        self.assertEqual(row['content'],'omitted')
        self.assertEqual(row['probe_request']['content'],'omitted')
        self.assertNotIn('raw_base64',row)
        self.assertNotIn('raw_base64',row['probe_request'])

    async def test_probe_timeout_is_bounded_while_response_audit_is_blocked(self):
        await self.audit.lock.acquire()
        probe=asyncio.create_task(self.client.probe(timeout=.05))
        try:
            done,_=await asyncio.wait((probe,),timeout=.5)
            self.assertIn(probe,done)
            with self.assertRaises(TimeoutError): probe.result()
            self.assertEqual(self.client.probe_phase,'audit_response')
            self.assertFalse(self.audit.failed)
            self.assertEqual(self.raw.rows,[])
            with self.assertRaises(TimeoutError): await self.client.probe(timeout=.05)
        finally:
            self.audit.lock.release()
            if not probe.done(): probe.cancel()
            await asyncio.gather(probe,return_exceptions=True)
        async with asyncio.timeout(2):
            while not self.raw.rows: await asyncio.sleep(.005)
        self.assertFalse(self.audit.failed)
        self.assertEqual([kind for kind,_ in self.raw.rows],['worker_event_response'])
        await self.client.probe()
        self.assertIsNone(self.client.probe_phase)

    async def test_probe_early_eof_audits_partial_response_beyond_deadline(self):
        class SlowAudit(Audit):
            async def record(self,kind,raw):
                if kind=='worker_event_response_partial': await asyncio.sleep(.25)
                await super().record(kind,raw)
        wire=b'\x00\x00\x00\x0e{"rea'
        async def peer(reader,writer):
            try: await reader.read(4096); writer.write(wire); await writer.drain()
            finally: writer.close(); await writer.wait_closed()
        path=self.path.with_name('partial.sock')
        server=await asyncio.start_unix_server(peer,path=path)
        raw=SlowAudit(); audit=AuditLatch(raw)
        client=WorkerEventClient(path,audit,principal='owner@example.test')
        try:
            with self.assertRaises(TimeoutError): await client.probe(timeout=.1)
            async with asyncio.timeout(2):
                while not any(kind=='worker_event_response_partial' for kind,_ in raw.rows):
                    await asyncio.sleep(.005)
            rows=[base64.b64decode(row['raw_base64']) for kind,row in raw.rows
                  if kind=='worker_event_response_partial']
            self.assertEqual(rows,[wire]); self.assertFalse(audit.failed)
            partial=next(row for kind,row in raw.rows if kind=='worker_event_response_partial')
            self.assertEqual(json.loads(base64.b64decode(partial['probe_request']['raw_base64'])),
                             {'operation':'probe'})
        finally:
            server.close(); await server.wait_closed()

    async def test_probe_cancellation_preserves_in_progress_response_audit(self):
        entered=asyncio.Event(); release=asyncio.Event()
        class SlowAudit(Audit):
            async def record(self,kind,raw):
                if kind=='worker_event_response' and not entered.is_set():
                    entered.set(); await release.wait()
                await super().record(kind,raw)
        raw=SlowAudit(); audit=AuditLatch(raw)
        client=WorkerEventClient(self.path,audit,principal='owner@example.test')
        probe=asyncio.create_task(client.probe(timeout=5))
        try:
            await asyncio.wait_for(entered.wait(),1)
            probe.cancel()
            done,_=await asyncio.wait((probe,),timeout=.5)
            self.assertIn(probe,done)
            with self.assertRaises(asyncio.CancelledError): probe.result()
            self.assertEqual(raw.rows,[])
            with self.assertRaises(TimeoutError): await client.probe(timeout=.05)
        finally:
            release.set()
        async with asyncio.timeout(2):
            while not raw.rows or not client._probe_task.done(): await asyncio.sleep(.005)
        self.assertEqual([kind for kind,_ in raw.rows],['worker_event_response'])
        self.assertFalse(audit.failed)
        await client.probe(timeout=1)

    async def test_probe_timeout_preserves_response_audit_and_propagates_writer_failure(self):
        entered=asyncio.Event(); release=asyncio.Event()
        class FailedAudit(Audit):
            async def record(self,kind,raw):
                if kind=='worker_event_response':
                    entered.set(); await release.wait(); raise OSError('audit failed')
                await super().record(kind,raw)
        raw=FailedAudit(); audit=AuditLatch(raw)
        client=WorkerEventClient(self.path,audit,principal='owner@example.test')
        probe=asyncio.create_task(client.probe(timeout=.1))
        try:
            await asyncio.wait_for(entered.wait(),1)
            with self.assertRaises(TimeoutError): await asyncio.wait_for(probe,1)
            self.assertEqual(client.probe_phase,'audit_response')
            with self.assertRaises(TimeoutError): await client.probe(timeout=.05)
            self.assertFalse(audit.failed)
        finally:
            release.set()
        async with asyncio.timeout(2):
            while not client._probe_task.done(): await asyncio.sleep(.005)
        self.assertTrue(audit.failed)
        with self.assertRaises(OSError): await client.probe(timeout=1)

    async def test_idle_polls_continue_until_the_next_event(self):
        with patch('maple.worker_events._IDLE_WAIT', .05):
            pending=asyncio.create_task(self.client.next())
            try:
                async with asyncio.timeout(2):
                    while sum(kind=='worker_event_response' and
                              json.loads(base64.b64decode(row['raw_base64']))=={'idle':True}
                              for kind,row in self.raw.rows)<2:
                        await asyncio.sleep(.01)
                self.assertFalse(pending.done())
                self.worker.events.put_nowait(('turn/started',{'turn':{'id':'after-idle'}}))
                event=await asyncio.wait_for(pending,2)
                self.assertEqual(event['event'],{'type':'turn/started','turn_id':'after-idle'})
                await self.client.ack(event['id'])
            finally:
                pending.cancel(); await asyncio.gather(pending,return_exceptions=True)

    async def test_native_tool_activity_is_audited_and_retained_without_reasoning(self):
        command={'threadId':'thread-1','turnId':'turn-1','item':{'id':'command-1',
            'type':'commandExecution','command':'printf sensitive-value','cwd':'/workspace','status':'inProgress',
            'commandActions':[]}}
        delta={'threadId':'thread-1','turnId':'turn-1','itemId':'command-1','delta':'sensitive-value\n'}
        change={'threadId':'thread-1','turnId':'turn-1','item':{'id':'patch-1','type':'fileChange',
            'status':'completed','changes':[{'path':'/workspace/a','kind':'update','diff':'+sensitive-value'}]}}
        reasoning={'threadId':'thread-1','turnId':'turn-1','delta':'hidden chain fixture'}
        reasoning_wire=json.dumps({'method':'item/reasoning/textDelta','params':reasoning})
        self.worker.events.put_nowait(('item/reasoning/textDelta',_NativeParameters(reasoning,reasoning_wire)))
        for method,params in (('item/started',command),('item/commandExecution/outputDelta',delta),
                              ('item/completed',change)):
            self.worker.events.put_nowait((method,params))
        inbox=WorkerEventInbox(Path(self.tmp)/'inbox',self.audit,principal='owner@example.test')
        try:
            received=[await inbox.receive(self.client) for _ in range(3)]
            for observed,(method,params) in zip(received,(('item/started',command),
                    ('item/commandExecution/outputDelta',delta),('item/completed',change))):
                self.assertEqual(observed['event'],{'type':'tool_activity','turn_id':'turn-1',
                                                     'method':method,'params':params})
                self.assertEqual(inbox.get(observed['id']),observed)
            raw=[base64.b64decode(row['raw_base64']) for kind,row in self.raw.rows if kind=='worker_event_response']
            self.assertTrue(any(b'sensitive-value' in item for item in raw))
            self.assertFalse(any(b'hidden chain fixture' in item for item in raw))
        finally: inbox.close()

    async def test_native_prompt_is_audited_and_retained_without_approving_it(self):
        prompt={'token':'opaque-token','method':'item/tool/requestUserInput',
                'params':{'threadId':'thread-1','turnId':'turn-1','questions':[
                    {'id':'q1','header':'Choice','question':'Which option?','options':[]}]}}
        wire=json.dumps({'id':7,'method':prompt['method'],'params':prompt['params']},indent=2)+'\n'
        self.worker.events.put_nowait(('maple/prompt',_NativeParameters(prompt,wire)))
        inbox=WorkerEventInbox(Path(self.tmp)/'inbox',self.audit,principal='owner@example.test')
        try:
            observed=await inbox.receive(self.client)
            self.assertEqual(observed['event'],{'type':'native_prompt','turn_id':'turn-1','prompt':prompt,
                'native_wire_base64':base64.b64encode(wire.encode()).decode()})
            self.assertEqual(inbox.get_pending(observed['id']),observed)
            self.assertEqual(_governance_project('maple/prompt',prompt)['type'],'governance_failure')
        finally: inbox.close()

    async def test_prompt_without_a_turn_is_retained_without_inventing_one(self):
        prompt={'token':'opaque-token','method':'other/prompt','params':{'reason':'unsupported'}}
        self.worker.events.put_nowait(('maple/prompt',prompt))
        observed=await self.client.next()
        self.assertEqual(observed['event'],{'type':'native_prompt','turn_id':None,'prompt':prompt})

    async def test_native_user_input_is_retained_with_exact_wire_without_claiming_origin(self):
        params={'threadId':'thread-1','turnId':'turn-1','item':{'type':'userMessage','id':'input-1',
            'clientId':'native-client','content':[{'type':'text','text':'terminal input'}]}}
        wire=json.dumps({'method':'item/completed','params':params},indent=2)+'\n'
        self.worker.events.put_nowait(('item/completed',_NativeParameters(params,wire)))
        inbox=WorkerEventInbox(Path(self.tmp)/'inbox',self.audit,principal='owner@example.test')
        try:
            observed=await inbox.receive(self.client); event=observed['event']
            self.assertTrue(is_native_user_observation(event))
            self.assertEqual(event['params'],params)
            self.assertEqual(base64.b64decode(event['native_wire_base64']),wire.encode())
            self.assertEqual(inbox.get(observed['id']),observed)
            self.assertIsNone(_governance_project('item/completed',params))
            changed={**event,'turn_id':'another-turn'}
            self.assertFalse(is_native_user_observation(changed))
            changed={**event,'native_wire_base64':base64.b64encode(b'{}').decode()}
            self.assertFalse(is_native_user_observation(changed))
        finally: inbox.close()

    async def test_malformed_native_user_input_is_retained_for_reconciliation(self):
        params={'threadId':'thread-1','item':{'type':'userMessage','content':[{'type':'text','text':'input'}]}}
        wire=json.dumps({'method':'item/completed','params':params})
        self.worker.events.put_nowait(('item/completed',_NativeParameters(params,wire)))
        inbox=WorkerEventInbox(Path(self.tmp)/'inbox',self.audit,principal='owner@example.test')
        try:
            observed=await inbox.receive(self.client)
            self.assertFalse(is_native_user_observation(observed['event']))
            self.assertEqual(base64.b64decode(observed['event']['native_wire_base64']),wire.encode())
            self.assertEqual(inbox.get_pending(observed['id']),observed)
        finally: inbox.close()

    async def test_supported_tool_updates_preserve_native_fields(self):
        base={'threadId':'thread-1','turnId':'turn-1','itemId':'item-1'}
        updates=(('item/commandExecution/terminalInteraction',{'stdin':'input\n','processId':'proc-1'}),
                 ('item/fileChange/patchUpdated',{'changes':[{'path':'/workspace/a','diff':'+new'}]}),
                 ('item/mcpToolCall/progress',{'message':'working'}))
        for method,fields in updates:
            params=base|fields; projected=_project(method,params)
            self.assertEqual(projected['params'],params)
            params['extra']='changed after capture'
            self.assertNotIn('extra',projected['params'])
        diff={'threadId':'thread-1','turnId':'turn-1','diff':'+new'}
        self.assertEqual(_project('turn/diff/updated',diff)['params'],diff)
        self.assertIsNone(_project('item/reasoning/textDelta',base|{'delta':'hidden'}))
        self.assertIsNone(_project('item/completed',base|{'item':{'id':'i','type':'reasoning','content':'hidden'}}))

    async def test_rejects_relative_socket_and_existing_path(self):
        with self.assertRaises(ValueError): WorkerEventClient('relative', self.audit, principal='owner')
        with self.assertRaises(FileExistsError): await WorkerEventServer(self.worker).listen(self.path)

    async def test_disconnected_empty_poll_releases_consumer_without_losing_later_event(self):
        entered = asyncio.Event()
        class ObservedQueue(asyncio.Queue):
            async def get(self):
                entered.set()
                return await super().get()
        self.worker.events = ObservedQueue()
        reader, writer = await asyncio.open_unix_connection(self.path)
        await _write(writer, b'{"operation":"next"}')
        await asyncio.wait_for(entered.wait(), 1)
        writer.close(); await writer.wait_closed()
        async with asyncio.timeout(1):
            while self.source.lock.locked(): await asyncio.sleep(.01)
        self.worker.events.put_nowait(('turn/started', {'turn':{'id':'later'}}))
        event = await asyncio.wait_for(self.client.next(), 1)
        self.assertEqual(event['event']['turn_id'], 'later')

    async def test_simultaneous_disconnect_and_event_preserves_pending(self):
        self.worker.events.put_nowait(('turn/started', {'turn':{'id':'concurrent'}}))
        reader = asyncio.StreamReader(); reader.feed_eof()
        self.assertFalse(await self.source._wait_event(reader))
        self.assertEqual(self.source.pending['event']['turn_id'], 'concurrent')
        self.assertEqual((await self.client.next())['event']['turn_id'], 'concurrent')
