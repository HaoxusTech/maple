"""Governed model requests stream only after review and audit."""

import asyncio
import base64
import hashlib
import json
import unittest

from aiohttp import web

from maple.governed_model import GovernedModel
from maple.mediation import EffectUncertain
from test_mediation import CheckBox, Loader


class Audit:
    def __init__(self): self.rows, self.fail = [], None
    async def record(self, kind, raw):
        if kind == self.fail: raise OSError('fixture audit failure')
        self.rows.append((kind, json.loads(raw)))


class GovernedModelTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.audit, self.checkbox = Audit(), CheckBox()
        self.calls, self.events = [], []
        self.release = asyncio.Event()
        self.redirect = False
        self.fixture_response = None

        async def endpoint(request):
            self.calls.append((await request.read(), request.headers.get('Authorization')))
            if self.redirect: raise web.HTTPFound('/elsewhere')
            response = web.StreamResponse(headers={'Content-Type':'text/event-stream'})
            await response.prepare(request)
            try:
                if self.fixture_response is not None:
                    for part in self.fixture_response: await response.write(part)
                else:
                    await response.write(b'first\x00'); await self.release.wait(); await response.write(b'second\xff')
                await response.write_eof()
            except ConnectionResetError:
                pass
            return response

        app=web.Application(); app.router.add_post('/v1/responses',endpoint)
        self.runner=web.AppRunner(app); await self.runner.setup()
        site=web.TCPSite(self.runner,'127.0.0.1',0); await site.start()
        port=site._server.sockets[0].getsockname()[1]
        self.endpoint=f'http://127.0.0.1:{port}/v1/responses'
        self.model=GovernedModel(self.audit,Loader(self.audit),self.checkbox,endpoint=self.endpoint,
                                 token='fixture-secret',allow_loopback_fixture=True)

    async def asyncTearDown(self):
        self.release.set(); await self.runner.cleanup()

    async def emit(self, event): self.events.append(event)

    async def send(self, emit=None, request='{"input":"sensitive Ω"}'.encode(), justification=b'continue task'):
        return await self.model.call(principal='owner@example.org',request=request,justification=justification,
                                     emit=emit or self.emit)

    async def test_approved_stream_is_audited_before_each_chunk_and_bound_to_exact_request(self):
        first=asyncio.Event()
        async def observe(event):
            if event['type']=='chunk':
                chunks=[row for kind,row in self.audit.rows if kind=='model_http_response_chunk']
                self.assertEqual(chunks[-1]['bytes'],len(event['data']))
                first.set()
            self.events.append(event)
        task=asyncio.create_task(self.send(observe))
        await asyncio.wait_for(first.wait(),3)
        self.assertFalse(task.done())
        self.release.set(); self.assertTrue(await task)
        self.assertEqual(b''.join(e['data'] for e in self.events if e['type']=='chunk'),b'first\x00second\xff')
        self.assertEqual(self.events[0]['type'],'start'); self.assertEqual(self.events[-1]['type'],'done')
        request, authorization=self.calls[0]
        self.assertEqual(request,'{"input":"sensitive Ω"}'.encode()); self.assertEqual(authorization,'Bearer fixture-secret')
        reviewed=json.loads(self.checkbox.material[0].bound.request)
        self.assertEqual(reviewed['destination'],self.endpoint); self.assertEqual(reviewed['body'].encode(),request)
        rows={kind:row for kind,row in self.audit.rows}
        self.assertEqual(reviewed['ingress_id'],rows['model_ingress']['ingress_id'])
        self.assertEqual(reviewed['ingress_id'],rows['model_http_request']['ingress_id'])
        sent=rows['model_http_request']
        self.assertEqual(sent['body_bytes'],len(request))
        self.assertEqual(sent['body_sha256'],hashlib.sha256(request).hexdigest())
        self.assertEqual(sent['body_record'],'omitted_from_agent_request')
        self.assertNotIn('raw_base64',sent)
        self.assertEqual(rows['agent_request']['request_content'],'omitted')
        self.assertEqual(rows['agent_request']['capture_policy'],'metadata-v1')
        self.assertFalse(any(kind=='model_disclosure_chunk' for kind,_ in self.audit.rows))
        self.assertEqual(rows['agent_request']['request_sha256'],
                         hashlib.sha256(self.checkbox.material[0].bound.request).hexdigest())
        self.assertEqual(rows['agent_request']['ingress_id'],rows['model_ingress']['ingress_id'])
        self.assertEqual(rows['agent_request']['request_id'],sent['request_id'])
        self.assertEqual(self.checkbox.material[0].bound.justification,b'continue task')
        self.assertNotIn('fixture-secret',repr(self.audit.rows))
        kinds=[kind for kind,_ in self.audit.rows]
        self.assertLess(kinds.index('checkbox_decision'),kinds.index('model_http_request'))
        self.assertLess(kinds.index('model_http_response_end'),kinds.index('effect_result'))

    async def test_raw_disclosure_is_opt_in_chunked_and_linked_before_review(self):
        self.release.set()
        self.model=GovernedModel(self.audit,Loader(self.audit),self.checkbox,endpoint=self.endpoint,
            token='fixture-secret',allow_loopback_fixture=True,model_audit_capture='raw-v1')
        body=json.dumps({'input':'PRIVATE-FIXTURE-'+('a'*70000)}).encode()
        for allow in (True,False):
            self.checkbox.raw=(b'{"decision":true,"explaination":"","mutating":true}' if allow else
                b'{"decision":false,"explaination":"fixture denial","mutating":true}')
            self.assertEqual(await self.send(request=body),allow)
        self.assertEqual([item[0] for item in self.calls],[body])
        headers=[row for kind,row in self.audit.rows if kind=='agent_request']
        completed=[row for kind,row in self.audit.rows if kind=='model_disclosure_complete']
        self.assertEqual(len(headers),2); self.assertEqual(len(completed),2)
        for header,complete,material in zip(headers,completed,self.checkbox.material):
            chunks=[row for kind,row in self.audit.rows if kind=='model_disclosure_chunk'
                    and row['request_id']==header['request_id']]
            raw=b''.join(base64.b64decode(row['data_base64'],validate=True) for row in chunks)
            self.assertEqual(raw,material.bound.request)
            self.assertEqual([row['offset'] for row in chunks],list(range(0,len(raw),32*1024)))
            self.assertEqual((complete['request_id'],complete['ingress_id'],complete['capture_policy']),
                             (header['request_id'],header['ingress_id'],'raw-v1'))
            self.assertEqual((complete['bytes'],complete['sha256'],complete['chunks']),
                             (len(raw),hashlib.sha256(raw).hexdigest(),len(chunks)))
            self.assertEqual(header['request_content'],'chunked_pending')
            self.assertEqual(header['capture_policy'],'raw-v1')
        send=next(row for kind,row in self.audit.rows if kind=='model_http_request')
        self.assertEqual(send['body_record'],'model_disclosure_complete')
        self.assertNotIn('fixture-secret',repr(self.audit.rows))

    async def test_failed_disclosure_append_prevents_review_and_provider_effect(self):
        self.model=GovernedModel(self.audit,Loader(self.audit),self.checkbox,endpoint=self.endpoint,
            allow_loopback_fixture=True,model_audit_capture='raw-v1')
        record=self.audit.record
        count=0
        async def fail_second_chunk(kind,raw):
            nonlocal count
            if kind=='model_disclosure_chunk':
                count+=1
                if count==2: raise OSError('fixture second chunk failure')
            return await record(kind,raw)
        self.audit.record=fail_second_chunk
        with self.assertRaises(OSError): await self.send(request=json.dumps({'input':'x'*70000}).encode())
        self.assertEqual(sum(kind=='model_disclosure_chunk' for kind,_ in self.audit.rows),1)
        self.assertEqual(self.calls,[]); self.assertEqual(self.checkbox.material,[])
        self.assertFalse(any(kind=='model_disclosure_complete' for kind,_ in self.audit.rows))
        self.assertEqual(next(row for kind,row in self.audit.rows if kind=='agent_request')['request_content'],
                         'chunked_pending')

    def test_invalid_disclosure_policy_is_rejected(self):
        with self.assertRaises(ValueError):
            GovernedModel(self.audit,Loader(self.audit),self.checkbox,endpoint=self.endpoint,
                          allow_loopback_fixture=True,model_audit_capture='raw')

    async def test_native_session_is_bound_and_rechecked_before_provider(self):
        class Session:
            principal='owner@example.org'
            def __init__(self): self.value='00000000-0000-4000-8000-000000000001'; self.calls=0
            async def __call__(self): self.calls+=1; return self.value
        scope=Session(); self.release.set()
        self.model=GovernedModel(self.audit,Loader(self.audit),self.checkbox,endpoint=self.endpoint,
            allow_loopback_fixture=True,session_resolver=scope)
        self.assertTrue(await self.send(request=b'{"input":"fixture"}'))
        self.assertEqual(scope.calls,2)
        self.assertEqual(self.checkbox.material[0].native_session_id,scope.value)
        request=next(row for kind,row in self.audit.rows if kind=='agent_request')
        self.assertNotIn('native_session_id',request)
        binding=next(row for kind,row in self.audit.rows if kind=='model_session_binding')
        ingress=next(row for kind,row in self.audit.rows if kind=='model_ingress')
        attempt=next(row for kind,row in self.audit.rows if kind=='model_http_request')
        self.assertEqual((binding['ingress_id'],binding['principal'],binding['native_thread']),
                         (ingress['ingress_id'],scope.principal,scope.value))
        self.assertEqual(attempt['native_thread'],scope.value)
        self.assertEqual(attempt['ingress_id'],binding['ingress_id'])

    async def test_unavailable_or_changed_native_session_never_reaches_provider(self):
        class Session:
            principal='owner@example.org'
            def __init__(self): self.calls=0; self.change=False
            async def __call__(self):
                self.calls+=1
                if not self.change: raise ValueError('fixture missing binding')
                return ('00000000-0000-4000-8000-000000000001' if self.calls==1 else
                        '00000000-0000-4000-8000-000000000002')
        scope=Session()
        self.model=GovernedModel(self.audit,Loader(self.audit),self.checkbox,endpoint=self.endpoint,
            allow_loopback_fixture=True,session_resolver=scope)
        self.assertFalse(await self.send(request=b'{"input":"fixture"}'))
        self.assertEqual(self.checkbox.material,[]); self.assertEqual(self.calls,[])
        self.assertTrue(any(kind=='model_session_binding_failure' for kind,_ in self.audit.rows))
        scope.change=True; scope.calls=0
        with self.assertRaises(EffectUncertain): await self.send(request=b'{"input":"fixture"}')
        self.assertEqual(self.calls,[])
        self.assertTrue(any(kind=='effect_uncertain' for kind,_ in self.audit.rows))

    async def test_stream_capture_excludes_reasoning_but_retains_action_and_visible_output(self):
        reason = b'PRIVATE-REASONING-FIXTURE'
        visible = b'VISIBLE-OUTPUT-FIXTURE'
        action = b'ACTION-ARGUMENT-FIXTURE'
        def frame(event, content_name, content):
            return (b'data: {"type":"' + event + b'","item_id":"item1","output_index":0,'
                    + (b'' if event.startswith(b'response.function_call') else b'"content_index":0,')
                    + b'"sequence_number":1,"' + content_name + b'":"' + content + b'"}\n\n')
        projected=(b'data: {"type":"response.output_text.delta","item_id":"item1",'
                   b'"output_index":0,"content_index":0,"delta":"PROJECTED-VISIBLE",'
                   b'"obfuscation":"'+reason+b'","safety_buffering":true}\n\n')
        phased=(b'data: {"type":"response.output_item.done","output_index":0,"sequence_number":2,'
                b'"item":{"type":"message","id":"item2","role":"assistant","status":"completed",'
                b'"phase":"final_answer","content":[{"type":"output_text","text":"PHASED-VISIBLE",'
                b'"annotations":[]}]}}\n\n')
        raw = (frame(b'response.reasoning_text.delta',b'delta',reason)
               + frame(b'response.output_text.delta',b'delta',visible)
               + phased + projected
               + frame(b'response.function_call_arguments.delta',b'delta',action)
               + b'data: {"type":"unknown","hidden":"' + reason + b'"}\n\n')
        # Split through JSON tokens and SSE delimiters; the worker still gets
        # the exact byte stream, while audit sees only classified events.
        self.fixture_response = [raw[:17],raw[17:119],raw[119:]]
        self.assertTrue(await self.send())
        self.assertEqual(b''.join(e['data'] for e in self.events if e['type']=='chunk'),raw)
        records = [(kind, json.dumps(row).encode()) for kind,row in self.audit.rows]
        # Decode every base64 value as well as checking the outer records.
        def leaves(value):
            if isinstance(value,dict):
                for item in value.values(): yield from leaves(item)
            elif isinstance(value,list):
                for item in value: yield from leaves(item)
            elif isinstance(value,str):
                yield value.encode()
                try: yield base64.b64decode(value,validate=True)
                except (ValueError,TypeError): pass
        data = b'\n'.join(blob for _,row in self.audit.rows for blob in leaves(row))
        self.assertNotIn(reason,data)
        self.assertIn(visible,data); self.assertIn(action,data); self.assertIn(b'PHASED-VISIBLE',data)
        phased_rows=[row for kind,row in self.audit.rows if kind=='model_http_response_event'
                     and row['category']=='output_item']
        self.assertEqual([base64.b64decode(row['raw_base64']) for row in phased_rows],[phased])
        projected_rows=[row for kind,row in self.audit.rows if kind=='model_http_response_projected']
        self.assertEqual(len(projected_rows),1)
        self.assertEqual(projected_rows[0]['projection']['delta'],'PROJECTED-VISIBLE')
        self.assertTrue(any(kind=='model_http_response_excluded' for kind,_ in records))
        self.assertTrue(any(kind=='model_http_response_capture_incomplete' for kind,_ in records))

    async def test_exact_reviewed_request_supplies_alias_for_streamed_tool_audit(self):
        event={'type':'response.output_item.done','output_index':0,'sequence_number':3,'model':'local-qwen',
               'item':{'type':'function_call','id':'item-1','call_id':'call-1','name':'exec_command',
                       'arguments':'{"cmd":"echo fixture"}','status':'completed'}}
        raw=b'data: '+json.dumps(event,separators=(',',':')).encode()+b'\n\n'
        self.fixture_response=[raw]
        self.assertTrue(await self.send(request=b'{"model":"local-qwen","input":"fixture"}',justification=b''))
        self.assertEqual(b''.join(e['data'] for e in self.events if e['type']=='chunk'),raw)
        retained=[row for kind,row in self.audit.rows if kind=='model_http_response_event']
        self.assertEqual(len(retained),1)
        self.assertEqual(base64.b64decode(retained[0]['raw_base64']),raw)
        self.assertEqual(self.checkbox.material[0].bound.justification,b'')

    async def test_denials_invalid_output_and_invalid_input_never_call_provider(self):
        for decision in (b'{"decision":false,"explaination":"fixture denial","mutating":true}',b'bad-json'):
            self.checkbox.raw=decision; self.assertFalse(await self.send())
        self.assertEqual(self.events[0]['reason'],'fixture denial')
        self.assertFalse(await self.send(request=b'\xff'))
        self.assertFalse(await self.send(justification=b''))
        self.assertEqual(self.calls,[])

    async def test_provider_hosted_search_cannot_bypass_inkbox_web_path(self):
        for request in (b'{"tools":[{"type":"web_search"}]}',
                        b'{"tools":[{"type":"mcp"}]}',
                        b'{"tool_choice":{"type":"web_search"}}',
                        b'{"tools":[],"tools":[{"type":"web_search"}]}',
                        b'{"input":[{"type":"additional_tools","tools":[{"type":"web_search"}]}]}',
                        b'{"input":[{"type":"tool_search_output","tools":[{"type":"mcp"}]}]}',
                        b'{"tools":[{"type":"namespace","tools":[{"type":"web_search"}]}]}',
                        b'{"input":[{"type":"additional_tools","tools":[{"type":"namespace","tools":[{"type":"mcp"}]}]}]}',
                        b'{"input":[{"type":"additional_tools","tools":null}]}',
                        b'{"input":{"type":"additional_tools","tools":[{"type":"web_search"}]}}'):
            with self.subTest(request=request):
                self.assertFalse(await self.send(request=request))
        self.assertEqual(self.calls,[])
        self.assertEqual(self.checkbox.material,[])

    async def test_namespaced_native_client_tools_are_reviewed_and_forwarded(self):
        self.release.set()
        request=json.dumps({'model':'gpt-6.1-sol','input':[{'type':'additional_tools','role':'developer',
            'tools':[{'type':'namespace','name':'functions','tools':[
                {'type':'function','name':'exec_command'}, {'type':'custom','name':'apply_patch'}]}]}]}
            ).encode()
        self.assertTrue(await self.send(request=request,justification=b''))
        self.assertEqual(self.calls[0][0],request)
        reviewed=json.loads(self.checkbox.material[0].bound.request)
        self.assertEqual(reviewed['body'].encode(),request)

    async def test_denied_request_reviews_exact_context_and_retains_justification(self):
        # Identical synthetic bytes may come from different sources; the
        # reviewer still receives the exact request, independent of capture.
        request = (b'{ "input": [{"role":"user","content":"same fixture"}, '
                   b'{"type":"reasoning","id":"r1","summary":[{"text":"same fixture"}]}] }')
        justification = b'Continue the task with the supplied context.\n'
        self.checkbox.raw = b'{"decision":false,"explaination":"fixture denial","mutating":true}'
        self.assertFalse(await self.send(request=request, justification=justification))
        self.assertEqual(self.calls, [])
        rows = {kind: row for kind, row in self.audit.rows}
        ingress = rows['model_ingress']
        self.assertEqual(ingress['request_bytes'],len(request))
        self.assertEqual(ingress['request_sha256'],hashlib.sha256(request).hexdigest())
        self.assertEqual(ingress['content'],'omitted')
        self.assertNotIn('request_base64',ingress)
        self.assertEqual(base64.b64decode(ingress['justification_base64']), justification)
        agent = rows['agent_request']
        self.assertEqual(agent['request_content'],'omitted')
        self.assertEqual(agent['request_sha256'],hashlib.sha256(self.checkbox.material[0].bound.request).hexdigest())
        self.assertEqual(agent['ingress_id'],ingress['ingress_id'])
        self.assertEqual(base64.b64decode(agent['justification_base64']), justification)
        self.assertEqual(self.checkbox.material[0].bound.justification, justification)
        self.assertEqual(json.loads(self.checkbox.material[0].bound.request)['body'].encode(), request)
        self.assertFalse(rows['checkbox_decision']['decision'])

    async def test_pre_effect_audit_failure_blocks_provider_and_redirect_is_not_followed(self):
        self.audit.fail='effect_intent'
        with self.assertRaises(OSError): await self.send()
        self.assertEqual(self.calls,[])
        self.audit.fail='model_http_request'
        with self.assertRaises(EffectUncertain): await self.send()
        self.assertEqual(self.calls,[])
        self.audit.fail=None; self.redirect=True
        with self.assertRaises(EffectUncertain): await self.send()
        self.assertEqual(len(self.calls),1)
        self.assertTrue(any(kind=='effect_uncertain' for kind,_ in self.audit.rows))

    async def test_sink_failure_is_uncertain_and_retry_gets_a_new_decision(self):
        async def failed(event):
            if event['type']=='chunk': raise OSError('sink lost')
        self.release.set()
        with self.assertRaises(EffectUncertain): await self.send(failed)
        self.assertTrue(any(kind=='effect_uncertain' for kind,_ in self.audit.rows))
        self.assertTrue(await self.send())
        self.assertEqual(len(self.checkbox.material),2); self.assertEqual(len(self.calls),2)

    async def test_done_delivery_failure_is_recorded_as_uncertain(self):
        self.release.set()
        async def failed(event):
            if event['type']=='done': raise OSError('final acknowledgement lost')
        with self.assertRaises(EffectUncertain): await self.send(failed)
        self.assertTrue(any(kind=='model_delivery_uncertain' for kind,_ in self.audit.rows))

    async def test_done_failure_and_uncertainty_audit_failure_remain_uncertain(self):
        self.release.set(); self.audit.fail='model_delivery_uncertain'
        async def failed(event):
            if event['type']=='done': raise OSError('final acknowledgement lost')
        with self.assertRaisesRegex(EffectUncertain, 'uncertainty could not be confirmed'):
            await self.send(failed)
        self.assertTrue(any(kind=='effect_result' for kind,_ in self.audit.rows))

    async def test_done_cancellation_is_audited_or_reported_uncertain(self):
        self.release.set()
        async def cancelled(event):
            if event['type']=='done': raise asyncio.CancelledError()
        with self.assertRaises(asyncio.CancelledError): await self.send(cancelled)
        self.assertTrue(any(kind=='model_delivery_uncertain' for kind,_ in self.audit.rows))
        self.audit.fail='model_delivery_uncertain'
        with self.assertRaises(EffectUncertain): await self.send(cancelled)


if __name__ == '__main__': unittest.main()
