"""Exercise principal-scoped, audited model relay sockets."""

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from aiohttp import web
from maple.audit_latch import AuditLatch
from maple.governed_model import GovernedModel
from maple.mediation import EffectUncertain
from maple.model_relay import ModelRelay, ModelRelayClient, _encode, _parse, _read, _write
from test_mediation import CheckBox, Loader


class Audit:
    def __init__(self): self.rows, self.fail, self.changed = [], None, asyncio.Event()
    async def record(self, kind, raw):
        if kind == self.fail: raise OSError('fixture audit failure')
        self.rows.append((kind,json.loads(raw))); self.changed.set()


@unittest.skipUnless(hasattr(asyncio,'start_unix_server'),'Unix sockets required')
class ModelRelayTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp=self.enterContext(tempfile.TemporaryDirectory()); self.path=Path(self.tmp)/'relay.sock'
        self.raw_audit,self.checkbox,self.calls=Audit(),CheckBox(),[]
        self.audit=AuditLatch(self.raw_audit)
        self.release=asyncio.Event(); self.fixture_response=None; self.fixture_json=None
        self.provider_waiting=asyncio.Event(); self.provider_disconnected=asyncio.Event()
        async def endpoint(request):
            body=await request.read()
            self.calls.append(body)
            mode=json.loads(body).get('input')
            if mode=='independent':
                return web.Response(body=b'independent reply',content_type='text/event-stream')
            if mode in ('abandon before headers','abandon during streaming'):
                try:
                    if mode=='abandon during streaming':
                        response=web.StreamResponse(headers={'Content-Type':'text/event-stream'})
                        await response.prepare(request)
                        await response.write(b'first')
                    self.provider_waiting.set()
                    await self.release.wait()
                    return web.Response()
                finally:
                    self.provider_disconnected.set()
            if self.fixture_json is not None:
                return web.Response(body=self.fixture_json,content_type='application/json')
            response=web.StreamResponse(headers={'Content-Type':'text/event-stream'}); await response.prepare(request)
            try:
                if self.fixture_response is not None:
                    for part in self.fixture_response: await response.write(part)
                else:
                    await response.write(b'first'); await self.release.wait(); await response.write(b'second')
                await response.write_eof()
            except ConnectionResetError: pass
            return response
        app=web.Application(); app.router.add_post('/v1/responses',endpoint)
        self.runner=web.AppRunner(app,handler_cancellation=True); await self.runner.setup()
        site=web.TCPSite(self.runner,'127.0.0.1',0); await site.start()
        port=site._server.sockets[0].getsockname()[1]
        model=GovernedModel(self.audit,Loader(self.audit),self.checkbox,endpoint=f'http://127.0.0.1:{port}/v1/responses',
                            token='fixture-secret',allow_loopback_fixture=True)
        self.relay=ModelRelay(model,self.audit,principal='owner@example.org')
        self.server=await self.relay.listen(self.path); self.client=ModelRelayClient(self.path)

    async def asyncTearDown(self):
        self.release.set(); self.server.close(); await self.server.wait_closed(); await self.runner.cleanup()

    async def test_approved_stream_preserves_bytes_and_binds_configured_principal(self):
        stream=self.client.stream('{"input":"Ω"}'.encode(),b'agent justification')
        start=await asyncio.wait_for(anext(stream),3); chunk=await asyncio.wait_for(anext(stream),3)
        self.assertEqual(start['type'],'start'); self.assertEqual(chunk,{'type':'chunk','data':b'first'})
        self.release.set(); rest=[item async for item in stream]
        self.assertEqual(rest[0],{'type':'chunk','data':b'second'}); self.assertEqual(rest[-1]['type'],'done')
        material=self.checkbox.material[0]
        self.assertEqual(material.bound.principal,'owner@example.org')
        self.assertEqual(material.bound.justification,b'agent justification')
        self.assertEqual(self.calls,['{"input":"Ω"}'.encode()])
        rows={kind:row for kind,row in self.raw_audit.rows}
        self.assertEqual(rows['model_relay_request']['relay_id'],rows['model_ingress']['correlation'])
        frame=_encode({'body':self.calls[0].decode('utf-8'),'justification':'agent justification','headers':()})
        observed=struct.pack('!I',len(frame))+frame
        self.assertEqual(rows['model_relay_request']['bytes'],len(observed))
        self.assertEqual(rows['model_relay_request']['sha256'],hashlib.sha256(observed).hexdigest())
        self.assertEqual(rows['model_relay_request']['content'],'omitted')
        self.assertNotIn('raw_base64',rows['model_relay_request'])
        self.assertEqual(rows['agent_request']['request_content'],'omitted')
        self.assertEqual(rows['agent_request']['request_sha256'],hashlib.sha256(material.bound.request).hexdigest())
        self.assertNotIn('fixture-secret',repr(self.raw_audit.rows))
        self.assertIn('effect_result',rows)

    async def test_cancelled_stream_records_completed_writes_and_propagates_cancellation(self):
        socket_path = str(Path(self.tmp) / 'cancellation.sock')
        handler_task = asyncio.get_running_loop().create_future()

        async def handle(reader, writer):
            handler_task.set_result(asyncio.current_task())
            await self.relay.handle(reader, writer)

        async with await asyncio.start_unix_server(handle, path=socket_path):
            stream = ModelRelayClient(socket_path).stream(b'{"input":"cancel after first chunk"}')
            try:
                self.assertEqual((await asyncio.wait_for(anext(stream), 3))['type'], 'start')
                self.assertEqual(await asyncio.wait_for(anext(stream), 3), {'type':'chunk','data':b'first'})
                task = await handler_task
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await asyncio.wait_for(task, 3)
            finally:
                await stream.aclose()

        failures = [row for kind, row in self.raw_audit.rows if kind == 'model_relay_failure']
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0]['type'], 'CancelledError')
        self.assertEqual(failures[0]['chunks_written'], 1)
        self.assertEqual(failures[0]['bytes_written'], len(b'first'))
        request_id = next(row['relay_id'] for kind, row in self.raw_audit.rows if kind == 'model_relay_request')
        self.assertEqual(failures[0]['relay_id'], request_id)

    async def assert_provider_disconnect(self, chunks):
        await asyncio.wait_for(self.provider_disconnected.wait(),3)
        async with asyncio.timeout(3):
            while True:
                self.raw_audit.changed.clear()
                failures=[row for kind,row in self.raw_audit.rows
                          if kind=='model_relay_failure' and row['type']=='PeerDisconnected']
                if failures: break
                await self.raw_audit.changed.wait()
        self.assertEqual(len(failures),1)
        failure=failures[0]
        self.assertEqual(failure['chunks_written'],chunks)
        self.assertEqual(failure['bytes_written'],chunks*len(b'first'))
        ingress=next(row['ingress_id'] for kind,row in self.raw_audit.rows
                     if kind=='model_ingress' and row['correlation']==failure['relay_id'])
        request_id=next(row['request_id'] for kind,row in self.raw_audit.rows
                        if kind=='model_http_request' and row['ingress_id']==ingress)
        self.assertTrue(any(kind=='effect_uncertain' and row['request_id']==request_id
                            for kind,row in self.raw_audit.rows))
        self.assertFalse(any(kind=='effect_result' and row['request_id']==request_id
                             for kind,row in self.raw_audit.rows))

    async def test_disconnected_client_releases_provider_before_headers(self):
        stream=self.client.stream(b'{"input":"abandon before headers"}')
        pending=asyncio.create_task(anext(stream))
        try:
            await asyncio.wait_for(self.provider_waiting.wait(),3)
            async with asyncio.timeout(3):
                independent=[event async for event in self.client.stream(b'{"input":"independent"}')]
            self.assertEqual([event['type'] for event in independent],['start','chunk','done'])
            self.assertEqual(independent[1]['data'],b'independent reply')
            self.assertFalse(self.provider_disconnected.is_set())
        finally:
            pending.cancel()
            await asyncio.gather(pending,return_exceptions=True)
            await stream.aclose()
        await self.assert_provider_disconnect(chunks=0)

    async def test_disconnected_client_releases_provider_during_streaming(self):
        stream=self.client.stream(b'{"input":"abandon during streaming"}')
        try:
            async with asyncio.timeout(3):
                self.assertEqual((await anext(stream))['type'],'start')
                self.assertEqual(await anext(stream),{'type':'chunk','data':b'first'})
        finally:
            await stream.aclose()
        await self.assert_provider_disconnect(chunks=1)

    async def test_untrusted_relay_is_rejected_before_sending_model_data(self):
        client=ModelRelayClient(self.path,peer_uid=os.getuid()+1)
        with self.assertRaises(EffectUncertain):
            _=[event async for event in client.stream(b'{"input":"fixture"}',b'fixture reason')]
        self.assertEqual(self.calls,[])

    async def test_response_reasoning_not_copied_into_relay_audit(self):
        reason=b'PRIVATE-REASONING-RELAY-FIXTURE'
        output=b'VISIBLE-RELAY-FIXTURE'
        def frame(kind, value):
            return (b'data: {"type":"response.'+kind+b'.delta","item_id":"id1",'
                    b'"output_index":0,"content_index":0,"sequence_number":1,"delta":"'+value+b'"}\n\n')
        raw=frame(b'reasoning_text',reason)+frame(b'output_text',output)
        self.fixture_response=[raw[:13],raw[13:]]
        events=[item async for item in self.client.stream(b'{"input":"original"}',b'agent reason')]
        self.assertEqual(b''.join(item['data'] for item in events if item['type']=='chunk'),raw)
        def inspect(value):
            if isinstance(value,dict):
                for item in value.values(): yield from inspect(item)
            elif isinstance(value,list):
                for item in value: yield from inspect(item)
            elif isinstance(value,str):
                yield value.encode()
                try: yield base64.b64decode(value,validate=True)
                except (ValueError,TypeError): pass
        retained=b'\n'.join(blob for _,row in self.raw_audit.rows for blob in inspect(row))
        self.assertNotIn(reason,retained); self.assertIn(output,retained)
        self.assertTrue(any(kind=='model_http_response_excluded' for kind,_ in self.raw_audit.rows))
        intents=[row for kind,row in self.raw_audit.rows if kind=='model_relay_send_intent']
        self.assertEqual(len(intents),2)
        self.assertGreater(intents[-1]['chunks_written'],0)
        self.assertEqual(intents[-1]['bytes_written'],sum(len(e['data']) for e in events if e['type']=='chunk'))

    async def test_json_response_preserves_worker_bytes_and_audits_visible_outcome(self):
        self.fixture_json=(b'{"status":"completed","output":['
            b'{"type":"reasoning","summary":[{"text":"PRIVATE-JSON-REASONING"}]},'
            b'{"type":"message","role":"assistant","status":"completed",'
            b'"content":[{"type":"output_text","text":"visible-json-result"}]},'
            b'{"type":"function_call","call_id":"call1","name":"exec","arguments":"action-json"}]}')
        events=[item async for item in self.client.stream(b'{"input":"original"}',b'agent reason')]
        self.assertEqual(b''.join(item['data'] for item in events if item['type']=='chunk'),self.fixture_json)
        retained=[base64.b64decode(row['raw_json_base64']) for kind,row in self.raw_audit.rows
                  if kind=='model_http_response_json_value']
        self.assertEqual(retained[0],b'"visible-json-result"')
        self.assertIn(b'action-json',retained[1])
        self.assertNotIn(b'PRIVATE-JSON-REASONING',b'\n'.join(retained))
        self.assertTrue(any(kind=='model_http_response_capture_incomplete' for kind,_ in self.raw_audit.rows))

    async def test_denial_and_claimed_principal_never_reach_provider(self):
        self.checkbox.raw=b'{"decision":false,"explaination":"fixture denial","mutating":true}'
        events=[item async for item in self.client.stream(b'{}',b'agent reason')]
        self.assertEqual(events,[{'decision':False,'reason':'fixture denial'}])
        reader,writer=await asyncio.open_unix_connection(self.path)
        try:
            await _write(writer,b'{"body":"{}","justification":"reason","headers":[],"principal":"other"}')
            response=_parse(await _read(reader))
            self.assertEqual(response['type'],'denied'); self.assertIs(response['decision'],False)
        finally: writer.close(); await writer.wait_closed()
        self.assertEqual(self.calls,[])

    async def test_direct_relay_rejects_unsupported_content_encoding(self):
        events=[item async for item in self.client.stream(b'{}',b'agent reason',headers=(('Content-Encoding','gzip'),))]
        self.assertEqual(events[0]['decision'],False); self.assertEqual(self.calls,[])

    async def test_checkbox_cannot_use_a_different_declared_audit_writer(self):
        class Gate:
            audit=Audit()
            async def review(self, material): return b'{}'
        with self.assertRaises(ValueError):
            GovernedModel(self.audit,Loader(self.audit),Gate(),endpoint='https://example.org/v1/responses')

    async def test_audit_failure_stops_stream_and_latches_service(self):
        self.raw_audit.fail='model_relay_send_outcome'
        stream=self.client.stream(b'{}',b'agent reason')
        self.assertEqual((await anext(stream))['type'],'start')
        with self.assertRaises(EffectUncertain): await anext(stream)
        self.assertTrue(self.relay.failed)
        with self.assertRaises(EffectUncertain):
            _=[item async for item in self.client.stream(b'{}',b'agent reason')]
        self.assertEqual(len(self.calls),1)

    async def test_partial_request_is_recorded_and_idle_client_times_out(self):
        with patch('maple.model_relay._READ_TIMEOUT',0.1):
            reader,writer=await asyncio.open_unix_connection(self.path)
            writer.write(struct.pack('!I',20)+b'partial'); await writer.drain()
            self.assertEqual(_parse(await asyncio.wait_for(_read(reader),2))['type'],'error')
            writer.close(); await writer.wait_closed()
        row=next(row for kind,row in self.raw_audit.rows if kind=='model_relay_request_partial')
        observed=struct.pack('!I',20)+b'partial'
        self.assertEqual(row['bytes'],len(observed))
        self.assertEqual(row['sha256'],hashlib.sha256(observed).hexdigest())
        self.assertEqual(row['content'],'omitted')
        self.assertNotIn('raw_base64',row)
        self.server.close(); await self.server.wait_closed(); self.path.unlink()
        release=asyncio.Event()
        async def stalled(reader,writer):
            try: await release.wait()
            finally: writer.close(); await writer.wait_closed()
        self.server=await asyncio.start_unix_server(stalled,path=str(self.path))
        try:
            with patch('maple.model_relay._IDLE_TIMEOUT',0.1):
                with self.assertRaises(EffectUncertain):
                    _=[item async for item in self.client.stream(b'{}',b'agent reason')]
        finally: release.set()

    async def test_pipeline_audit_failure_latches_relay_before_any_later_request(self):
        self.raw_audit.fail='model_http_response_chunk'
        stream=self.client.stream(b'{}',b'agent reason')
        self.assertEqual((await anext(stream))['type'],'start')
        with self.assertRaises(EffectUncertain): await anext(stream)
        self.assertTrue(self.relay.failed)
        self.raw_audit.fail=None
        with self.assertRaises(EffectUncertain):
            _=[item async for item in self.client.stream(b'{}',b'agent reason')]
        self.assertEqual(len(self.calls),1)

    async def test_checkbox_audit_failure_latches_before_model_execution(self):
        audit=self.audit
        class Gate:
            def __init__(self): self.audit=audit
            async def review(self, material):
                await self.audit.record('fixture_checkbox_call',b'{}')
                return b'{"decision":true,"explaination":"fixture","mutating":true}'
        self.relay.model.checkbox=Gate()
        self.raw_audit.fail='fixture_checkbox_call'
        with self.assertRaises(EffectUncertain):
            _=[item async for item in self.client.stream(b'{}',b'agent reason')]
        self.assertTrue(self.relay.failed); self.assertEqual(self.calls,[])
        self.raw_audit.fail=None
        with self.assertRaises(EffectUncertain):
            _=[item async for item in self.client.stream(b'{}',b'agent reason')]
        self.assertEqual(self.calls,[])

    async def test_malformed_or_out_of_order_responses_are_uncertain(self):
        self.server.close(); await self.server.wait_closed(); self.path.unlink()
        replies=iter(([b'{"type":"start"}'],[b'{"type":"done","request_id":"fake"}'],
                      [b'{"type":"start","status":200,"content_type":"text/event-stream"}',
                       b'{"type":"chunk","data_base64":"!"}']))
        async def fake(reader,writer):
            try:
                await _read(reader)
                for raw in next(replies): await _write(writer,raw)
            finally: writer.close(); await writer.wait_closed()
        self.server=await asyncio.start_unix_server(fake,path=str(self.path))
        for _ in range(3):
            with self.assertRaises(EffectUncertain):
                _=[item async for item in self.client.stream(b'{}',b'agent reason')]


if __name__ == '__main__': unittest.main()
