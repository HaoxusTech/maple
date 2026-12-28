"""Check the loopback Responses bridge with the actual governed relay."""

import asyncio
import gzip
from pathlib import Path
import tempfile
import unittest

import aiohttp
from aiohttp import web

from maple.audit_latch import AuditLatch
from maple.governed_model import GovernedModel
from maple.model_http import ModelHTTP
from maple.model_relay import ModelRelay, ModelRelayClient
from test_mediation import CheckBox, Loader
from test_model_relay import Audit


@unittest.skipUnless(hasattr(asyncio,'start_unix_server'),'Unix sockets required')
class ModelHTTPTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp=self.enterContext(tempfile.TemporaryDirectory()); self.release=asyncio.Event()
        self.calls=[]; self.gate=CheckBox(); self.audit=AuditLatch(Audit()); self.mode='normal'
        async def endpoint(request):
            self.calls.append((await request.read(),request.headers.get('X-Codex-Turn-Metadata'),
                               request.headers.get('X-Maple-Justification'),request.headers.get('X-Ignore')))
            if self.mode=='error': return web.Response(status=429,body=b'provider busy')
            if self.mode=='unclassified_batch':
                unknown=b'data: {"type":"unknown","secret":"private fixture"}\n\n'
                visible=(b'data: {"type":"response.output_text.delta","item_id":"item-1",'
                         b'"output_index":0,"content_index":0,"delta":"visible","model":"local-qwen"}\n\n')
                return web.Response(body=unknown*100+visible+unknown*2,content_type='text/event-stream')
            response=web.StreamResponse(headers={'Content-Type':'text/event-stream'}); await response.prepare(request)
            try:
                await response.write(b'first')
                if self.mode=='disconnect':
                    request.transport.abort(); return response
                await self.release.wait(); await response.write(b'second'); await response.write_eof()
            except ConnectionResetError: pass
            return response
        app=web.Application(); app.router.add_post('/v1/responses',endpoint)
        self.provider=web.AppRunner(app); await self.provider.setup()
        site=web.TCPSite(self.provider,'127.0.0.1',0); await site.start()
        port=site._server.sockets[0].getsockname()[1]
        model=GovernedModel(self.audit,Loader(self.audit),self.gate,endpoint=f'http://127.0.0.1:{port}/v1/responses',
                            allow_loopback_fixture=True)
        path=Path(self.tmp)/'model.sock'
        self.relay=await ModelRelay(model,self.audit,principal='owner@example.org').listen(path)
        self.bridge,self.site=await ModelHTTP(ModelRelayClient(path)).listen()
        self.url=f'http://127.0.0.1:{self.site._server.sockets[0].getsockname()[1]}/v1/responses'
        self.client=aiohttp.ClientSession(trust_env=False)

    async def asyncTearDown(self):
        self.release.set(); await self.client.close(); await self.bridge.cleanup()
        self.relay.close(); await self.relay.wait_closed(); await self.provider.cleanup()

    async def test_streams_exact_model_bytes_after_review(self):
        body='{"input":"Ω"}'.encode()
        headers={'X-Maple-Justification':'agent reason','Content-Type':'application/json',
                 'X-Codex-Turn-Metadata':'fixture metadata','Connection':'keep-alive, X-Ignore','X-Ignore':'fixture'}
        async with self.client.post(self.url,data=body,headers=headers) as response:
            self.assertEqual(response.status,200)
            self.assertEqual(await asyncio.wait_for(response.content.readexactly(5),3),b'first')
            self.release.set(); self.assertEqual(await response.read(),b'second')
        self.assertEqual(self.calls,[(body,'fixture metadata',None,None)])
        ingress=next(row for kind,row in self.audit.writer.rows if kind=='model_ingress')
        self.assertIn(['X-Ignore','fixture'],ingress['headers'])
        sent=next(row for kind,row in self.audit.writer.rows if kind=='model_http_request')
        self.assertIn(['X-Codex-Turn-Metadata','fixture metadata'],sent['headers'])
        self.assertFalse(any(name.lower() in ('x-ignore','x-maple-justification','authorization')
                             for name,_ in sent['headers']))
        self.assertEqual(self.gate.material[0].bound.justification,b'agent reason')
        self.assertEqual(self.gate.material[0].bound.principal,'owner@example.org')

    async def test_unclassified_batch_preserves_governed_stream_and_audit_order(self):
        self.mode='unclassified_batch'
        unknown=b'data: {"type":"unknown","secret":"private fixture"}\n\n'
        visible=(b'data: {"type":"response.output_text.delta","item_id":"item-1",'
                 b'"output_index":0,"content_index":0,"delta":"visible","model":"local-qwen"}\n\n')
        async with self.client.post(self.url,data=b'{"model":"local-qwen"}',
                                    headers={'Content-Type':'application/json'}) as response:
            self.assertEqual(response.status,200)
            self.assertEqual(await response.read(),unknown*100+visible+unknown*2)
        rows=[(kind,row) for kind,row in self.audit.writer.rows if kind in
              ('model_http_response_capture_gap','model_http_response_event')]
        event=next(index for index,(kind,_) in enumerate(rows) if kind=='model_http_response_event')
        self.assertEqual(sum(len(row['frame_bytes']) for kind,row in rows[:event]),100)
        self.assertEqual(sum(len(row['frame_bytes']) for kind,row in rows[event+1:]),2)
        self.assertEqual([length for kind,row in rows if kind=='model_http_response_capture_gap'
                          for length in row['frame_bytes']],[len(unknown)]*102)
        self.assertNotIn('private fixture',repr(self.audit.writer.rows))
        self.assertEqual(len(self.gate.material),1)

    async def test_unclassified_batch_audit_failure_stops_stream_before_content(self):
        self.mode='unclassified_batch'
        self.audit.writer.fail='model_http_response_capture_gap'
        async with self.client.post(self.url,data=b'{"model":"local-qwen"}',
                                    headers={'Content-Type':'application/json'}) as response:
            self.assertEqual(response.status,200)
            try:
                observed=await asyncio.wait_for(response.content.readany(),5)
            except aiohttp.ClientPayloadError:
                observed=b''
            self.assertEqual(observed,b'')
        self.assertTrue(self.audit.failed)

    async def test_no_justification_still_goes_through_review(self):
        self.gate.raw=b'{"decision":true,"explaination":"","mutating":true}'
        self.release.set()
        async with self.client.post(self.url,data=b'{}',headers={'Content-Type':'application/json'}) as response:
            self.assertEqual(response.status,200)
            self.assertEqual(await response.read(),b'firstsecond')
        self.assertEqual(self.gate.material[0].bound.justification,b'')
        self.assertEqual(self.calls[0][0],b'{}')

    async def test_client_auth_does_not_call_provider(self):
        async with self.client.post(self.url,data=b'{}',headers={'X-Maple-Justification':'reason',
                                    'Content-Type':'application/json',
                                    'Authorization':'Bearer user-value'}) as response:
            self.assertEqual(response.status,403)
        self.assertEqual(self.gate.material,[]); self.assertEqual(self.calls,[])

    async def test_ambiguous_justification_and_query_parameters_are_refused(self):
        duplicate=[('X-Maple-Justification','one'),('X-Maple-Justification','two')]
        async with self.client.post(self.url,data=b'{}',headers=duplicate) as response:
            self.assertEqual(response.status,400)
        async with self.client.post(self.url+'?unsupported=1',data=b'{}',
                                    headers={'X-Maple-Justification':'reason'}) as response:
            self.assertEqual(response.status,400)
        self.assertEqual(self.gate.material,[]); self.assertEqual(self.calls,[])

    async def test_compressed_request_is_refused_without_reaching_the_relay(self):
        headers={'X-Maple-Justification':'reason','Content-Type':'application/json','Content-Encoding':'gzip'}
        async with self.client.post(self.url,data=gzip.compress(b'{"input":"fixture"}'),headers=headers) as response:
            self.assertEqual(response.status,415)
            self.assertEqual(await response.json(),{'decision':False,'reason':'Content encoding is unsupported.'})
        self.assertEqual(self.gate.material,[]); self.assertEqual(self.calls,[])

    async def test_governor_denial_returns_required_object_without_model_call(self):
        self.gate.raw=b'{"decision":false,"explaination":"fixture denial","mutating":true}'
        async with self.client.post(self.url,data=b'{}',headers={'X-Maple-Justification':'reason',
                                    'Content-Type':'application/json'}) as response:
            self.assertEqual(response.status,403)
            self.assertEqual(await response.json(),{'decision':False,'reason':'fixture denial'})
        self.assertEqual(self.calls,[])

    async def test_provider_error_status_and_body_are_returned_after_approval(self):
        self.mode='error'
        async with self.client.post(self.url,data=b'{}',headers={'X-Maple-Justification':'reason',
                                    'Content-Type':'application/json'}) as response:
            self.assertEqual(response.status,429); self.assertEqual(await response.read(),b'provider busy')
        self.assertEqual(len(self.gate.material),1)

    async def test_interrupted_upstream_does_not_finish_the_http_stream(self):
        self.mode='disconnect'
        async with self.client.post(self.url,data=b'{}',headers={'X-Maple-Justification':'reason',
                                    'Content-Type':'application/json'}) as response:
            with self.assertRaises(aiohttp.ClientPayloadError): await response.read()

if __name__ == '__main__': unittest.main()
