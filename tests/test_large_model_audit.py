"""Model-size boundaries through the real local review and audit transports."""

import asyncio
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest

import aiohttp
from aiohttp import web

from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditClient, CheckBoxAuditServer
from maple.checkbox_transport import CheckBoxClient, CheckBoxServer
from maple.development_reviewer import DevelopmentReviewer, DevelopmentRules
from maple.governed_model import GovernedModel
from maple.model_http import ModelHTTP
from maple.model_limits import MAX_REQUEST_BYTES
from maple.model_relay import ModelRelay, ModelRelayClient


class Sink:
    def __init__(self): self.rows=[]
    async def record(self,kind,raw):
        self.rows.append((kind,json.loads(raw)))
        return len(self.rows)


@unittest.skipUnless(hasattr(asyncio,'start_unix_server'),'Unix sockets required')
class LargeModelAuditTest(unittest.IsolatedAsyncioTestCase):
    async def test_full_size_ascii_and_unicode_are_reviewed_and_audited(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); sink=Sink(); servers=[]; calls=[]
            async def provider(request):
                calls.append(await request.read())
                return web.json_response({'status':'completed','output':[]})
            app=web.Application(client_max_size=MAX_REQUEST_BYTES+1)
            app.router.add_post('/v1/responses',provider)
            runner=web.AppRunner(app); await runner.setup()
            site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
            port=site._server.sockets[0].getsockname()[1]
            try:
                audit_path=root/'audit.sock'
                servers.append(await CheckBoxAuditServer(AuditLatch(sink),peer_uid=os.getuid()).listen(audit_path))
                audit=AuditLatch(CheckBoxAuditClient(audit_path,peer_uid=os.getuid()))
                rules=DevelopmentRules(audit)
                class Reviewer:
                    def __init__(self): self.audit=audit; self.allowed=True; self.requests=[]
                    async def review(self,material):
                        self.requests.append(material.bound.request)
                        if self.allowed: return await DevelopmentReviewer(audit).review(material)
                        return b'{"decision":false,"explaination":"fixture denial","mutating":false}'
                reviewer=Reviewer(); path=root/'checkbox.sock'
                servers.append(await CheckBoxServer(reviewer,rules,audit,peer_uid=os.getuid()).listen(path))
                checkbox=CheckBoxClient(path,audit,peer_uid=os.getuid())
                model=GovernedModel(audit,checkbox,checkbox,endpoint=f'http://127.0.0.1:{port}/v1/responses',
                                    allow_loopback_fixture=True)
                path=root/'model.sock'
                servers.append(await ModelRelay(model,audit,principal='fixture@example.org').listen(path))
                client=ModelRelayClient(path,peer_uid=os.getuid())
                prefix=b'{"input":"'; suffix=b'"}'
                ascii_body=prefix+b'x'*(MAX_REQUEST_BYTES-len(prefix)-len(suffix))+suffix
                unicode_body=prefix+'\U0001f600'.encode()*((MAX_REQUEST_BYTES-len(prefix)-len(suffix))//4)+suffix
                self.assertEqual(len(ascii_body),MAX_REQUEST_BYTES)
                self.assertEqual(len(unicode_body),MAX_REQUEST_BYTES)
                for allow in (True,False):
                    reviewer.allowed=allow
                    for body in (ascii_body,unicode_body):
                        model.model_audit_capture='raw-v1' if allow and body is unicode_body else 'metadata-v1'
                        events=[event async for event in client.stream(body,b'fixture reason')]
                        if allow: self.assertEqual(events[-1]['type'],'done')
                        else: self.assertEqual(events,[{'decision':False,'reason':'fixture denial'}])
                        self.assertEqual(json.loads(reviewer.requests[-1])['body'].encode(),body)
                        self.assertFalse(audit.failed)
                self.assertEqual(calls,[ascii_body,unicode_body])
                reviews_before=len(reviewer.requests)
                rejected=[event async for event in client.stream(ascii_body+b' ')]
                self.assertEqual(rejected,[{'decision':False,'reason':'Invalid model request'}])
                self.assertEqual(len(reviewer.requests),reviews_before)
                self.assertEqual(calls,[ascii_body,unicode_body])
                self.assertFalse(audit.failed)
                observations=[]
                for kind,envelope in sink.rows:
                    if kind=='checkbox_observation':
                        observations.append((envelope['kind'],json.loads(base64.b64decode(envelope['raw_base64']))))
                requests=[row for kind,row in observations if kind=='agent_request']
                sent=[row for kind,row in observations if kind=='checkbox_transport_request']
                received=[row for kind,row in observations if kind=='checkbox_server_request'
                          and row.get('request_class')=='model']
                self.assertEqual((len(requests),len(sent),len(received)),(4,4,4))
                for index,(saved,reviewed) in enumerate(zip(requests,reviewer.requests)):
                    self.assertEqual(saved['request_content'],'chunked_pending' if index==1 else 'omitted')
                    self.assertNotIn('request_base64',saved)
                    self.assertEqual(saved['request_sha256'],hashlib.sha256(reviewed).hexdigest())
                    self.assertEqual(base64.b64decode(saved['justification_base64']),b'fixture reason')
                    if index==1:
                        chunks=[row for kind,row in observations
                                if kind=='model_disclosure_chunk' and row['request_id']==saved['request_id']]
                        completed=[row for kind,row in observations
                                   if kind=='model_disclosure_complete' and row['request_id']==saved['request_id']]
                        assembled=b''.join(base64.b64decode(row['data_base64']) for row in chunks)
                        self.assertEqual(assembled,reviewed)
                        self.assertEqual([row['offset'] for row in chunks],
                                         list(range(0,len(reviewed),len(base64.b64decode(chunks[0]['data_base64'])))))
                        self.assertEqual(len(completed),1)
                        self.assertEqual(completed[0]['sha256'],hashlib.sha256(reviewed).hexdigest())
                self.assertTrue(all(row['content']=='omitted' and 'raw_base64' not in row for row in received))
                for outbound,inbound in zip(sent,received):
                    self.assertEqual((outbound['request_id'],outbound['bytes'],outbound['sha256']),
                                     (inbound['request_id'],inbound['bytes'],inbound['sha256']))
                self.assertEqual(sum(kind=='checkbox_decision' for kind,_ in observations),4)
                self.assertEqual(sum(kind=='model_http_request' for kind,_ in observations),2)
                # A disconnected oversized, unclassified frame must not latch
                # audit while trying to retain a too-large partial observation.
                reader,writer=await asyncio.open_unix_connection(root/'checkbox.sock')
                partial=b'x'*(1024*1024+16)
                header=struct.pack('!I',len(partial)+1)
                writer.write(header+partial); await writer.drain()
                writer.close(); await writer.wait_closed()
                async with asyncio.timeout(5):
                    while not any(kind=='checkbox_observation' and value['kind']=='checkbox_server_request_partial'
                                  for kind,value in sink.rows):
                        await asyncio.sleep(.01)
                partial_envelope=next(value for kind,value in sink.rows if kind=='checkbox_observation'
                                      and value['kind']=='checkbox_server_request_partial')
                saved=json.loads(base64.b64decode(partial_envelope['raw_base64']))
                self.assertEqual((saved['content'],saved['reason']),('omitted','size_limit'))
                self.assertEqual(saved['sha256'],hashlib.sha256(header+partial).hexdigest())
                self.assertFalse(audit.failed)
                reviewer.allowed=True
                resumed=[event async for event in client.stream(b'{}')]
                self.assertEqual(resumed[-1]['type'],'done')
                bridge,site=await ModelHTTP(client).listen()
                try:
                    endpoint=f'http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}/v1/responses'
                    async with aiohttp.ClientSession() as http:
                        async with http.post(endpoint,data=io.BytesIO(unicode_body),headers={'Content-Type':'application/json'}) as response:
                            self.assertEqual(response.status,200)
                            await response.read()
                        self.assertEqual(calls[-1],unicode_body)
                        before=len(calls)
                        async with http.post(endpoint,data=io.BytesIO(unicode_body+b' '),headers={'Content-Type':'application/json'}) as response:
                            self.assertEqual(response.status,413)
                            error=(await response.json())['error']
                            self.assertEqual(error['code'],'maple_request_too_large')
                            self.assertIn('native context compaction',error['message'])
                        self.assertEqual(len(calls),before)
                        self.assertFalse(audit.failed)
                finally:
                    await bridge.cleanup()
            finally:
                for server in servers: server.close(); await server.wait_closed()
                await runner.cleanup()


if __name__=='__main__': unittest.main()
