"""Exercise the isolated governance-agent model exception and its boundary."""

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

import aiohttp
from aiohttp import web

from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditClient, CheckBoxAuditServer
from maple.governance_agent_model import GovernanceAgentModel, GovernanceAgentModelHTTP, GovernanceAgentRelay, _PURPOSE
from maple.model_relay import ModelRelayClient
from test_model_relay import Audit


class GovernanceAgentModelTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.audit_store=Audit(); self.audit=AuditLatch(self.audit_store); self.calls=[]
        async def provider(request):
            self.calls.append((await request.read(),request.headers.get('Authorization')))
            return web.Response(content_type='text/event-stream',body=(
                b'data: {"type":"response.completed","response":{"id":"fixture","object":"response",'
                b'"status":"completed","output":[]}}\n\n'))
        app=web.Application(client_max_size=1024*1024+1); app.router.add_post('/v1/responses',provider)
        self.provider=web.AppRunner(app); await self.provider.setup()
        site=web.TCPSite(self.provider,'127.0.0.1',0); await site.start()
        port=site._server.sockets[0].getsockname()[1]
        self.model=GovernanceAgentModel(self.audit,model='fixture-model',
            endpoint=f'http://127.0.0.1:{port}/v1/responses',token='fixture-secret',allow_loopback_fixture=True)
        self.relay=GovernanceAgentRelay(self.model,self.audit,agent_uid=os.getuid(),sandbox_uid=os.getuid()+1,
                                       allow_same_uid_fixture=True)
        self.socket=self.root/'model.sock'; self.server=await self.relay.listen(self.socket)
        self.bridge,self.site=await GovernanceAgentModelHTTP(ModelRelayClient(self.socket)).listen()
        self.url=f'http://127.0.0.1:{self.site._server.sockets[0].getsockname()[1]}/v1/responses'
        self.client=aiohttp.ClientSession(trust_env=False)

    async def asyncTearDown(self):
        await self.client.close(); await self.bridge.cleanup()
        self.server.close(); await self.server.wait_closed(); await self.provider.cleanup()

    async def test_internal_request_streams_and_is_audited_without_self_approval(self):
        body=b'{"model":"fixture-model","store":false,"truncation":"disabled",'
        body+=b'"input":"review the captured evidence"}'
        async with self.client.post(self.url,data=body,headers={'Content-Type':'application/json'}) as response:
            self.assertEqual(response.status,200)
            self.assertIn(b'response.completed',await response.read())
        self.assertEqual(self.calls,[(body,'Bearer fixture-secret')])
        kinds=[kind for kind,_ in self.audit_store.rows]
        self.assertIn('governance_agent_model_request',kinds)
        self.assertIn('governance_agent_model_intent',kinds)
        self.assertIn('model_http_response_chunk',kinds)
        self.assertIn('governance_agent_model_complete',kinds)
        captured=next(row for kind,row in self.audit_store.rows if kind=='governance_agent_model_request')
        self.assertEqual((captured['request_bytes'],captured['request_sha256'],captured['content'],
                          captured['capture_policy']),
                         (len(body),hashlib.sha256(body).hexdigest(),'omitted','metadata-v1'))
        self.assertNotIn('request_base64',captured)
        self.assertEqual(captured['principal'],'maple:governance-agent')
        sent=next(row for kind,row in self.audit_store.rows if kind=='model_http_request')
        self.assertEqual(sent['body_record'],'omitted_from_governance_agent_model_request')
        self.assertIsNone(sent['native_thread'])
        self.assertNotIn('fixture-secret',repr(self.audit_store.rows))
        self.assertNotIn('review the captured evidence',repr(self.audit_store.rows))
        self.assertNotIn(base64.b64encode(body).decode(),repr(self.audit_store.rows))
        self.assertNotIn('checkbox_decision',kinds)

    async def test_wrong_model_duplicate_json_and_client_credentials_are_refused(self):
        for body,headers in [(b'{"model":"other","store":false}',{}),
                             (b'{"model":"fixture-model","model":"fixture-model","store":false}',{}),
                             (b'{"model":"fixture-model","store":false,"tools":[{"type":"web_search"}]}',{}),
                             (b'{"model":"fixture-model","store":false,"tools":[{"type":"mcp"}]}',{}),
                             (b'{"model":"fixture-model","store":false,"tool_choice":{"type":"web_search"}}',{}),
                             (b'{"model":"fixture-model","store":false,"background":true}',{}),
                             (b'{"model":"fixture-model","store":true}',{}),
                             (b'{"model":"fixture-model"}',{}),
                             (b'{"model":"fixture-model","store":false,"conversation":"foreign"}',{}),
                             (b'{"model":"fixture-model","store":false,"prompt":{"id":"remote"}}',{}),
                             (b'{"model":"fixture-model","store":false,"truncation":"auto"}',{}),
                             (b'{"model":"fixture-model","store":false,"extra_body":{"truncate":true}}',{}),
                             (b'{"model":"fixture-model","store":false,"truncate":true}',{}),
                             (b'{"model":"fixture-model","store":false,"shift":true}',{}),
                             (b'{"model":"fixture-model","store":false,"input":[{"type":"item_reference",'
                              b'"id":"item-previous"}]}',{}),
                             (b'{"model":"fixture-model","store":false,"input":[{"type":"input_image",'
                              b'"image_url":"https://example.org/private"}]}',{}),
                             (b'{"model":"fixture-model","store":false,"input":[{"type":"input_file",'
                              b'"file_id":"file-other"}]}',{}),
                             (b'{"model":"fixture-model","store":false}',{'Authorization':'Bearer unexpected'})]:
            async with self.client.post(self.url,data=body,headers=headers) as response:
                self.assertEqual(response.status,403)
        self.assertEqual(self.calls,[])

    async def test_untrusted_socket_peer_cannot_use_the_exception(self):
        other=self.root/'other.sock'
        relay=GovernanceAgentRelay(self.model,self.audit,agent_uid=os.getuid()+2,sandbox_uid=os.getuid()+1)
        server=await relay.listen(other)
        bridge,site=await GovernanceAgentModelHTTP(ModelRelayClient(other)).listen()
        url=f'http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}/v1/responses'
        try:
            async with self.client.post(url,data=b'{"model":"fixture-model"}') as response:
                self.assertEqual(response.status,503)
            self.assertEqual(self.calls,[])
            self.assertTrue(any(kind=='governance_agent_model_peer_refused' for kind,_ in self.audit_store.rows))
        finally:
            await bridge.cleanup(); server.close(); await server.wait_closed()

    async def test_prior_function_arguments_must_be_one_unambiguous_json_value(self):
        def request(arguments):
            return json.dumps({'model':'fixture-model','store':False,'input':[
                {'type':'function_call','name':'exec_command','call_id':'fixture-call','arguments':arguments},
                {'type':'function_call_output','call_id':'fixture-call','output':'fixture result'}]}).encode()
        for arguments in ('{"cmd":"one"}{"cmd":"two"}', '{"cmd":"one","cmd":"two"}', ''):
            body=request(arguments)
            async with self.client.post(self.url,data=body,headers={'Content-Type':'application/json'}) as response:
                self.assertEqual(response.status,403)
            self.assertEqual(self.calls,[])
            captured=[row for kind,row in self.audit_store.rows if kind=='governance_agent_model_request'][-1]
            self.assertEqual(captured['request_sha256'],hashlib.sha256(body).hexdigest())
            self.assertEqual(captured['content'],'omitted')
        valid=request('{"cmd":"one"}')
        async with self.client.post(self.url,data=valid,headers={'Content-Type':'application/json'}) as response:
            self.assertEqual(response.status,200)
            await response.read()
        self.assertEqual(self.calls,[(valid,'Bearer fixture-secret')])

    async def test_raw_disclosure_is_explicit_and_reconstructs_original_request(self):
        self.relay.model=GovernanceAgentModel(self.audit,model='fixture-model',endpoint=self.model.endpoint,
            token='fixture-secret',allow_loopback_fixture=True,model_audit_capture='raw-v1')
        body=json.dumps({'model':'fixture-model','store':False,'input':'fixture \U0001f44b'},ensure_ascii=False).encode()
        async with self.client.post(self.url,data=body,headers={'Content-Type':'application/json'}) as response:
            self.assertEqual(response.status,200); await response.read()
        captured=next(row for kind,row in self.audit_store.rows if kind=='governance_agent_model_request')
        self.assertEqual((captured['capture_policy'],captured['content']),('raw-v1','raw'))
        self.assertEqual(base64.b64decode(captured['request_base64']),body)
        self.assertEqual(captured['request_sha256'],hashlib.sha256(body).hexdigest())
        sent=next(row for kind,row in self.audit_store.rows if kind=='model_http_request')
        self.assertEqual(sent['body_record'],'governance_agent_model_request')

    def test_invalid_disclosure_policy_is_rejected(self):
        with self.assertRaises(ValueError):
            GovernanceAgentModel(self.audit,model='fixture-model',endpoint=self.model.endpoint,
                                 allow_loopback_fixture=True,model_audit_capture='unknown')

    async def test_oversized_refusal_never_stores_raw_or_calls_provider(self):
        model=GovernanceAgentModel(self.audit,model='fixture-model',endpoint=self.model.endpoint,
            allow_loopback_fixture=True,model_audit_capture='raw-v1')
        emitted=[]
        async def emit(value): emitted.append(value)
        self.assertFalse(await model.call(principal='maple:governance-agent',request=b'x'*(1024*1024+1),
                                          justification=_PURPOSE.encode(),emit=emit))
        captured=next(row for kind,row in self.audit_store.rows if kind=='governance_agent_model_request')
        self.assertEqual(captured['content'],'omitted')
        self.assertNotIn('request_base64',captured)
        self.assertFalse(emitted[0]['decision']); self.assertEqual(self.calls,[])

    async def test_request_audit_failure_blocks_provider(self):
        self.audit_store.fail='governance_agent_model_request'
        body=b'{"model":"fixture-model","store":false}'
        async with self.client.post(self.url,data=body,headers={'Content-Type':'application/json'}) as response:
            self.assertEqual(response.status,503)
        self.assertTrue(self.audit.failed); self.assertEqual(self.calls,[])

    async def test_limit_sized_requests_fit_real_audit_transport_in_both_modes(self):
        prefix=b'{"model":"fixture-model","store":false,"input":"private-fixture-marker-7413-'; suffix=b'"}'
        body=prefix+b'x'*(1024*1024-len(prefix)-len(suffix))+suffix
        for mode in ('metadata-v1','raw-v1'):
            with self.subTest(mode=mode):
                class Sink(Audit):
                    async def record(self,kind,raw):
                        await super().record(kind,raw)
                        return len(self.rows)
                sink=Sink(); path=self.root/(mode+'-audit.sock')
                audit_server=await CheckBoxAuditServer(AuditLatch(sink),peer_uid=os.getuid()).listen(path)
                audit=AuditLatch(CheckBoxAuditClient(path,peer_uid=os.getuid()))
                model=GovernanceAgentModel(audit,model='fixture-model',endpoint=self.model.endpoint,
                    allow_loopback_fixture=True,model_audit_capture=mode)
                relay=GovernanceAgentRelay(model,audit,agent_uid=os.getuid(),sandbox_uid=os.getuid()+1,
                                           allow_same_uid_fixture=True)
                socket=self.root/(mode+'-model.sock'); server=await relay.listen(socket)
                bridge,site=await GovernanceAgentModelHTTP(ModelRelayClient(socket)).listen()
                url=f'http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}/v1/responses'
                try:
                    async with self.client.post(url,data=body,headers={'Content-Type':'application/json'}) as response:
                        kinds=[row.get('kind') for kind,row in sink.rows if kind=='checkbox_observation']
                        self.assertEqual(response.status,200,kinds); await response.read()
                    observations=[row for kind,row in sink.rows if kind=='checkbox_observation']
                    payloads=[base64.b64decode(row['raw_base64']) for row in observations]
                    captured=[json.loads(base64.b64decode(row['raw_base64'])) for row in observations
                              if row['kind']=='governance_agent_model_request']
                    self.assertEqual(len(captured),1)
                    self.assertEqual(captured[0]['request_sha256'],hashlib.sha256(body).hexdigest())
                    if mode=='raw-v1': self.assertEqual(base64.b64decode(captured[0]['request_base64']),body)
                    else:
                        self.assertNotIn('request_base64',captured[0])
                        self.assertNotIn(b'private-fixture-marker-7413',b''.join(payloads))
                        self.assertLess(sum(map(len,payloads)),32768)
                    self.assertFalse(audit.failed)
                finally:
                    await bridge.cleanup(); server.close(); await server.wait_closed()
                    audit_server.close(); await audit_server.wait_closed()

    def test_agent_cannot_share_the_sandbox_uid(self):
        with self.assertRaises(ValueError):
            GovernanceAgentRelay(self.model,self.audit,agent_uid=os.getuid(),sandbox_uid=os.getuid(),
                                 allow_same_uid_fixture=True)


if __name__=='__main__': unittest.main()
