"""Exercise the principal-bound GitHub socket and uncertain outcomes."""

import asyncio
import base64
import json
import os
from pathlib import Path
import tempfile
import unittest

from aiohttp import web

from maple.audit_latch import AuditLatch
from maple.github_relay import GitHubRelay, GitHubRelayClient
from maple.github_repository import GitHubRepository
from maple.mediation import EffectUncertain
from maple.model_relay import _encode, _parse, _read, _write
from test_mediation import CheckBox, Loader
from test_model_relay import Audit


@unittest.skipUnless(hasattr(asyncio,'start_unix_server'),'Unix sockets required')
class GitHubRelayTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        root=Path(self.enterContext(tempfile.TemporaryDirectory())); self.path=root/'github.sock'
        self.raw=Audit(); self.audit=AuditLatch(self.raw); self.gate=CheckBox(); self.calls=[]
        async def endpoint(request):
            self.calls.append((request.method,request.raw_path,await request.read()))
            return web.json_response({'sha':'fixture'})
        app=web.Application(); app.router.add_route('*','/{path:.*}',endpoint)
        self.runner=web.AppRunner(app); await self.runner.setup()
        site=web.TCPSite(self.runner,'127.0.0.1',0); await site.start()
        port=site._server.sockets[0].getsockname()[1]; self.origin=f'http://127.0.0.1:{port}'
        self.server=await self.make_server(self.audit)
        self.client=GitHubRelayClient(self.path)

    async def make_server(self,audit):
        repo=GitHubRepository(audit,Loader(audit),self.gate,owner='owner',repository='workspace',
                              token='fixture-secret',origin=self.origin,allow_loopback_fixture=True)
        return await GitHubRelay(repo,audit,principal='owner@example.org',allow_unretained_fixture=True).listen(self.path)

    async def asyncTearDown(self):
        self.server.close(); await self.server.wait_closed(); await self.runner.cleanup()

    async def call(self):
        return await self.client.request(method='PUT',path='contents/a',body=b'{"content":"eA=="}',
                                         justification=b'agent reason')

    async def test_principal_and_justification_are_bound_before_effect(self):
        result=await self.call()
        self.assertTrue(result['decision']); self.assertEqual(result['response']['status'],200)
        self.assertEqual(json.loads(base64.b64decode(result['response']['body_base64'])),{'sha':'fixture'})
        self.assertEqual(self.calls,[('PUT','/repos/owner/workspace/contents/a',b'{"content":"eA=="}')])
        self.assertEqual(self.gate.material[0].bound.principal,'owner@example.org')
        self.assertEqual(self.gate.material[0].bound.justification,b'agent reason')
        self.assertNotIn('fixture-secret',repr(result)); self.assertNotIn('fixture-secret',repr(self.raw.rows))
        kinds=[kind for kind,_ in self.raw.rows]
        self.assertLess(kinds.index('github_relay_request'),kinds.index('checkbox_decision'))
        self.assertLess(kinds.index('checkbox_decision'),kinds.index('github_http_request'))
        self.assertLess(kinds.index('github_http_response'),kinds.index('github_relay_send_intent'))

    async def test_denied_and_forged_principal_requests_do_not_reach_github(self):
        self.gate.raw=b'{"decision":false,"explaination":"fixture denied","mutating":true}'
        self.assertEqual(await self.call(),{'decision':False,'reason':'fixture denied'})
        reader,writer=await asyncio.open_unix_connection(self.path)
        try:
            await _write(writer,_encode({'request_id':'forged','method':'GET','path':'contents/a','body_base64':'',
                'justification_base64':_b64(b'reason'),'principal':'other@example.org'}))
            self.assertEqual(_parse(await _read(reader))['decision'],False)
        finally:
            writer.close(); await writer.wait_closed()
        reader,writer=await asyncio.open_unix_connection(self.path)
        try:
            await _write(writer,_encode({'request_id':'forged-session','method':'GET','path':'contents/a',
                'body_base64':'','native_session_id':'00000000-0000-4000-8000-000000000002'}))
            self.assertEqual(_parse(await _read(reader))['decision'],False)
        finally:
            writer.close(); await writer.wait_closed()
        self.assertEqual(self.calls,[]); self.assertEqual(len(self.gate.material),1)

    async def test_unconfirmed_effect_is_retried_with_a_fresh_decision(self):
        self.raw.fail='github_relay_send_intent'
        with self.assertRaises(EffectUncertain): await self.call()
        self.assertEqual(len(self.calls),1)
        self.server.close(); await self.server.wait_closed(); self.path.unlink()
        self.raw=Audit(); self.audit=AuditLatch(self.raw); self.server=await self.make_server(self.audit)
        self.assertTrue((await self.call())['decision'])
        self.assertEqual(len(self.calls),2); self.assertEqual(len(self.gate.material),2)

    async def test_unretained_fixture_cannot_claim_review_provenance(self):
        result=await self.client.request(method='POST',path='git/commits',body=b'{}',
                                         justification=b'agent reason',provenance={'tree':'source','base':'base'})
        self.assertFalse(result['decision']); self.assertIn('unavailable',result['reason'])
        self.assertEqual(self.calls,[]); self.assertEqual(self.gate.material,[])

    async def test_untrusted_relay_peer_receives_no_request(self):
        client=GitHubRelayClient(self.path,peer_uid=os.getuid()+1)
        with self.assertRaises(EffectUncertain):
            await client.request(method='GET',path='pulls',body=b'')
        self.assertEqual(self.calls,[]); self.assertEqual(self.gate.material,[])


def _b64(value): return base64.b64encode(value).decode('ascii')


if __name__=='__main__': unittest.main()
