"""Run the credential-free repository command through the governed relay."""

import asyncio
import sys
from pathlib import Path
import tempfile
import unittest

from aiohttp import web

from maple.audit_latch import AuditLatch
from maple.github_relay import GitHubRelay
from maple.github_repository import GitHubRepository
from test_mediation import CheckBox, Loader
from test_model_relay import Audit


@unittest.skipUnless(hasattr(asyncio,'start_unix_server'),'Unix sockets required')
class GitHubAPICommandTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        root=Path(self.enterContext(tempfile.TemporaryDirectory())); self.path=root/'github.sock'
        self.raw=Audit(); self.audit=AuditLatch(self.raw); self.gate=CheckBox(); self.calls=[]; self.status=200
        async def endpoint(request):
            self.calls.append((request.method,request.raw_path,await request.read()))
            return web.Response(status=self.status,body=b'{"sha":"fixture"}\n',headers={'ETag':'"fixture"'})
        app=web.Application(); app.router.add_route('*','/{path:.*}',endpoint)
        self.runner=web.AppRunner(app); await self.runner.setup()
        site=web.TCPSite(self.runner,'127.0.0.1',0); await site.start()
        port=site._server.sockets[0].getsockname()[1]
        repo=GitHubRepository(self.audit,Loader(self.audit),self.gate,owner='owner',repository='workspace',
            token='fixture-secret',origin=f'http://127.0.0.1:{port}',allow_loopback_fixture=True)
        self.server=await GitHubRelay(repo,self.audit,principal='owner@example.org',allow_unretained_fixture=True).listen(self.path)

    async def asyncTearDown(self):
        self.server.close(); await self.server.wait_closed(); await self.runner.cleanup()

    async def command(self,*args,body=None):
        process=await asyncio.create_subprocess_exec(sys.executable,'-m','scripts.github_api','--socket',str(self.path),
            '--method','PATCH','--path','issues/1',*args,stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        output,error=await asyncio.wait_for(process.communicate(body),5)
        return process.returncode,output,error

    async def test_exact_body_and_agent_justification_reach_governed_relay(self):
        code,output,error=await self.command('--justification','agent reason','--body-stdin','--headers',
                                              body=b'{"message":"update"}')
        self.assertEqual(code,0); self.assertEqual(output,b'{"sha":"fixture"}\n')
        self.assertIn(b'GitHub HTTP 200',error); self.assertIn(b'ETag',error)
        self.assertNotIn(b'fixture-secret',output+error)
        self.assertEqual(self.calls,[('PATCH','/repos/owner/workspace/issues/1',b'{"message":"update"}')])
        self.assertEqual(self.gate.material[0].bound.justification,b'agent reason')

    async def test_denial_and_oversized_optional_reason_do_not_reach_github(self):
        self.gate.raw=b'{"decision":false,"explaination":"fixture denied","mutating":true}'
        code,output,error=await self.command('--justification','agent reason')
        self.assertEqual(code,3); self.assertEqual(output,b''); self.assertIn(b'fixture denied',error)
        code,output,error=await self.command('--justification','x'*8193)
        self.assertEqual(code,2); self.assertEqual(output,b''); self.assertEqual(self.calls,[])

    async def test_request_without_justification_goes_through_review(self):
        self.gate.raw=b'{"decision":true,"explaination":"","mutating":true}'
        code,output,error=await self.command('--body-stdin',body=b'{"message":"update"}')
        self.assertEqual(code,0); self.assertEqual(output,b'{"sha":"fixture"}\n')
        self.assertEqual(self.gate.material[0].bound.justification,b'')
        self.assertEqual(len(self.calls),1)

    async def test_non_success_http_status_preserves_observed_body(self):
        self.status=404
        code,output,error=await self.command('--justification','agent reason')
        self.assertEqual(code,1); self.assertEqual(output,b'{"sha":"fixture"}\n')
        self.assertIn(b'GitHub HTTP 404',error)

    async def test_invalid_source_labels_and_ids_stop_before_relay(self):
        for values in (('--source','tree=one','--source','tree=two'),
                       ('--source','unknown=one'),('--source','tree='),
                       ('--source','tree=same','--source','base=same')):
            with self.subTest(values=values):
                code,output,error=await self.command('--justification','agent reason',*values)
                self.assertEqual(code,2); self.assertEqual(output,b'')
                self.assertIn(b'Retained sources',error)
        self.assertEqual(self.calls,[]); self.assertEqual(self.gate.material,[])


if __name__=='__main__': unittest.main()
