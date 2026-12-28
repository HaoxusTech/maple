"""Exercise authenticated rules notifications and GitHub gateway access."""

import asyncio
import hashlib
import hmac
import json
import os
import sys
import tempfile
import unittest

from aiohttp import ClientSession, web

from maple.github_rules_gateway import GitHubRulesClient, GitHubRulesGateway
from maple.github_rules_webhook import RulesSignal, RulesWebhook


class Audit:
    def __init__(self): self.events=[]
    async def record(self,kind,raw): self.events.append((kind,raw))


class RulesGatewayTest(unittest.IsolatedAsyncioTestCase):
    async def test_ignored_notification_requires_a_confirmed_audit_record(self):
        class FailingAudit(Audit):
            async def record(self,kind,raw):
                if kind=='github_rules_webhook_ignored': raise OSError('audit unavailable')
                await super().record(kind,raw)
        audit=FailingAudit(); signal=RulesSignal(); secret=b'fixture-secret-'*3
        hook=RulesWebhook(audit,signal,repository_id=42,branch='main',secret=secret)
        runner,site=await hook.listen(host='127.0.0.1',port=0)
        port=site._server.sockets[0].getsockname()[1]
        body=json.dumps({'repository':{'id':42}}).encode()
        signature='sha256='+hmac.new(secret,body,hashlib.sha256).hexdigest()
        try:
            with self.assertLogs('aiohttp.server',level='ERROR'):
                async with ClientSession() as session:
                    async with session.post(f'http://127.0.0.1:{port}/github/rules',data=body,
                            headers={'X-GitHub-Event':'ping','X-Hub-Signature-256':signature}) as response:
                        self.assertEqual(response.status,500)
            self.assertEqual(signal.generation,0)
        finally:
            await runner.cleanup()

    async def test_gateway_allows_only_fixed_repository_rules_reads(self):
        audit=Audit(); signal=RulesSignal(); calls=[]
        async def handler(request):
            calls.append((request.path,request.headers.get('Authorization'),
                          request.headers.get('X-GitHub-Api-Version')))
            return web.json_response({'name':'main','commit':{'sha':'a'*40}})
        app=web.Application(); app.router.add_get('/repos/owner/rules/branches/main',handler)
        runner=web.AppRunner(app); await runner.setup()
        site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
        port=site._server.sockets[0].getsockname()[1]
        with tempfile.TemporaryDirectory() as directory:
            path=os.path.join(directory,'rules.sock')
            gateway=GitHubRulesGateway(audit,owner='owner',repository='rules',branch='main',
                token='fixture-token',peer_uid=os.getuid(),origin=f'http://127.0.0.1:{port}',
                allow_loopback_fixture=True,signal=signal)
            server=await gateway.listen(path)
            try:
                client=GitHubRulesClient(path,peer_uid=os.getuid())
                self.assertEqual(json.loads(await client.get('branches/main'))['name'],'main')
                self.assertEqual(await client.generation(),0)
                signal.wake(); self.assertEqual(await client.generation(),1)
                with self.assertRaises(ValueError): await client.get('issues/1')
                self.assertEqual(len(calls),1)
                self.assertEqual(calls[0][2],'2022-11-28')
                self.assertNotIn(b'fixture-token',b''.join(raw for _,raw in audit.events))
            finally:
                server.close(); await server.wait_closed(); await runner.cleanup()

    @unittest.skipUnless(os.getuid()==0, 'distinct UID fixture requires root')
    async def test_gateway_rejects_another_uid_with_access_to_the_socket(self):
        audit=Audit(); calls=[]
        async def handler(request):
            calls.append(request.path)
            return web.json_response({'name':'main'})
        app=web.Application(); app.router.add_get('/repos/owner/rules/branches/main',handler)
        runner=web.AppRunner(app); await runner.setup()
        site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
        port=site._server.sockets[0].getsockname()[1]
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory,0o755); path=os.path.join(directory,'rules.sock')
            gateway=GitHubRulesGateway(audit,owner='owner',repository='rules',branch='main',
                token='fixture-token',peer_uid=10001,origin=f'http://127.0.0.1:{port}',
                allow_loopback_fixture=True,signal=RulesSignal())
            server=await gateway.listen(path); os.chown(path,-1,10010); os.chmod(path,0o660)
            code=('import asyncio,sys\nfrom maple.github_rules_gateway import GitHubRulesClient\n'
                  'async def run():\n'
                  ' try:\n  await GitHubRulesClient(sys.argv[1],peer_uid=0).get("branches/main"); print("ok")\n'
                  ' except Exception: print("denied")\n'
                  'asyncio.run(run())\n')
            async def invoke(uid):
                def change_identity():
                    os.setgroups([]); os.setgid(10010); os.setuid(uid)
                child=await asyncio.create_subprocess_exec(sys.executable,'-c',code,path,
                    stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,preexec_fn=change_identity)
                output,error=await asyncio.wait_for(child.communicate(),5)
                self.assertEqual(child.returncode,0,error.decode())
                return output.decode().strip()
            try:
                self.assertEqual(await invoke(10001),'ok')
                self.assertEqual(await invoke(10002),'denied')
                self.assertEqual(len(calls),1)
            finally:
                server.close(); await server.wait_closed(); await runner.cleanup()


if __name__ == '__main__': unittest.main()
