"""Exercise the shared InkBox requirements gateway and webhook lifecycle."""

import asyncio
import hashlib
import hmac
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest

from aiohttp import ClientSession, web

from maple.audit_latch import AuditLatch
from maple.github_rules_gateway import GitHubRulesClient
from maple.shared_rules_service import SharedRulesService
from test_model_relay import Audit


class SharedRulesServiceTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary=tempfile.TemporaryDirectory(); self.addCleanup(self.temporary.cleanup)
        self.root=Path(self.temporary.name)/'rules'; self.root.mkdir(mode=0o750); self.root.chmod(0o750)
        self.audit=AuditLatch(Audit()); self.secret=b'fixture-webhook-secret-'*2; self.calls=[]
        async def branch(request):
            self.calls.append((request.path,request.headers.get('Authorization')))
            return web.json_response({'name':'main','commit':{'sha':'a'*40}})
        app=web.Application(); app.router.add_get('/repos/owner/rules/branches/main',branch)
        self.github=web.AppRunner(app); await self.github.setup()
        site=web.TCPSite(self.github,'127.0.0.1',0); await site.start()
        port=site._server.sockets[0].getsockname()[1]
        self.origin=f'http://127.0.0.1:{port}'
        self.service=SharedRulesService(self.audit,owner='owner',repository='rules',repository_id=42,
            branch='main',token='fixture-token',webhook_secret=self.secret,peer_uid=os.getuid(),
            socket_directory=self.root,socket_gid=os.getgid(),cache_directory=Path(self.temporary.name)/'cache',
            webhook_port=0,origin=self.origin,
            allow_loopback_fixture=True)

    async def asyncTearDown(self): await self.github.cleanup()

    async def test_signed_webhook_wakes_the_same_uid_checked_gateway(self):
        async with self.service.listen() as ((server,handlers),(git_server,git_handlers),(hook,_)):
            path=self.root/'rules.sock'
            self.assertTrue((self.root/'git.sock').is_socket())
            self.assertTrue(self.service.repository_path.is_dir())
            self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o660)
            client=GitHubRulesClient(path,peer_uid=os.getuid())
            self.assertEqual(json.loads(await client.get('branches/main'))['name'],'main')
            self.assertEqual(await client.generation(),0)
            with self.assertRaises(ValueError): await client.get('issues/1')
            port=hook.sockets[0].getsockname()[1]
            body=json.dumps({'repository':{'id':42},'ref':'refs/heads/main'}).encode()
            signature='sha256='+hmac.new(self.secret,body,hashlib.sha256).hexdigest()
            async with ClientSession() as session:
                async with session.post(f'http://127.0.0.1:{port}/github/rules',data=body,
                    headers={'X-GitHub-Event':'push','X-Hub-Signature-256':'sha256=wrong'}) as response:
                    self.assertEqual(response.status,403)
                self.assertEqual(await client.generation(),0)
                for event,payload in (
                    ('ping',{'repository':{'id':42}}),
                    ('push',{'repository':{'id':42},'ref':'refs/heads/proposal'}),
                    ('push',{'repository':{'id':42},'ref':'refs/tags/v1'}),
                    ('push',{'repository':{'id':42},'ref':'refs/heads/@'}),
                ):
                    ignored=json.dumps(payload).encode()
                    signed='sha256='+hmac.new(self.secret,ignored,hashlib.sha256).hexdigest()
                    async with session.post(f'http://127.0.0.1:{port}/github/rules',data=ignored,
                        headers={'X-GitHub-Event':event,'X-Hub-Signature-256':signed}) as response:
                        self.assertEqual(response.status,204)
                    self.assertEqual(await client.generation(),0)
                self.assertEqual(sum(kind=='github_rules_webhook_ignored' for kind,_ in self.audit.writer.rows),4)
                ping=json.dumps({'repository':{'id':42}}).encode()
                async with session.post(f'http://127.0.0.1:{port}/github/rules',data=ping,
                    headers={'X-GitHub-Event':'ping','X-Hub-Signature-256':'sha256=wrong'}) as response:
                    self.assertEqual(response.status,403)
                unsupported=json.dumps({'repository':{'id':42}}).encode()
                unsupported_signature='sha256='+hmac.new(self.secret,unsupported,hashlib.sha256).hexdigest()
                async with session.post(f'http://127.0.0.1:{port}/github/rules',data=unsupported,
                    headers={'X-GitHub-Event':'pull_request','X-Hub-Signature-256':unsupported_signature}) as response:
                    self.assertEqual(response.status,400)
                self.assertEqual(await client.generation(),0)
                unrelated=json.dumps({'repository':{'id':43},'ref':'refs/heads/main'}).encode()
                unrelated_signature='sha256='+hmac.new(self.secret,unrelated,hashlib.sha256).hexdigest()
                async with session.post(f'http://127.0.0.1:{port}/github/rules',data=unrelated,
                    headers={'X-GitHub-Event':'push','X-Hub-Signature-256':unrelated_signature}) as response:
                    self.assertEqual(response.status,400)
                self.assertEqual(await client.generation(),0)
                malformed=json.dumps({'repository':{'id':42}}).encode()
                malformed_signature='sha256='+hmac.new(self.secret,malformed,hashlib.sha256).hexdigest()
                async with session.post(f'http://127.0.0.1:{port}/github/rules',data=malformed,
                    headers={'X-GitHub-Event':'push','X-Hub-Signature-256':malformed_signature}) as response:
                    self.assertEqual(response.status,400)
                self.assertEqual(await client.generation(),0)
                refused=sum(kind=='github_rules_webhook_refused' for kind,_ in self.audit.writer.rows)
                for ref in ('main','refs/heads/','refs/heads/foo..bar','refs/heads/.hidden',
                            'refs/tags/v1.lock','refs/heads/foo bar','refs/pull/1/head',42):
                    malformed=json.dumps({'repository':{'id':42},'ref':ref}).encode()
                    signed='sha256='+hmac.new(self.secret,malformed,hashlib.sha256).hexdigest()
                    async with session.post(f'http://127.0.0.1:{port}/github/rules',data=malformed,
                        headers={'X-GitHub-Event':'push','X-Hub-Signature-256':signed}) as response:
                        self.assertEqual(response.status,400,ref)
                    self.assertEqual(await client.generation(),0)
                    refused+=1
                    self.assertEqual(sum(kind=='github_rules_webhook_refused' for kind,_ in self.audit.writer.rows),refused)
                async with session.post(f'http://127.0.0.1:{port}/github/rules',data=body,
                    headers={'X-GitHub-Event':'push','X-Hub-Signature-256':signature}) as response:
                    self.assertEqual(response.status,202)
            self.assertEqual(await client.generation(),1)
            self.assertEqual(self.calls,[('/repos/owner/rules/branches/main','Bearer fixture-token')])
            async with asyncio.timeout(2):
                while handlers: await asyncio.sleep(.01)
        self.assertFalse((self.root/'rules.sock').exists())
        self.assertFalse((self.root/'git.sock').exists())
        self.assertNotIn('fixture-token',repr(self.audit.writer.rows))
        async with self.service.listen():
            self.assertTrue((self.root/'rules.sock').is_socket())
            self.assertTrue((self.root/'git.sock').is_socket())
        self.assertFalse((self.root/'rules.sock').exists())

    async def test_socket_parent_permissions_and_existing_files_fail_closed(self):
        self.root.chmod(0o755)
        with self.assertRaisesRegex(ValueError,'Rules socket directory'):
            async with self.service.listen(): pass
        self.root.chmod(0o750); path=self.root/'rules.sock'; path.write_text('do not remove')
        with self.assertRaises(ValueError):
            async with self.service.listen(): pass
        self.assertEqual(path.read_text(),'do not remove')

    async def test_crashed_owner_leaves_only_its_recorded_socket_for_restart(self):
        code='''import asyncio, os, sys
from maple.audit_latch import AuditLatch
from maple.shared_rules_service import SharedRulesService
class Audit:
    async def record(self, kind, raw): pass
async def run():
    service=SharedRulesService(AuditLatch(Audit()),owner='owner',repository='rules',repository_id=42,branch='main',
        token='fixture-token',webhook_secret=b'x'*32,peer_uid=os.getuid(),socket_directory=sys.argv[1],
        socket_gid=os.getgid(),cache_directory=sys.argv[2],webhook_port=0,
        origin='http://127.0.0.1:1',allow_loopback_fixture=True)
    async with service.listen():
        print('ready',flush=True)
        os._exit(0)
asyncio.run(run())
'''
        process=await asyncio.create_subprocess_exec(sys.executable,'-c',code,str(self.root),str(self.service.cache_directory),
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        output,error=await asyncio.wait_for(process.communicate(),10)
        self.assertEqual(process.returncode,0,error.decode()); self.assertEqual(output,b'ready\n')
        path=self.root/'rules.sock'; self.assertTrue(path.is_socket())
        self.assertTrue((self.root/'git.sock').is_socket())
        async with self.service.listen():
            self.assertTrue(path.is_socket())
            self.assertEqual(await GitHubRulesClient(path,peer_uid=os.getuid()).generation(),0)
        self.assertFalse(path.exists())
        self.assertFalse((self.root/'git.sock').exists())

    @unittest.skipUnless(os.getuid()==0,'distinct UID fixture requires root')
    async def test_socket_rejects_a_different_uid_even_if_the_group_can_connect(self):
        Path(self.temporary.name).chmod(0o755)
        code='''import asyncio, sys
from maple.github_rules_gateway import GitHubRulesClient
async def run():
    try: await GitHubRulesClient(sys.argv[1],peer_uid=0).get('branches/main')
    except Exception: print('denied')
    else: print('unexpected approval')
asyncio.run(run())
'''
        async with self.service.listen():
            def change_identity():
                os.setgroups([]); os.setgid(os.getgid()); os.setuid(10001)
            child=await asyncio.create_subprocess_exec(sys.executable,'-c',code,str(self.root/'rules.sock'),
                stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,preexec_fn=change_identity)
            output,error=await asyncio.wait_for(child.communicate(),10)
            self.assertEqual(child.returncode,0,error.decode()); self.assertEqual(output,b'denied\n')
            self.assertEqual(self.calls,[])
            self.assertTrue(any(kind=='github_rules_gateway_peer_refused' for kind,_ in self.audit.writer.rows))
