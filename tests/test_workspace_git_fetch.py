"""Exercise governed workspace Git acquisition using real local Git history."""

import asyncio
import base64
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from aiohttp import web

from maple.audit_latch import AuditLatch
from maple.github_repository import GitHubRepository
from maple.github_relay import GitHubRelay, GitHubRelayClient, GitHubRelayUncertain, PinnedBundleClient, PinnedBundleDenied
from maple.github_outbox import GitHubOutbox
from maple.github_outbox_supervision import GitHubOutboxSupervisor
from maple.gh_api import GhApiRunner, GhApiSpec
from maple.mediation import EffectUncertain
from maple.agent import UncertainDelivery
from maple.worker_transport import WorkerClient, WorkerServer
from maple.workspace_git_fetch import WorkspaceFetchDenied, WorkspaceFetchUnavailable, WorkspaceGitFetch
from maple.workspace_sync_coordinator import WorkspaceSyncCoordinator
from maple.workspace_sync import SHARED_MAIN_REF
from maple.workspace_sync_supervisor import WorkspaceSyncSupervisor
from test_mediation import CheckBox, Loader
from test_model_relay import Audit
from test_workspace_sync import Worker
from scripts.submodule_init import initialize, refresh


def git(path,*args):
    return subprocess.check_output(['/usr/bin/git','-C',str(path),*args],stderr=subprocess.PIPE,text=True).strip()


class WorkspaceGitFetchTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp=self.enterContext(tempfile.TemporaryDirectory()); self.root=Path(self.tmp)
        self.source=self.root/'source'; self.source.mkdir(); git(self.source,'init','-qb','main')
        (self.source/'AGENTS.md').write_text('base\n'); git(self.source,'add','AGENTS.md')
        git(self.source,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','base')
        self.base=git(self.source,'rev-parse','HEAD')
        self.recipient=self.root/'recipient'; self.recipient.mkdir(); git(self.recipient,'init','-qb','main')
        git(self.recipient,'fetch','-q',str(self.source),self.base)
        git(self.recipient,'checkout','-q','--detach','FETCH_HEAD')
        (self.source/'AGENTS.md').write_text('new guidance\n'); git(self.source,'add','AGENTS.md')
        git(self.source,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','update')
        self.target=git(self.source,'rev-parse','HEAD'); self.head=self.target
        self.raw=Audit(); self.audit=AuditLatch(self.raw); self.gate=CheckBox(); self.calls=[]
        self.change_after_first=False; self.bad_response=None
        async def endpoint(request):
            self.calls.append(request.path)
            if self.bad_response is not None: return web.Response(body=self.bad_response)
            head=self.head if not self.change_after_first or len(self.calls)==1 else self.base
            return web.json_response({'ref':'refs/heads/main','object':{'type':'commit','sha':head},
                'url':getattr(self,'ref_url',self.origin+'/repos/owner/workspace/git/refs/heads/main')})
        app=web.Application(); app.router.add_get('/repos/owner/workspace/git/ref/heads/main',endpoint)
        self.runner=web.AppRunner(app); await self.runner.setup()
        site=web.TCPSite(self.runner,'127.0.0.1',0); await site.start()
        self.origin=f'http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}'
        self.repo=GitHubRepository(self.audit,Loader(self.audit),self.gate,owner='owner',repository='workspace',
            token='fixture-secret',origin=self.origin,allow_loopback_fixture=True)
        self.fetcher=WorkspaceGitFetch(self.repo,self.audit,principal='fixture@example.org',directory=self.root/'private',
            fixture_remote=self.source.as_uri(),allow_file_fixture=True)

    async def asyncTearDown(self): await self.runner.cleanup()

    async def test_pinned_fetch_checks_local_read_grant_before_external_git(self):
        policy=self.root/'policy.json'
        def grants(actions):
            policy.write_text(json.dumps({'repositories':{'workspace':{'kind':'workspace',
                'humans':{'fixture@example.org':actions},'worker':['read']}}})); policy.chmod(0o600)
        self.repo.local_git_policy=policy
        grants([])
        with patch('maple.workspace_git_fetch.asyncio.create_subprocess_exec') as spawn:
            with self.assertRaises(WorkspaceFetchDenied): await self.fetcher.fetch_pinned(self.target)
            with self.assertRaises(WorkspaceFetchDenied): await self.fetcher.fetch(self.base)
            spawn.assert_not_called()
        denied=[row for kind,row in self.raw.rows if kind=='workspace_git_fetch_denied']
        self.assertEqual([(row['principal'],row['owner'],row['repository'],row['operation'],row['revision'])
                          for row in denied],
                         [('fixture@example.org','owner','workspace','fetch_pinned_git_history',self.target),
                          ('fixture@example.org','owner','workspace','fetch_workspace_git_history',self.base)])
        self.assertEqual(self.calls,[])
        grants(['read'])
        review=self.gate.review
        async def revoke(material):
            result=await review(material)
            grants([])
            return result
        self.gate.review=revoke
        with patch('maple.workspace_git_fetch.asyncio.create_subprocess_exec') as spawn:
            with self.assertRaises(WorkspaceFetchDenied) as denied: await self.fetcher.fetch_pinned(self.target)
            self.assertIn('permission changed',denied.exception.reason)
            spawn.assert_not_called()
        self.assertIn('effect_not_applied',[kind for kind,_ in self.raw.rows])
        grants(['read'])
        relay=GitHubRelay(self.repo,self.audit,principal='fixture@example.org',allow_unretained_fixture=True,
                          pinned_fetcher=self.fetcher)
        socket=self.root/'policy-github.sock'; server=await relay.listen(socket)
        try:
            with patch('maple.workspace_git_fetch.asyncio.create_subprocess_exec') as spawn:
                with self.assertRaisesRegex(PinnedBundleDenied,'permission changed'):
                    await PinnedBundleClient(socket,peer_uid=os.getuid()).fetch(self.target)
                spawn.assert_not_called()
        finally:
            server.close(); await server.wait_closed()
        self.assertIn('github_pinned_fetch_denied',[kind for kind,_ in self.raw.rows])
        self.gate.review=review
        grants(['read'])
        result=await self.fetcher.fetch_pinned(self.target)
        self.assertEqual(result.target,self.target)

    async def test_approved_main_read_wakes_existing_workspace_refresh(self):
        git(self.recipient,'update-ref','refs/heads/main',self.base)
        worker=Worker(self.recipient); worker.active=True
        worker_server=await WorkerServer(worker).listen(self.root/'worker.sock')
        coordinator=WorkspaceSyncCoordinator(self.fetcher,WorkerClient(self.root/'worker.sock',self.audit,peer_uid=os.getuid()))
        refresh=WorkspaceSyncSupervisor(coordinator,interval=300,retry_delay=30)
        outbox=GitHubOutbox(self.root/'outbox',self.repo,self.audit,principal='fixture@example.org',retry_delay=0)
        relay=await GitHubRelay(self.repo,self.audit,principal='fixture@example.org',outbox=outbox,
                                workspace_refresh=refresh).listen(self.root/'github.sock')
        outbox_task=asyncio.create_task(GitHubOutboxSupervisor(outbox,self.audit,idle_delay=.01).run())
        refresh_task=asyncio.create_task(refresh.run())
        try:
            async with asyncio.timeout(5):
                while refresh.target!=self.target: await asyncio.sleep(.01)
            (self.recipient/'AGENTS.md').write_text('local draft\n')
            (self.recipient/'untracked.txt').write_text('preserve\n')
            before=git(self.recipient,'status','--porcelain')
            (self.source/'new.txt').write_text('merged update\n'); git(self.source,'add','new.txt')
            git(self.source,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','merged')
            self.head=git(self.source,'rev-parse','HEAD')
            client=GitHubRelayClient(self.root/'github.sock')
            self.gate.raw=b'{"decision":false,"explaination":"fixture denial","mutating":false}'
            denied=await client.request(method='GET',path='git/ref/heads/main',body=b'')
            self.assertFalse(denied['decision'])
            await asyncio.sleep(.1)
            self.assertEqual(refresh.target,self.target)
            self.gate.raw=b'{"decision":true,"explaination":"","mutating":false}'
            other=await client.request(method='GET',path='git/ref/heads/other',body=b'')
            self.assertEqual(other['response']['status'],404)
            await asyncio.sleep(.1)
            self.assertEqual(refresh.target,self.target)
            internal=await client.request(method='GET',path='git/ref/heads/main',body=b'',command_binding='a'*64)
            self.assertTrue(internal['decision'])
            await asyncio.sleep(.1)
            self.assertEqual(refresh.target,self.target)
            result=await client.request(method='GET',path='git/ref/heads/main',body=b'')
            self.assertTrue(result['decision'])
            async with asyncio.timeout(5):
                while refresh.target!=self.head: await asyncio.sleep(.01)
            self.assertEqual(git(self.recipient,'rev-parse',SHARED_MAIN_REF),self.head)
            self.assertEqual(git(self.recipient,'rev-parse','HEAD'),self.base)
            self.assertEqual(git(self.recipient,'status','--porcelain'),before)
            self.assertEqual((self.recipient/'AGENTS.md').read_text(),'local draft\n')
            self.assertEqual((self.recipient/'untracked.txt').read_text(),'preserve\n')
            self.assertTrue(any(kind=='workspace_sync_delivery_observed' for kind,_ in self.raw.rows))
            if Path('/usr/bin/gh').is_file() and Path('/usr/bin/openssl').is_file():
                (self.source/'new.txt').write_text('another merged update\n'); git(self.source,'add','new.txt')
                git(self.source,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','merged-again')
                self.head=git(self.source,'rev-parse','HEAD')
                runner=object.__new__(GhApiRunner); runner.binary=Path('/usr/bin/gh'); runner.relay=client
                spec=GhApiSpec.parse(['api','repos/owner/workspace/git/ref/heads/main','--jq','.object.sha'],b'',
                    owner='owner',repository='workspace',request_id='native-main-read')
                native=await asyncio.wait_for(runner.run(spec),20)
                self.assertEqual(native['exit_code'],0,base64.b64decode(native['stderr_base64']).decode())
                self.assertEqual(base64.b64decode(native['stdout_base64']).decode().strip(),self.head)
                async with asyncio.timeout(5):
                    while refresh.target!=self.head: await asyncio.sleep(.01)
                self.assertEqual(git(self.recipient,'status','--porcelain'),before)
        finally:
            for task in (outbox_task,refresh_task): task.cancel()
            await asyncio.gather(outbox_task,refresh_task,return_exceptions=True)
            relay.close(); worker_server.close()
            await relay.wait_closed(); await worker_server.wait_closed(); outbox.close()

    async def test_refresh_wake_during_a_tick_is_not_lost(self):
        coordinator=WorkspaceSyncCoordinator(self.fetcher,WorkerClient(self.root/'worker.sock',self.audit,peer_uid=os.getuid()))
        refresh=WorkspaceSyncSupervisor(coordinator,interval=300,retry_delay=30)
        first=asyncio.Event(); release=asyncio.Event(); second=asyncio.Event(); calls=0
        async def tick():
            nonlocal calls
            calls+=1
            if calls==1:
                first.set(); await release.wait()
            else: second.set()
            return True
        refresh.tick=tick
        task=asyncio.create_task(refresh.run())
        try:
            await asyncio.wait_for(first.wait(),2)
            refresh.notify(); release.set()
            await asyncio.wait_for(second.wait(),2)
            self.assertEqual(calls,2)
        finally:
            task.cancel(); await asyncio.gather(task,return_exceptions=True)

    async def test_refresh_cannot_be_bound_to_another_principal_or_repository(self):
        coordinator=WorkspaceSyncCoordinator(self.fetcher,WorkerClient(self.root/'worker.sock',self.audit,peer_uid=os.getuid()))
        refresh=WorkspaceSyncSupervisor(coordinator)
        with self.assertRaises(ValueError):
            GitHubRelay(self.repo,self.audit,principal='other@example.org',allow_unretained_fixture=True,
                        workspace_refresh=refresh)
        other=GitHubRepository(self.audit,Loader(self.audit),self.gate,owner='owner',repository='other',
            token='fixture-secret',origin=self.origin,allow_loopback_fixture=True)
        with self.assertRaises(ValueError):
            GitHubRelay(other,self.audit,principal='fixture@example.org',allow_unretained_fixture=True,
                        workspace_refresh=refresh)

    async def test_governed_bundle_contains_real_fast_forward_history_and_is_audited(self):
        result=await self.fetcher.fetch(self.base)
        self.assertEqual((result.base,result.target),(self.base,self.target))
        self.assertEqual(result.sha256,hashlib.sha256(result.content).hexdigest())
        self.assertEqual(len(self.calls),2); self.assertEqual(len(self.gate.material),3)
        self.assertNotEqual(result.observation_id,result.confirmation_id)
        ready=[row for kind,row in self.raw.rows if kind=='workspace_git_bundle_ready']
        self.assertEqual(len(ready),1)
        self.assertEqual((ready[0]['observation_id'],ready[0]['confirmation_id'],ready[0]['fetch_id']),
                         (result.observation_id,result.confirmation_id,result.fetch_id))
        operation=json.loads(self.gate.material[1].bound.request)
        self.assertEqual(operation['operation'],'fetch_workspace_git_history')
        self.assertEqual(operation['main_observation_id'],result.observation_id)
        self.assertEqual(operation['target'],self.target)
        chunks=[row for kind,row in self.raw.rows if kind=='workspace_git_bundle_chunk']
        self.assertEqual(b''.join(base64.b64decode(row['content_base64']) for row in chunks),result.content)
        self.assertTrue(all(row['request_id']==result.fetch_id for row in chunks))
        bundle=self.root/'received.bundle'; bundle.write_bytes(result.content)
        git(self.recipient,'fetch','-q',str(bundle),'refs/maple/export')
        self.assertEqual(git(self.recipient,'rev-parse','FETCH_HEAD'),self.target)
        git(self.recipient,'merge-base','--is-ancestor',self.base,self.target)
        self.assertNotIn('fixture-secret',repr(self.raw.rows)); self.assertNotIn('fixture-secret',repr(result))

    async def test_workspace_refresh_reviews_all_git_operations_with_the_same_native_session(self):
        thread='00000000-0000-4000-8000-000000000001'
        async def session(): return thread
        fetcher=WorkspaceGitFetch(self.repo,self.audit,principal='fixture@example.org',directory=self.root/'private',
            fixture_remote=self.source.as_uri(),allow_file_fixture=True,session_resolver=session)
        result=await fetcher.fetch(self.base)
        self.assertEqual(result.native_session_id,thread)
        self.assertEqual([material.native_session_id for material in self.gate.material],[thread]*3)
        records=[row for kind,row in self.raw.rows if kind=='checkbox_decision']
        self.assertEqual([row['native_session_id'] for row in records],[thread]*3)

    async def test_workspace_refresh_defers_until_session_exists_and_retries(self):
        git(self.recipient,'update-ref','refs/heads/main',self.base)
        current=[None]
        async def session(): return current[0]
        fetcher=WorkspaceGitFetch(self.repo,self.audit,principal='fixture@example.org',directory=self.root/'private',
            fixture_remote=self.source.as_uri(),allow_file_fixture=True,session_resolver=session)
        worker=Worker(self.recipient); socket=self.root/'worker.sock'; server=await WorkerServer(worker).listen(socket)
        try:
            supervisor=WorkspaceSyncSupervisor(WorkspaceSyncCoordinator(fetcher,WorkerClient(socket,self.audit,
                peer_uid=os.getuid())),interval=1,retry_delay=1)
            self.assertFalse(await supervisor.tick())
            self.assertEqual(self.calls,[]); self.assertEqual(self.gate.material,[])
            current[0]='00000000-0000-4000-8000-000000000001'
            self.assertTrue(await supervisor.tick(),[row for kind,row in self.raw.rows if kind=='workspace_refresh_failed'])
            self.assertEqual(git(self.recipient,'rev-parse',SHARED_MAIN_REF),self.target)
        finally:
            server.close(); await server.wait_closed()

    async def test_workspace_session_change_during_review_prevents_git_fetch(self):
        current=['00000000-0000-4000-8000-000000000001']
        async def session(): return current[0]
        fetcher=WorkspaceGitFetch(self.repo,self.audit,principal='fixture@example.org',directory=self.root/'private',
            fixture_remote=self.source.as_uri(),allow_file_fixture=True,session_resolver=session)
        review=self.gate.review
        async def changed(material):
            result=await review(material)
            if json.loads(material.bound.request).get('operation')=='fetch_workspace_git_history':
                current[0]='00000000-0000-4000-8000-000000000002'
            return result
        self.gate.review=changed
        with self.assertRaises(WorkspaceFetchUnavailable): await fetcher.fetch(self.base)
        self.assertEqual(len(self.calls),1)
        self.assertTrue(any(kind=='effect_not_applied' for kind,_ in self.raw.rows))
        self.assertFalse(any(kind=='workspace_git_bundle_chunk' for kind,_ in self.raw.rows))

    async def test_workspace_session_change_before_delivery_preserves_worker_state(self):
        current=['00000000-0000-4000-8000-000000000001']
        async def session(): return current[0]
        fetcher=WorkspaceGitFetch(self.repo,self.audit,principal='fixture@example.org',directory=self.root/'private',
            fixture_remote=self.source.as_uri(),allow_file_fixture=True,session_resolver=session)
        original=fetcher.fetch
        async def changed(base):
            bundle=await original(base)
            current[0]='00000000-0000-4000-8000-000000000002'
            return bundle
        fetcher.fetch=changed
        worker=Worker(self.recipient); socket=self.root/'worker.sock'; server=await WorkerServer(worker).listen(socket)
        try:
            coordinator=WorkspaceSyncCoordinator(fetcher,WorkerClient(socket,self.audit,peer_uid=os.getuid()))
            with self.assertRaises(WorkspaceFetchUnavailable):
                await coordinator.import_objects(self.base,'changed-session')
            self.assertFalse(any(kind=='workspace_sync_delivery_intent' for kind,_ in self.raw.rows))
            self.assertEqual(git(self.recipient,'rev-parse','HEAD'),self.base)
            self.assertNotEqual(subprocess.run(['/usr/bin/git','-C',str(self.recipient),'rev-parse','--verify',
                SHARED_MAIN_REF],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode,0)
        finally:
            server.close(); await server.wait_closed()

    async def test_workspace_session_change_after_delivery_is_reported_uncertain(self):
        current=['00000000-0000-4000-8000-000000000001']
        async def session(): return current[0]
        fetcher=WorkspaceGitFetch(self.repo,self.audit,principal='fixture@example.org',directory=self.root/'private',
            fixture_remote=self.source.as_uri(),allow_file_fixture=True,session_resolver=session)
        worker=Worker(self.recipient); socket=self.root/'worker.sock'; server=await WorkerServer(worker).listen(socket)
        try:
            client=WorkerClient(socket,self.audit,peer_uid=os.getuid())
            original=client.import_workspace_objects
            async def changed(*args,**kwargs):
                result=await original(*args,**kwargs)
                current[0]='00000000-0000-4000-8000-000000000002'
                return result
            client.import_workspace_objects=changed
            coordinator=WorkspaceSyncCoordinator(fetcher,client)
            with self.assertRaises(UncertainDelivery): await coordinator.import_objects(self.base,'changed-after')
            self.assertEqual(git(self.recipient,'rev-parse',SHARED_MAIN_REF),self.target)
            self.assertTrue(any(kind=='workspace_sync_delivery_uncertain' for kind,_ in self.raw.rows))
            self.assertFalse(any(kind=='workspace_sync_delivery_observed' for kind,_ in self.raw.rows))
        finally:
            server.close(); await server.wait_closed()

    async def test_pinned_bundle_initializes_a_real_submodule_without_network(self):
        # The gitlink may intentionally pin an older commit rather than main.
        result=await self.fetcher.fetch_pinned(self.base)
        self.assertEqual(result.target,self.base)
        self.assertEqual(result.sha256,hashlib.sha256(result.content).hexdigest())
        self.assertEqual(self.calls,[])
        request=json.loads(self.gate.material[0].bound.request)
        self.assertEqual((request['operation'],request['target']),('fetch_pinned_git_history',self.base))
        self.assertTrue(any(kind=='pinned_git_bundle_ready' and row['fetch_id']==result.fetch_id
                            for kind,row in self.raw.rows))
        bundle=self.root/'pinned.bundle'; bundle.write_bytes(result.content)
        parent=self.root/'parent'; parent.mkdir(); git(parent,'init','-qb','main')
        git(parent,'-c','protocol.file.allow=always','submodule','add','-q',str(self.source),'rules')
        git(parent/'rules','checkout','-q','--detach',self.base)
        git(parent,'add','.gitmodules','rules')
        git(parent,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','gitlink')
        recipient=self.root/'parent-clone'
        git(self.root,'clone','-q','--no-local',str(parent),str(recipient))
        git(recipient,'-c','protocol.file.allow=always',
            '-c',f'submodule.rules.url={bundle}','submodule','update','--init','--no-fetch','--','rules')
        self.assertEqual(git(recipient/'rules','rev-parse','HEAD'),self.base)
        self.assertEqual((recipient/'rules'/'AGENTS.md').read_text(),'base\n')
        self.assertEqual(git(recipient,'status','--porcelain'),'')
        self.assertNotIn('fixture-secret',repr(self.raw.rows)); self.assertNotIn('fixture-secret',repr(result))

    async def test_pinned_fetch_denial_and_audit_failure_do_not_release_a_bundle(self):
        async def deny(material):
            self.gate.material.append(material)
            return b'{"decision":false,"explaination":"fixture denial","mutating":false}'
        self.gate.review=deny
        with self.assertRaises(WorkspaceFetchDenied): await self.fetcher.fetch_pinned(self.target)
        self.assertFalse(any(kind=='workspace_git_bundle_chunk' for kind,_ in self.raw.rows))
        self.gate.review=CheckBox().review
        self.raw.fail='pinned_git_bundle_ready'
        with self.assertRaises(OSError): await self.fetcher.fetch_pinned(self.target)
        self.assertTrue(self.audit.failed)

    async def test_pinned_fetch_rejects_invalid_or_unavailable_commits(self):
        for target in ('main','F'*40,'a'*39):
            with self.assertRaises(ValueError): await self.fetcher.fetch_pinned(target)
        with self.assertRaises(EffectUncertain): await self.fetcher.fetch_pinned('f'*40)
        self.assertFalse(any(kind=='pinned_git_bundle_ready' for kind,_ in self.raw.rows))

    async def test_pinned_fetch_rejects_invalid_trusted_session_before_review(self):
        with self.assertRaises(ValueError):
            await self.fetcher.fetch_pinned(self.target,native_session_id='not-a-session')
        self.assertEqual(self.gate.material,[])
        self.assertFalse(any(kind=='workspace_git_bundle_chunk' for kind,_ in self.raw.rows))

    async def test_relay_initializes_pinned_submodule_and_preserves_existing_work(self):
        parent=self.root/'super'; parent.mkdir(); git(parent,'init','-qb','main')
        path='.agents/shared-skills'
        git(parent,'-c','protocol.file.allow=always','submodule','add','-q',str(self.source),path)
        git(parent/path,'checkout','-q','--detach',self.base)
        git(parent,'config','--file','.gitmodules',f'submodule.{path}.url','https://github.com/owner/workspace.git')
        git(parent,'add','.gitmodules',path)
        git(parent,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','gitlink')
        recipient=self.root/'super-clone'; git(self.root,'clone','-q',str(parent),str(recipient))
        relay=GitHubRelay(self.repo,self.audit,principal='fixture@example.org',allow_unretained_fixture=True,
                          pinned_fetcher=self.fetcher)
        socket=self.root/'github.sock'; server=await relay.listen(socket)
        try:
            unmatched={**os.environ,'MAPLE_SKILL_ROUTES':json.dumps({'owner/other':str(socket)}),
                       'MAPLE_SKILLS_SOCKET':str(socket),'MAPLE_INKBOX_UID':str(os.getuid())}
            process=await asyncio.create_subprocess_exec(sys.executable,
                str(Path(__file__).resolve().parents[1]/'scripts'/'submodule_init.py'),'skills',path,
                cwd=recipient,env=unmatched,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
            _,stderr=await process.communicate()
            self.assertEqual(process.returncode,2,stderr.decode())
            self.assertIn(b'repository relay is not configured',stderr)
            environment={**os.environ,'MAPLE_SKILL_ROUTES':json.dumps({'owner/workspace':str(socket)}),
                         'MAPLE_INKBOX_UID':str(os.getuid())}
            process=await asyncio.create_subprocess_exec(sys.executable,
                str(Path(__file__).resolve().parents[1]/'scripts'/'submodule_init.py'),'skills',path,
                cwd=recipient,env=environment,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
            stdout,stderr=await process.communicate()
            self.assertEqual(process.returncode,0,stderr.decode())
            self.assertIn(self.base,stdout.decode())
            self.assertEqual(git(recipient/path,'rev-parse','HEAD'),self.base)
            self.assertEqual(git(recipient/path,'remote','get-url','origin'),
                             'https://github.com/owner/workspace.git')
            self.assertEqual(git(recipient,'submodule','status','--',path).split()[0],self.base)
            self.assertEqual(git(recipient,'status','--porcelain'),'')
            (recipient/path/'AGENTS.md').write_text('uncommitted work\n')
            self.assertIn(path,git(recipient,'status','--porcelain','--ignore-submodules=none'))
            with self.assertRaisesRegex(ValueError,'not empty'):
                await initialize(recipient,path,socket,os.getuid())
            self.assertEqual((recipient/path/'AGENTS.md').read_text(),'uncommitted work\n')
            linked=self.root/'linked-session'
            git(recipient,'worktree','add','-q','--detach',str(linked),'HEAD')
            self.assertEqual(await initialize(linked,path,socket,os.getuid()),self.base)
            self.assertEqual(git(linked,'submodule','status','--',path).split()[0],self.base)
            self.assertEqual((recipient/path/'AGENTS.md').read_text(),'uncommitted work\n')
            self.assertTrue(any(kind=='github_pinned_delivery_ready' for kind,_ in self.raw.rows))
        finally:
            server.close(); await server.wait_closed()

    async def test_refresh_requires_approved_main_and_preserves_local_changes(self):
        skill=self.source/'skills'/'fixture-refresh'/'SKILL.md'
        skill.parent.mkdir(parents=True)
        skill.write_text('---\nname: fixture-refresh\ndescription: Synthetic fixture skill.\n---\n\nFixture.\n')
        git(self.source,'add','skills')
        git(self.source,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','add skill')
        self.target=git(self.source,'rev-parse','HEAD'); self.head=self.target
        parent=self.root/'super'; parent.mkdir(); git(parent,'init','-qb','main')
        path='.agents/shared-skills'
        git(parent,'-c','protocol.file.allow=always','submodule','add','-q',str(self.source),path)
        git(parent/path,'checkout','-q','--detach',self.base)
        discovery=parent/'.agents'/'skills'; discovery.mkdir()
        (discovery/'shared-skills').symlink_to('../shared-skills',target_is_directory=True)
        (parent/'notes.md').write_text('workspace note\n')
        git(parent,'config','--file','.gitmodules',f'submodule.{path}.url','https://github.com/owner/workspace.git')
        git(parent,'add','.gitmodules',path,'.agents/skills','notes.md')
        git(parent,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','initial gitlink')
        recipient=self.root/'super-clone'; git(self.root,'clone','-q',str(parent),str(recipient))
        relay=GitHubRelay(self.repo,self.audit,principal='fixture@example.org',allow_unretained_fixture=True,
                          pinned_fetcher=self.fetcher)
        socket=self.root/'github.sock'; server=await relay.listen(socket); native=None
        self.ref_url='https://api.github.com/repos/owner/workspace/git/refs/heads/main'
        try:
            await initialize(recipient,path,socket,os.getuid())
            linked=self.root/'linked-refresh'
            git(recipient,'worktree','add','-q','--detach',str(linked),'HEAD')
            await initialize(linked,path,socket,os.getuid())
            git(parent/path,'checkout','-q','--detach',self.target)
            git(parent,'add',path)
            git(parent,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','approved gitlink')
            git(recipient,'fetch','-q','--no-recurse-submodules',str(parent),'main')
            git(recipient,'merge','-q','--ff-only','FETCH_HEAD')
            git(linked,'merge','-q','--ff-only',git(parent,'rev-parse','HEAD'))
            self.assertEqual(git(recipient/path,'rev-parse','HEAD'),self.base)
            binary=os.environ.get('MAPLE_TEST_CODEX')
            if binary:
                from scripts.qualify_codex import response
                native_home=self.root/'native-home'; native_home.mkdir(mode=0o700)
                codex_home=native_home/'codex'; codex_home.mkdir(mode=0o700)
                native=subprocess.Popen([binary,'app-server','--listen','stdio://'],cwd=recipient,
                    env={'HOME':str(native_home),'CODEX_HOME':str(codex_home),'PATH':'/usr/bin:/bin',
                         'LANG':'C.UTF-8'},stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,start_new_session=True)
                pending=bytearray()
                response(native,1,'initialize',{'clientInfo':{'name':'maple-refresh-test',
                         'title':'Maple refresh test','version':'1'}},pending)
                native.stdin.write(b'{"method":"initialized","params":{}}\n'); native.stdin.flush()
                result=response(native,2,'skills/list',{'cwds':[str(recipient)],'forceReload':True},pending)
                self.assertNotIn('fixture-refresh',[item['name'] for item in result['data'][0]['skills']])

            local=recipient/path/'AGENTS.md'; local.write_text('private work\n')
            with self.assertRaisesRegex(ValueError,'local changes'):
                await refresh(recipient,path,socket,os.getuid())
            self.assertEqual(local.read_text(),'private work\n')
            git(recipient/path,'checkout','--','AGENTS.md')
            gitdir=Path(git(recipient/path,'rev-parse','--absolute-git-dir'))
            (gitdir/'info'/'exclude').write_text('private.dat\n')
            private=recipient/path/'private.dat'; private.write_text('private data\n')
            with self.assertRaisesRegex(ValueError,'local changes'):
                await refresh(recipient,path,socket,os.getuid())
            self.assertEqual(private.read_text(),'private data\n'); private.unlink()
            moved=gitdir.with_name(gitdir.name+'-fixture-moved')
            gitdir.rename(moved); gitdir.symlink_to(moved,target_is_directory=True)
            try:
                with self.assertRaisesRegex(ValueError,'Git state does not match'):
                    await refresh(recipient,path,socket,os.getuid())
            finally:
                gitdir.unlink(); moved.rename(gitdir)
            alternate=gitdir/'objects'/'info'/'alternates'
            alternate.write_text(str(self.source/'.git'/'objects')+'\n')
            try:
                with self.assertRaisesRegex(ValueError,'object storage is redirected'):
                    await refresh(recipient,path,socket,os.getuid())
            finally:
                alternate.unlink()
            packs=gitdir/'objects'/'pack'; moved_packs=packs.with_name('fixture-moved-pack')
            packs.rename(moved_packs); packs.symlink_to(moved_packs,target_is_directory=True)
            try:
                with self.assertRaisesRegex(ValueError,'object storage is redirected'):
                    await refresh(recipient,path,socket,os.getuid())
            finally:
                packs.unlink(); moved_packs.rename(packs)
            common=gitdir/'commondir'; common.write_text(str(self.source/'.git')+'\n')
            try:
                with self.assertRaisesRegex(ValueError,'object storage is redirected'):
                    await refresh(recipient,path,socket,os.getuid())
            finally:
                common.unlink()
            self.head=self.base
            with self.assertRaisesRegex(ValueError,'not the configured repository main'):
                await refresh(recipient,path,socket,os.getuid())
            self.assertEqual(git(recipient/path,'rev-parse','HEAD'),self.base)
            self.head=self.target; self.calls.clear(); self.change_after_first=True
            with self.assertRaisesRegex(ValueError,'not the configured repository main'):
                await refresh(recipient,path,socket,os.getuid())
            self.assertEqual(git(recipient/path,'rev-parse','HEAD'),self.base)
            self.change_after_first=False; self.calls.clear()
            self.ref_url='https://api.github.com/repos/owner/other/git/refs/heads/main'
            with self.assertRaisesRegex(ValueError,'not the configured repository main'):
                await refresh(recipient,path,socket,os.getuid())
            self.ref_url='https://api.github.com/repos/owner/workspace/git/refs/heads/main'
            git(recipient/path,'remote','set-url','origin','https://github.com/owner/other.git')
            with self.assertRaisesRegex(ValueError,'remote does not match'):
                await refresh(recipient,path,socket,os.getuid())
            git(recipient/path,'remote','set-url','origin','https://github.com/owner/workspace.git')
            self.calls.clear()
            original_fetch=PinnedBundleClient.fetch
            async def change_during_fetch(client,revision):
                result=await original_fetch(client,revision)
                local.write_text('work started during fetch\n')
                return result
            with patch.object(PinnedBundleClient,'fetch',change_during_fetch):
                with self.assertRaisesRegex(ValueError,'local changes'):
                    await refresh(recipient,path,socket,os.getuid())
            self.assertEqual(local.read_text(),'work started during fetch\n')
            git(recipient/path,'checkout','--','AGENTS.md'); self.calls.clear()
            (recipient/'unrelated.txt').write_text('keep untracked\n')
            (recipient/'notes.md').write_text('keep tracked draft\n')
            environment={**os.environ,'MAPLE_SKILL_ROUTES':json.dumps({'owner/workspace':str(socket)}),
                         'MAPLE_INKBOX_UID':str(os.getuid())}
            process=await asyncio.create_subprocess_exec(sys.executable,
                str(Path(__file__).resolve().parents[1]/'scripts'/'submodule_init.py'),
                'skills',path,'--refresh',cwd=recipient,env=environment,
                stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
            stdout,stderr=await process.communicate()
            self.assertEqual(process.returncode,0,stderr.decode())
            self.assertIn(self.target,stdout.decode())
            self.assertEqual(local.read_text(),'new guidance\n')
            self.assertEqual(git(recipient/path,'rev-parse','HEAD'),self.target)
            self.assertEqual((recipient/'unrelated.txt').read_text(),'keep untracked\n')
            self.assertEqual((recipient/'notes.md').read_text(),'keep tracked draft\n')
            (recipient/'unrelated.txt').unlink();git(recipient,'checkout','--','notes.md')
            self.assertEqual(git(recipient,'status','--porcelain'),'')
            self.assertEqual(len(self.calls),2)
            self.assertTrue(any(kind=='github_pinned_delivery_ready' for kind,_ in self.raw.rows))
            self.assertEqual(await refresh(linked,path,socket,os.getuid()),self.target)
            self.assertEqual(git(linked/path,'rev-parse','HEAD'),self.target)
            self.assertEqual(git(linked,'status','--porcelain'),'')
            process=await asyncio.create_subprocess_exec(sys.executable,
                str(Path(__file__).resolve().parents[1]/'scripts'/'submodule_init.py'),
                'rules',path,'--refresh',cwd=recipient,env=environment,
                stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
            _,stderr=await process.communicate()
            self.assertEqual(process.returncode,2)
            self.assertIn(b'Only skill submodules can be refreshed',stderr)
            if native is not None:
                result=response(native,3,'skills/list',{'cwds':[str(recipient)],'forceReload':True},pending)
                found=[item for item in result['data'][0]['skills'] if item['name']=='fixture-refresh']
                self.assertEqual(len(found),1); self.assertTrue(found[0]['enabled'])
                self.assertEqual(Path(found[0]['path']).resolve(),
                                 (recipient/path/'skills'/'fixture-refresh'/'SKILL.md').resolve())
        finally:
            if native is not None:
                os.waitid(os.P_PID,native.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
                try: os.killpg(native.pid,signal.SIGKILL)
                except ProcessLookupError: pass
                native.wait(timeout=5); native.stdin.close(); native.stdout.close()
            server.close(); await server.wait_closed()

    async def test_submodule_refuses_conflicting_registered_url_without_overwriting_it(self):
        parent=self.root/'super'; parent.mkdir(); git(parent,'init','-qb','main')
        path='.agents/shared-skills'
        git(parent,'-c','protocol.file.allow=always','submodule','add','-q',str(self.source),path)
        git(parent,'config','--file','.gitmodules',f'submodule.{path}.url','https://github.com/owner/workspace.git')
        git(parent,'add','.gitmodules',path)
        git(parent,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','gitlink')
        recipient=self.root/'super-clone'; git(self.root,'clone','-q',str(parent),str(recipient))
        conflict='https://github.com/other/repository.git'
        git(recipient,'config',f'submodule.{path}.url',conflict)
        relay=GitHubRelay(self.repo,self.audit,principal='fixture@example.org',allow_unretained_fixture=True,
                          pinned_fetcher=self.fetcher)
        socket=self.root/'github.sock'; server=await relay.listen(socket)
        try:
            with self.assertRaisesRegex(ValueError,'configuration does not match'):
                await initialize(recipient,path,socket,os.getuid())
            self.assertEqual(git(recipient,'config','--get',f'submodule.{path}.url'),conflict)
            self.assertFalse((recipient/path/'.git').exists())
        finally:
            server.close(); await server.wait_closed()

    async def test_pinned_relay_rejects_untrusted_peer(self):
        relay=GitHubRelay(self.repo,self.audit,principal='fixture@example.org',allow_unretained_fixture=True,
                          pinned_fetcher=self.fetcher)
        socket=self.root/'github.sock'; server=await relay.listen(socket)
        try:
            owner,repository,content=await PinnedBundleClient(socket,peer_uid=os.getuid()).fetch(self.target)
            self.assertEqual((owner,repository),('owner','workspace')); self.assertTrue(content)
            with self.assertRaises(GitHubRelayUncertain):
                await PinnedBundleClient(socket,peer_uid=os.getuid()+1).fetch(self.target)
        finally:
            server.close(); await server.wait_closed()

    async def test_pinned_relay_binds_review_and_audit_to_the_verified_session(self):
        relay=GitHubRelay(self.repo,self.audit,principal='fixture@example.org',allow_unretained_fixture=True,
                          pinned_fetcher=self.fetcher)
        thread='00000000-0000-4000-8000-000000000001'
        async def session(): return thread
        relay.outbox=SimpleNamespace(session_resolver=session)
        socket=self.root/'github.sock'; server=await relay.listen(socket)
        try:
            owner,repository,content=await PinnedBundleClient(socket,peer_uid=os.getuid()).fetch(self.target)
            self.assertEqual((owner,repository),('owner','workspace')); self.assertTrue(content)
            self.assertEqual(self.gate.material[-1].native_session_id,thread)
            for kind in ('agent_request','checkbox_decision','effect_intent','effect_result'):
                row=next(value for name,value in self.raw.rows if name==kind)
                self.assertEqual(row['native_session_id'],thread)
        finally:
            server.close(); await server.wait_closed()

    async def test_pinned_relay_does_not_fall_back_when_session_is_missing(self):
        relay=GitHubRelay(self.repo,self.audit,principal='fixture@example.org',allow_unretained_fixture=True,
                          pinned_fetcher=self.fetcher)
        async def missing(): return None
        relay.outbox=SimpleNamespace(session_resolver=missing)
        socket=self.root/'github.sock'; server=await relay.listen(socket)
        try:
            with self.assertRaises(GitHubRelayUncertain):
                await PinnedBundleClient(socket,peer_uid=os.getuid()).fetch(self.target)
            self.assertEqual(self.gate.material,[])
            self.assertFalse(any(kind=='workspace_git_bundle_chunk' for kind,_ in self.raw.rows))
        finally:
            server.close(); await server.wait_closed()

    async def test_relay_denial_and_session_change_do_not_deliver_bundle(self):
        relay=GitHubRelay(self.repo,self.audit,principal='fixture@example.org',allow_unretained_fixture=True,
                          pinned_fetcher=self.fetcher)
        socket=self.root/'github.sock'; server=await relay.listen(socket)
        try:
            async def deny(material):
                return b'{"decision":false,"explaination":"fixture denial","mutating":false}'
            self.gate.review=deny
            with self.assertRaisesRegex(PinnedBundleDenied,'fixture denial'):
                await PinnedBundleClient(socket,peer_uid=os.getuid()).fetch(self.target)
            self.assertFalse(any(kind=='github_pinned_delivery_ready' for kind,_ in self.raw.rows))
            self.gate.review=CheckBox().review
            sessions=iter(('00000000-0000-4000-8000-000000000001',
                           '00000000-0000-4000-8000-000000000002'))
            async def changed_session(): return next(sessions)
            relay.outbox=SimpleNamespace(session_resolver=changed_session)
            with self.assertRaises(GitHubRelayUncertain):
                await PinnedBundleClient(socket,peer_uid=os.getuid()).fetch(self.target)
            self.assertFalse(any(kind=='github_pinned_delivery_ready' for kind,_ in self.raw.rows))
        finally:
            server.close(); await server.wait_closed()

    async def test_submodule_rejects_changed_gitlink_and_mismatched_repository(self):
        parent=self.root/'super'; parent.mkdir(); git(parent,'init','-qb','main')
        git(parent,'-c','protocol.file.allow=always','submodule','add','-q',str(self.source),'rules')
        git(parent,'config','--file','.gitmodules','submodule.rules.url','https://github.com/owner/other.git')
        git(parent,'add','.gitmodules','rules')
        git(parent,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','gitlink')
        recipient=self.root/'super-clone'; git(self.root,'clone','-q',str(parent),str(recipient))
        relay=GitHubRelay(self.repo,self.audit,principal='fixture@example.org',allow_unretained_fixture=True,
                          pinned_fetcher=self.fetcher)
        socket=self.root/'github.sock'; server=await relay.listen(socket)
        try:
            with self.assertRaisesRegex(ValueError,'does not match'):
                await initialize(recipient,'rules',socket,os.getuid())
            self.assertEqual(list((recipient/'rules').iterdir()),[])
            git(recipient,'update-index','--cacheinfo','160000',self.base,'rules')
            with self.assertRaisesRegex(ValueError,'gitlink must match'):
                await initialize(recipient,'rules',socket,os.getuid())
        finally:
            server.close(); await server.wait_closed()

    async def test_changed_main_does_not_release_old_bundle(self):
        self.change_after_first=True
        with self.assertRaisesRegex(WorkspaceFetchUnavailable,'moved'):
            await self.fetcher.fetch(self.base)
        self.assertEqual(len(self.calls),2)
        superseded=[row for kind,row in self.raw.rows if kind=='workspace_git_bundle_superseded']
        self.assertEqual(len(superseded),1)
        self.assertEqual((superseded[0]['target'],superseded[0]['current']),(self.target,self.base))
        self.assertNotEqual(superseded[0]['observation_id'],superseded[0]['confirmation_id'])

    async def test_unapproved_git_fetch_never_produces_bundle(self):
        original=self.gate.review
        async def review(material):
            operation=json.loads(material.bound.request)
            if operation.get('operation')=='fetch_workspace_git_history':
                self.gate.material.append(material)
                return b'{"decision":false,"explaination":"fixture denial","mutating":true}'
            return await original(material)
        self.gate.review=review
        with self.assertRaises(WorkspaceFetchDenied) as denied:
            await self.fetcher.fetch(self.base)
        self.assertEqual(denied.exception.reason,'fixture denial')
        self.assertEqual(len(self.calls),1)
        self.assertFalse(any(kind=='workspace_git_bundle_chunk' for kind,_ in self.raw.rows))

    async def test_malformed_and_cross_repository_observations_are_refused(self):
        urls=(self.origin+'/repos/other/workspace/git/refs/heads/main',
              self.origin+'/repos/owner/workspace/git/refs/heads/other',
              self.origin+'/repos/owner/workspace/git/refs/heads/main?redirect=1',
              'http://127.0.0.1:1/repos/owner/workspace/git/refs/heads/main')
        bodies=[b'{"ref":"refs/heads/main","ref":"refs/heads/other"}']
        bodies.extend(json.dumps({'ref':'refs/heads/main','object':{'type':'commit','sha':self.target},
                                  'url':url}).encode() for url in urls)
        for body in bodies:
            self.bad_response=body
            with self.assertRaises((WorkspaceFetchUnavailable,EffectUncertain)): await self.fetcher.fetch(self.base)
        self.assertFalse(any(kind=='workspace_git_bundle_chunk' for kind,_ in self.raw.rows))

    async def test_repository_identity_allows_github_case_variation(self):
        self.bad_response=json.dumps({'ref':'refs/heads/main','object':{'type':'commit','sha':self.target},
            'url':self.origin+'/repos/OWNER/WorkSpace/git/refs/heads/main'}).encode()
        result=await self.fetcher.fetch(self.base)
        self.assertEqual(result.target,self.target)

    async def test_missing_or_diverged_base_never_releases_bundle(self):
        with self.assertRaises(EffectUncertain): await self.fetcher.fetch('f'*40)
        self.assertFalse(any(kind=='workspace_git_bundle_chunk' for kind,_ in self.raw.rows))

    async def test_audit_failure_during_bundle_capture_prevents_release(self):
        self.raw.fail='workspace_git_bundle_chunk'
        with self.assertRaises(EffectUncertain): await self.fetcher.fetch(self.base)
        self.assertTrue(self.audit.failed)

    async def test_audit_failure_after_recheck_prevents_release(self):
        self.raw.fail='workspace_git_bundle_ready'
        with self.assertRaises(OSError): await self.fetcher.fetch(self.base)
        self.assertTrue(self.audit.failed)
        self.assertEqual(len(self.calls),2)

    async def test_repository_credential_change_during_review_prevents_fetch(self):
        original=self.gate.review
        async def review(material):
            if json.loads(material.bound.request).get('operation')=='fetch_workspace_git_history':
                self.repo.token='different-fixture-secret'
            return await original(material)
        self.gate.review=review
        with self.assertRaises(EffectUncertain): await self.fetcher.fetch(self.base)
        self.assertEqual(len(self.calls),1)
        self.assertFalse(any(kind=='workspace_git_bundle_chunk' for kind,_ in self.raw.rows))

    async def test_remote_change_during_review_prevents_fetch(self):
        original=self.gate.review
        async def review(material):
            if json.loads(material.bound.request).get('operation')=='fetch_workspace_git_history':
                self.fetcher.remote='file:///different/repository'
            return await original(material)
        self.gate.review=review
        with self.assertRaises(EffectUncertain): await self.fetcher.fetch(self.base)
        self.assertEqual(len(self.calls),1)
        self.assertFalse(any(kind=='workspace_git_bundle_chunk' for kind,_ in self.raw.rows))

    async def test_current_base_requires_no_git_fetch(self):
        self.head=self.base; result=await self.fetcher.fetch(self.base)
        self.assertEqual(result.content,b''); self.assertIsNone(result.fetch_id)
        self.assertEqual(len(self.calls),1)

    async def test_oversized_history_never_releases_a_bundle(self):
        (self.source/'large-fixture').write_bytes(os.urandom(150000))
        git(self.source,'add','large-fixture')
        git(self.source,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','large')
        self.head=git(self.source,'rev-parse','HEAD')
        fetcher=WorkspaceGitFetch(self.repo,self.audit,principal='fixture@example.org',directory=self.root/'private',
            fixture_remote=self.source.as_uri(),allow_file_fixture=True,max_bytes=65536)
        with self.assertRaises(EffectUncertain): await fetcher.fetch(self.base)
        self.assertFalse(any(kind=='workspace_git_bundle_chunk' for kind,_ in self.raw.rows))

    async def test_file_fixture_cannot_be_combined_with_real_github_origin(self):
        self.repo.origin='https://api.github.com'
        with self.assertRaisesRegex(ValueError,'loopback'):
            WorkspaceGitFetch(self.repo,self.audit,principal='fixture@example.org',directory=self.root/'private',
                fixture_remote=self.source.as_uri(),allow_file_fixture=True)

    async def test_coordinator_delivers_governed_bundle_to_a_peer_authenticated_worker(self):
        worker=Worker(self.recipient); socket=self.root/'worker.sock'
        server=await WorkerServer(worker).listen(socket)
        try:
            client=WorkerClient(socket,self.audit,peer_uid=os.getuid())
            coordinator=WorkspaceSyncCoordinator(self.fetcher,client)
            result=await coordinator.import_objects(self.base,'sync-fixture')
            self.assertEqual((result.base,result.target),(self.base,self.target))
            self.assertEqual(git(self.recipient,'rev-parse','HEAD'),self.base)
            self.assertEqual(git(self.recipient,'rev-parse',SHARED_MAIN_REF),self.target)
            self.assertEqual((self.recipient/'AGENTS.md').read_text(),'base\n')
            intent=next(row for kind,row in self.raw.rows if kind=='workspace_sync_delivery_intent')
            observed=next(row for kind,row in self.raw.rows if kind=='workspace_sync_delivery_observed')
            self.assertEqual(intent['fetch_id'],result.fetch_id)
            self.assertEqual(intent['sha256'],result.sha256)
            self.assertEqual(observed['attempt'],result.attempt)
            retry=await coordinator.import_objects(self.base,'retry-fixture')
            self.assertEqual(retry.worker_result,'Shared workspace revision is retained.')
        finally:
            server.close(); await server.wait_closed()

    async def test_object_coordinator_retains_current_base_without_a_bundle(self):
        self.head=self.base
        worker=Worker(self.recipient); worker.active=True; socket=self.root/'worker.sock'
        server=await WorkerServer(worker).listen(socket)
        try:
            coordinator=WorkspaceSyncCoordinator(self.fetcher,WorkerClient(socket,self.audit,peer_uid=os.getuid()))
            result=await coordinator.import_objects(self.base,'current-base')
            self.assertEqual((result.base,result.target),(self.base,self.base))
            self.assertEqual(result.worker_result,'Shared workspace revision is retained.')
            self.assertEqual(git(self.recipient,'rev-parse',SHARED_MAIN_REF),self.base)
            self.assertEqual(git(self.recipient,'rev-parse','HEAD'),self.base)
            self.assertFalse(any(kind=='workspace_git_bundle_chunk' for kind,_ in self.raw.rows))
            self.assertTrue(any(kind=='workspace_sync_delivery_observed' for kind,_ in self.raw.rows))
        finally:
            server.close(); await server.wait_closed()

    async def test_object_supervisor_retries_and_rechecks_without_moving_active_worktree(self):
        git(self.recipient,'update-ref','refs/heads/main',self.base)
        (self.recipient/'AGENTS.md').write_text('unfinished local work\n')
        worker=Worker(self.recipient); worker.active=True; socket=self.root/'worker.sock'
        server=await WorkerServer(worker).listen(socket)
        try:
            coordinator=WorkspaceSyncCoordinator(self.fetcher,WorkerClient(socket,self.audit,peer_uid=os.getuid()))
            supervisor=WorkspaceSyncSupervisor(coordinator,interval=1,retry_delay=1)
            original_review=self.gate.review
            async def denied(material):
                return b'{"decision":false,"explaination":"fixture denial","mutating":false}'
            self.gate.review=denied
            self.assertFalse(await supervisor.tick())
            self.assertTrue(any(kind=='workspace_refresh_failed' for kind,_ in self.raw.rows))
            self.gate.review=original_review
            self.assertTrue(await supervisor.tick())
            self.assertEqual(git(self.recipient,'rev-parse',SHARED_MAIN_REF),self.target)
            count=sum(kind=='workspace_git_bundle_ready' for kind,_ in self.raw.rows)
            self.assertTrue(await supervisor.tick())
            self.assertEqual(sum(kind=='workspace_git_bundle_ready' for kind,_ in self.raw.rows),count)
            self.assertTrue(any(kind=='workspace_objects_cache_confirmed' for kind,_ in self.raw.rows))
            git(self.recipient,'update-ref','-d',SHARED_MAIN_REF)
            self.assertTrue(await supervisor.tick())
            self.assertEqual(git(self.recipient,'rev-parse',SHARED_MAIN_REF),self.target)
            self.assertEqual(sum(kind=='workspace_git_bundle_ready' for kind,_ in self.raw.rows),count+1)
            (self.source/'new.txt').write_text('new shared text\n'); git(self.source,'add','new.txt')
            git(self.source,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','newer')
            self.head=git(self.source,'rev-parse','HEAD')
            original_import=coordinator.import_objects
            async def lost_response(*args):
                await original_import(*args)
                raise UncertainDelivery('fixture lost response')
            coordinator.import_objects=lost_response
            self.assertFalse(await supervisor.tick())
            self.assertEqual(git(self.recipient,'rev-parse',SHARED_MAIN_REF),self.head)
            coordinator.import_objects=original_import
            restarted=WorkspaceSyncSupervisor(coordinator,interval=1,retry_delay=1)
            self.assertTrue(await restarted.tick())
            self.assertEqual(git(self.recipient,'rev-parse',SHARED_MAIN_REF),self.head)
            self.assertEqual(git(self.recipient,'rev-parse','HEAD'),self.base)
            self.assertEqual((self.recipient/'AGENTS.md').read_text(),'unfinished local work\n')
        finally:
            server.close(); await server.wait_closed()

    async def test_object_supervisor_stops_when_failure_cannot_be_audited(self):
        git(self.recipient,'update-ref','refs/heads/main',self.base)
        worker=Worker(self.recipient); socket=self.root/'worker.sock'
        server=await WorkerServer(worker).listen(socket)
        try:
            coordinator=WorkspaceSyncCoordinator(self.fetcher,WorkerClient(socket,self.audit,peer_uid=os.getuid()))
            supervisor=WorkspaceSyncSupervisor(coordinator,interval=1,retry_delay=1)
            async def denied(material):
                return b'{"decision":false,"explaination":"fixture denial","mutating":false}'
            self.gate.review=denied; self.raw.fail='workspace_refresh_failed'
            with self.assertRaises(OSError): await supervisor.tick()
            self.assertTrue(self.audit.failed)
            self.assertEqual(git(self.recipient,'rev-parse','HEAD'),self.base)
        finally:
            server.close(); await server.wait_closed()

    async def test_refresh_uses_retained_remote_base_when_local_main_diverges(self):
        git(self.recipient,'checkout','-q','-B','main',self.base)
        worker=Worker(self.recipient); worker.active=True; socket=self.root/'worker.sock'
        server=await WorkerServer(worker).listen(socket)
        try:
            coordinator=WorkspaceSyncCoordinator(self.fetcher,WorkerClient(socket,self.audit,peer_uid=os.getuid()))
            supervisor=WorkspaceSyncSupervisor(coordinator,interval=1,retry_delay=1)
            self.assertTrue(await supervisor.tick())
            self.assertEqual(git(self.recipient,'rev-parse',SHARED_MAIN_REF),self.target)

            (self.recipient/'local.txt').write_text('unpublished local work\n')
            git(self.recipient,'add','local.txt')
            git(self.recipient,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','local')
            local=git(self.recipient,'rev-parse','HEAD')
            (self.recipient/'AGENTS.md').write_text('unfinished local edit\n')
            (self.recipient/'untracked.txt').write_text('preserve this draft\n')
            before=git(self.recipient,'status','--porcelain')

            (self.source/'remote.txt').write_text('new shared work\n')
            git(self.source,'add','remote.txt')
            git(self.source,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','remote')
            self.head=git(self.source,'rev-parse','HEAD')

            refreshed=await supervisor.tick()
            self.assertTrue(refreshed,[row for row in self.raw.rows if row[0]=='workspace_refresh_failed'])
            self.assertEqual(git(self.recipient,'rev-parse',SHARED_MAIN_REF),self.head)
            self.assertEqual(git(self.recipient,'rev-parse','HEAD'),local)
            self.assertEqual(git(self.recipient,'status','--porcelain'),before)
            self.assertEqual((self.recipient/'AGENTS.md').read_text(),'unfinished local edit\n')
            self.assertEqual((self.recipient/'untracked.txt').read_text(),'preserve this draft\n')

            # The retained reference also survives a supervisor restart.
            supervisor=WorkspaceSyncSupervisor(coordinator,interval=1,retry_delay=1)
            (self.source/'remote.txt').write_text('another shared update\n')
            git(self.source,'add','remote.txt')
            git(self.source,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','remote-again')
            self.head=git(self.source,'rev-parse','HEAD')
            self.assertTrue(await supervisor.tick())
            self.assertEqual(git(self.recipient,'rev-parse',SHARED_MAIN_REF),self.head)
            self.assertEqual(git(self.recipient,'rev-parse','HEAD'),local)
            self.assertEqual(git(self.recipient,'status','--porcelain'),before)
        finally:
            server.close(); await server.wait_closed()

    async def test_object_supervisor_run_retries_after_a_denied_observation(self):
        git(self.recipient,'update-ref','refs/heads/main',self.base)
        worker=Worker(self.recipient); socket=self.root/'worker.sock'
        server=await WorkerServer(worker).listen(socket); task=None
        try:
            coordinator=WorkspaceSyncCoordinator(self.fetcher,WorkerClient(socket,self.audit,peer_uid=os.getuid()))
            supervisor=WorkspaceSyncSupervisor(coordinator,interval=1,retry_delay=1)
            original_review=self.gate.review
            async def denied(material):
                return b'{"decision":false,"explaination":"fixture denial","mutating":false}'
            self.gate.review=denied
            async def wait_until(predicate):
                while not predicate(): await asyncio.sleep(.02)
            task=asyncio.create_task(supervisor.run())
            await asyncio.wait_for(wait_until(lambda:any(kind=='workspace_refresh_failed'
                                                        for kind,_ in self.raw.rows)),5)
            self.gate.review=original_review
            await asyncio.wait_for(wait_until(lambda:supervisor.target==self.target),5)
            self.assertEqual(git(self.recipient,'rev-parse',SHARED_MAIN_REF),self.target)
            self.assertEqual(git(self.recipient,'rev-parse','HEAD'),self.base)
        finally:
            if task is not None:
                task.cancel(); await asyncio.gather(task,return_exceptions=True)
            server.close(); await server.wait_closed()

    async def test_two_user_supervisors_refresh_one_shared_repo_without_moving_worktrees(self):
        git(self.recipient,'update-ref','refs/heads/main',self.base)
        other=self.root/'other-recipient'
        git(self.recipient,'worktree','add','-qb','sessions/other',str(other),self.base)
        (self.recipient/'AGENTS.md').write_text('first draft\n')
        (other/'AGENTS.md').write_text('second draft\n')
        first=Worker(self.recipient); first.active=True
        second=Worker(other); second.active=True
        first_socket=self.root/'first.sock'; second_socket=self.root/'second.sock'
        first_server=await WorkerServer(first).listen(first_socket)
        second_server=await WorkerServer(second).listen(second_socket)
        try:
            fetcher=WorkspaceGitFetch(self.repo,self.audit,principal='second@example.org',
                directory=self.root/'private',fixture_remote=self.source.as_uri(),allow_file_fixture=True)
            first_coordinator=WorkspaceSyncCoordinator(self.fetcher,WorkerClient(first_socket,self.audit,peer_uid=os.getuid()))
            second_coordinator=WorkspaceSyncCoordinator(fetcher,WorkerClient(second_socket,self.audit,peer_uid=os.getuid()))
            first_supervisor=WorkspaceSyncSupervisor(first_coordinator,interval=1,retry_delay=1)
            second_supervisor=WorkspaceSyncSupervisor(second_coordinator,interval=1,retry_delay=1)
            self.assertEqual(await asyncio.gather(first_supervisor.tick(),second_supervisor.tick()),[True,True])
            self.assertEqual(git(self.recipient,'rev-parse',SHARED_MAIN_REF),self.target)
            self.assertEqual(git(other,'rev-parse',SHARED_MAIN_REF),self.target)
            self.assertEqual(git(self.recipient,'rev-parse','HEAD'),self.base)
            self.assertEqual(git(other,'rev-parse','HEAD'),self.base)
            self.assertEqual((self.recipient/'AGENTS.md').read_text(),'first draft\n')
            self.assertEqual((other/'AGENTS.md').read_text(),'second draft\n')
            principals={row['principal'] for kind,row in self.raw.rows if kind=='workspace_sync_attempt'}
            self.assertEqual(principals,{'fixture@example.org','second@example.org'})
        finally:
            first_server.close(); second_server.close()
            await first_server.wait_closed(); await second_server.wait_closed()

    async def test_coordinator_does_not_update_active_worker_or_send_superseded_bundle(self):
        worker=Worker(self.recipient); worker.active=True; socket=self.root/'worker.sock'
        server=await WorkerServer(worker).listen(socket)
        try:
            coordinator=WorkspaceSyncCoordinator(self.fetcher,WorkerClient(socket,self.audit,peer_uid=os.getuid()))
            self.change_after_first=True
            before=sum(kind=='worker_transport_request' for kind,_ in self.raw.rows)
            with self.assertRaises(WorkspaceFetchUnavailable): await coordinator.import_objects(self.base,'moved')
            self.assertEqual(before,sum(kind=='worker_transport_request' for kind,_ in self.raw.rows))
            self.assertEqual(git(self.recipient,'rev-parse','HEAD'),self.base)
            self.calls=[]; self.change_after_first=False
            await coordinator.import_objects(self.base,'active')
            self.assertEqual(git(self.recipient,'rev-parse','HEAD'),self.base)
            self.assertEqual(git(self.recipient,'rev-parse',SHARED_MAIN_REF),self.target)
        finally:
            server.close(); await server.wait_closed()

    async def test_coordinator_reports_uncertain_when_outcome_audit_fails(self):
        worker=Worker(self.recipient); socket=self.root/'worker.sock'
        server=await WorkerServer(worker).listen(socket)
        try:
            coordinator=WorkspaceSyncCoordinator(self.fetcher,WorkerClient(socket,self.audit,peer_uid=os.getuid()))
            self.raw.fail='workspace_sync_delivery_observed'
            with self.assertRaises(UncertainDelivery): await coordinator.import_objects(self.base,'audit-lost')
            self.assertEqual(git(self.recipient,'rev-parse','HEAD'),self.base)
            self.assertEqual(git(self.recipient,'rev-parse',SHARED_MAIN_REF),self.target)
            self.assertTrue(self.audit.failed)
        finally:
            server.close(); await server.wait_closed()


    async def test_coordinator_refuses_corrupted_bundle_provenance_before_delivery(self):
        worker=Worker(self.recipient); socket=self.root/'worker.sock'
        server=await WorkerServer(worker).listen(socket)
        try:
            coordinator=WorkspaceSyncCoordinator(self.fetcher,WorkerClient(socket,self.audit,peer_uid=os.getuid()))
            original=self.fetcher.fetch
            async def corrupt(base): return replace(await original(base),sha256='0'*64)
            self.fetcher.fetch=corrupt
            with self.assertRaisesRegex(ValueError,'provenance'):
                await coordinator.import_objects(self.base,'corrupt')
            self.assertFalse(any(kind=='worker_transport_request' for kind,_ in self.raw.rows))
            self.assertEqual(git(self.recipient,'rev-parse','HEAD'),self.base)
        finally:
            server.close(); await server.wait_closed()

    async def test_coordinator_reports_uncertain_if_worker_binding_changes_after_effect(self):
        worker=Worker(self.recipient); socket=self.root/'worker.sock'
        server=await WorkerServer(worker).listen(socket)
        try:
            client=WorkerClient(socket,self.audit,peer_uid=os.getuid())
            coordinator=WorkspaceSyncCoordinator(self.fetcher,client); original=client.import_workspace_objects
            async def change_binding(*args):
                result=await original(*args); client.path=str(self.root/'different.sock'); return result
            client.import_workspace_objects=change_binding
            with self.assertRaises(UncertainDelivery): await coordinator.import_objects(self.base,'binding-change')
            self.assertEqual(git(self.recipient,'rev-parse','HEAD'),self.base)
            self.assertEqual(git(self.recipient,'rev-parse',SHARED_MAIN_REF),self.target)
            self.assertTrue(any(kind=='workspace_sync_delivery_uncertain' for kind,_ in self.raw.rows))
        finally:
            server.close(); await server.wait_closed()
