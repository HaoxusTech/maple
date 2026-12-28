"""Exercise a whole-tree revision through the real mediation and socket path."""

import asyncio
from dataclasses import replace
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from aiohttp import web

from maple.audit_latch import AuditLatch
from maple.checkbox_transport import CheckBoxClient, CheckBoxServer, CheckBoxTransportError
from maple.governance_requirements_evidence import ApprovedRequirements
from maple.governance_requirements_reference import RequirementsReference
from maple.governance_requirements_snapshot import capture
from maple.local_requirements_identity import TrustedRulesBootstrap, VerifiedLocalRequirements
from maple.governed_model import GovernedModel
from maple.mediation import CapturedFile, Mediator, ReviewMaterial
from maple.request_binding import BoundRequest
from test_checkbox_transport import Audit, Loader


class Reviewer:
    def __init__(self,audit):
        self.audit=audit; self.material=[]; self.entered=asyncio.Event(); self.release=asyncio.Event()
        self.block=False; self.output=b'{"decision":true,"explaination":"fixture","mutating":true}'
    async def review(self,material):
        self.material.append(material); self.entered.set()
        if self.block: await self.release.wait()
        return self.output


class Effect:
    def __init__(self): self.material=[]
    async def execute(self,material): self.material.append(material); return b'done'


class WholeRequirementsTransportTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory())); self.repo=self.root/'repo'; self.repo.mkdir()
        env={'PATH':'/usr/bin:/bin','HOME':str(self.root),'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null'}
        def git(*args):
            return subprocess.check_output(['/usr/bin/git','-C',str(self.repo),'-c','user.name=Fixture',
                '-c','user.email=fixture@example.org','-c','commit.gpgsign=false',*args],env=env).decode().strip()
        self.git=git; git('init','-q'); (self.repo/'policy').mkdir()
        (self.repo/'AGENTS.md').write_text('Read policy files.\n')
        (self.repo/'policy'/'rules.md').write_text('Original policy.\n')
        self.snapshot=self.commit()
        self.client_store,self.server_store=Audit(),Audit()
        self.client_audit,self.server_audit=AuditLatch(self.client_store),AuditLatch(self.server_store)
        self.loader=Loader(self.server_audit,self.snapshot); self.reviewer=Reviewer(self.server_audit)
        self.path=self.root/'checkbox.sock'
        self.server=await CheckBoxServer(self.reviewer,self.loader,self.server_audit,peer_uid=os.getuid()).listen(self.path)
        self.client=CheckBoxClient(self.path,self.client_audit,peer_uid=os.getuid())

    def commit(self):
        self.git('add','--all'); self.git('commit','-qm','fixture')
        revision,tree=self.git('rev-parse','HEAD'),self.git('rev-parse','HEAD^{tree}')
        return capture(self.repo,ApprovedRequirements(42,'main',revision,tree,revision,7,(100,)))

    async def asyncTearDown(self):
        self.server.close(); await self.server.wait_closed()

    async def test_mediation_reviewer_gets_whole_snapshot_and_effect_follows_decision(self):
        reference=await self.client.load_current()
        self.assertEqual(reference,RequirementsReference.from_snapshot(self.snapshot))
        effect=Effect(); mediator=Mediator(self.client_audit,self.client,self.client,effect)
        files=(CapturedFile('/workspace/file',b'raw file'),)
        result=await mediator.handle(principal='owner@example.org',request=b'raw request',
                                     justification=b'reason',files=files)
        self.assertTrue(result.decision); self.assertEqual(result.output,b'done')
        seen=self.reviewer.material[0]
        self.assertEqual(seen.rules,self.snapshot)
        self.assertEqual({item.path for item in seen.rules.files},{'AGENTS.md','policy/rules.md'})
        self.assertEqual(seen.bound.rules_identity,reference.digest())
        self.assertEqual(seen.files,files); self.assertEqual(len(effect.material),1)
        self.reviewer.output=b'{"decision":false,"explaination":"fixture denial","mutating":true}'
        result=await mediator.handle(principal='owner@example.org',request=b'raw request',justification=b'reason')
        self.assertFalse(result.decision); self.assertEqual(len(effect.material),1)

    async def test_local_git_snapshot_crosses_the_same_review_transport(self):
        original=self.snapshot.approval
        bootstrap=TrustedRulesBootstrap('maple-governance',original.revision,original.tree,'a'*64)
        identity=VerifiedLocalRequirements('maple-governance',original.revision,original.tree,None,None,bootstrap)
        self.loader.rules=capture(self.repo,identity)
        reference=await self.client.load_current()
        self.assertEqual(reference.approval,identity)
        effect=Effect(); mediator=Mediator(self.client_audit,self.client,self.client,effect)
        result=await mediator.handle(principal='owner@example.org',request=b'local requirements fixture')
        self.assertTrue(result.decision)
        self.assertEqual(self.reviewer.material[-1].rules,self.loader.rules)
        self.assertEqual(self.reviewer.material[-1].bound.rules_identity,reference.digest())
        self.assertEqual(len(effect.material),1)

    async def test_stale_or_tampered_identity_never_reaches_reviewer(self):
        reference=await self.client.load_current()
        files=(CapturedFile('/workspace/file',b'raw'),)
        bound=BoundRequest(b'request',b'reason','owner@example.org',reference.revision,
                           tuple(item.identity() for item in files),reference.digest())
        material=ReviewMaterial('one',bound,reference,files)
        altered=replace(reference,manifest_sha256='f'*64)
        with self.assertRaises(ValueError):
            await self.client.review(ReviewMaterial('one',bound,altered,files))
        bad_bound=replace(bound,rules_identity=altered.digest())
        with self.assertRaises(CheckBoxTransportError):
            await self.client.review(ReviewMaterial('one',bad_bound,altered,files))
        (self.repo/'policy'/'rules.md').write_text('New policy.\n'); self.loader.rules=self.commit()
        with self.assertRaises(CheckBoxTransportError): await self.client.review(material)
        self.assertEqual(self.reviewer.material,[])

    async def test_governed_model_calls_reach_provider_only_after_whole_tree_review(self):
        calls=[]
        async def provider(request):
            calls.append(await request.read())
            return web.Response(body=b'data: [DONE]\n\n',content_type='text/event-stream')
        app=web.Application(); app.router.add_post('/v1/responses',provider)
        runner=web.AppRunner(app); await runner.setup()
        site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
        port=site._server.sockets[0].getsockname()[1]
        model=GovernedModel(self.client_audit,self.client,self.client,
            endpoint=f'http://127.0.0.1:{port}/v1/responses',allow_loopback_fixture=True)
        observed=[]
        async def emit(event): observed.append(event)
        try:
            self.reviewer.output=b'{"decision":false,"explaination":"fixture denial","mutating":true}'
            self.assertFalse(await model.call(principal='owner@example.org',request=b'{"input":"fixture"}',
                                               justification=b'task reason',emit=emit))
            self.assertEqual(calls,[])
            self.reviewer.output=b'{"decision":true,"explaination":"fixture approval","mutating":true}'
            self.assertTrue(await model.call(principal='owner@example.org',request=b'{"input":"fixture"}',
                                              justification=b'task reason',emit=emit))
            self.assertEqual(calls,[b'{"input":"fixture"}'])
            self.assertEqual(self.reviewer.material[-1].rules,self.snapshot)
        finally:
            await runner.cleanup()

    async def test_inflight_review_remains_pinned_and_later_stale_review_is_refused(self):
        reference=await self.client.load_current(); self.reviewer.block=True
        bound=BoundRequest(b'request',b'reason','owner@example.org',reference.revision,(),reference.digest())
        material=ReviewMaterial('one',bound,reference,())
        first=asyncio.create_task(self.client.review(material))
        try:
            await asyncio.wait_for(self.reviewer.entered.wait(),5)
            (self.repo/'policy'/'rules.md').write_text('New policy.\n'); newer=self.commit(); self.loader.rules=newer
            second=asyncio.create_task(self.client.review(material)); self.reviewer.release.set()
            self.assertEqual(await asyncio.wait_for(first,5),self.reviewer.output)
            with self.assertRaises(CheckBoxTransportError): await asyncio.wait_for(second,5)
            self.assertEqual(self.reviewer.material[0].rules,self.snapshot)
            self.assertEqual((await self.client.load_current()).revision,newer.approval.revision)
        finally:
            self.reviewer.release.set()
            if not first.done(): first.cancel()
            await asyncio.gather(first,return_exceptions=True)


if __name__=='__main__': unittest.main()
