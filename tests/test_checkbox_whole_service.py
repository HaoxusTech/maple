"""Exercise the whole-tree CheckBox service with synthetic GitHub evidence."""

import asyncio
import base64
from contextlib import asynccontextmanager
import copy
import hashlib
import hmac
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import uuid

from aiohttp import ClientSession, web
from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditClient, CheckBoxAuditServer, CheckBoxAuditUnavailable
from maple.checkbox_audit_outbox import CheckBoxAuditOutbox
from maple.checkbox_service import _save_marker, serve
from maple.checkbox_transport import CheckBoxClient, CheckBoxTransportError
from maple.github_rules_gateway import GitHubRulesGateway
from maple.github_rules_webhook import RulesSignal, RulesWebhook
from maple.governance_git_cache import GitObjectCache
from maple.governance_evidence_tool import GovernanceEvidenceClient, GovernanceEvidenceServer
from maple.governance_requirements_evidence import (ACCOUNT_REVIEW, DELEGATED_BOOTSTRAP_MARKER, DELEGATED_REVIEW,
                                                     DelegatedBootstrap)
from maple.mediation import Mediator, ReviewMaterial
from maple.request_binding import BoundRequest
from maple.shared_rules_service import SharedRulesService
from github_rules_fixtures import fixture


class CheckBoxWholeServiceTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.repo=self.root/'source'; self.repo.mkdir()
        env={'PATH':'/usr/bin:/bin','HOME':str(self.root),'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null'}
        def git(*args):
            return subprocess.check_output(['/usr/bin/git','-C',str(self.repo),'-c','user.name=Fixture',
                '-c','user.email=fixture@example.org','-c','commit.gpgsign=false',*args],env=env).decode().strip()
        self.git=git; git('init','-qb','main'); (self.repo/'README.md').write_text('fixture\n')
        git('add','--all'); git('commit','-qm','base')
        self.current=[self.commit_policy('one')]
        self.journal=await self.open_audit(self.root); self.audit=AuditLatch(self.journal)
        self.audit_server=await CheckBoxAuditServer(self.audit,peer_uid=os.getuid()).listen(self.root/'audit.sock')
        self.signal=RulesSignal(); self.secret=b's'*32; self.seen=[]
        protection={'enforce_admins':{'enabled':True},'allow_force_pushes':{'enabled':False},
            'allow_deletions':{'enabled':False},'required_pull_request_reviews':{
                'dismiss_stale_reviews':True,'require_last_push_approval':True,'required_approving_review_count':1}}
        async def github(request):
            data=self.current[0]; path=request.match_info['path']
            values={'branches/main/protection':protection,'branches/main':data['branch'],
                'commits/'+data['revision']+'/pulls':[data['pull']],'pulls/7':data['pull'],
                'pulls/7/reviews':data['reviews'],'git/commits/'+data['revision']:data['commit'],
                'git/commits/'+data['head']:data['head_commit']}
            return web.json_response(values[path]) if path in values else web.Response(status=404)
        app=web.Application(); app.router.add_get('/repos/owner/rules/{path:.*}',github)
        self.http=web.AppRunner(app); await self.http.setup()
        site=web.TCPSite(self.http,'127.0.0.1',0); await site.start()
        port=site._server.sockets[0].getsockname()[1]
        self.github_origin=f'http://127.0.0.1:{port}'
        gateway=GitHubRulesGateway(self.audit,owner='owner',repository='rules',branch='main',token='fixture',
            peer_uid=os.getuid(),origin=f'http://127.0.0.1:{port}',allow_loopback_fixture=True,signal=self.signal)
        self.rules_server=await gateway.listen(self.root/'rules.sock')
        webhook=RulesWebhook(self.audit,self.signal,repository_id=42,branch='main',secret=self.secret)
        self.webhook_runner,site=await webhook.listen(host='127.0.0.1',port=0)
        self.webhook_port=site._server.sockets[0].getsockname()[1]
        directory=self.root/'cache'; directory.mkdir(mode=0o700)
        self.cache=GitObjectCache(directory,self.audit,owner='owner',repository='rules',peer_uid=os.getuid(),
            reader_gid=os.getgid(),fixture_remote=self.repo.as_uri(),allow_file_fixture=True)
        self.cache_server=await self.cache.listen(self.root/'git.sock')
        @asynccontextmanager
        async def session_factory(snapshot, **kwargs):
            from test_governance_agent_reviewer import Session, answer, tool, turn
            self.seen.append(snapshot)
            session=Session([tool('item/started',status='inProgress'),tool('item/completed'),answer(),turn()])
            yield session
        self.stop,self.ready=asyncio.Event(),asyncio.Event()
        self.args=dict(state_directory=self.root/'state',
            review_socket=self.root/'review.sock',audit_socket=self.root/'audit.sock',
            repository_id=42,branch='main',human_reviewers=frozenset({100}),
            inkbox_uid=os.getuid(),stop=self.stop,ready=self.ready,
            github_rules_socket=self.root/'rules.sock',requirements_git_socket=self.root/'git.sock',
            requirements_repository=self.cache.repo,governance_session_factory=session_factory,
            rules_refresh_interval=10,rules_notification_interval=.02)

    async def open_audit(self,root):
        return AuditJournal(root/'audit')

    def commit_policy(self,name):
        self.git('checkout','-qb','proposal-'+name)
        (self.repo/'AGENTS.md').write_text('Read the requirements.\n')
        (self.repo/'policy.md').write_text('Fixture policy '+name+': '+
            ('allow' if name=='one' else 'deny')+' the fixture operation.\n')
        self.git('add','--all'); self.git('commit','-qm','proposal '+name)
        head=self.git('rev-parse','HEAD'); self.git('checkout','-q','main')
        self.git('merge','--no-ff','-qm','merge '+name,'proposal-'+name)
        revision,tree,parent=(self.git('rev-parse','HEAD'),self.git('rev-parse','HEAD^{tree}'),
                              self.git('rev-parse','HEAD^1'))
        data=fixture(); data['revision'],data['head'],data['tree']=revision,head,tree
        data['branch']['commit']['sha']=revision
        data['pull']['merge_commit_sha']=revision; data['pull']['head']['sha']=head
        data['reviews'][0]['commit_id']=head
        data['commit']={'sha':revision,'tree':{'sha':tree},'parents':[{'sha':parent},{'sha':head}]}
        data['head_commit']={'sha':head,'tree':{'sha':tree}}
        return data

    async def notify(self):
        raw=json.dumps({'repository':{'id':42},'ref':'refs/heads/main'}).encode()
        signature='sha256='+hmac.new(self.secret,raw,hashlib.sha256).hexdigest()
        async with ClientSession() as client:
            async with client.post(f'http://127.0.0.1:{self.webhook_port}/github/rules',data=raw,
                    headers={'X-Hub-Signature-256':signature,'X-GitHub-Event':'push'}) as response:
                self.assertEqual(response.status,202)

    async def asyncTearDown(self):
        self.cache_server.close(); await self.cache_server.wait_closed(); self.cache.close()
        self.rules_server.close(); await self.rules_server.wait_closed()
        self.audit_server.close(); await self.audit_server.wait_closed()
        await self.webhook_runner.cleanup(); await self.http.cleanup(); await self.journal.close()

    async def test_service_fetches_reviews_and_refreshes_whole_tree_after_signed_webhook(self):
        task=asyncio.create_task(serve(**self.args))
        client=CheckBoxClient(self.root/'review.sock',self.audit,peer_uid=os.getuid())
        class Effect:
            def __init__(self): self.calls=0
            async def execute(self,material): self.calls+=1; return b'ok'
        effect=Effect(); mediator=Mediator(self.audit,client,client,effect)
        try:
            await asyncio.wait_for(self.ready.wait(),10)
            old=await client.load_current()
            result=await mediator.handle(principal='owner@example.org',request=b'fixture',justification=b'reason')
            self.assertTrue(result.decision); self.assertEqual(effect.calls,1)
            self.assertEqual(self.seen[0].approval.revision,old.revision)
            self.assertEqual({f.path for f in self.seen[0].files},{'README.md','AGENTS.md','policy.md'})
            records=[json.loads(raw) for (raw,) in self.journal.db.execute(
                "SELECT raw FROM observations WHERE kind='checkbox_observation'")]
            review=next(json.loads(base64.b64decode(record['raw_base64'])) for record in records
                        if record['kind']=='governance_review_request')
            self.assertEqual((review['capture_policy'],review['content']),('metadata-v1','omitted'))
            self.assertNotIn('prompt_base64',review)
            action=json.loads(self.journal.db.execute(
                "SELECT raw FROM observations WHERE kind='agent_request' ORDER BY sequence DESC LIMIT 1").fetchone()[0])
            self.assertEqual(base64.b64decode(action['request_base64']),b'fixture')
            self.assertEqual(base64.b64decode(action['justification_base64']),b'reason')
            decision=next(json.loads(base64.b64decode(record['raw_base64'])) for record in records
                          if record['kind']=='governance_review_decision')
            self.assertTrue(json.loads(base64.b64decode(decision['raw_base64']))['decision'])
            self.current[0]=self.commit_policy('two'); await self.notify()
            async with asyncio.timeout(10):
                while True:
                    try: new=await client.load_current()
                    except CheckBoxTransportError: await asyncio.sleep(.02); continue
                    if new.revision!=old.revision: break
                    await asyncio.sleep(.02)
            self.assertEqual(new.revision,self.current[0]['revision'])
            stale=BoundRequest(b'fixture',b'reason','owner@example.org',old.revision,(),old.digest())
            with self.assertRaises(CheckBoxTransportError):
                await client.review(ReviewMaterial('stale',stale,old,()))
            self.current[0]=copy.deepcopy(self.current[0]); self.current[0]['reviews'][0]['state']='DISMISSED'
            await self.notify()
            with self.assertRaises(CheckBoxTransportError): await client.load_current()
            async with asyncio.timeout(10):
                while True:
                    kinds=[json.loads(raw)['kind'] for (raw,) in self.journal.db.execute(
                        "SELECT raw FROM observations WHERE kind='checkbox_observation'")]
                    if 'governance_requirements_refresh_failure' in kinds: break
                    await asyncio.sleep(.02)
            with self.assertRaises(CheckBoxTransportError): await client.load_current()
        finally:
            self.stop.set(); await asyncio.wait_for(task,10)
        self.assertFalse((self.root/'review.sock').exists())

    async def test_session_context_requires_complete_fixture_configuration(self):
        with self.assertRaises(ValueError):
            await serve(**self.args,session_scope_secret_file=self.root/'scope')
        with self.assertRaises(ValueError):
            await serve(**self.args,session_scope_secret_file=self.root/'scope',
                session_history_secret_file=self.root/'history',session_scope_team_id='T1')
        with self.assertRaises(ValueError):
            await serve(**self.args,worker_history_only=True)
        with self.assertRaises(ValueError):
            await serve(**self.args,worker_history_only=True,session_scope_secret_file=self.root/'scope',
                session_history_secret_file=self.root/'history',session_scope_team_id='T1')

    async def test_shared_gateway_webhook_activates_the_next_approved_tree(self):
        directory=self.root/'shared-rules'; directory.mkdir(mode=0o750); directory.chmod(0o750)
        service=SharedRulesService(self.audit,owner='owner',repository='rules',repository_id=42,branch='main',
            token='fixture',webhook_secret=self.secret,peer_uid=os.getuid(),socket_directory=directory,
            socket_gid=os.getgid(),cache_directory=self.root/'shared-cache',webhook_port=0,
            origin=self.github_origin,allow_loopback_fixture=True,fixture_remote=self.repo.as_uri())
        async with service.listen() as (_,_,(webhook,_)):
            self.args['github_rules_socket']=directory/'rules.sock'
            self.args['requirements_git_socket']=directory/'git.sock'
            self.args['requirements_repository']=service.repository_path
            self.webhook_port=webhook.sockets[0].getsockname()[1]
            task=asyncio.create_task(serve(**self.args))
            client=CheckBoxClient(self.root/'review.sock',self.audit,peer_uid=os.getuid())
            try:
                await asyncio.wait_for(self.ready.wait(),10)
                old=await client.load_current()
                self.current[0]=self.commit_policy('shared-two')
                await self.notify()
                async with asyncio.timeout(10):
                    while True:
                        try: current=await client.load_current()
                        except CheckBoxTransportError: await asyncio.sleep(.02); continue
                        if current.revision!=old.revision: break
                        await asyncio.sleep(.02)
                self.assertEqual(current.revision,self.current[0]['revision'])
            finally:
                self.stop.set(); await asyncio.wait_for(task,10)

    async def test_development_reviewer_cannot_be_combined_with_governance_configuration(self):
        with self.assertRaisesRegex(ValueError,'cannot be combined'):
            await serve(**self.args,development_allow_all=True)
        self.assertFalse(self.ready.is_set())

    async def test_postgres_mode_refuses_to_ignore_legacy_outbox(self):
        legacy=self.root/'state'/'audit-outbox'
        legacy.mkdir(mode=0o700,parents=True); legacy.parent.chmod(0o700)
        (legacy/'pending').write_bytes(b'unreconciled')
        with self.assertRaisesRegex(ValueError,'Reconcile and archive'):
            await serve(**self.args,audit_outbox_postgres_secret_file=self.root/'unused-uri')
        self.assertEqual((legacy/'pending').read_bytes(),b'unreconciled')
        self.assertFalse(self.ready.is_set())

    async def test_unapproved_requirements_never_open_review_socket(self):
        self.current[0]['reviews'][0]['state']='REQUEST_CHANGES'
        task=asyncio.create_task(serve(**self.args))
        try:
            async with asyncio.timeout(10):
                while True:
                    rows=[json.loads(raw)['kind'] for (raw,) in self.journal.db.execute(
                        "SELECT raw FROM observations WHERE kind='checkbox_observation'")]
                    if 'governance_requirements_refresh_failure' in rows: break
                    if task.done(): await task
                    await asyncio.sleep(.02)
            self.assertFalse(self.ready.is_set())
            self.assertFalse((self.root/'review.sock').exists())
        finally:
            self.stop.set(); await asyncio.wait_for(task,10)

    async def test_service_reviews_and_restarts_without_losing_lease(self):
        task=asyncio.create_task(serve(**self.args))
        client=CheckBoxClient(self.root/'review.sock',self.audit,peer_uid=os.getuid())
        class Effect:
            async def execute(self,material): return b'ok'
        try:
            await asyncio.wait_for(self.ready.wait(),10)
            with self.assertRaises(BlockingIOError): await serve(**self.args)
            result=await Mediator(self.audit,client,client,Effect()).handle(
                principal='owner@example.org',request=b'fixture request')
            self.assertTrue(result.decision)
        finally:
            self.stop.set(); await asyncio.wait_for(task,10)
        self.assertFalse((self.root/'review.sock').exists())
        self.stop,self.ready=asyncio.Event(),asyncio.Event()
        self.args.update(stop=self.stop,ready=self.ready)
        task=asyncio.create_task(serve(**self.args))
        try: await asyncio.wait_for(self.ready.wait(),10)
        finally: self.stop.set(); await asyncio.wait_for(task,10)
        self.assertFalse((self.root/'review.sock').exists())

    async def test_unrecorded_socket_is_preserved_and_recorded_socket_recovers(self):
        path=self.root/'review.sock'
        async def unused(reader,writer):
            writer.close(); await writer.wait_closed()
        existing=await asyncio.start_unix_server(unused,path=str(path))
        try:
            original=path.stat()
            with self.assertRaises(ValueError): await serve(**self.args)
            self.assertEqual((path.stat().st_dev,path.stat().st_ino),(original.st_dev,original.st_ino))
        finally:
            existing.close(); await existing.wait_closed()
        _save_marker(self.root/'state',path,(original.st_dev,original.st_ino))
        task=asyncio.create_task(serve(**self.args))
        try: await asyncio.wait_for(self.ready.wait(),10)
        finally: self.stop.set(); await asyncio.wait_for(task,10)
        self.assertFalse(path.exists())

    async def test_audit_disconnect_stops_service_before_agent_review(self):
        task=asyncio.create_task(serve(**self.args))
        client=CheckBoxClient(self.root/'review.sock',self.audit,peer_uid=os.getuid())
        try:
            await asyncio.wait_for(self.ready.wait(),10)
            reference=await client.load_current()
            self.audit_server.close(); await self.audit_server.wait_closed()
            bound=BoundRequest(b'fixture request',b'','owner@example.org',reference.revision,(),reference.digest())
            with self.assertRaises(CheckBoxTransportError):
                await client.review(ReviewMaterial('fixture',bound,reference,()))
            with self.assertRaises(OSError): await asyncio.wait_for(task,10)
            self.assertEqual(self.seen,[])
            self.assertFalse((self.root/'review.sock').exists())
        finally:
            self.stop.set()
            if not task.done(): task.cancel()
            await asyncio.gather(task,return_exceptions=True)

    async def test_shutdown_cancels_inflight_agent_review(self):
        from test_governance_agent_reviewer import Session
        entered=asyncio.Event()
        @asynccontextmanager
        async def blocked_factory(snapshot):
            class BlockedSession(Session):
                async def send(inner,prompt,correlation):
                    entered.set(); await asyncio.Event().wait()
            yield BlockedSession([])
        self.args['governance_session_factory']=blocked_factory
        task=asyncio.create_task(serve(**self.args)); review=None
        client=CheckBoxClient(self.root/'review.sock',self.audit,peer_uid=os.getuid())
        try:
            await asyncio.wait_for(self.ready.wait(),10)
            reference=await client.load_current()
            bound=BoundRequest(b'fixture request',b'','owner@example.org',reference.revision,(),reference.digest())
            review=asyncio.create_task(client.review(ReviewMaterial('fixture',bound,reference,())))
            await asyncio.wait_for(entered.wait(),10)
            self.stop.set(); await asyncio.wait_for(task,10)
            with self.assertRaises(CheckBoxTransportError): await review
            self.assertFalse((self.root/'review.sock').exists())
        finally:
            self.stop.set()
            if not task.done(): task.cancel()
            if review is not None and not review.done(): review.cancel()
            await asyncio.gather(*(item for item in (task,review) if item is not None),return_exceptions=True)

    async def test_service_replays_pending_audit_before_accepting_reviews(self):
        state=self.root/'state'; state.mkdir(mode=0o700)
        self.audit_server.close(); await self.audit_server.wait_closed(); (self.root/'audit.sock').unlink()
        queue=CheckBoxAuditOutbox(state/'audit-outbox',CheckBoxAuditClient(self.root/'audit.sock',peer_uid=os.getuid()))
        try:
            with self.assertRaises(CheckBoxAuditUnavailable): await queue.record('fixture_pending',b'original')
        finally: await queue.close()
        self.audit_server=await CheckBoxAuditServer(self.audit,peer_uid=os.getuid()).listen(self.root/'audit.sock')
        task=asyncio.create_task(serve(**self.args))
        try:
            await asyncio.wait_for(self.ready.wait(),10)
            rows=self.journal.db.execute("SELECT raw FROM observations WHERE kind='checkbox_observation' ORDER BY sequence")
            kinds=[json.loads(row[0])['kind'] for row in rows]
            self.assertLess(kinds.index('fixture_pending'),kinds.index('checkbox_service_ready'))
        finally:
            self.stop.set(); await asyncio.wait_for(task,10)

    async def test_raw_review_capture_is_selected_by_the_service(self):
        args={**self.args,'review_audit_capture':'raw-v1'}
        task=asyncio.create_task(serve(**args))
        client=CheckBoxClient(self.root/'review.sock',self.audit,peer_uid=os.getuid())
        class Effect:
            async def execute(self,material): return b'ok'
        try:
            await asyncio.wait_for(self.ready.wait(),10)
            result=await Mediator(self.audit,client,client,Effect()).handle(
                principal='owner@example.org',request=b'fixture operation')
            self.assertTrue(result.decision)
            records=[json.loads(raw) for (raw,) in self.journal.db.execute(
                "SELECT raw FROM observations WHERE kind='checkbox_observation'")]
            review=next(json.loads(base64.b64decode(record['raw_base64'])) for record in records
                        if record['kind']=='governance_review_request')
            self.assertEqual((review['capture_policy'],review['content']),('raw-v1','raw'))
            self.assertIn(base64.b64encode(b'fixture operation'),base64.b64decode(review['prompt_base64']))
        finally:
            self.stop.set(); await asyncio.wait_for(task,10)

    async def test_mismatched_review_and_session_capture_policies_are_refused(self):
        factory=self.args['governance_session_factory']
        factory.review_audit_capture='raw-v1'
        with self.assertRaisesRegex(ValueError,'capture policies differ'):
            await serve(**self.args)
        self.assertFalse(self.ready.is_set())

    async def test_inflight_review_keeps_approved_tree_across_webhook_refresh(self):
        """A completed review keeps its tree while a later review sees the replacement."""
        from test_governance_agent_reviewer import Session, answer, tool, turn
        entered,release=asyncio.Event(),asyncio.Event()
        observed=[]
        def builder(audit):
            @asynccontextmanager
            async def factory(snapshot, *, evidence):
                path=self.root/('evidence-'+uuid.uuid4().hex+'.sock')
                server=await GovernanceEvidenceServer(evidence,audit,peer_uid=os.getuid()).listen(path)
                class InspectingSession(Session):
                    async def send(inner,prompt,correlation):
                        client=GovernanceEvidenceClient(path,peer_uid=os.getuid())
                        options={'binding':evidence.digest,'review_binding':evidence.review_binding}
                        listing=await client.requirements_list(0,**options)
                        self.assertEqual({item['path'] for item in listing['items']},
                                         {'README.md','AGENTS.md','policy.md'})
                        guide=await client.requirements_page('AGENTS.md',0,**options)
                        if not observed:
                            entered.set()
                            await release.wait()
                        policy=await client.requirements_page('policy.md',0,**options)
                        request=await client.read_all('request',binding=evidence.digest)
                        self.assertEqual(request,b'fixture operation')
                        content=base64.b64decode(policy['data_base64'],validate=True)
                        observed.append((snapshot.approval.revision,guide['requirements_identity'],
                                         policy['requirements_identity'],content))
                        allow=content==b'Fixture policy one: allow the fixture operation.\n'
                        decision=('{"decision":true,"explaination":"","mutating":true}' if allow else
                                  '{"decision":false,"explaination":"Policy two denies the operation",'
                                  '"mutating":true}')
                        inner.events_to_send=[tool('item/started',status='inProgress'),tool('item/completed'),
                                              answer(decision),turn()]
                        return await super().send(prompt,correlation)
                try:
                    yield InspectingSession([])
                finally:
                    server.close(); await server.wait_closed()
                    path.unlink(missing_ok=True)
            factory.supports_bound_evidence=True
            return factory
        args={**self.args,'governance_session_factory':None,'governance_factory_builder':builder}
        task=asyncio.create_task(serve(**args)); first=second=None
        client=CheckBoxClient(self.root/'review.sock',self.audit,peer_uid=os.getuid())
        class Effect:
            def __init__(self): self.calls=0
            async def execute(self,material): self.calls+=1; return b'ok'
        effect=Effect(); mediator=Mediator(self.audit,client,client,effect)
        try:
            await asyncio.wait_for(self.ready.wait(),10)
            old=await client.load_current()
            first=asyncio.create_task(mediator.handle(principal='owner@example.org',request=b'fixture operation'))
            await asyncio.wait_for(entered.wait(),10)
            self.current[0]=self.commit_policy('two'); await self.notify()
            async with asyncio.timeout(10):
                while True:
                    try: current=await client.load_current()
                    except CheckBoxTransportError: await asyncio.sleep(.02); continue
                    if current.revision!=old.revision: break
                    await asyncio.sleep(.02)
            second=asyncio.create_task(mediator.handle(principal='owner@example.org',request=b'fixture operation'))
            release.set()
            first_result,second_result=await asyncio.wait_for(asyncio.gather(first,second),10)
            self.assertTrue(first_result.decision); self.assertFalse(second_result.decision)
            self.assertEqual(second_result.reason,'Policy two denies the operation')
            self.assertEqual(effect.calls,1)
            self.assertEqual([item[0] for item in observed],[old.revision,current.revision])
            self.assertEqual([item[3] for item in observed],[b'Fixture policy one: allow the fixture operation.\n',
                                                              b'Fixture policy two: deny the fixture operation.\n'])
            self.assertTrue(all(left==right for _,left,right,_ in observed))
            self.assertNotEqual(observed[0][1],observed[1][1])
        finally:
            release.set()
            for pending in (first,second):
                if pending is not None and not pending.done(): pending.cancel()
            await asyncio.gather(*(p for p in (first,second) if p is not None),return_exceptions=True)
            self.stop.set(); await asyncio.wait_for(task,10)

    async def test_incomplete_whole_mode_is_rejected(self):
        for overrides in ({'requirements_git_socket':None},{'governance_session_factory':None},
                          {'github_rules_socket':None},
                          {'requirements_git_socket':self.root/'rules.sock'},
                          {'governance_factory_builder':lambda audit: None}):
            with self.subTest(overrides=overrides),self.assertRaises(ValueError):
                await serve(**{**self.args,**overrides})

    async def test_delegated_bootstrap_is_audited_and_cannot_cover_a_later_revision(self):
        initial=self.current[0]
        initial['reviews'][0]['body']=DELEGATED_BOOTSTRAP_MARKER
        pin=DelegatedBootstrap(42,'main',7,initial['head'],initial['tree'],100)
        task=asyncio.create_task(serve(**{**self.args,'delegated_bootstrap':pin,'rules_notification_interval':.1}))
        client=CheckBoxClient(self.root/'review.sock',self.audit,peer_uid=os.getuid())
        try:
            await asyncio.wait_for(self.ready.wait(),10)
            reference=await client.load_current()
            self.assertEqual(reference.approval.review_provenance,DELEGATED_REVIEW)
            class Effect:
                async def execute(self,material): return b'ok'
            result=await Mediator(self.audit,client,client,Effect()).handle(
                principal='owner@example.org',request=b'fixture')
            self.assertTrue(result.decision)
            self.assertEqual(self.seen[-1].approval.review_provenance,DELEGATED_REVIEW)
            rows=[json.loads(raw) for (raw,) in self.journal.db.execute(
                "SELECT raw FROM observations WHERE kind='checkbox_observation'")]
            bindings=[json.loads(base64.b64decode(row['raw_base64'])) for row in rows
                      if row['kind']=='governance_requirements_binding']
            self.assertTrue(any(item['review_provenance']==DELEGATED_REVIEW for item in bindings))
            self.current[0]=self.commit_policy('two')
            self.current[0]['reviews'][0]['body']=DELEGATED_BOOTSTRAP_MARKER
            await self.notify()
            async with asyncio.timeout(10):
                while True:
                    kinds=[json.loads(raw)['kind'] for (raw,) in self.journal.db.execute(
                        "SELECT raw FROM observations WHERE kind='checkbox_observation'")]
                    if 'governance_requirements_refresh_failure' in kinds: break
                    await asyncio.sleep(.02)
            with self.assertRaises(CheckBoxTransportError): await client.load_current()
            self.current[0]['reviews'][0]['body']='independent account approval'
            await self.notify()
            async with asyncio.timeout(20):
                while True:
                    rows=[json.loads(raw) for (raw,) in self.journal.db.execute(
                        "SELECT raw FROM observations WHERE kind='checkbox_observation'")]
                    refreshed=[json.loads(base64.b64decode(row['raw_base64'])) for row in rows
                               if row['kind']=='governance_requirements_refresh']
                    if any(item['revision']==self.current[0]['revision'] for item in refreshed): break
                    await asyncio.sleep(.1)
                while True:
                    try: later=await client.load_current()
                    except CheckBoxTransportError: await asyncio.sleep(.1); continue
                    if later.revision!=reference.revision: break
                    await asyncio.sleep(.1)
            self.assertEqual(later.approval.review_provenance,ACCOUNT_REVIEW)
        finally:
            self.stop.set(); await asyncio.wait_for(task,10)

    async def test_factory_builder_receives_service_audit(self):
        received=[]
        original=self.args['governance_session_factory']
        def builder(audit):
            received.append(audit)
            return original
        args={**self.args,'governance_session_factory':None,'governance_factory_builder':builder}
        task=asyncio.create_task(serve(**args))
        try:
            await asyncio.wait_for(self.ready.wait(),10)
            client=CheckBoxClient(self.root/'review.sock',self.audit,peer_uid=os.getuid())
            await client.load_current()
            self.assertEqual(len(received),1)
            self.assertIsInstance(received[0],AuditLatch)
        finally:
            self.stop.set(); await asyncio.wait_for(task,10)


if __name__=='__main__': unittest.main()
