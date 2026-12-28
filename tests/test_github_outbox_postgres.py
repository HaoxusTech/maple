"""Exercise retained GitHub operations against disposable PostgreSQL."""

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from urllib.parse import urlsplit
from unittest.mock import patch
import uuid

from aiohttp import web

from maple.audit_latch import AuditLatch
from maple.github_outbox import GitHubOutbox
from maple.github_outbox_contract import GitHubOutboxConflict, StaleGitHubAttempt, _binding, _encode, _payload
from maple.github_outbox_migration import import_snapshot
from maple.github_outbox_postgres import PostgresGitHubOutbox
from maple.github_outbox_supervision import GitHubOutboxSupervisor
from maple.github_relay import GitHubRelay, GitHubRelayClient
from maple.github_repository import GitHubRepository, REPOSITORY_ROOT
from maple.github_rules_proposals import GitHubRulesProposals
from maple.gh_pr_queries import (PULL_REQUEST_BY_NUMBER, PULL_REQUEST_REVIEW_ADD, REPOSITORY_LOOKUPS,
                                 PULL_REQUEST_FOR_BRANCH, PULL_REQUEST_CREATE)
from maple.gh_api import GhApiRunner, GhPrReviewSpec, GhPrCreateSpec
from maple.gh_command_transport import GhCommandClient, GhCommandGateway, GhExecutorClient, GhExecutorServer
from maple.mediation import EffectNotApplied, EffectUncertain, ReviewUnavailable
from test_mediation import CheckBox, Loader
from test_model_relay import Audit
import pr_creation_fixture


@unittest.skipUnless(os.environ.get('MAPLE_TEST_PG_ADMIN'),'Set the disposable loopback PostgreSQL fixture URI')
class PostgresGitHubOutboxTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import asyncpg
        uri=os.environ['MAPLE_TEST_PG_ADMIN']; parsed=urlsplit(uri)
        if (parsed.scheme not in ('postgres','postgresql') or parsed.hostname!='127.0.0.1'
                or parsed.username!='postgres' or parsed.path!='/maple_audit_fixture'
                or parsed.query!='sslmode=disable' or parsed.port is None):
            raise ValueError('A dedicated loopback fixture administrator is required')
        self.admin=await asyncpg.connect(uri); self.owner=self.outbox=self.runner=None
        self.created_db=self.created_role=False; self.extra=[]
        suffix=uuid.uuid4().hex; self.database='maple_github_fixture_'+suffix; self.role='maple_github_'+suffix
        self.addAsyncCleanup(self.cleanup_postgres)
        await self.admin.execute(f'CREATE ROLE "{self.role}" LOGIN PASSWORD \'fixture-password\'')
        self.created_role=True
        await self.admin.execute(f'CREATE DATABASE "{self.database}"'); self.created_db=True
        self.owner=await asyncpg.connect(uri,database=self.database)
        await self.owner.execute((Path(__file__).resolve().parents[1]/'config'/'github-outbox-postgres.sql').read_text())
        await self.owner.execute(f'''
            GRANT USAGE ON SCHEMA maple_github_outbox TO "{self.role}";
            GRANT SELECT,INSERT ON ALL TABLES IN SCHEMA maple_github_outbox TO "{self.role}";
            GRANT UPDATE(state,attempt,session,retry_after_ns,not_before_epoch_ns,updated_at)
                ON maple_github_outbox.jobs TO "{self.role}";
            GRANT USAGE ON ALL SEQUENCES IN SCHEMA maple_github_outbox TO "{self.role}";
        ''')
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory())); self.secret=self.root/'postgres-uri'
        self.secret.write_text(f'postgresql://{self.role}:fixture-password@127.0.0.1:{parsed.port}/'
                               f'{self.database}?sslmode=disable',encoding='ascii'); self.secret.chmod(0o600)
        self.raw=Audit(); self.audit=AuditLatch(self.raw); self.gate=CheckBox(); self.calls=[]
        self.status=200; self.headers={}; self.disconnect=False
        self.pr_evidence=False
        self.gitlink_evidence=False
        self.stall_error=False; self.error_headers_sent=asyncio.Event(); self.release_error=asyncio.Event()
        self.base='a'*40; self.base_tree='b'*40; self.tree='c'*40
        async def endpoint(request):
            body=await request.read(); self.calls.append((request.method,request.raw_path,body))
            if self.disconnect: request.transport.abort(); return web.Response()
            if self.stall_error:
                response=web.StreamResponse(status=503,headers={'Retry-After':'30'})
                await response.prepare(request); self.error_headers_sent.set()
                await self.release_error.wait(); return response
            if self.status!=200: return web.json_response({'message':'retry'},status=self.status,headers=self.headers)
            if self.gitlink_evidence:
                modules=b'[submodule "skills"]\n\tpath = .agents/shared-skills\n\turl = https://github.com/owner/skills.git\n'
                blob=hashlib.sha1(b'blob '+str(len(modules)).encode()+b'\0'+modules).hexdigest()
                if request.method=='GET' and request.path=='/repos/owner/workspace/git/trees/'+self.base_tree:
                    return web.json_response({'sha':self.base_tree,'truncated':False,'tree':[
                        {'path':'.gitmodules','mode':'100644','type':'blob','sha':blob},
                        {'path':'.agents','mode':'040000','type':'tree','sha':'1'*40}]})
                if request.method=='GET' and request.path=='/repos/owner/workspace/git/trees/'+('1'*40):
                    return web.json_response({'sha':'1'*40,'truncated':False,'tree':[
                        {'path':'shared-skills','mode':'160000','type':'commit','sha':'f'*40}]})
                if request.method=='GET' and request.path=='/repos/owner/workspace/git/blobs/'+blob:
                    return web.json_response({'sha':blob,'encoding':'base64','content':base64.b64encode(modules).decode()})
                if request.method=='GET' and request.path=='/repos/owner/skills/git/ref/heads/main':
                    return web.json_response({'ref':'refs/heads/main','url':self.origin+
                        '/repos/owner/skills/git/refs/heads/main','object':{'type':'commit','sha':'e'*40}})
            if self.pr_evidence:
                fixture=pr_creation_fixture.response(request)
                if fixture is not None: return fixture
            if request.path=='/graphql':
                query=json.loads(body)['query']
                if query==PULL_REQUEST_BY_NUMBER:
                    return web.json_response({'data':{'repository':{'pullRequest':{'id':'PR_fixture','number':7}}}})
                if query==PULL_REQUEST_REVIEW_ADD:
                    return web.json_response({'data':{'addPullRequestReview':{'clientMutationId':None}}})
                if query in REPOSITORY_LOOKUPS:
                    return web.json_response({'data':{'repository':{'id':'R_fixture','name':'workspace',
                        'owner':{'login':'owner'},'hasIssuesEnabled':True,'description':'','hasWikiEnabled':True,
                        'viewerPermission':'WRITE','defaultBranchRef':{'name':'main'},'parent':None,
                        'mergeCommitAllowed':True,'rebaseMergeAllowed':True,'squashMergeAllowed':True}}})
                if query==PULL_REQUEST_FOR_BRANCH:
                    return web.json_response({'data':{'repository':{'pullRequests':{'nodes':[]},
                                                                      'defaultBranchRef':{'name':'main'}}}})
                if query==PULL_REQUEST_CREATE:
                    return web.json_response({'data':{'createPullRequest':{'pullRequest':{
                        'id':'PR_fixture','url':'https://github.com/owner/workspace/pull/7'}}}})
            path=request.path.removeprefix('/repos/owner/workspace/')
            if request.method=='GET' and path=='git/commits/'+self.base:
                return web.json_response({'sha':self.base,'tree':{'sha':self.base_tree}})
            if request.method=='POST' and path=='git/trees':
                return web.json_response({'sha':self.tree},status=201)
            if request.method=='POST' and path=='git/commits':
                return web.json_response({'sha':'d'*40},status=201)
            return web.json_response({'sha':'fixture'})
        app=web.Application(); app.router.add_route('*','/{path:.*}',endpoint)
        self.runner=web.AppRunner(app); await self.runner.setup()
        site=web.TCPSite(self.runner,'127.0.0.1',0); await site.start()
        self.origin='http://127.0.0.1:'+str(site._server.sockets[0].getsockname()[1])
        self.repo=self.make_repo(); self.outbox=await self.open()

    def make_repo(self,repository='workspace'):
        return GitHubRepository(self.audit,Loader(self.audit),self.gate,owner='owner',repository=repository,
            token='fixture-secret',origin=self.origin,allow_loopback_fixture=True)

    async def open(self,*,queue='workspace',repository=None,principal='owner@example.org',ack_timeout=30,
                   session_resolver=None,paired_queue=None):
        return await PostgresGitHubOutbox.open(self.secret,repository or self.repo,self.audit,principal=principal,
            queue=queue,retry_delay=0,ack_timeout=ack_timeout,allow_insecure_loopback_fixture=True,
            session_resolver=session_resolver,paired_queue=paired_queue)

    async def cleanup_postgres(self):
        if hasattr(self,'release_error'): self.release_error.set()
        if self.outbox is not None: await self.outbox.close()
        for item in self.extra: await item.close()
        if self.runner is not None: await self.runner.cleanup()
        if self.owner is not None: await self.owner.close()
        try:
            if self.created_db: await self.admin.execute(f'DROP DATABASE "{self.database}"')
            if self.created_role: await self.admin.execute(f'DROP ROLE "{self.role}"')
        finally: await self.admin.close()

    async def enqueue(self,request_id='request-1',body=b'{}'):
        return await self.outbox.enqueue(request_id=request_id,method='PATCH',path='issues/1',body=body)

    async def test_import_legacy_workspace_and_proposal_without_replaying_confirmed_work(self):
        import asyncpg

        principal='owner@example.org'
        rules=GitHubRulesProposals(self.audit,Loader(self.audit),self.gate,owner='owner',repository='rules',
                                  token='fixture-secret',origin=self.origin,allow_loopback_fixture=True)
        workspace=GitHubOutbox(self.root/'workspace',self.repo,self.audit,principal=principal,retry_delay=0)
        proposals=GitHubOutbox(self.root/'requirements',rules,self.audit,principal=principal,retry_delay=0)
        try:
            await workspace.enqueue(request_id='same',method='PATCH',path='issues/1',body=b'{}')
            first=await workspace.attempt_one()
            await workspace.acknowledge('same',first['attempt'])
            proposal_body=b'{"base":"main","head":"proposal","title":"Fixture rules"}'
            await proposals.enqueue(request_id='same',method='POST',path='pulls',body=proposal_body)
            self.disconnect=True
            with self.assertRaises(EffectUncertain):
                await proposals.attempt_one()
            self.disconnect=False
            jobs=proposals.db.execute('SELECT payload,state,attempt FROM jobs').fetchone()
        finally:
            workspace.close()
            proposals.close()
        calls=list(self.calls)
        work_file=self.root/'workspace'/'github-outbox.sqlite3'
        rules_file=self.root/'requirements'/'github-outbox.sqlite3'
        original=rules_file.read_bytes()
        with self.assertRaises(BlockingIOError):
            await import_snapshot(self.owner,work_file,queue='workspace',principal=principal,
                                  origin=self.origin,owner='owner',repository='workspace')
        await self.outbox.close()
        self.outbox=None
        await self.owner.execute('DELETE FROM maple_github_outbox.principal_bindings')
        await self.owner.execute('ALTER TABLE maple_github_outbox.outcomes ADD CONSTRAINT fixture_interrupt CHECK (attempt>1)')
        with self.assertRaises(asyncpg.CheckViolationError):
            await import_snapshot(self.owner,work_file,queue='workspace',principal=principal,
                                  origin=self.origin,owner='owner',repository='workspace')
        self.assertEqual(await self.owner.fetchval('SELECT count(*) FROM maple_github_outbox.jobs'),0)
        self.assertEqual(await self.owner.fetchval('SELECT count(*) FROM maple_github_outbox.principal_bindings'),0)
        await self.owner.execute('ALTER TABLE maple_github_outbox.outcomes DROP CONSTRAINT fixture_interrupt')
        await import_snapshot(self.owner,work_file,queue='workspace',principal=principal,
                              origin=self.origin,owner='owner',repository='workspace')
        await import_snapshot(self.owner,rules_file,queue='requirements',principal=principal,
                              origin=self.origin,owner='owner',repository='rules')
        self.assertEqual(self.calls,calls)
        self.assertEqual(rules_file.read_bytes(),original)
        imported=await self.owner.fetchrow('SELECT payload,state,attempt FROM maple_github_outbox.jobs '
                                           "WHERE queue='requirements' AND request_id='same'")
        self.assertEqual(tuple(imported),jobs)
        self.outbox=await self.open()
        protected=await self.open(queue='requirements',repository=rules)
        self.extra.append(protected)
        self.assertIsNone(await self.outbox.attempt_one())
        self.assertEqual(await self.outbox.result('same'),first)
        self.assertIsNone(await protected.result('same'))
        second=await protected.attempt_one()
        self.assertEqual(second['attempt'],2)
        self.assertTrue(second['result']['decision'])
        self.assertEqual(self.calls[len(calls):],[('POST','/repos/owner/rules/pulls',proposal_body)])

    async def test_local_iam_refusal_is_confirmed_without_replaying_the_effect(self):
        policy=self.root/'policy.json'
        def grants(actions):
            policy.write_text(json.dumps({'repositories':{'workspace':{'kind':'workspace',
                'humans':{'owner@example.org':actions},'worker':['read','write']}}}));policy.chmod(0o600)
        self.repo.local_git_policy=policy
        grants(['read'])
        await self.enqueue('read-only')
        denied=await self.outbox.attempt_one()
        self.assertFalse(denied['result']['decision']); await self.outbox.acknowledge('read-only',denied['attempt'])
        grants(['read','write'])
        review=self.gate.review
        async def revoke(material):
            result=await review(material)
            grants(['read'])
            return result
        self.gate.review=revoke
        await self.enqueue('revoked')
        revoked=await self.outbox.attempt_one()
        self.assertFalse(revoked['result']['decision']); self.assertIn('changed',revoked['result']['reason'])
        await self.outbox.acknowledge('revoked',revoked['attempt'])
        self.assertIsNone(await self.outbox.attempt_one())
        self.assertEqual(self.calls,[])
        self.assertEqual(await self.owner.fetchval("SELECT state FROM maple_github_outbox.jobs "
            "WHERE queue='workspace' AND request_id='revoked'"),'confirmed')
        kinds=[kind for kind,_ in self.raw.rows]
        self.assertIn('effect_not_applied',kinds); self.assertNotIn('effect_uncertain',kinds)

    async def test_actor_queue_switch_fences_owners_and_preserves_unconfirmed_work(self):
        with self.assertRaises(BlockingIOError):
            await self.open(queue='workspace-app',paired_queue='workspace')
        await self.outbox.enqueue(request_id='old',method='GET',path=REPOSITORY_ROOT,body=b'')
        await self.outbox.close(); self.outbox=None
        with self.assertRaisesRegex(ValueError,'unconfirmed work'):
            await self.open(queue='workspace-app',paired_queue='workspace')
        self.outbox=await self.open()
        result=await self.outbox.attempt_one()
        await self.outbox.acknowledge('old',result['attempt'])
        await self.outbox.close(); self.outbox=None
        app=await self.open(queue='workspace-app',paired_queue='workspace')
        with self.assertRaises(BlockingIOError):
            await self.open(queue='workspace',paired_queue='workspace-app')
        await app.enqueue(request_id='new',method='GET',path=REPOSITORY_ROOT,body=b'')
        await app.close()
        with self.assertRaisesRegex(ValueError,'unconfirmed work'):
            await self.open(queue='workspace',paired_queue='workspace-app')
        self.assertEqual(await self.owner.fetchval("SELECT state FROM maple_github_outbox.jobs "
            "WHERE queue='workspace' AND request_id='old'"),'confirmed')
        self.assertEqual(await self.owner.fetchval("SELECT state FROM maple_github_outbox.jobs "
            "WHERE queue='workspace-app' AND request_id='new'"),'pending')

    async def test_competing_actor_modes_cannot_own_the_same_work_concurrently(self):
        results=await asyncio.gather(self.open(queue='actor-fixture',paired_queue='actor-fixture-app'),
            self.open(queue='actor-fixture-app',paired_queue='actor-fixture'),return_exceptions=True)
        owners=[result for result in results if isinstance(result,PostgresGitHubOutbox)]
        failures=[result for result in results if isinstance(result,BaseException)]
        self.assertEqual(len(owners),1)
        self.assertEqual(len(failures),1)
        self.assertIsInstance(failures[0],BlockingIOError)
        await owners[0].close()

    async def test_session_bound_request_records_attribution_and_rejects_changed_replay(self):
        session={'id':'00000000-0000-4000-8000-000000000001'}
        async def resolve(): return session['id']
        scoped=await self.open(queue='session-fixture',session_resolver=resolve); self.extra.append(scoped)
        await scoped.enqueue(request_id='bound',method='GET',path=REPOSITORY_ROOT,body=b'')
        payload=await self.owner.fetchval('SELECT payload FROM maple_github_outbox.jobs '
            "WHERE queue='session-fixture' AND principal='owner@example.org' AND request_id='bound'")
        self.assertEqual(json.loads(bytes(payload))['native_session_id'],session['id'])
        result=await scoped.attempt_one()
        self.assertTrue(result['result']['decision'])
        await scoped.acknowledge('bound',result['attempt'])
        link=await scoped.audit_link('bound',session['id'])
        self.assertEqual((link['state'],link['attempt_count']),('confirmed',1))
        self.assertEqual(link['attempts'],[{'attempt':result['attempt'],'result':result['result']}])
        self.assertEqual(link['destination'],self.origin+'/repos/owner/workspace')
        other=await self.open(queue='session-fixture',principal='other@example.org',session_resolver=resolve)
        self.extra.append(other)
        self.assertIsNone(await other.audit_link('bound',session['id']))
        rows=[row for kind,row in self.raw.rows if kind=='github_outbox_session']
        self.assertEqual([(row['request_id'],row['native_session_id']) for row in rows],[('bound',session['id'])])
        mediated=[(kind,row) for kind,row in self.raw.rows
                  if kind in ('agent_request','checkbox_decision','effect_result')]
        self.assertEqual([kind for kind,_ in mediated],['agent_request','checkbox_decision','effect_result'])
        self.assertEqual(len({row['request_id'] for _,row in mediated}),1)
        self.assertTrue(all(row['native_session_id']==session['id'] for _,row in mediated))
        self.gate.raw=b'{"decision":false,"explaination":"Denied fixture","mutating":true}'
        await scoped.enqueue(request_id='denied',method='GET',path=REPOSITORY_ROOT,body=b'')
        denial=await scoped.attempt_one()
        self.assertFalse(denial['result']['decision'])
        self.assertEqual((await scoped.audit_link('denied',session['id']))['attempts'][0]['result'],denial['result'])
        decisions=[row for kind,row in self.raw.rows if kind=='checkbox_decision']
        self.assertFalse(decisions[-1]['decision'])
        self.assertEqual(decisions[-1]['native_session_id'],session['id'])
        self.assertNotEqual(decisions[-1]['request_id'],mediated[0][1]['request_id'])
        self.assertEqual(len(self.calls),1)
        session['id']='00000000-0000-4000-8000-000000000002'
        self.assertIsNone(await scoped.audit_link('bound',session['id']))
        with self.assertRaises(GitHubOutboxConflict):
            await scoped.enqueue(request_id='bound',method='GET',path=REPOSITORY_ROOT,body=b'')
        self.assertEqual(len(self.calls),1)

    async def test_restart_checks_original_session_before_retrying_a_retained_request(self):
        first='00000000-0000-4000-8000-000000000001'
        session={'id':first}
        async def resolve(): return session['id']
        scoped=await self.open(queue='session-fixture',session_resolver=resolve)
        await scoped.enqueue(request_id='pending',method='GET',path=REPOSITORY_ROOT,body=b'')
        await scoped.close()
        session['id']='00000000-0000-4000-8000-000000000002'
        scoped=await self.open(queue='session-fixture',session_resolver=resolve); self.extra.append(scoped)
        with self.assertRaises(EffectUncertain): await scoped.attempt_one()
        self.assertEqual(self.calls,[])
        self.assertIn('unavailable_or_changed',[row['reason'] for kind,row in self.raw.rows
                                                if kind=='github_outbox_session_refused'])
        state=await self.owner.fetchval('SELECT state FROM maple_github_outbox.jobs '
            "WHERE queue='session-fixture' AND principal='owner@example.org' AND request_id='pending'")
        self.assertEqual(state,'uncertain')
        session['id']=first
        result=await scoped.attempt_one()
        self.assertTrue(result['result']['decision']); self.assertEqual(len(self.calls),1)

    async def test_uncertain_effect_remains_bound_before_any_retry(self):
        first='00000000-0000-4000-8000-000000000001'; session={'id':first}
        async def resolve(): return session['id']
        scoped=await self.open(queue='session-fixture',session_resolver=resolve); self.extra.append(scoped)
        await scoped.enqueue(request_id='uncertain',method='PATCH',path='issues/1',body=b'{}')
        self.disconnect=True
        with self.assertRaises(EffectUncertain): await scoped.attempt_one()
        link=await scoped.audit_link('uncertain',first)
        self.assertEqual((link['state'],link['attempt_count'],link['attempts']),('uncertain',1,[]))
        self.assertEqual(len(self.calls),1)
        uncertain=[row for kind,row in self.raw.rows if kind=='effect_uncertain']
        self.assertEqual(uncertain[-1]['native_session_id'],first)
        session['id']='00000000-0000-4000-8000-000000000002'; self.disconnect=False
        with self.assertRaises(EffectUncertain): await scoped.attempt_one()
        self.assertEqual(len(self.calls),1)
        session['id']=first
        self.assertTrue((await scoped.attempt_one())['result']['decision'])
        link=await scoped.audit_link('uncertain',first)
        self.assertEqual(link['attempt_count'],3)
        self.assertEqual([item['attempt'] for item in link['attempts']],[3])
        self.assertEqual(len(self.calls),2)

    async def test_audit_link_refuses_corrupt_retained_results(self):
        thread=str(uuid.uuid4())
        async def resolve(): return thread
        scoped=await self.open(queue='session-fixture',session_resolver=resolve); self.extra.append(scoped)
        await scoped.enqueue(request_id='corrupt',method='GET',path=REPOSITORY_ROOT,body=b'')
        await scoped.attempt_one()
        await self.owner.execute('UPDATE maple_github_outbox.outcomes SET result=$1 '
            "WHERE queue='session-fixture' AND request_id='corrupt'",b'{"decision":true,"request_id":"bad"}')
        with self.assertRaises(ValueError): await scoped.audit_link('corrupt',thread)

    async def test_legacy_and_session_bound_owners_cannot_open_each_others_queue(self):
        async def resolve(): return '00000000-0000-4000-8000-000000000001'
        await self.outbox.close(); self.outbox=None
        with self.assertRaisesRegex(ValueError,'binding does not match'):
            await self.open(session_resolver=resolve)
        scoped=await self.open(queue='session-fixture',session_resolver=resolve)
        await scoped.close()
        with self.assertRaisesRegex(ValueError,'binding does not match'):
            await self.open(queue='session-fixture')

    async def test_audit_link_bounds_attempts_even_without_retained_results(self):
        thread=str(uuid.uuid4())
        async def resolve(): return thread
        scoped=await self.open(queue='session-fixture',session_resolver=resolve); self.extra.append(scoped)
        await scoped.enqueue(request_id='many',method='GET',path=REPOSITORY_ROOT,body=b'')
        await self.owner.execute("UPDATE maple_github_outbox.jobs SET attempt=129 "
                                 "WHERE queue='session-fixture' AND request_id='many'")
        with self.assertRaisesRegex(ValueError,'exceed the lookup limit'):
            await scoped.audit_link('many',thread)

    async def test_unavailable_session_never_enqueues_or_calls_github(self):
        async def unavailable(): raise OSError('fixture worker unavailable')
        scoped=await self.open(queue='session-fixture',session_resolver=unavailable); self.extra.append(scoped)
        with self.assertRaises(EffectUncertain):
            await scoped.enqueue(request_id='missing',method='GET',path=REPOSITORY_ROOT,body=b'')
        count=await self.owner.fetchval("SELECT count(*) FROM maple_github_outbox.jobs WHERE queue='session-fixture'")
        self.assertEqual(count,0); self.assertEqual(self.calls,[])
        self.assertIn('unavailable_or_changed',[row['reason'] for kind,row in self.raw.rows
                                                if kind=='github_outbox_session_refused'])

    async def test_unbound_retained_request_is_not_reassigned_or_dispatched(self):
        async def resolve(): return '00000000-0000-4000-8000-000000000001'
        scoped=await self.open(queue='session-fixture',session_resolver=resolve); self.extra.append(scoped)
        payload=_payload('old','GET',REPOSITORY_ROOT,b'',b'',None)
        await self.owner.execute('INSERT INTO maple_github_outbox.jobs(queue,principal,request_id,payload,state) '
            "VALUES('session-fixture','owner@example.org','old',$1,'pending')",payload)
        with self.assertRaises(EffectUncertain): await scoped.attempt_one()
        self.assertEqual(self.calls,[])
        self.assertIn('unbound',[row['reason'] for kind,row in self.raw.rows
                                 if kind=='github_outbox_session_refused'])
        retained=await self.owner.fetchrow('SELECT payload,state FROM maple_github_outbox.jobs '
            "WHERE queue='session-fixture' AND principal='owner@example.org' AND request_id='old'")
        self.assertEqual(bytes(retained['payload']),payload); self.assertEqual(retained['state'],'uncertain')

    async def test_review_provenance_cannot_cross_native_sessions(self):
        session={'id':'00000000-0000-4000-8000-000000000001'}
        async def resolve(): return session['id']
        scoped=await self.open(queue='session-fixture',session_resolver=resolve); self.extra.append(scoped)
        lookup=json.dumps({'query':PULL_REQUEST_BY_NUMBER,
                           'variables':{'owner':'owner','repo':'workspace','pr_number':7}}).encode()
        review=json.dumps({'query':PULL_REQUEST_REVIEW_ADD,
                           'variables':{'input':{'pullRequestId':'PR_fixture','event':'COMMENT','body':'review'}}}).encode()
        await scoped.enqueue(request_id='lookup',method='POST',path='graphql',body=lookup)
        observed=await scoped.attempt_one(); await scoped.acknowledge('lookup',observed['attempt'])
        session['id']='00000000-0000-4000-8000-000000000002'
        await scoped.enqueue(request_id='review',method='POST',path='graphql',body=review,
                             provenance={'pr_lookup':'lookup'})
        result=await scoped.attempt_one()
        self.assertFalse(result['result']['decision']); self.assertEqual(len(self.calls),1)

    async def test_malformed_retained_provenance_is_refused(self):
        async def resolve(): return '00000000-0000-4000-8000-000000000001'
        scoped=await self.open(queue='session-fixture',session_resolver=resolve); self.extra.append(scoped)
        lookup=json.dumps({'query':PULL_REQUEST_BY_NUMBER,
                           'variables':{'owner':'owner','repo':'workspace','pr_number':7}}).encode()
        review=json.dumps({'query':PULL_REQUEST_REVIEW_ADD,
                           'variables':{'input':{'pullRequestId':'PR_fixture','event':'COMMENT','body':'review'}}}).encode()
        await scoped.enqueue(request_id='lookup',method='POST',path='graphql',body=lookup)
        observed=await scoped.attempt_one(); await scoped.acknowledge('lookup',observed['attempt'])
        await self.owner.execute("UPDATE maple_github_outbox.jobs SET payload=$1 "
            "WHERE queue='session-fixture' AND principal='owner@example.org' AND request_id='lookup'",b'[]')
        await scoped.enqueue(request_id='review',method='POST',path='graphql',body=review,
                             provenance={'pr_lookup':'lookup'})
        result=await scoped.attempt_one()
        self.assertFalse(result['result']['decision']); self.assertEqual(len(self.calls),1)

    async def test_metadata_root_is_retained_reviewed_and_read_only(self):
        await self.outbox.enqueue(request_id='root-read',method='GET',path=REPOSITORY_ROOT,body=b'')
        result=await self.outbox.attempt_one()
        self.assertTrue(result['result']['decision'])
        self.assertEqual(self.calls,[('GET','/repos/owner/workspace',b'')])
        await self.outbox.acknowledge('root-read',result['attempt'])
        await self.outbox.enqueue(request_id='root-delete',method='DELETE',path=REPOSITORY_ROOT,body=b'')
        denied=await self.outbox.attempt_one()
        self.assertFalse(denied['result']['decision'])
        self.assertEqual(len(self.calls),1)

    async def test_pr_lookup_is_reviewed_and_retained_in_postgres(self):
        body=json.dumps({'query':PULL_REQUEST_BY_NUMBER,
                         'variables':{'owner':'owner','repo':'workspace','pr_number':7}}).encode()
        await self.outbox.enqueue(request_id='pr-lookup',method='POST',path='graphql',body=body)
        outcome=await self.outbox.attempt_one()
        self.assertTrue(outcome['result']['decision'])
        self.assertEqual(self.calls,[('POST','/graphql',body)])
        self.assertEqual(len(self.gate.material),1)
        await self.outbox.acknowledge('pr-lookup',outcome['attempt'])
        await self.outbox.close(); self.outbox=await self.open()
        self.assertEqual(await self.outbox.result('pr-lookup'),outcome)
        with self.assertRaises(GitHubOutboxConflict):
            await self.outbox.enqueue(request_id='pr-lookup',method='POST',path='graphql',body=b'{}')
        self.assertEqual(len(self.calls),1)

    async def test_pr_review_requires_confirmed_lookup_in_the_same_queue(self):
        lookup=json.dumps({'query':PULL_REQUEST_BY_NUMBER,
                           'variables':{'owner':'owner','repo':'workspace','pr_number':7}}).encode()
        review=json.dumps({'query':PULL_REQUEST_REVIEW_ADD,
                           'variables':{'input':{'pullRequestId':'PR_fixture','event':'COMMENT','body':'review'}}}).encode()
        await self.outbox.enqueue(request_id='lookup',method='POST',path='graphql',body=lookup)
        observed=await self.outbox.attempt_one()
        await self.outbox.acknowledge('lookup',observed['attempt'])
        other=await self.open(principal='other@example.org')
        self.extra.append(other)
        await other.enqueue(request_id='foreign-review',method='POST',path='graphql',body=review,
                            provenance={'pr_lookup':'lookup'})
        denied=await other.attempt_one()
        self.assertFalse(denied['result']['decision']); self.assertEqual(len(self.calls),1)
        await self.outbox.enqueue(request_id='review',method='POST',path='graphql',body=review,
                                  provenance={'pr_lookup':'lookup'})
        accepted=await self.outbox.attempt_one()
        self.assertTrue(accepted['result']['decision']); self.assertEqual(len(self.calls),2)
        await self.outbox.acknowledge('review',accepted['attempt'])
        await self.outbox.close(); self.outbox=await self.open()
        self.assertEqual(await self.outbox.result('review'),accepted)
        self.assertEqual(len(self.calls),2)

    async def test_pr_review_refuses_lookup_without_acknowledgement(self):
        lookup=json.dumps({'query':PULL_REQUEST_BY_NUMBER,
                           'variables':{'owner':'owner','repo':'workspace','pr_number':7}}).encode()
        review=json.dumps({'query':PULL_REQUEST_REVIEW_ADD,
                           'variables':{'input':{'pullRequestId':'PR_fixture','event':'APPROVE'}}}).encode()
        await self.outbox.enqueue(request_id='lookup',method='POST',path='graphql',body=lookup)
        observed=await self.outbox.attempt_one()
        await self.outbox.enqueue(request_id='review-before-ack',method='POST',path='graphql',body=review,
                                  provenance={'pr_lookup':'lookup'})
        denied=await self.outbox.attempt_one()
        self.assertFalse(denied['result']['decision']); self.assertEqual(len(self.calls),1)
        await self.outbox.acknowledge('lookup',observed['attempt'])
        await self.outbox.enqueue(request_id='review-after-ack',method='POST',path='graphql',body=review,
                                  provenance={'pr_lookup':'lookup'})
        accepted=await self.outbox.attempt_one()
        self.assertTrue(accepted['result']['decision']); self.assertEqual(len(self.calls),2)

    async def test_command_binding_is_retained_and_applies_to_pr_evidence(self):
        lookup=json.dumps({'query':PULL_REQUEST_BY_NUMBER,
                           'variables':{'owner':'owner','repo':'workspace','pr_number':7}}).encode()
        review=json.dumps({'query':PULL_REQUEST_REVIEW_ADD,
                           'variables':{'input':{'pullRequestId':'PR_fixture','event':'APPROVE'}}}).encode()
        await self.outbox.enqueue(request_id='lookup',method='POST',path='graphql',body=lookup,command_binding='a'*64)
        observed=await self.outbox.attempt_one()
        await self.outbox.acknowledge('lookup',observed['attempt'])
        with self.assertRaises(GitHubOutboxConflict):
            await self.outbox.enqueue(request_id='lookup',method='POST',path='graphql',body=lookup,command_binding='b'*64)
        await self.outbox.enqueue(request_id='wrong',method='POST',path='graphql',body=review,
                                  provenance={'pr_lookup':'lookup'},command_binding='b'*64)
        denied=await self.outbox.attempt_one()
        self.assertFalse(denied['result']['decision']); self.assertEqual(len(self.calls),1)
        await self.outbox.enqueue(request_id='right',method='POST',path='graphql',body=review,
                                  provenance={'pr_lookup':'lookup'},command_binding='a'*64)
        accepted=await self.outbox.attempt_one()
        self.assertTrue(accepted['result']['decision']); self.assertEqual(len(self.calls),2)

    @unittest.skipUnless(Path('/usr/bin/gh').is_file() and Path('/usr/bin/openssl').is_file(),
                         'The native gh CLI and openssl are required')
    async def test_filtered_mutation_through_gateway_and_postgres_replay(self):
        relay_path=self.root/'gh-relay.sock'
        relay_server=await GitHubRelay(self.repo,self.audit,principal='owner@example.org',outbox=self.outbox).listen(relay_path)
        supervisor=asyncio.create_task(GitHubOutboxSupervisor(self.outbox,self.audit,idle_delay=.01).run())
        runner=object.__new__(GhApiRunner); runner.binary=Path('/usr/bin/gh'); runner.relay=GitHubRelayClient(relay_path)
        uid=os.getuid()+1
        try:
            with patch('maple.gh_command_transport._peer',return_value=uid):
                executor=GhExecutorServer(runner,owner='owner',repository='workspace',inkbox_uid=uid)
                executor_path=self.root/'gh-executor.sock'; executor_server=await executor.listen(executor_path)
                client=GhExecutorClient(executor_path,owner='owner',repository='workspace',peer_uid=uid)
                gateway=GhCommandGateway(client,self.audit,principal='owner@example.org',owner='owner',
                                         repository='workspace',sandbox_uid=uid)
                gateway_path=self.root/'gh-command.sock'; gateway_server=await gateway.listen(gateway_path)
                command=GhCommandClient(gateway_path,peer_uid=uid)
                def argv(filter):
                    return ['api','repos/owner/workspace/issues','-f','title=Fixture','--jq',filter]
                async def run(filter):
                    return [event async for event in command.stream(argv(filter),b'','filtered-postgres')]
                try:
                    bad=await asyncio.wait_for(run('error("fixture filter failed")'),20)
                    self.assertNotEqual(bad[0]['exit_code'],0)
                    self.assertTrue(bad[0]['outcome_observed']); self.assertFalse(bad[0]['unconfirmed'])
                    stderr=b''.join(base64.b64decode(event['data_base64']) for event in bad
                                    if event['type']=='chunk' and event['stream']=='stderr')
                    self.assertIn(b'GitHub returned HTTP 200',stderr)
                    self.assertIn(b'check the retained outcome',stderr.lower())
                    self.assertEqual(len(self.calls),1)
                    ingress=next(value for kind,value in self.raw.rows if kind=='gh_command_ingress')
                    command_frame=base64.b64decode(ingress['raw_base64'])
                    self.assertEqual(json.loads(command_frame[4:])['argv'],argv('error("fixture filter failed")'))
                    fixed=await asyncio.wait_for(run('.sha'),20)
                    self.assertEqual(fixed[0]['exit_code'],0)
                    stdout=b''.join(base64.b64decode(event['data_base64']) for event in fixed
                                    if event['type']=='chunk' and event['stream']=='stdout')
                    self.assertEqual(stdout,b'fixture\n'); self.assertEqual(len(self.calls),1)
                    state=await self.owner.fetchval("SELECT state FROM maple_github_outbox.jobs "
                        "WHERE queue='workspace' AND request_id='filtered-postgres'")
                    self.assertEqual(state,'confirmed')
                finally:
                    gateway_server.close(); executor_server.close()
                    await gateway_server.wait_closed(); await executor_server.wait_closed()
        finally:
            relay_server.close(); await relay_server.wait_closed(); supervisor.cancel()
            await asyncio.gather(supervisor,return_exceptions=True)

    @unittest.skipUnless(Path('/usr/bin/gh').is_file() and Path('/usr/bin/openssl').is_file(),
                         'The native gh CLI and openssl are required')
    async def test_native_review_uses_postgres_replay_and_command_binding(self):
        path=self.root/'gh-relay.sock'
        server=await GitHubRelay(self.repo,self.audit,principal='owner@example.org',outbox=self.outbox).listen(path)
        supervisor=asyncio.create_task(GitHubOutboxSupervisor(self.outbox,self.audit,idle_delay=.01).run())
        runner=object.__new__(GhApiRunner)
        runner.binary=Path('/usr/bin/gh'); runner.relay=GitHubRelayClient(path)
        spec=GhPrReviewSpec('owner','workspace','fixture-native',7,'COMMENT','Reviewed')
        try:
            result=await asyncio.wait_for(runner.run(spec),20)
            self.assertEqual(result['exit_code'],0,base64.b64decode(result['stderr_base64']).decode())
            self.assertEqual(len(self.calls),2)
            replay=await asyncio.wait_for(runner.run(spec),20)
            self.assertEqual(replay['exit_code'],0); self.assertEqual(len(self.calls),2)
            changed=GhPrReviewSpec('owner','workspace','fixture-native',7,'COMMENT','Changed')
            conflict=await asyncio.wait_for(runner.run(changed),20)
            self.assertNotEqual(conflict['exit_code'],0); self.assertEqual(len(self.calls),2)
            count=await self.owner.fetchval("SELECT count(*) FROM maple_github_outbox.jobs "
                                            "WHERE queue='workspace' AND state='confirmed'")
            self.assertEqual(count,2)
        finally:
            server.close(); await server.wait_closed(); supervisor.cancel()
            await asyncio.gather(supervisor,return_exceptions=True)

    @unittest.skipUnless(Path('/usr/bin/gh').is_file() and Path('/usr/bin/openssl').is_file(),
                         'The native gh CLI and openssl are required')
    async def test_native_creation_uses_postgres_replay_and_command_binding(self):
        self.pr_evidence=True
        path=self.root/'gh-relay.sock'
        server=await GitHubRelay(self.repo,self.audit,principal='owner@example.org',outbox=self.outbox).listen(path)
        supervisor=asyncio.create_task(GitHubOutboxSupervisor(self.outbox,self.audit,idle_delay=.01).run())
        runner=object.__new__(GhApiRunner)
        runner.binary=Path('/usr/bin/gh'); runner.relay=GitHubRelayClient(path)
        spec=GhPrCreateSpec('owner','workspace','fixture-native','feature','main','Fixture','Details',
                            publication_id='a'*32)
        try:
            await pr_creation_fixture.stage(GitHubRelayClient(path).request,binding=spec.binding())
            before=len(self.calls)
            result=await asyncio.wait_for(runner.run(spec),20)
            self.assertEqual(result['exit_code'],0,base64.b64decode(result['stderr_base64']).decode())
            self.assertEqual(len(self.calls),before+5)
            evidence={item.path:item.content for item in self.gate.material[-1].files}
            self.assertIn(b'reviewed text\n',evidence.values())
            replay=await asyncio.wait_for(runner.run(spec),20)
            self.assertEqual(replay['exit_code'],0); self.assertEqual(len(self.calls),before+5)
            changed=GhPrCreateSpec('owner','workspace','fixture-native','feature','main','Changed','Details',
                                   publication_id='a'*32)
            conflict=await asyncio.wait_for(runner.run(changed),20)
            self.assertNotEqual(conflict['exit_code'],0); self.assertEqual(len(self.calls),before+5)
            count=await self.owner.fetchval("SELECT count(*) FROM maple_github_outbox.jobs "
                                            "WHERE queue='workspace' AND state='confirmed'")
            self.assertEqual(count,10)
        finally:
            server.close(); await server.wait_closed(); supervisor.cancel()
            await asyncio.gather(supervisor,return_exceptions=True)

    @unittest.skipUnless(Path('/usr/bin/gh').is_file() and Path('/usr/bin/openssl').is_file(),
                         'The native gh CLI and openssl are required')
    async def test_native_creation_proposes_rules_without_updating_protected_main(self):
        from maple.github_rules_proposals import GitHubRulesProposals

        self.pr_evidence=True
        rules=GitHubRulesProposals(self.audit,Loader(self.audit),self.gate,owner='owner',repository='workspace',
            token='fixture-secret',protected_branch='main',origin=self.origin,allow_loopback_fixture=True)
        queue=await self.open(queue='requirements',repository=rules); self.extra.append(queue)
        path=self.root/'rules-gh-relay.sock'
        server=await GitHubRelay(rules,self.audit,principal='owner@example.org',outbox=queue).listen(path)
        supervisor=asyncio.create_task(GitHubOutboxSupervisor(queue,self.audit,idle_delay=.01).run())
        runner=object.__new__(GhApiRunner)
        runner.binary=Path('/usr/bin/gh'); runner.relay=GitHubRelayClient(path)
        spec=GhPrCreateSpec('owner','workspace','fixture-rules','feature','main','Proposed rules','Details',
                            publication_id='a'*32)
        try:
            client=GitHubRelayClient(path)
            await pr_creation_fixture.stage(client.request,binding=spec.binding())
            result=await asyncio.wait_for(runner.run(spec),20)
            self.assertEqual(result['exit_code'],0,base64.b64decode(result['stderr_base64']).decode())
            self.assertIn(b'https://github.com/owner/workspace/pull/7',base64.b64decode(result['stdout_base64']))
            self.assertIn(b'reviewed text\n',[item.content for item in self.gate.material[-1].files])
            # Exercise the Sandbox command gateway and separately bound executor
            # with the actual gh binary, while peer identities are fixture values.
            uid=os.getuid()+1
            with patch('maple.gh_command_transport._peer',return_value=uid):
                executor=GhExecutorServer(runner,owner='owner',repository='workspace',inkbox_uid=uid)
                executor_path=self.root/'rules-executor.sock'
                executor_server=await executor.listen(executor_path)
                default=GhExecutorClient(self.root/'unused-executor.sock',owner='owner',repository='other',peer_uid=uid)
                protected=GhExecutorClient(executor_path,owner='owner',repository='workspace',peer_uid=uid)
                gateway=GhCommandGateway(default,self.audit,principal='owner@example.org',owner='owner',
                    repository='other',sandbox_uid=uid,additional_executors=(protected,))
                command_server=await gateway.listen(self.root/'command.sock')
                command=GhCommandClient(self.root/'command.sock',peer_uid=uid)
                argv=['pr','create','--repo','owner/workspace','--head','feature','--base','main',
                      '--title','Proposed rules','--body','Details']
                try:
                    events=[event async for event in command.stream(argv,b'','fixture-routed','a'*32)]
                    self.assertEqual(events[0]['exit_code'],0)
                    output=b''.join(base64.b64decode(event['data_base64']) for event in events
                                    if event['type']=='chunk' and event['stream']=='stdout')
                    self.assertIn(b'https://github.com/owner/workspace/pull/7',output)
                    self.assertTrue(any(kind=='gh_command_route' and value['repository']=='workspace'
                                        for kind,value in self.raw.rows))
                finally:
                    command_server.close(); executor_server.close()
                    await command_server.wait_closed(); await executor_server.wait_closed()
            before=len(self.calls)
            creation={'repositoryId':'R_fixture','headRefName':'feature','baseRefName':'main',
                      'title':'Unproven','body':'Details','draft':False,'maintainerCanModify':True}
            denied=await client.request(request_id='unproven-create',method='POST',path='graphql',
                body=json.dumps({'query':PULL_REQUEST_CREATE,'variables':{'input':creation}}).encode())
            self.assertFalse(denied['decision']); self.assertEqual(len(self.calls),before)
            denied=await client.request(request_id='self-review',method='POST',path='graphql',
                body=json.dumps({'query':PULL_REQUEST_REVIEW_ADD,'variables':{'input':{
                    'pullRequestId':'PR_fixture','event':'APPROVE'}}}).encode())
            self.assertFalse(denied['decision']); self.assertEqual(len(self.calls),before)
            denied=await client.request(request_id='protected-main',method='PATCH',path='git/refs/heads/main',
                                        body=json.dumps({'sha':self.base,'force':False}).encode())
            self.assertFalse(denied['decision']); self.assertEqual(len(self.calls),before)
        finally:
            server.close(); await server.wait_closed(); supervisor.cancel()
            await asyncio.gather(supervisor,return_exceptions=True)

    async def test_restart_retries_unacknowledged_effect_and_confirmed_id_is_stable(self):
        await self.enqueue(); await self.enqueue()
        created=await self.owner.fetchrow('SELECT created_at,updated_at FROM maple_github_outbox.jobs '
                                          "WHERE queue='workspace' AND request_id='request-1'")
        self.assertGreaterEqual(created['updated_at'],created['created_at'])
        with self.assertRaises(GitHubOutboxConflict): await self.enqueue(body=b'changed')
        first=await self.outbox.attempt_one(); self.assertEqual(first['attempt'],1)
        self.assertEqual(await self.outbox.result('request-1'),first)
        await self.outbox.close(); self.outbox=await self.open()
        self.assertIsNone(await self.outbox.result('request-1'))
        with self.assertRaises(StaleGitHubAttempt): await self.outbox.acknowledge('request-1',1)
        second=await self.outbox.attempt_one(); self.assertEqual(second['attempt'],2)
        await self.outbox.acknowledge('request-1',2); await self.outbox.acknowledge('request-1',2)
        updated=await self.owner.fetchrow('SELECT created_at,updated_at FROM maple_github_outbox.jobs '
                                          "WHERE queue='workspace' AND request_id='request-1'")
        self.assertEqual(updated['created_at'],created['created_at'])
        self.assertGreater(updated['updated_at'],created['updated_at'])
        self.assertEqual(await self.outbox.result('request-1'),second)
        self.assertEqual(len(self.calls),2); self.assertEqual(len(self.gate.material),2)
        self.assertEqual(await self.owner.fetchval('SELECT count(*) FROM maple_github_outbox.outcomes'),2)

    async def test_same_queue_and_request_ids_are_isolated_by_principal(self):
        with self.assertRaises(BlockingIOError): await self.open()
        other=await self.open(principal='other@example.org')
        self.extra.append(other)
        with self.assertRaises(BlockingIOError): await self.open(principal='other@example.org')
        await self.enqueue()
        await other.enqueue(request_id='request-1',method='DELETE',path=REPOSITORY_ROOT,body=b'')
        first=await self.outbox.attempt_one()
        self.assertTrue(first['result']['decision'])
        self.assertIsNone(await other.result('request-1'))
        with self.assertRaises(StaleGitHubAttempt): await other.acknowledge('request-1',first['attempt'])
        second=await other.attempt_one()
        self.assertFalse(second['result']['decision'])
        await self.outbox.acknowledge('request-1',first['attempt'])
        await other.acknowledge('request-1',second['attempt'])
        self.assertEqual(await self.outbox.result('request-1'),first)
        self.assertEqual(await other.result('request-1'),second)
        principals={value['principal'] for kind,value in self.raw.rows if kind=='github_outbox_enqueue'}
        self.assertEqual(principals,{'owner@example.org','other@example.org'})
        await other.close(); self.extra.remove(other)
        await self.outbox.close()
        self.outbox=await self.open()
        other=await self.open(principal='other@example.org'); self.extra.append(other)
        self.assertEqual(await self.outbox.result('request-1'),first)
        self.assertEqual(await other.result('request-1'),second)
        await other.close(); self.extra.remove(other)
        with self.assertRaises(ValueError):
            await self.open(principal='other@example.org',repository=self.make_repo('other'))

    async def test_legacy_queue_migration_preserves_work_and_fences_active_owner(self):
        import asyncpg

        await self.outbox.close(); self.outbox=None
        await self.owner.execute('DROP SCHEMA maple_github_outbox CASCADE')
        root=Path(__file__).resolve().parents[1]
        await self.owner.execute((root/'tests'/'fixtures'/'github-outbox-legacy-postgres.sql').read_text())
        await self.owner.execute(f'''
            GRANT USAGE ON SCHEMA maple_github_outbox TO "{self.role}";
            GRANT SELECT,INSERT ON ALL TABLES IN SCHEMA maple_github_outbox TO "{self.role}";
            GRANT UPDATE(state,attempt,session,retry_after_ns,not_before_epoch_ns,updated_at)
                ON maple_github_outbox.jobs TO "{self.role}";
            GRANT USAGE ON ALL SEQUENCES IN SCHEMA maple_github_outbox TO "{self.role}";
        ''')
        await self.owner.execute('INSERT INTO maple_github_outbox.binding(queue,value) VALUES($1,$2)',
                                 'workspace',_binding('owner@example.org',self.repo))
        pending=_payload('pending','PATCH','issues/1',b'pending',b'',None)
        confirmed=_payload('confirmed','PATCH','issues/1',b'confirmed',b'',None)
        result=_encode({'decision':True,'body':'previous'})
        await self.owner.execute("INSERT INTO maple_github_outbox.jobs(queue,request_id,payload,state) "
                                 "VALUES('workspace','pending',$1,'pending')",pending)
        await self.owner.execute("INSERT INTO maple_github_outbox.jobs(queue,request_id,payload,state,attempt,session) "
                                 "VALUES('workspace','confirmed',$1,'confirmed',1,'legacy')",confirmed)
        await self.owner.execute("INSERT INTO maple_github_outbox.outcomes(queue,request_id,attempt,result) "
                                 "VALUES('workspace','confirmed',1,$1)",result)
        columns='queue,request_id,payload,state,attempt,session,retry_after_ns,not_before_epoch_ns,sequence,created_at,updated_at'
        before=[dict(row) for row in await self.owner.fetch(f'SELECT {columns} FROM maple_github_outbox.jobs ORDER BY sequence')]
        outcome_columns='queue,request_id,attempt,result,created_at'
        old_outcomes=[dict(row) for row in await self.owner.fetch(f'SELECT {outcome_columns} FROM maple_github_outbox.outcomes')]
        migration=(root/'config'/'github-outbox-principals-postgres.sql').read_text()
        legacy=await asyncpg.connect(os.environ['MAPLE_TEST_PG_ADMIN'],database=self.database)
        try:
            lease=int.from_bytes(hashlib.sha256(b'maple-github-outbox:workspace').digest()[:8],'big',signed=True)
            await legacy.execute('SELECT pg_advisory_lock($1::bigint)',lease)
            with self.assertRaises(asyncpg.RaiseError): await self.owner.execute(migration)
            await self.owner.execute('ROLLBACK')
            self.assertIsNotNone(await self.owner.fetchval("SELECT to_regclass('maple_github_outbox.binding')"))
            await legacy.execute('SELECT pg_advisory_unlock($1::bigint)',lease)
            await self.owner.execute(migration)
        finally:
            await legacy.close()
        after=[dict(row) for row in await self.owner.fetch(f'SELECT {columns} FROM maple_github_outbox.jobs ORDER BY sequence')]
        self.assertEqual(after,before)
        self.assertEqual([dict(row) for row in await self.owner.fetch(
            f'SELECT {outcome_columns} FROM maple_github_outbox.outcomes')],old_outcomes)
        self.assertIsNone(await self.owner.fetchval("SELECT to_regclass('maple_github_outbox.binding')"))
        self.outbox=await self.open()
        other=await self.open(principal='other@example.org'); self.extra.append(other)
        self.assertEqual((await self.outbox.result('confirmed'))['result'],json.loads(result))
        self.assertIsNone(await other.result('confirmed'))
        self.assertIsNone(await other.attempt_one())
        delivered=await self.outbox.attempt_one()
        self.assertEqual(delivered['request_id'],'pending')
        await self.outbox.acknowledge('pending',delivered['attempt'])
        await self.outbox.close(); self.outbox=None
        scope_migration,_,thread=await self.prepare_session_scope_migration()
        legacy_jobs=[dict(row) for row in await self.owner.fetch(
            "SELECT * FROM maple_github_outbox.jobs WHERE principal='owner@example.org' ORDER BY sequence")]
        await self.owner.execute(scope_migration)
        self.assertEqual([dict(row) for row in await self.owner.fetch(
            "SELECT * FROM maple_github_outbox.jobs WHERE principal='owner@example.org' ORDER BY sequence")],legacy_jobs)
        async def current_session(): return thread
        scoped=await self.open(session_resolver=current_session); self.extra.append(scoped)
        await scoped.enqueue(request_id='scoped',method='GET',path=REPOSITORY_ROOT,body=b'')
        self.assertEqual((await scoped.attempt_one())['request_id'],'scoped')

    async def prepare_session_scope_migration(self,*,principal='owner@example.org',user='U1',
                                              thread='00000000-0000-4000-8000-000000000001'):
        root=Path(__file__).resolve().parents[1]
        await self.owner.execute('CREATE SCHEMA maple_session_ledger')
        await self.owner.execute((root/'config'/'native-user-sessions-postgres.sql').read_text())
        await self.owner.execute('INSERT INTO maple_session_ledger.native_user_sessions '
            '(email,team_id,user_id,thread_id) VALUES($1,$2,$3,$4)', principal,'T1',user,thread)
        values={
            'maple.github_scope_confirmation':json.dumps(['workspace',principal,'T1',user,thread,
                                                           self.repo.origin,self.repo.owner,self.repo.repository]),
            'maple.github_scope_old_binding':_binding(principal,self.repo).decode(),
            'maple.github_scope_evidence':'fixture:verified-native-session',
        }
        for name,value in values.items(): await self.owner.execute('SELECT set_config($1,$2,false)',name,value)
        return (root/'config'/'github-outbox-session-scope-postgres.sql').read_text(),values,thread

    async def test_session_scope_upgrade_refuses_owners_unconfirmed_work_and_wrong_identity(self):
        import asyncpg

        migration,values,_=await self.prepare_session_scope_migration()
        with self.assertRaisesRegex(asyncpg.RaiseError,'GitHub owner is active'):
            await self.owner.execute(migration)
        await self.owner.execute('ROLLBACK')
        await self.outbox.close(); self.outbox=None
        legacy=await asyncpg.connect(os.environ['MAPLE_TEST_PG_ADMIN'],database=self.database)
        try:
            lease=int.from_bytes(hashlib.sha256(b'maple-github-outbox:workspace').digest()[:8],'big',signed=True)
            await legacy.execute('SELECT pg_advisory_lock($1::bigint)',lease)
            with self.assertRaisesRegex(asyncpg.RaiseError,'legacy GitHub owner is active'):
                await self.owner.execute(migration)
            await self.owner.execute('ROLLBACK')
        finally: await legacy.close()
        payload=_payload('unfinished','GET',REPOSITORY_ROOT,b'',b'',None)
        for state in ('pending','inflight','uncertain','awaiting_ack'):
            await self.owner.execute('INSERT INTO maple_github_outbox.jobs '
                '(queue,principal,request_id,payload,state) VALUES($1,$2,$3,$4,$5)',
                'workspace','owner@example.org','unfinished',payload,state)
            with self.assertRaisesRegex(asyncpg.RaiseError,'Unconfirmed GitHub work'):
                await self.owner.execute(migration)
            await self.owner.execute('ROLLBACK')
            await self.owner.execute("DELETE FROM maple_github_outbox.jobs WHERE request_id='unfinished'")
        wrong=json.loads(values['maple.github_scope_confirmation']); wrong[3]='U2'
        await self.owner.execute("SELECT set_config('maple.github_scope_confirmation',$1,false)",json.dumps(wrong))
        with self.assertRaisesRegex(asyncpg.RaiseError,'trusted native session does not match'):
            await self.owner.execute(migration)
        await self.owner.execute('ROLLBACK')
        await self.owner.execute("SELECT set_config('maple.github_scope_confirmation',$1,false)",
                                 values['maple.github_scope_confirmation'])
        await self.owner.execute("SELECT set_config('maple.github_scope_evidence','',false)")
        with self.assertRaisesRegex(asyncpg.RaiseError,'evidence reference are required'):
            await self.owner.execute(migration)
        await self.owner.execute('ROLLBACK')
        await self.owner.execute("SELECT set_config('maple.github_scope_evidence',$1,false)",
                                 values['maple.github_scope_evidence'])
        wrong=json.loads(values['maple.github_scope_confirmation']); wrong[6]='other'
        await self.owner.execute("SELECT set_config('maple.github_scope_confirmation',$1,false)",json.dumps(wrong))
        with self.assertRaisesRegex(asyncpg.RaiseError,'expected scoped binding is invalid'):
            await self.owner.execute(migration)
        await self.owner.execute('ROLLBACK')
        self.assertEqual(bytes(await self.owner.fetchval('SELECT value FROM maple_github_outbox.principal_bindings '
            "WHERE queue='workspace' AND principal='owner@example.org'")),
            _binding('owner@example.org',self.repo))

    async def test_session_scope_upgrade_preserves_history_and_rolls_back_an_interruption(self):
        import asyncpg

        migration,values,thread=await self.prepare_session_scope_migration()
        await self.outbox.enqueue(request_id='old',method='GET',path=REPOSITORY_ROOT,body=b'')
        result=await self.outbox.attempt_one()
        await self.outbox.acknowledge('old',result['attempt'])
        before=dict(await self.owner.fetchrow("SELECT * FROM maple_github_outbox.jobs WHERE request_id='old'"))
        outcomes=[dict(row) for row in await self.owner.fetch("SELECT * FROM maple_github_outbox.outcomes WHERE request_id='old'")]
        await self.outbox.close(); self.outbox=None
        # Losing the migration connection before COMMIT leaves the old binding intact.
        interrupted=await asyncpg.connect(os.environ['MAPLE_TEST_PG_ADMIN'],database=self.database)
        try:
            for name,value in values.items(): await interrupted.execute('SELECT set_config($1,$2,false)',name,value)
            await interrupted.execute(migration.rsplit('COMMIT;',1)[0])
            self.assertEqual(bytes(await self.owner.fetchval('SELECT value FROM maple_github_outbox.principal_bindings '
                "WHERE queue='workspace' AND principal='owner@example.org'")),_binding('owner@example.org',self.repo))
            await self.owner.execute("SET lock_timeout='100ms'")
            try:
                with self.assertRaises(asyncpg.LockNotAvailableError):
                    await self.owner.execute('UPDATE maple_session_ledger.native_user_sessions SET thread_id=thread_id '
                                             "WHERE email='owner@example.org'")
            finally: await self.owner.execute('RESET lock_timeout')
        finally: await interrupted.close()
        self.assertEqual(bytes(await self.owner.fetchval('SELECT value FROM maple_github_outbox.principal_bindings '
            "WHERE queue='workspace' AND principal='owner@example.org'")),_binding('owner@example.org',self.repo))
        await self.owner.execute(migration)
        self.assertEqual(dict(await self.owner.fetchrow("SELECT * FROM maple_github_outbox.jobs WHERE request_id='old'")),before)
        self.assertEqual([dict(row) for row in await self.owner.fetch(
            "SELECT * FROM maple_github_outbox.outcomes WHERE request_id='old'")],outcomes)
        with self.assertRaisesRegex(ValueError,'binding does not match'): await self.open()
        async def current_session(): return thread
        scoped=await self.open(session_resolver=current_session); self.extra.append(scoped)
        await scoped.enqueue(request_id='new',method='GET',path=REPOSITORY_ROOT,body=b'')
        self.assertEqual(json.loads(bytes(await self.owner.fetchval(
            "SELECT payload FROM maple_github_outbox.jobs WHERE request_id='new'")))['native_session_id'],thread)
        delivered=await scoped.attempt_one()
        self.assertEqual(delivered['request_id'],'new')
        await scoped.acknowledge('new',delivered['attempt'])

    async def test_session_scope_upgrade_fences_supported_email_characters(self):
        import asyncpg

        principal="a+b/o'c@example.org"
        other=await self.open(principal=principal); self.extra.append(other)
        migration,_,thread=await self.prepare_session_scope_migration(principal=principal,user='U2')
        with self.assertRaisesRegex(asyncpg.RaiseError,'GitHub owner is active'):
            await self.owner.execute(migration)
        await self.owner.execute('ROLLBACK')
        await other.close(); self.extra.remove(other)
        await self.owner.execute(migration)
        async def current_session(): return thread
        scoped=await self.open(principal=principal,session_resolver=current_session); self.extra.append(scoped)
        await scoped.enqueue(request_id='other',method='GET',path=REPOSITORY_ROOT,body=b'')
        self.assertEqual((await scoped.attempt_one())['request_id'],'other')

    async def test_session_scope_upgrade_preserves_github_app_binding(self):
        migration,values,_=await self.prepare_session_scope_migration()
        await self.outbox.close(); self.outbox=None
        binding=json.loads(values['maple.github_scope_old_binding'])
        binding['app_identity']={'app_id':17,'installation_id':42}
        old=_encode(binding); new=_encode({**binding,'session_scoped':True})
        await self.owner.execute('UPDATE maple_github_outbox.principal_bindings SET value=$1 '
            "WHERE queue='workspace' AND principal='owner@example.org'",old)
        await self.owner.execute("SELECT set_config('maple.github_scope_old_binding',$1,false)",old.decode())
        await self.owner.execute(migration)
        self.assertEqual(bytes(await self.owner.fetchval('SELECT value FROM maple_github_outbox.principal_bindings '
            "WHERE queue='workspace' AND principal='owner@example.org'")),new)

    async def test_retry_after_and_uncertain_response_survive_reopen(self):
        await self.enqueue(); self.status=503; self.headers={'Retry-After':'1'}
        with self.assertRaises(EffectUncertain): await self.outbox.attempt_one()
        await self.outbox.close(); self.outbox=await self.open(); self.status=200
        self.assertIsNone(await self.outbox.attempt_one()); self.assertEqual(len(self.calls),1)
        await asyncio.sleep(1.1)
        self.assertEqual((await self.outbox.attempt_one())['attempt'],2)
        self.assertEqual(len(self.calls),2); self.assertEqual(len(self.gate.material),2)

    async def test_lost_http_response_retries_with_a_fresh_decision(self):
        await self.enqueue(); self.disconnect=True
        with self.assertRaises(EffectUncertain): await self.outbox.attempt_one()
        self.assertIsNone(await self.outbox.result('request-1'))
        self.disconnect=False
        self.assertEqual((await self.outbox.attempt_one())['attempt'],2)
        self.assertEqual(len(self.calls),2); self.assertEqual(len(self.gate.material),2)

    async def test_unavailable_review_retries_without_an_external_effect(self):
        await self.enqueue(); self.gate.error=TimeoutError('fixture review unavailable')
        with self.assertRaises(ReviewUnavailable): await self.outbox.attempt_one()
        self.assertEqual(await self.owner.fetchval('SELECT state FROM maple_github_outbox.jobs'), 'uncertain')
        self.assertEqual(self.calls,[])
        self.gate.error=None
        self.assertEqual((await self.outbox.attempt_one())['attempt'],2)
        self.assertEqual(len(self.calls),1); self.assertEqual(len(self.gate.material),2)

    async def test_retry_hint_is_saved_before_body_and_survives_cancellation(self):
        await self.enqueue(); self.stall_error=True
        task=asyncio.create_task(self.outbox.attempt_one())
        try:
            await asyncio.wait_for(self.error_headers_sent.wait(),3)
            async with asyncio.timeout(3):
                while True:
                    deadline=await self.owner.fetchval('SELECT not_before_epoch_ns FROM maple_github_outbox.jobs '
                                                       "WHERE queue='workspace' AND request_id='request-1'")
                    if deadline: break
                    await asyncio.sleep(.01)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError): await task
            self.assertEqual(await self.owner.fetchval('SELECT not_before_epoch_ns FROM maple_github_outbox.jobs '
                "WHERE queue='workspace' AND request_id='request-1'"),deadline)
            await self.outbox.close(); self.outbox=await self.open(); self.stall_error=False
            self.assertIsNone(await self.outbox.attempt_one()); self.assertEqual(len(self.calls),1)
        finally:
            self.release_error.set()
            if not task.done(): task.cancel(); await asyncio.gather(task,return_exceptions=True)

    async def test_killed_owner_retries_unacknowledged_effect_after_reopen(self):
        program=r'''
import asyncio, sys
from maple.audit_latch import AuditLatch
from maple.github_outbox_postgres import PostgresGitHubOutbox
from maple.github_repository import GitHubRepository
from test_mediation import CheckBox, Loader
class Audit:
    async def record(self,kind,raw): return 1
async def main():
    audit=AuditLatch(Audit()); gate=CheckBox()
    repo=GitHubRepository(audit,Loader(audit),gate,owner='owner',repository='workspace',
                          token='fixture-secret',origin=sys.argv[2],allow_loopback_fixture=True)
    outbox=await PostgresGitHubOutbox.open(sys.argv[1],repo,audit,principal='owner@example.org',
        queue='crash',retry_delay=0,ack_timeout=30,allow_insecure_loopback_fixture=True)
    await outbox.enqueue(request_id='crash-1',method='PATCH',path='issues/1',body=b'{}')
    result=await outbox.attempt_one()
    if not result['result']['decision']: raise RuntimeError('fixture review failed')
    print('result-retained',flush=True)
    await asyncio.Event().wait()
asyncio.run(main())
'''
        process=await asyncio.create_subprocess_exec(sys.executable,'-c',program,str(self.secret),self.origin,
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        try:
            line=await asyncio.wait_for(process.stdout.readline(),15)
            if line!=b'result-retained\n':
                error=await process.stderr.read()
                self.fail('Fixture owner did not retain its result: '+error.decode())
            process.kill(); await asyncio.wait_for(process.wait(),5)
            recovered=await self.open(queue='crash'); self.extra.append(recovered)
            self.assertIsNone(await recovered.result('crash-1'))
            result=await recovered.attempt_one(); self.assertEqual(result['attempt'],2)
            await recovered.acknowledge('crash-1',2)
            self.assertEqual(len(self.calls),2); self.assertEqual(len(self.gate.material),1)
        finally:
            if process.returncode is None: process.kill(); await process.wait()

    async def test_acknowledgement_that_expires_during_audit_is_stale(self):
        await self.enqueue(); result=await self.outbox.attempt_one()
        deadline=await self.owner.fetchval('SELECT retry_after_ns FROM maple_github_outbox.jobs '
                                           "WHERE queue='workspace' AND request_id='request-1'")
        with patch('maple.github_outbox_postgres.time.monotonic_ns',side_effect=[deadline-1,deadline+1]):
            with self.assertRaises(StaleGitHubAttempt): await self.outbox.acknowledge('request-1',result['attempt'])
        self.assertEqual(await self.owner.fetchval('SELECT state FROM maple_github_outbox.jobs '
                                                   "WHERE queue='workspace' AND request_id='request-1'"),
                         'awaiting_ack')

    async def test_lost_result_audit_fails_closed_and_retries_on_restart(self):
        await self.enqueue(); self.raw.fail='github_outbox_result'
        with self.assertRaises(OSError): await self.outbox.attempt_one()
        self.assertEqual(len(self.calls),1)
        await self.outbox.close(); self.raw=Audit(); self.audit=AuditLatch(self.raw)
        self.repo=self.make_repo(); self.outbox=await self.open()
        self.assertEqual((await self.outbox.attempt_one())['attempt'],2)
        self.assertEqual(len(self.calls),2); self.assertEqual(len(self.gate.material),2)

    async def test_only_confirmed_sources_supply_provenance_to_later_review(self):
        async def confirmed(request_id,method,path,body):
            await self.outbox.enqueue(request_id=request_id,method=method,path=path,body=body)
            outcome=await self.outbox.attempt_one(); await self.outbox.acknowledge(request_id,outcome['attempt'])
        await confirmed('base','GET','git/commits/'+self.base,b'')
        tree=json.dumps({'base_tree':self.base_tree,'tree':[{'path':'rules.md','mode':'100644',
            'type':'blob','content':'fixture rules\n'}]}).encode()
        await confirmed('tree','POST','git/trees',tree)
        commit=json.dumps({'message':'fixture','tree':self.tree,'parents':[self.base]}).encode()
        await self.outbox.enqueue(request_id='commit',method='POST',path='git/commits',body=commit,
                                  provenance={'base':'base','tree':'tree'})
        result=await self.outbox.attempt_one(); self.assertTrue(result['result']['decision'])
        self.assertIn(b'fixture rules\n',[item.content for item in self.gate.material[-1].files])
        await self.outbox.acknowledge('commit',result['attempt'])
        count=len(self.calls)
        await self.outbox.enqueue(request_id='forged',method='POST',path='git/commits',body=commit,
                                  provenance={'base':'base','tree':'missing'})
        self.assertFalse((await self.outbox.attempt_one())['result']['decision'])
        self.assertEqual(len(self.calls),count)

    async def test_gitlink_evidence_survives_postgres_outbox_and_stays_in_native_session(self):
        self.gitlink_evidence=True
        first='00000000-0000-4000-8000-000000000001'; second='00000000-0000-4000-8000-000000000002'
        session={'id':first}
        async def resolve(): return session['id']
        loader=Loader(self.audit)
        skills=GitHubRulesProposals(self.audit,loader,self.gate,owner='owner',repository='skills',
            token='fixture-secret',protected_branch='main',origin=self.origin,allow_loopback_fixture=True)
        workspace=GitHubRepository(self.audit,loader,self.gate,owner='owner',repository='workspace',
            token='fixture-secret',origin=self.origin,allow_loopback_fixture=True,approved_skills=(skills,))
        scoped=await self.open(queue='gitlink-fixture',repository=workspace,session_resolver=resolve)
        self.extra.append(scoped)
        async def confirmed(request_id,method,path,body):
            await scoped.enqueue(request_id=request_id,method=method,path=path,body=body)
            result=await scoped.attempt_one(); self.assertTrue(result['result']['decision'])
            await scoped.acknowledge(request_id,result['attempt'])
        await confirmed('base','GET','git/commits/'+self.base,b'')
        tree=json.dumps({'base_tree':self.base_tree,'tree':[{'path':'.agents/shared-skills',
            'mode':'160000','type':'commit','sha':'e'*40}]}).encode()
        await confirmed('tree','POST','git/trees',tree)
        commit=json.dumps({'message':'fixture','tree':self.tree,'parents':[self.base]}).encode()
        session['id']=second
        await scoped.enqueue(request_id='wrong-session',method='POST',path='git/commits',body=commit,
                             provenance={'base':'base','tree':'tree'})
        result=await scoped.attempt_one(); self.assertFalse(result['result']['decision'])
        await scoped.acknowledge('wrong-session',result['attempt'])
        session['id']=first
        await scoped.enqueue(request_id='commit',method='POST',path='git/commits',body=commit,
                             provenance={'base':'base','tree':'tree'})
        result=await scoped.attempt_one(); self.assertTrue(result['result']['decision'])
        evidence={item.path:item.content for item in self.gate.material[-1].files}
        self.assertEqual(json.loads(evidence['/github/gitlinks/0/binding'])['revision'],'e'*40)
        self.assertEqual(self.gate.material[-1].native_session_id,first)
        await scoped.acknowledge('commit',result['attempt'])

    async def test_gitlink_write_stops_if_native_session_changes_during_review(self):
        self.gitlink_evidence=True
        first='00000000-0000-4000-8000-000000000001'; second='00000000-0000-4000-8000-000000000002'
        session={'id':first}
        async def resolve(): return session['id']
        loader=Loader(self.audit)
        skills=GitHubRulesProposals(self.audit,loader,self.gate,owner='owner',repository='skills',
            token='fixture-secret',protected_branch='main',origin=self.origin,allow_loopback_fixture=True)
        workspace=GitHubRepository(self.audit,loader,self.gate,owner='owner',repository='workspace',
            token='fixture-secret',origin=self.origin,allow_loopback_fixture=True,approved_skills=(skills,))
        scoped=await self.open(queue='gitlink-session-change',repository=workspace,session_resolver=resolve)
        self.extra.append(scoped)
        original=self.gate.review
        async def change_session(material):
            result=await original(material)
            operation=json.loads(material.bound.request)
            if operation['method']=='POST' and operation['destination'].endswith('/git/trees'):
                session['id']=second
            return result
        self.gate.review=change_session
        tree=json.dumps({'base_tree':self.base_tree,'tree':[{'path':'.agents/shared-skills',
            'mode':'160000','type':'commit','sha':'e'*40}]}).encode()
        await scoped.enqueue(request_id='tree',method='POST',path='git/trees',body=tree)
        with self.assertRaises(EffectNotApplied): await scoped.attempt_one()
        self.assertFalse(any(method=='POST' and path.endswith('/git/trees') for method,path,_ in self.calls))
        self.assertTrue(any(kind=='effect_not_applied' for kind,_ in self.raw.rows))

    async def test_relay_and_supervisor_acknowledge_a_postgres_result(self):
        socket=self.root/'github.sock'
        server=await GitHubRelay(self.repo,self.audit,principal='owner@example.org',outbox=self.outbox).listen(socket)
        supervisor=asyncio.create_task(GitHubOutboxSupervisor(self.outbox,self.audit,idle_delay=.01).run())
        try:
            client=GitHubRelayClient(socket)
            result=await asyncio.wait_for(client.request(request_id='relay-1',method='PATCH',
                                                         path='issues/1',body=b'{}'),3)
            self.assertTrue(result['decision'])
            self.assertEqual((await self.outbox.result('relay-1'))['result'],result)
            self.assertEqual(len(self.calls),1)
        finally:
            server.close(); await server.wait_closed(); supervisor.cancel()
            await asyncio.gather(supervisor,return_exceptions=True)

    async def test_cancelled_result_read_does_not_poison_the_shared_queue(self):
        await self.enqueue()
        transaction=self.owner.transaction(); await transaction.start()
        await self.owner.execute('LOCK TABLE maple_github_outbox.principal_bindings IN ACCESS EXCLUSIVE MODE')
        task=asyncio.create_task(self.outbox.result('request-1'))
        try:
            await asyncio.sleep(.1); self.assertFalse(task.done())
            task.cancel(); await asyncio.sleep(.05)
            task.cancel(); await asyncio.sleep(.05)
            self.assertFalse(task.done())
        finally:
            await transaction.rollback()
        with self.assertRaises(asyncio.CancelledError): await asyncio.wait_for(task,3)
        self.assertFalse(self.outbox.failed)
        self.assertTrue((await self.outbox.attempt_one())['result']['decision'])

    async def test_cancelled_result_waiting_for_queue_lock_stops_promptly(self):
        await self.outbox.lock.acquire()
        task=asyncio.create_task(self.outbox.result('waiting'))
        try:
            await asyncio.sleep(.05); self.assertFalse(task.done())
            task.cancel()
            with self.assertRaises(asyncio.CancelledError): await asyncio.wait_for(task,1)
            self.assertFalse(self.outbox.failed)
        finally:
            self.outbox.lock.release()
        self.assertIsNone(await self.outbox.result('waiting'))

    async def test_cancelled_audit_link_read_does_not_poison_the_shared_queue(self):
        thread=str(uuid.uuid4())
        async def resolve(): return thread
        scoped=await self.open(queue='session-fixture',session_resolver=resolve); self.extra.append(scoped)
        await scoped.enqueue(request_id='pending',method='GET',path=REPOSITORY_ROOT,body=b'')
        transaction=self.owner.transaction(); await transaction.start()
        await self.owner.execute('LOCK TABLE maple_github_outbox.principal_bindings IN ACCESS EXCLUSIVE MODE')
        task=asyncio.create_task(scoped.audit_link('pending',thread))
        try:
            await asyncio.sleep(.1); self.assertFalse(task.done())
            task.cancel(); await asyncio.sleep(.05)
            self.assertFalse(task.done())
        finally:
            await transaction.rollback()
        with self.assertRaises(asyncio.CancelledError): await asyncio.wait_for(task,3)
        self.assertFalse(scoped.failed)
        self.assertTrue((await scoped.attempt_one())['result']['decision'])

    async def test_postgres_rules_queue_publishes_reviewed_pr_and_refuses_main_write(self):
        from maple.github_rules_proposals import GitHubRulesProposals
        from test_github_publish import GitHubPublishTest

        fixture=GitHubPublishTest('test_governed_rules_proposal_publishes_feature_pr_but_cannot_update_main')
        fixture.addCleanup=self.addCleanup
        await fixture.asyncSetUp()
        fixture.server.close(); await fixture.server.wait_closed()
        fixture.supervisor.cancel(); await asyncio.gather(fixture.supervisor,return_exceptions=True)
        fixture.outbox.close(); fixture.socket.unlink()
        (fixture.work/'rules.md').write_text('Proposed fixture rules.\n')
        fixture.repo=GitHubRulesProposals(fixture.audit,Loader(fixture.audit),fixture.gate,owner='owner',
            repository='workspace',token='fixture-secret',protected_branch='main',
            origin=fixture.repo.origin,allow_loopback_fixture=True)
        queue=await PostgresGitHubOutbox.open(self.secret,fixture.repo,fixture.audit,principal='owner@example.org',
            queue='requirements',retry_delay=0,ack_timeout=30,allow_insecure_loopback_fixture=True)
        fixture.outbox=queue
        fixture.supervisor=asyncio.create_task(GitHubOutboxSupervisor(queue,fixture.audit,idle_delay=.01).run())
        fixture.server=await GitHubRelay(fixture.repo,fixture.audit,principal='owner@example.org',outbox=queue).listen(fixture.socket)
        try:
            code,output,error=await fixture.command()
            self.assertEqual((code,output),(0,b'https://github.com/owner/workspace/pull/7\n'),error.decode())
            final=next(item for item in fixture.gate.material
                       if json.loads(item.bound.request)['destination'].endswith('/pulls'))
            self.assertIn(b'Proposed fixture rules.\n',[item.content for item in final.files])
            count=len(fixture.calls); client=GitHubRelayClient(fixture.socket)
            denied=await client.request(request_id='protected-main',method='PATCH',path='git/refs/heads/main',
                                        body=json.dumps({'sha':fixture.commit,'force':False}).encode())
            self.assertFalse(denied['decision']); self.assertEqual(len(fixture.calls),count)
        finally:
            fixture.server.close(); await fixture.server.wait_closed()
            fixture.supervisor.cancel(); await asyncio.gather(fixture.supervisor,return_exceptions=True)
            await queue.close()
            fixture.outbox=SimpleNamespace(close=lambda:None)
            await fixture.asyncTearDown()

    async def test_excessive_database_privileges_are_rejected(self):
        await self.outbox.close(); self.outbox=None
        await self.owner.execute(f'GRANT UPDATE(payload) ON maple_github_outbox.jobs TO "{self.role}"')
        with self.assertRaises(ValueError): await self.open()
        await self.owner.execute(f'REVOKE UPDATE(payload) ON maple_github_outbox.jobs FROM "{self.role}"')
        self.outbox=await self.open()

    async def test_queue_role_cannot_directly_write_checkbox_audit(self):
        await self.outbox.close(); self.outbox=None
        migration=(Path(__file__).resolve().parents[1]/'config'/'checkbox-postgres.sql').read_text()
        await self.owner.execute(migration)
        await self.owner.execute(f'GRANT USAGE ON SCHEMA maple_checkbox_audit TO "{self.role}"')
        await self.owner.execute(f'GRANT INSERT ON maple_checkbox_audit.observations TO "{self.role}"')
        with self.assertRaises(ValueError): await self.open()
        await self.owner.execute(f'REVOKE INSERT ON maple_checkbox_audit.observations FROM "{self.role}"')
        self.outbox=await self.open()

    async def test_inkbox_service_configures_separate_postgres_queues(self):
        from maple.inkbox_runtime import InkBoxRuntime
        from test_inkbox_service import InkBoxServiceTest, run
        from maple.slack_reply_service import build_reply_service
        from maple.native_user_sessions import SlackConversation
        from unittest.mock import AsyncMock

        def scoped_reply(client, receipts, *args, **kwargs):
            receipts.conversation = SlackConversation('D1', '123.45')
            receipts.principal = kwargs['principal']
            receipts.team_id = kwargs['team_id']
            receipts.bot_id = kwargs['bot_id']
            if kwargs['native_sessions'] is None:
                kwargs['native_sessions'] = AsyncMock(spec=['bind'])
            return build_reply_service(client, receipts, *args, **kwargs)

        fixture=InkBoxServiceTest('test_optional_github_configuration_is_fail_closed_and_supervised')
        fixture.addCleanup=self.addCleanup
        await fixture.asyncSetUp()
        await self.outbox.close(); self.outbox=None
        webhook=fixture.root/'secrets'/'webhook'; webhook.write_text('w'*40); webhook.chmod(0o600)
        fixture.args.github_token_file=fixture.args.rules_token_file
        fixture.args.github_owner='owner'; fixture.args.github_repository='workspace'
        fixture.args.github_socket=str(fixture.root/'github.sock'); fixture.args.github_origin=self.origin
        fixture.args.github_outbox_postgres_secret_file=str(self.secret)
        fixture.args.github_rules_socket=str(fixture.root/'rules.sock')
        fixture.args.rules_webhook_secret_file=str(webhook); fixture.args.rules_webhook_port=0
        fixture.args.rules_proposal_socket=str(fixture.root/'proposals.sock')
        fixture.args.rules_proposal_token_file=fixture.args.rules_token_file
        fixture.args.rules_proposal_outbox_postgres_secret_file=str(self.secret)
        fixture.args.skills_owner='owner'; fixture.args.skills_repository='maple-shared-skills'
        fixture.args.skills_proposal_socket=str(fixture.root/'skills.sock')
        fixture.args.skills_proposal_outbox_postgres_secret_file=str(self.secret)
        captured=[]
        async def inspect(runtime,stop): captured.append(runtime)
        try:
            with patch.dict('sys.modules',fixture.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'), \
                    patch('scripts.run_inkbox_service.build_reply_service',new=scoped_reply), \
                    patch.object(InkBoxRuntime,'run',new=inspect):
                await run(fixture.args,asyncio.Event(),github_outbox=PostgresGitHubOutbox.open)
            workspace=captured[0].github_relay.outbox
            rules=captured[0].rules_proposal_relay.outbox
            skills=captured[0].additional_proposals[0].relay.outbox
            self.assertIsInstance(workspace,PostgresGitHubOutbox); self.assertEqual(workspace.queue,'workspace')
            self.assertIsInstance(rules,PostgresGitHubOutbox); self.assertEqual(rules.queue,'requirements')
            self.assertIsInstance(skills,PostgresGitHubOutbox); self.assertEqual(skills.queue,'shared-skills')
            self.assertEqual(await self.owner.fetchval('SELECT count(*) FROM maple_github_outbox.principal_bindings'),3)
            self.assertIsNone(workspace.connection); self.assertIsNone(rules.connection); self.assertIsNone(skills.connection)
        finally:
            await fixture.asyncTearDown()
