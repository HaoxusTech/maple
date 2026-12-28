"""Check acknowledgement and replay through the retained GitHub relay."""

import asyncio
import base64
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

from aiohttp import web

from maple.audit_latch import AuditLatch
from maple.github_outbox import GitHubOutbox
from maple.github_outbox_supervision import GitHubOutboxSupervisor
from maple.github_relay import GitHubRelay, GitHubRelayClient
from maple.github_repository import GitHubRepository
from maple.github_relay import GitHubRelayUncertain
from maple.gh_api import GhApiRunner, GhApiSpec
from maple.gh_pr_queries import (PULL_REQUEST_BY_NUMBER, PULL_REQUEST_REVIEW_ADD,
                                 PULL_REQUEST_FOR_BRANCH, REPOSITORY_INFO, PULL_REQUEST_CREATE)
from maple.model_relay import _encode, _parse, _read, _write
from test_mediation import CheckBox, Loader
from test_model_relay import Audit
import pr_creation_fixture


@unittest.skipUnless(hasattr(asyncio,'start_unix_server'),'Unix sockets required')
class GitHubDurableRelayTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory())); self.path=self.root/'github.sock'
        self.raw=Audit(); self.audit=AuditLatch(self.raw); self.gate=CheckBox(); self.calls=[]; self.disconnect=False
        self.graphql_lookup={'data':{'repository':{'pullRequest':{'id':'PR_fixture','number':7}}}}
        self.graphql_review={'data':{'addPullRequestReview':{'clientMutationId':None}}}
        self.graphql_repo={'data':{'repository':{'id':'R_fixture','name':'workspace','owner':{'login':'owner'}}}}
        self.graphql_branch={'data':{'repository':{'pullRequests':{'nodes':[]},'defaultBranchRef':{'name':'main'}}}}
        self.graphql_create={'data':{'createPullRequest':{'pullRequest':{
            'id':'PR_fixture','url':'https://github.com/owner/workspace/pull/7'}}}}
        self.pr_evidence=False
        async def endpoint(request):
            body=await request.read(); self.calls.append((request.method,request.raw_path,body))
            if self.disconnect: request.transport.abort(); return web.Response()
            if self.pr_evidence:
                fixture=pr_creation_fixture.response(request)
                if fixture is not None: return fixture
            if request.path=='/graphql':
                query=json.loads(body)['query']
                if query==PULL_REQUEST_BY_NUMBER: return web.json_response(self.graphql_lookup)
                if query==PULL_REQUEST_REVIEW_ADD: return web.json_response(self.graphql_review)
                if query==REPOSITORY_INFO: return web.json_response(self.graphql_repo)
                if query==PULL_REQUEST_FOR_BRANCH: return web.json_response(self.graphql_branch)
                if query==PULL_REQUEST_CREATE: return web.json_response(self.graphql_create)
            return web.json_response({'sha':'fixture'})
        app=web.Application(); app.router.add_route('*','/{path:.*}',endpoint)
        self.runner=web.AppRunner(app); await self.runner.setup()
        site=web.TCPSite(self.runner,'127.0.0.1',0); await site.start()
        port=site._server.sockets[0].getsockname()[1]
        self.repo=GitHubRepository(self.audit,Loader(self.audit),self.gate,owner='owner',repository='workspace',
            token='fixture-secret',origin=f'http://127.0.0.1:{port}',allow_loopback_fixture=True)
        self.outbox=GitHubOutbox(self.root/'outbox',self.repo,self.audit,principal='owner@example.org',
                                  retry_delay=0)
        self.supervisor=GitHubOutboxSupervisor(self.outbox,self.audit,idle_delay=.01)
        self.worker=asyncio.create_task(self.supervisor.run())
        self.server=await GitHubRelay(self.repo,self.audit,principal='owner@example.org',outbox=self.outbox).listen(self.path)
        self.client=GitHubRelayClient(self.path)

    async def asyncTearDown(self):
        self.server.close(); await self.server.wait_closed(); self.worker.cancel()
        await asyncio.gather(self.worker,return_exceptions=True); self.outbox.close(); await self.runner.cleanup()

    async def call(self,request_id='stable-1',body=b'{}'):
        return await self.client.request(request_id=request_id,method='PATCH',path='issues/1',
                                         body=body,justification=b'agent reason')

    async def test_local_iam_denial_and_revocation_are_confirmed_without_effect(self):
        policy=self.root/'policy.json'
        def grants(actions):
            policy.write_text(json.dumps({'repositories':{'workspace':{'kind':'workspace',
                'humans':{'owner@example.org':actions},'worker':['read','write']}}})); policy.chmod(0o600)
        self.repo.local_git_policy=policy
        grants(['read'])
        denied=await self.call(request_id='read-only')
        self.assertFalse(denied['decision']); self.assertEqual(self.calls,[])
        grants(['read','write'])
        review=self.gate.review
        async def revoke(material):
            result=await review(material)
            grants(['read'])
            return result
        self.gate.review=revoke
        revoked=await self.call(request_id='revoked')
        self.assertFalse(revoked['decision']); self.assertIn('changed',revoked['reason'])
        self.assertEqual(await self.call(request_id='revoked'),revoked)
        self.assertEqual(self.calls,[])
        kinds=[kind for kind,_ in self.raw.rows]
        self.assertIn('effect_not_applied',kinds); self.assertNotIn('effect_uncertain',kinds)

    async def test_acknowledged_result_is_idempotently_retrievable(self):
        with self.assertRaises(ValueError): GitHubRelay(self.repo,self.audit,principal='owner@example.org')
        with self.assertRaises(ValueError):
            GitHubRelay(self.repo,self.audit,principal='owner@example.org',outbox=self.outbox,
                        allow_unretained_fixture=True)
        first=await self.call(); self.assertTrue(first['decision'])
        self.assertEqual(len(self.calls),1); self.assertEqual(len(self.gate.material),1)
        self.assertEqual(await self.call(),first)
        self.assertEqual(len(self.calls),1); self.assertEqual(len(self.gate.material),1)
        denied=await self.call(body=b'{"different":true}')
        self.assertFalse(denied['decision']); self.assertIn('conflicts',denied['reason'])
        self.assertEqual(len(self.calls),1)

    @unittest.skipUnless(shutil.which('gh') and Path('/usr/bin/openssl').exists(), 'gh and openssl required')
    async def test_native_filtered_mutation_preserves_the_review_and_effect(self):
        runner=object.__new__(GhApiRunner); runner.binary=Path(shutil.which('gh')); runner.relay=self.client
        def spec(request_id,filter):
            return GhApiSpec.parse(['api','repos/owner/workspace/issues','-f','title=Fixture',
                                    '--jq',filter],b'',owner='owner',repository='workspace',request_id=request_id)
        result=await runner.run(spec('filtered-mutation','.sha'))
        self.assertEqual(result['exit_code'],0)
        self.assertEqual(base64.b64decode(result['stdout_base64']),b'fixture\n')
        self.assertTrue(result['request_submitted']); self.assertTrue(result['outcome_observed'])
        self.assertFalse(result['unconfirmed'])
        self.assertEqual(len(self.calls),1); self.assertEqual(len(self.gate.material),1)
        self.assertEqual(self.calls[0][:2],('POST','/repos/owner/workspace/issues'))
        self.assertEqual(json.loads(self.calls[0][2]),{'title':'Fixture'})
        reviewed=json.loads(self.gate.material[0].bound.request)
        self.assertEqual(json.loads(base64.b64decode(reviewed['body_base64'])),{'title':'Fixture'})
        self.assertEqual(reviewed['method'],'POST')
        responses=[row for kind,row in self.raw.rows if kind=='github_http_response' and row.get('status')==200]
        self.assertEqual(len(responses),1)
        self.assertEqual(json.loads(base64.b64decode(responses[0]['body_base64'])),{'sha':'fixture'})

        bad=await runner.run(spec('filter-error','error("fixture filter failed")'))
        self.assertNotEqual(bad['exit_code'],0); self.assertTrue(bad['outcome_observed'])
        self.assertIn(b'GitHub returned HTTP 200',base64.b64decode(bad['stderr_base64']))
        self.assertIn(b'check the retained outcome',base64.b64decode(bad['stderr_base64']).lower())
        self.assertEqual(len(self.calls),2)
        # The same request ID can retrieve the retained response for a corrected
        # local filter without sending the mutation to the fixture again.
        fixed=await runner.run(spec('filter-error','.sha'))
        self.assertEqual(fixed['exit_code'],0); self.assertEqual(len(self.calls),2)

        self.gate.raw=b'{"decision":false,"explaination":"fixture denied","mutating":true}'
        denied=await runner.run(spec('filter-denied','.sha'))
        self.assertNotEqual(denied['exit_code'],0); self.assertEqual(len(self.calls),2)
        self.assertNotIn(b'GitHub returned HTTP 200',base64.b64decode(denied['stderr_base64']))

    @unittest.skipUnless(shutil.which('gh') and Path('/usr/bin/openssl').exists(), 'gh and openssl required')
    async def test_native_filtered_mutation_does_not_confirm_an_uncertain_effect(self):
        class Uncertain:
            async def request(self,**values): raise GitHubRelayUncertain(values['request_id'])
        runner=object.__new__(GhApiRunner); runner.binary=Path(shutil.which('gh')); runner.relay=Uncertain()
        spec=GhApiSpec.parse(['api','repos/owner/workspace/issues','-f','title=Fixture','--jq','.sha'],b'',
                             owner='owner',repository='workspace',request_id='uncertain-filter')
        result=await runner.run(spec)
        self.assertNotEqual(result['exit_code'],0); self.assertTrue(result['unconfirmed'])
        self.assertTrue(result['request_submitted']); self.assertFalse(result['outcome_observed'])

    async def test_graphql_lookup_uses_retained_review_and_conflict_protection(self):
        body=json.dumps({'query':PULL_REQUEST_BY_NUMBER,
                         'variables':{'owner':'owner','repo':'workspace','pr_number':7}}).encode()
        args={'request_id':'pr-lookup','method':'POST','path':'graphql','body':body}
        first=await self.client.request(**args)
        self.assertTrue(first['decision'])
        self.assertEqual(self.calls,[('POST','/graphql',body)])
        self.assertEqual(await self.client.request(**args),first)
        self.assertEqual(len(self.calls),1)
        self.assertFalse((await self.client.request(**(args|{'body':b'{}'})))['decision'])
        self.assertEqual(len(self.calls),1)
        self.assertEqual(len(self.gate.material),1)

    async def test_review_is_bound_to_confirmed_lookup_and_replay(self):
        lookup=json.dumps({'query':PULL_REQUEST_BY_NUMBER,
                           'variables':{'owner':'owner','repo':'workspace','pr_number':7}}).encode()
        mutation=json.dumps({'query':PULL_REQUEST_REVIEW_ADD,
                             'variables':{'input':{'pullRequestId':'PR_fixture',
                                                   'event':'COMMENT','body':'review'}}}).encode()
        first=await self.client.request(request_id='lookup',method='POST',path='graphql',body=lookup)
        self.assertTrue(first['decision'])
        args={'request_id':'review','method':'POST','path':'graphql','body':mutation,
              'provenance':{'pr_lookup':'lookup'}}
        reviewed=await self.client.request(**args)
        self.assertTrue(reviewed['decision']); self.assertEqual(len(self.calls),2)
        evidence={item.path:item.content for item in self.gate.material[-1].files}
        self.assertEqual(evidence['/github/provenance/pr-lookup-request'],lookup)
        self.assertEqual(json.loads(evidence['/github/provenance/pr-lookup-response']),self.graphql_lookup)
        self.assertEqual(await self.client.request(**args),reviewed)
        self.assertEqual(len(self.calls),2)

        bad=json.dumps({'query':PULL_REQUEST_REVIEW_ADD,
                        'variables':{'input':{'pullRequestId':'PR_other','event':'APPROVE'}}}).encode()
        denied=await self.client.request(request_id='bad-review',method='POST',path='graphql',body=bad,
                                         provenance={'pr_lookup':'lookup'})
        self.assertFalse(denied['decision']); self.assertEqual(len(self.calls),2)
        denied=await self.client.request(request_id='no-evidence',method='POST',path='graphql',body=mutation)
        self.assertFalse(denied['decision']); self.assertEqual(len(self.calls),2)

    async def test_lookup_with_graphql_errors_cannot_authorize_review(self):
        self.graphql_lookup={'data':{'repository':{'pullRequest':{'id':'PR_fixture','number':7}}},
                             'errors':[{'message':'partial'}]}
        lookup=json.dumps({'query':PULL_REQUEST_BY_NUMBER,
                           'variables':{'owner':'owner','repo':'workspace','pr_number':7}}).encode()
        mutation=json.dumps({'query':PULL_REQUEST_REVIEW_ADD,
                             'variables':{'input':{'pullRequestId':'PR_fixture','event':'APPROVE'}}}).encode()
        self.assertTrue((await self.client.request(request_id='partial',method='POST',path='graphql',body=lookup))['decision'])
        denied=await self.client.request(request_id='review-partial',method='POST',path='graphql',body=mutation,
                                         provenance={'pr_lookup':'partial'})
        self.assertFalse(denied['decision']); self.assertEqual(len(self.calls),1)

    async def test_checkbox_can_deny_a_review_after_valid_lookup(self):
        lookup=json.dumps({'query':PULL_REQUEST_BY_NUMBER,
                           'variables':{'owner':'owner','repo':'workspace','pr_number':7}}).encode()
        mutation=json.dumps({'query':PULL_REQUEST_REVIEW_ADD,
                             'variables':{'input':{'pullRequestId':'PR_fixture','event':'APPROVE'}}}).encode()
        self.assertTrue((await self.client.request(request_id='lookup',method='POST',path='graphql',body=lookup))['decision'])
        self.gate.raw=b'{"decision":false,"explaination":"fixture denial","mutating":true}'
        denied=await self.client.request(request_id='review-denied',method='POST',path='graphql',body=mutation,
                                         provenance={'pr_lookup':'lookup'})
        self.assertFalse(denied['decision']); self.assertEqual(len(self.calls),1)
        self.assertEqual(len(self.gate.material),2)

    async def test_pr_creation_requires_confirmed_bound_repository_and_branch_lookups(self):
        self.pr_evidence=True
        repo=json.dumps({'query':REPOSITORY_INFO,'variables':{'owner':'owner','name':'workspace'}}).encode()
        branch=json.dumps({'query':PULL_REQUEST_FOR_BRANCH,'variables':{'owner':'owner','repo':'workspace',
            'headRefName':'feature','states':['OPEN']}}).encode()
        value={'repositoryId':'R_fixture','headRefName':'feature','baseRefName':'main',
               'title':'Fixture','body':'Details','draft':False,'maintainerCanModify':True}
        create=json.dumps({'query':PULL_REQUEST_CREATE,'variables':{'input':value}}).encode()
        for request_id,body in (('repo',repo),('branch',branch)):
            self.assertTrue((await self.client.request(request_id=request_id,method='POST',path='graphql',body=body,
                                                       command_binding='a'*64))['decision'])
        provenance={'repo_lookup':'repo','branch_lookup':'branch',
                    **await pr_creation_fixture.stage(self.client.request,binding='a'*64)}
        count=len(self.calls)
        wrong=await self.client.request(request_id='wrong-binding',method='POST',path='graphql',body=create,
                                        provenance=provenance,command_binding='b'*64)
        self.assertFalse(wrong['decision']); self.assertEqual(len(self.calls),count)
        altered=json.dumps({'query':PULL_REQUEST_CREATE,'variables':{'input':value|{'headRefName':'other'}}}).encode()
        wrong=await self.client.request(request_id='wrong-head',method='POST',path='graphql',body=altered,
                                        provenance=provenance,command_binding='a'*64)
        self.assertFalse(wrong['decision']); self.assertEqual(len(self.calls),count)
        args={'request_id':'create','method':'POST','path':'graphql','body':create,
              'provenance':provenance,'command_binding':'a'*64}
        created=await self.client.request(**args)
        self.assertTrue(created['decision']); self.assertEqual(len(self.calls),count+1)
        evidence={item.path:item.content for item in self.gate.material[-1].files}
        self.assertEqual(evidence['/github/provenance/repo-lookup-request'],repo)
        self.assertEqual(evidence['/github/provenance/branch-lookup-request'],branch)
        self.assertIn(b'reviewed text\n',evidence.values())
        self.assertEqual(await self.client.request(**args),created); self.assertEqual(len(self.calls),count+1)

    async def test_pr_creation_refuses_invalid_lookup_responses_and_missing_sources(self):
        self.pr_evidence=True
        repo=json.dumps({'query':REPOSITORY_INFO,'variables':{'owner':'owner','name':'workspace'}}).encode()
        branch=json.dumps({'query':PULL_REQUEST_FOR_BRANCH,'variables':{'owner':'owner','repo':'workspace',
            'headRefName':'feature','states':['OPEN']}}).encode()
        value={'repositoryId':'R_fixture','headRefName':'feature','baseRefName':'main',
               'title':'Fixture','body':'Details','draft':False,'maintainerCanModify':True}
        create=json.dumps({'query':PULL_REQUEST_CREATE,'variables':{'input':value}}).encode()
        self.graphql_repo={'data':{'repository':{'id':'R_fixture','name':'other','owner':{'login':'owner'}}}}
        for request_id,body in (('repo-invalid',repo),('branch-valid',branch)):
            self.assertTrue((await self.client.request(request_id=request_id,method='POST',path='graphql',body=body))['decision'])
        provenance={'repo_lookup':'repo-invalid','branch_lookup':'branch-valid',
                    **await pr_creation_fixture.stage(self.client.request,binding=None)}
        count=len(self.calls)
        denied=await self.client.request(request_id='bad-repo',method='POST',path='graphql',body=create,
                                         provenance=provenance)
        self.assertFalse(denied['decision']); self.assertEqual(len(self.calls),count)
        denied=await self.client.request(request_id='no-source',method='POST',path='graphql',body=create)
        self.assertFalse(denied['decision']); self.assertEqual(len(self.calls),count)

    async def test_review_can_outlast_request_input_deadline(self):
        entered=asyncio.Event(); release=asyncio.Event(); original=self.gate.review
        async def delayed(material):
            entered.set(); await release.wait()
            return await original(material)
        self.gate.review=delayed
        with patch('maple.github_relay._INPUT_TIMEOUT',.05):
            task=asyncio.create_task(self.call(request_id='slow-review'))
            try:
                await asyncio.wait_for(entered.wait(),3)
                await asyncio.sleep(.12)
                self.assertFalse(task.done()); self.assertEqual(self.calls,[])
                release.set()
                self.assertTrue((await asyncio.wait_for(task,3))['decision'])
            finally:
                release.set()
                if not task.done(): task.cancel(); await asyncio.gather(task,return_exceptions=True)
        self.assertEqual(len(self.calls),1); self.assertEqual(len(self.gate.material),1)

    async def test_supervisor_retries_an_unavailable_review(self):
        self.gate.error=TimeoutError('fixture review unavailable')
        task=asyncio.create_task(self.call(request_id='review-unavailable'))
        try:
            async with asyncio.timeout(3):
                while not any(kind=='github_outbox_uncertain' for kind,_ in self.raw.rows):
                    await asyncio.sleep(.01)
            self.assertEqual(self.calls,[])
            self.gate.error=None
            self.assertTrue((await asyncio.wait_for(task,3))['decision'])
            self.assertGreaterEqual(len(self.gate.material),2)
            self.assertEqual(len(self.calls),1)
        finally:
            self.gate.error=None
            if not task.done(): task.cancel(); await asyncio.gather(task,return_exceptions=True)

    async def test_disconnect_does_not_cancel_retained_review(self):
        entered=asyncio.Event(); release=asyncio.Event(); original=self.gate.review
        async def delayed(material):
            entered.set(); await release.wait()
            return await original(material)
        self.gate.review=delayed
        task=asyncio.create_task(self.call(request_id='disconnected'))
        try:
            await asyncio.wait_for(entered.wait(),3)
            task.cancel(); await asyncio.gather(task,return_exceptions=True)
            async with asyncio.timeout(3):
                while not any(kind=='github_relay_failure' for kind,_ in self.raw.rows):
                    await asyncio.sleep(.01)
            self.assertEqual(self.calls,[])
            release.set()
            self.assertTrue((await asyncio.wait_for(self.call(request_id='disconnected'),3))['decision'])
            self.assertEqual(len(self.calls),1); self.assertEqual(len(self.gate.material),1)
        finally:
            release.set()
            if not task.done(): task.cancel(); await asyncio.gather(task,return_exceptions=True)

    async def test_no_justification_survives_retention_and_replay(self):
        self.gate.raw=b'{"decision":true,"explaination":"","mutating":true}'
        args={'request_id':'no-justification','method':'PATCH','path':'issues/1','body':b'{}'}
        first=await self.client.request(**args)
        self.assertTrue(first['decision'])
        self.assertEqual(self.gate.material[0].bound.justification,b'')
        self.assertEqual(await self.client.request(**args),first)
        self.assertEqual(len(self.calls),1)

    async def test_stable_request_id_cannot_be_reused_with_different_provenance(self):
        args={'request_id':'stable-evidence','method':'POST','path':'git/commits',
              'body':b'{}','justification':b'agent reason'}
        first=await self.client.request(**args,provenance={'tree':'missing-one','base':'base'})
        self.assertFalse(first['decision']); self.assertIn('provenance',first['reason'])
        second=await self.client.request(**args,provenance={'tree':'missing-two','base':'base'})
        self.assertFalse(second['decision']); self.assertIn('conflicts',second['reason'])
        self.assertEqual(self.calls,[]); self.assertEqual(self.gate.material,[])

    async def test_lost_acknowledgement_retries_with_fresh_decision(self):
        self.outbox.ack_timeout=.1
        reader,writer=await asyncio.open_unix_connection(self.path)
        try:
            await _write(writer,_encode({'request_id':'lost-ack','method':'PATCH','path':'issues/1',
                                        'body_base64':'e30=','justification_base64':'YWdlbnQgcmVhc29u'}))
            response=_parse(await asyncio.wait_for(_read(reader),3))
            self.assertEqual(response['attempt'],1)
        finally:
            writer.close(); await writer.wait_closed()
        async with asyncio.timeout(4):
            while len(self.calls)<2: await asyncio.sleep(.02)
        result=await self.call(request_id='lost-ack')
        self.assertTrue(result['decision']); self.assertGreaterEqual(len(self.gate.material),2)
        count=len(self.calls); await asyncio.sleep(.2); self.assertEqual(len(self.calls),count)

    async def test_boolean_attempt_cannot_acknowledge_a_result(self):
        reader,writer=await asyncio.open_unix_connection(self.path)
        try:
            await _write(writer,_encode({'request_id':'bad-ack','method':'PATCH','path':'issues/1',
                                        'body_base64':'e30=','justification_base64':'YWdlbnQgcmVhc29u'}))
            response=_parse(await asyncio.wait_for(_read(reader),3)); self.assertEqual(response['attempt'],1)
            await _write(writer,_encode({'request_id':'bad-ack','attempt':True}))
            self.assertEqual(_parse(await asyncio.wait_for(_read(reader),3))['type'],'error')
            self.assertEqual(self.outbox.db.execute("SELECT state FROM jobs WHERE request_id='bad-ack'").fetchone()[0],
                             'awaiting_ack')
        finally:
            writer.close(); await writer.wait_closed()

    async def test_restart_replays_unacknowledged_result_with_same_request_id(self):
        reader,writer=await asyncio.open_unix_connection(self.path)
        try:
            await _write(writer,_encode({'request_id':'restart','method':'PATCH','path':'issues/1',
                                        'body_base64':'e30=','justification_base64':'YWdlbnQgcmVhc29u'}))
            self.assertEqual(_parse(await asyncio.wait_for(_read(reader),3))['attempt'],1)
        finally:
            writer.close(); await writer.wait_closed()
        self.server.close(); await self.server.wait_closed(); self.worker.cancel()
        await asyncio.gather(self.worker,return_exceptions=True); self.outbox.close(); self.path.unlink()
        self.outbox=GitHubOutbox(self.root/'outbox',self.repo,self.audit,principal='owner@example.org',
                                  retry_delay=0,ack_timeout=1)
        self.supervisor=GitHubOutboxSupervisor(self.outbox,self.audit,idle_delay=.01)
        self.worker=asyncio.create_task(self.supervisor.run())
        self.server=await GitHubRelay(self.repo,self.audit,principal='owner@example.org',outbox=self.outbox).listen(self.path)
        self.assertTrue((await self.call(request_id='restart'))['decision'])
        self.assertGreaterEqual(len(self.calls),2); self.assertGreaterEqual(len(self.gate.material),2)

    async def test_transient_uncertainty_is_retried_by_supervisor(self):
        self.disconnect=True; task=asyncio.create_task(self.call(request_id='retry'))
        try:
            async with asyncio.timeout(3):
                while not self.calls: await asyncio.sleep(.01)
            self.disconnect=False
            self.assertTrue((await asyncio.wait_for(task,4))['decision'])
            self.assertGreaterEqual(len(self.calls),2); self.assertGreaterEqual(len(self.gate.material),2)
        finally:
            if not task.done(): task.cancel(); await asyncio.gather(task,return_exceptions=True)

    async def test_audit_failure_stops_supervisor_without_effect(self):
        await self.outbox.enqueue(request_id='queued',method='PATCH',path='issues/1',body=b'{}',
                                  justification=b'agent reason')
        self.raw.fail='github_outbox_attempt'
        with self.assertRaises(OSError): await asyncio.wait_for(self.worker,3)
        self.assertEqual(self.calls,[])

    async def test_command_reuses_stable_id_without_repeating_confirmed_effect(self):
        async def command():
            process=await asyncio.create_subprocess_exec(sys.executable,'-m','scripts.github_api',
                '--socket',str(self.path),'--method','PATCH','--path','issues/1',
                '--justification','agent reason','--body-stdin','--request-id','stable-cli',
                stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
            output,error=await asyncio.wait_for(process.communicate(b'{}'),5)
            self.assertEqual(process.returncode,0); self.assertIn(b'GitHub request ID: stable-cli',error)
            self.assertNotIn(b'fixture-secret',output+error)
            return output
        self.assertEqual(await command(),await command())
        self.assertEqual(len(self.calls),1); self.assertEqual(len(self.gate.material),1)


if __name__=='__main__': unittest.main()
