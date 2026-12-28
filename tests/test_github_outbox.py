"""Retain and retry governed GitHub requests across local restarts."""

import asyncio
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from aiohttp import web

from maple.audit_latch import AuditLatch
from maple.github_outbox import GitHubOutbox
from maple.github_outbox_contract import GitHubOutboxConflict, StaleGitHubAttempt
from maple.github_repository import GitHubRepository, GitHubResponseUncertain
from maple.gh_pr_queries import (PULL_REQUEST_BY_NUMBER, PULL_REQUEST_REVIEW_ADD, REPOSITORY_INFO,
                                 PULL_REQUEST_FOR_BRANCH, PULL_REQUEST_CREATE)
from maple.mediation import EffectUncertain, ReviewUnavailable
from test_mediation import CheckBox, Loader
from test_model_relay import Audit
import pr_creation_fixture


class GitHubOutboxTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.raw=Audit(); self.audit=AuditLatch(self.raw); self.gate=CheckBox(); self.calls=[]; self.disconnect=False
        self.status=200; self.headers={}; self.partial_error=False
        self.pr_evidence=False
        self.pr_lookup={'data':{'repository':{'pullRequest':{'id':'PR_fixture','number':7}}}}
        self.pr_review={'data':{'addPullRequestReview':{'clientMutationId':None}}}
        self.pr_repo={'data':{'repository':{'id':'R_fixture','name':'workspace','owner':{'login':'owner'}}}}
        self.pr_branch={'data':{'repository':{'pullRequests':{'nodes':[]}}}}
        self.pr_created={'data':{'createPullRequest':{'pullRequest':{
            'id':'PR_fixture','url':'https://github.com/owner/workspace/pull/7'}}}}
        self.block_body=None; self.entered=asyncio.Event(); self.release=asyncio.Event()
        self.stall_error=False; self.error_headers_sent=asyncio.Event(); self.release_error=asyncio.Event()
        async def endpoint(request):
            body=await request.read(); self.calls.append((request.method,request.raw_path,body))
            if body==self.block_body: self.entered.set(); await self.release.wait()
            if self.disconnect:
                request.transport.abort(); return web.Response()
            if self.pr_evidence:
                fixture=pr_creation_fixture.response(request)
                if fixture is not None: return fixture
            if self.stall_error:
                response=web.StreamResponse(status=503,headers={'Retry-After':'30'})
                await response.prepare(request); self.error_headers_sent.set()
                await self.release_error.wait()
                return response
            if self.partial_error:
                response=web.StreamResponse(status=503,headers={'Retry-After':'1'})
                await response.prepare(request); await response.write(b'partial')
                request.transport.abort(); return response
            if request.path=='/graphql':
                query=json.loads(body)['query']
                if query==PULL_REQUEST_BY_NUMBER: return web.json_response(self.pr_lookup,status=self.status)
                if query==PULL_REQUEST_REVIEW_ADD: return web.json_response(self.pr_review,status=self.status)
                if query==REPOSITORY_INFO: return web.json_response(self.pr_repo,status=self.status)
                if query==PULL_REQUEST_FOR_BRANCH: return web.json_response(self.pr_branch,status=self.status)
                if query==PULL_REQUEST_CREATE: return web.json_response(self.pr_created,status=self.status)
            return web.json_response({'sha':'fixture'},status=self.status,headers=self.headers)
        app=web.Application(); app.router.add_route('*','/{path:.*}',endpoint)
        self.runner=web.AppRunner(app); await self.runner.setup()
        site=web.TCPSite(self.runner,'127.0.0.1',0); await site.start()
        port=site._server.sockets[0].getsockname()[1]; self.origin=f'http://127.0.0.1:{port}'
        self.repo=self.make_repo(self.audit)
        self.outbox=GitHubOutbox(self.root/'outbox',self.repo,self.audit,principal='owner@example.org',
                                  retry_delay=0,ack_timeout=30)

    def make_repo(self,audit,*,repository='workspace'):
        return GitHubRepository(audit,Loader(audit),self.gate,owner='owner',repository=repository,
            token='fixture-secret',origin=self.origin,allow_loopback_fixture=True)

    async def asyncTearDown(self):
        self.release.set(); self.release_error.set(); self.outbox.close(); await self.runner.cleanup()

    async def enqueue(self,request_id='request-1',body=b'{"message":"update"}'):
        return await self.outbox.enqueue(request_id=request_id,method='PATCH',path='issues/1',body=body,
                                         justification=b'agent reason')

    async def test_ambiguous_graphql_review_result_remains_uncertain_and_is_retried(self):
        lookup=json.dumps({'query':PULL_REQUEST_BY_NUMBER,
                           'variables':{'owner':'owner','repo':'workspace','pr_number':7}}).encode()
        review=json.dumps({'query':PULL_REQUEST_REVIEW_ADD,
                           'variables':{'input':{'pullRequestId':'PR_fixture','event':'COMMENT','body':'review'}}}).encode()
        await self.outbox.enqueue(request_id='lookup',method='POST',path='graphql',body=lookup)
        observed=await self.outbox.attempt_one()
        await self.outbox.acknowledge('lookup',observed['attempt'])
        await self.outbox.enqueue(request_id='review',method='POST',path='graphql',body=review,
                                  provenance={'pr_lookup':'lookup'})
        self.pr_review={'data':{}}
        with self.assertRaises(GitHubResponseUncertain): await self.outbox.attempt_one()
        self.assertIsNone(await self.outbox.result('review'))
        self.assertEqual(self.outbox.db.execute("SELECT state FROM jobs WHERE request_id='review'").fetchone()[0],
                         'uncertain')
        self.pr_review={'data':{'addPullRequestReview':{'clientMutationId':None}}}
        result=await self.outbox.attempt_one()
        self.assertTrue(result['result']['decision']); self.assertEqual(result['attempt'],2)
        self.assertEqual(len(self.calls),3)

    async def test_ambiguous_graphql_creation_result_remains_uncertain(self):
        self.pr_evidence=True
        repo=json.dumps({'query':REPOSITORY_INFO,'variables':{'owner':'owner','name':'workspace'}}).encode()
        branch=json.dumps({'query':PULL_REQUEST_FOR_BRANCH,'variables':{'owner':'owner','repo':'workspace',
                           'headRefName':'feature','states':['OPEN']}}).encode()
        value={'repositoryId':'R_fixture','headRefName':'feature','baseRefName':'main',
               'title':'Fixture','body':'Details','draft':False,'maintainerCanModify':True}
        creation=json.dumps({'query':PULL_REQUEST_CREATE,'variables':{'input':value}}).encode()
        for request_id,body in (('repo',repo),('branch',branch)):
            await self.outbox.enqueue(request_id=request_id,method='POST',path='graphql',body=body)
            result=await self.outbox.attempt_one(); await self.outbox.acknowledge(request_id,result['attempt'])
        async def send(**kwargs):
            await self.outbox.enqueue(**kwargs)
            result=await self.outbox.attempt_one()
            await self.outbox.acknowledge(kwargs['request_id'],result['attempt'])
            return result['result']
        provenance={'repo_lookup':'repo','branch_lookup':'branch',
                    **await pr_creation_fixture.stage(send,binding=None)}
        count=len(self.calls)
        await self.outbox.enqueue(request_id='create',method='POST',path='graphql',body=creation,
                                  provenance=provenance)
        self.pr_created={'data':{'createPullRequest':{'pullRequest':{'id':'PR_fixture',
            'url':'https://github.com/other/workspace/pull/7'}}}}
        with self.assertRaises(GitHubResponseUncertain): await self.outbox.attempt_one()
        self.assertIsNone(await self.outbox.result('create'))
        self.pr_created={'data':{'createPullRequest':{'pullRequest':{'id':'PR_fixture',
            'url':'https://github.com/owner/workspace/pull/7'}}}}
        result=await self.outbox.attempt_one()
        self.assertTrue(result['result']['decision']); self.assertEqual(result['attempt'],2)
        self.assertEqual(len(self.calls),count+2)

    async def test_unacknowledged_result_retries_after_restart_with_fresh_review(self):
        await self.enqueue(); await self.enqueue()
        with self.assertRaises(GitHubOutboxConflict): await self.enqueue(body=b'different')
        first=await self.outbox.attempt_one()
        self.assertEqual(first['attempt'],1); self.assertTrue(first['result']['decision'])
        self.assertEqual(await self.outbox.result('request-1'),first)
        self.outbox.close()
        self.outbox=GitHubOutbox(self.root/'outbox',self.repo,self.audit,principal='owner@example.org',
                                  retry_delay=0,ack_timeout=30)
        self.assertIsNone(await self.outbox.result('request-1'))
        with self.assertRaises(StaleGitHubAttempt): await self.outbox.acknowledge('request-1',1)
        second=await self.outbox.attempt_one()
        self.assertEqual(second['attempt'],2); self.assertEqual(len(self.calls),2)
        self.assertEqual(len(self.gate.material),2)
        self.assertTrue(all(item.bound.justification==b'agent reason' for item in self.gate.material))
        with self.assertRaises(StaleGitHubAttempt): await self.outbox.acknowledge('request-1',1)
        await self.outbox.acknowledge('request-1',2); await self.outbox.acknowledge('request-1',2)
        self.assertEqual(await self.outbox.result('request-1'),second)
        self.assertIsNone(await self.outbox.attempt_one())
        self.assertEqual(self.outbox.db.execute('SELECT COUNT(*) FROM outcomes').fetchone()[0],2)

    async def test_lost_response_is_uncertain_and_retried(self):
        await self.enqueue(); self.disconnect=True
        with self.assertRaises(EffectUncertain): await self.outbox.attempt_one()
        self.assertIsNone(await self.outbox.result('request-1'))
        self.disconnect=False; result=await self.outbox.attempt_one()
        self.assertEqual(result['attempt'],2); self.assertEqual(len(self.calls),2)
        self.assertEqual(len(self.gate.material),2)

    async def test_unavailable_review_retries_before_github_effect(self):
        await self.enqueue(); self.gate.error=TimeoutError('fixture review unavailable')
        with self.assertRaises(ReviewUnavailable): await self.outbox.attempt_one()
        self.assertIsNone(await self.outbox.result('request-1'))
        self.assertEqual(self.calls,[])
        self.gate.error=None; result=await self.outbox.attempt_one()
        self.assertEqual(result['attempt'],2)
        self.assertTrue(result['result']['decision'])
        self.assertEqual(len(self.gate.material),2)
        self.assertEqual(len(self.calls),1)

    async def test_result_audit_failure_after_effect_recovers_on_restart(self):
        await self.enqueue(); self.raw.fail='github_outbox_result'
        with self.assertRaises(OSError): await self.outbox.attempt_one()
        self.assertEqual(len(self.calls),1)
        self.outbox.close(); self.raw=Audit(); self.audit=AuditLatch(self.raw); self.repo=self.make_repo(self.audit)
        self.outbox=GitHubOutbox(self.root/'outbox',self.repo,self.audit,principal='owner@example.org',
                                  retry_delay=0,ack_timeout=30)
        self.assertEqual((await self.outbox.attempt_one())['attempt'],2)
        self.assertEqual(len(self.calls),2); self.assertEqual(len(self.gate.material),2)

    async def test_binding_cannot_be_changed_during_or_after_restart(self):
        await self.enqueue(); self.repo.repository='other'
        with self.assertRaises(ValueError): await self.outbox.attempt_one()
        self.assertEqual(self.calls,[]); self.repo.repository='workspace'
        self.repo.checkbox=CheckBox()
        with self.assertRaises(ValueError): await self.outbox.attempt_one()
        self.repo.checkbox=self.gate; self.outbox.close()
        with self.assertRaises(ValueError):
            GitHubOutbox(self.root/'outbox',self.make_repo(self.audit,repository='other'),self.audit,
                         principal='owner@example.org')
        with self.assertRaises(ValueError):
            GitHubOutbox(self.root/'outbox',self.repo,self.audit,principal='other@example.org')
        self.outbox=GitHubOutbox(self.root/'outbox',self.repo,self.audit,principal='owner@example.org',
                                  retry_delay=0,ack_timeout=30)
        self.assertEqual((await self.outbox.attempt_one())['attempt'],1)

    async def test_ack_timeout_retries_and_stale_ack_cannot_confirm_new_attempt(self):
        await self.enqueue()
        first=await self.outbox.attempt_one()
        deadline=self.outbox.db.execute(
            "SELECT retry_after_ns FROM jobs WHERE request_id='request-1'").fetchone()[0]
        with patch('maple.github_outbox.time', wraps=time) as clock:
            clock.monotonic_ns.return_value=deadline-1
            self.assertIsNone(await self.outbox.attempt_one())
            clock.monotonic_ns.return_value=deadline
            self.assertIsNone(await self.outbox.result('request-1'))
            with self.assertRaises(StaleGitHubAttempt):
                await self.outbox.acknowledge('request-1',first['attempt'])
            second=await self.outbox.attempt_one()
            with self.assertRaises(StaleGitHubAttempt):
                await self.outbox.acknowledge('request-1',first['attempt'])
            await self.outbox.acknowledge('request-1',second['attempt'])
        self.assertEqual(len(self.calls),2)

    async def test_audit_failure_before_attempt_prevents_effect(self):
        await self.enqueue(); self.raw.fail='github_outbox_attempt'
        with self.assertRaises(OSError): await self.outbox.attempt_one()
        self.assertEqual(self.calls,[]); self.assertEqual(self.gate.material,[])

    async def test_ack_that_expires_during_audit_cannot_confirm(self):
        await self.enqueue(); result=await self.outbox.attempt_one()
        deadline=self.outbox.db.execute('SELECT retry_after_ns FROM jobs WHERE request_id=?',('request-1',)).fetchone()[0]
        with patch('maple.github_outbox.time.monotonic_ns',side_effect=[deadline-1,deadline+1]):
            with self.assertRaises(StaleGitHubAttempt):
                await self.outbox.acknowledge('request-1',result['attempt'])
        self.assertEqual(self.outbox.db.execute('SELECT state FROM jobs WHERE request_id=?',('request-1',)).fetchone()[0],
                         'awaiting_ack')

    async def test_restart_retries_uncertain_work_without_old_backoff(self):
        self.outbox.close()
        self.outbox=GitHubOutbox(self.root/'outbox',self.repo,self.audit,principal='owner@example.org',
                                  retry_delay=300,ack_timeout=30)
        await self.enqueue(); self.disconnect=True
        with self.assertRaises(EffectUncertain): await self.outbox.attempt_one()
        self.assertIsNone(await self.outbox.attempt_one())
        self.outbox.close(); self.disconnect=False
        self.outbox=GitHubOutbox(self.root/'outbox',self.repo,self.audit,principal='owner@example.org',
                                  retry_delay=300,ack_timeout=30)
        self.assertEqual((await self.outbox.attempt_one())['attempt'],2)
        self.assertEqual(len(self.calls),2)

    async def test_server_retry_after_survives_restart_before_new_review(self):
        await self.enqueue(); self.status=503; self.headers={'Retry-After':'1'}
        with self.assertRaises(EffectUncertain): await self.outbox.attempt_one()
        self.assertEqual(len(self.calls),1)
        self.outbox.close(); self.status=200; self.headers={}
        self.outbox=GitHubOutbox(self.root/'outbox',self.repo,self.audit,principal='owner@example.org',
                                  retry_delay=0,ack_timeout=30)
        self.assertIsNone(await self.outbox.attempt_one())
        self.assertEqual(len(self.calls),1)
        await asyncio.sleep(1.1)
        self.assertEqual((await self.outbox.attempt_one())['attempt'],2)
        self.assertEqual(len(self.calls),2); self.assertEqual(len(self.gate.material),2)

    async def test_partial_server_error_retains_retry_after(self):
        await self.enqueue(); self.partial_error=True
        with self.assertRaises(EffectUncertain): await self.outbox.attempt_one()
        self.assertIsNone(await self.outbox.attempt_one())
        self.assertEqual(len(self.calls),1)
        self.assertIn('github_http_response_partial',[kind for kind,_ in self.raw.rows])

    async def test_retry_hint_is_retained_before_error_body_finishes_and_survives_cancellation(self):
        await self.enqueue(); self.stall_error=True
        task=asyncio.create_task(self.outbox.attempt_one())
        try:
            await asyncio.wait_for(self.error_headers_sent.wait(),2)
            async def wait_for_hint():
                while True:
                    value=self.outbox.db.execute('SELECT not_before_epoch_ns FROM jobs WHERE request_id=?',
                                                 ('request-1',)).fetchone()[0]
                    if value: return value
                    await asyncio.sleep(.01)
            deadline=await asyncio.wait_for(wait_for_hint(),2)
            self.assertFalse(task.done())
            self.assertIn('github_http_retry_headers',[kind for kind,_ in self.raw.rows])
            self.assertIn('github_outbox_retry_hint',[kind for kind,_ in self.raw.rows])
            task.cancel()
            with self.assertRaises(asyncio.CancelledError): await task
            self.assertEqual(self.outbox.db.execute('SELECT not_before_epoch_ns FROM jobs WHERE request_id=?',
                                                    ('request-1',)).fetchone()[0],deadline)
            self.outbox.close(); self.stall_error=False; self.release_error.set()
            self.outbox=GitHubOutbox(self.root/'outbox',self.repo,self.audit,principal='owner@example.org',
                                      retry_delay=0,ack_timeout=30)
            self.assertIsNone(await self.outbox.attempt_one())
            self.assertEqual(len(self.calls),1)
            with patch('maple.github_outbox.time.time_ns',return_value=deadline+1):
                result=await self.outbox.attempt_one()
            self.assertEqual(result['attempt'],2)
            self.assertEqual(len(self.calls),2); self.assertEqual(len(self.gate.material),2)
        finally:
            self.release_error.set()
            if not task.done():
                task.cancel(); await asyncio.gather(task,return_exceptions=True)

    async def test_retry_hint_survives_process_killed_during_error_body(self):
        await self.enqueue(); self.outbox.close(); self.stall_error=True
        child_code='''
import asyncio, sys
sys.path.insert(0, 'tests')
from maple.audit_latch import AuditLatch
from maple.github_outbox import GitHubOutbox
from maple.github_repository import GitHubRepository
from test_mediation import CheckBox, Loader
from test_model_relay import Audit
async def main():
    audit=AuditLatch(Audit())
    repo=GitHubRepository(audit,Loader(audit),CheckBox(),owner='owner',repository='workspace',
        token='fixture-secret',origin=sys.argv[2],allow_loopback_fixture=True)
    outbox=GitHubOutbox(sys.argv[1],repo,audit,principal='owner@example.org',retry_delay=0)
    await outbox.attempt_one()
asyncio.run(main())
'''
        child=await asyncio.create_subprocess_exec(sys.executable,'-c',child_code,str(self.root/'outbox'),self.origin,
                                                   stdout=asyncio.subprocess.DEVNULL,stderr=asyncio.subprocess.DEVNULL)
        try:
            await asyncio.wait_for(self.error_headers_sent.wait(),3)
            async def wait_for_hint():
                while True:
                    with sqlite3.connect(self.root/'outbox'/'github-outbox.sqlite3') as db:
                        row=db.execute("SELECT state,not_before_epoch_ns FROM jobs WHERE request_id='request-1'").fetchone()
                    if row[1]: return row
                    if child.returncode is not None: raise AssertionError('Fixture process exited before saving hint')
                    await asyncio.sleep(.01)
            state,deadline=await asyncio.wait_for(wait_for_hint(),3)
            self.assertEqual(state,'inflight'); self.assertIsNone(child.returncode)
            child.kill(); await child.wait()
            self.stall_error=False; self.release_error.set()
            self.outbox=GitHubOutbox(self.root/'outbox',self.repo,self.audit,principal='owner@example.org',
                                      retry_delay=0,ack_timeout=30)
            self.assertIsNone(await self.outbox.attempt_one()); self.assertEqual(len(self.calls),1)
            with patch('maple.github_outbox.time.time_ns',return_value=deadline+1):
                result=await self.outbox.attempt_one()
            self.assertEqual(result['attempt'],2)
            self.assertEqual(len(self.calls),2); self.assertEqual(len(self.gate.material),1)
        finally:
            self.release_error.set()
            if child.returncode is None:
                child.kill(); await child.wait()

    async def test_retry_hint_audit_failure_latches_queue_before_any_retry(self):
        await self.enqueue(); self.stall_error=True; self.raw.fail='github_outbox_retry_hint'
        with self.assertRaises(EffectUncertain): await self.outbox.attempt_one()
        self.assertTrue(self.audit.failed)
        with self.assertRaises(OSError): await self.outbox.attempt_one()
        self.assertEqual(len(self.calls),1)

    async def test_existing_queue_migrates_without_losing_pending_work(self):
        await self.enqueue(); self.outbox.close()
        with sqlite3.connect(self.root/'outbox'/'github-outbox.sqlite3') as database:
            database.execute('ALTER TABLE jobs DROP COLUMN not_before_epoch_ns')
        self.outbox=GitHubOutbox(self.root/'outbox',self.repo,self.audit,principal='owner@example.org',
                                  retry_delay=0,ack_timeout=30)
        result=await self.outbox.attempt_one()
        self.assertEqual(result['request_id'],'request-1'); self.assertTrue(result['result']['decision'])
        self.assertEqual(self.calls[0][2],b'{"message":"update"}')

    async def test_single_owner_and_original_bytes_survive_reopen(self):
        await self.enqueue(body=b'\x00exact\xff')
        with self.assertRaises(BlockingIOError):
            GitHubOutbox(self.root/'outbox',self.repo,self.audit,principal='owner@example.org')
        self.outbox.close()
        self.outbox=GitHubOutbox(self.root/'outbox',self.repo,self.audit,principal='owner@example.org',
                                  retry_delay=0,ack_timeout=30)
        await self.outbox.attempt_one()
        self.assertEqual(self.calls[0][2],b'\x00exact\xff')

    async def test_acknowledgement_proceeds_while_another_request_is_running(self):
        self.outbox.ack_timeout=5
        await self.enqueue('first'); await self.enqueue('second',body=b'wait'); await self.enqueue('third')
        first=await self.outbox.attempt_one(); self.block_body=b'wait'
        second=asyncio.create_task(self.outbox.attempt_one())
        third=None
        try:
            await asyncio.wait_for(self.entered.wait(),2)
            third=asyncio.create_task(self.outbox.attempt_one())
            await asyncio.sleep(.05)
            self.assertFalse(second.done()); self.assertFalse(third.done()); self.assertEqual(len(self.calls),2)
            await asyncio.wait_for(self.outbox.acknowledge('first',first['attempt']),.5)
            self.assertEqual(self.outbox.db.execute("SELECT state FROM jobs WHERE request_id='first'").fetchone()[0],
                             'confirmed')
            self.release.set()
            results=await asyncio.wait_for(asyncio.gather(second,third),3)
            self.assertEqual([item['request_id'] for item in results],['second','third'])
            self.assertEqual(len(self.calls),3)
        finally:
            self.release.set()
            for task in (second,third):
                if task is not None and not task.done(): task.cancel()
            await asyncio.gather(*(task for task in (second,third) if task is not None),return_exceptions=True)


if __name__=='__main__': unittest.main()
