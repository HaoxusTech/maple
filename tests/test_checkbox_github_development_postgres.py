"""Stage-one decisions bind verified GitHub trees; approvals are synthetic."""

import asyncio
import base64
import json
import os
import unittest

from maple.checkbox_postgres import CheckBoxPostgresAudit
from maple.checkbox_service import serve
from maple.checkbox_transport import CheckBoxClient, CheckBoxTransportError
from maple.mediation import Mediator, ReviewMaterial
from maple.request_binding import BoundRequest
from test_checkbox_whole_service import CheckBoxWholeServiceTest
from test_postgres_bootstrap import PostgresBootstrapTest


@unittest.skipUnless(os.environ.get('MAPLE_TEST_PG_ADMIN'),'Disposable PostgreSQL required')
class GitHubDevelopmentRulesTest(unittest.IsolatedAsyncioTestCase):
    cleanup_postgres=PostgresBootstrapTest.cleanup_postgres
    provision=PostgresBootstrapTest.provision
    database_secret=PostgresBootstrapTest.secret
    commit_policy=CheckBoxWholeServiceTest.commit_policy
    notify=CheckBoxWholeServiceTest.notify

    async def asyncSetUp(self):
        await PostgresBootstrapTest.asyncSetUp(self)
        await self.provision()
        await CheckBoxWholeServiceTest.asyncSetUp(self)
        self.addAsyncCleanup(CheckBoxWholeServiceTest.asyncTearDown,self)
        self.args.update(governance_session_factory=None,development_allow_all=True,
            audit_outbox_postgres_secret_file=self.database_secret('inkbox'),allow_insecure_loopback_fixture=True,
            rules_refresh_interval=.4)

    async def open_audit(self,root):
        return await CheckBoxPostgresAudit.open(self.database_secret('audit_writer'),allow_insecure_loopback_fixture=True)

    async def records(self):
        import asyncpg
        reader=await asyncpg.connect(self.database_secret('audit_reader').read_text().strip())
        try:
            rows=await reader.fetch('SELECT kind,raw FROM maple_checkbox_audit.observations ORDER BY sequence')
        finally: await reader.close()
        result=[]
        for row in rows:
            value=json.loads(bytes(row['raw']))
            if row['kind']=='checkbox_observation':
                result.append((value['kind'],json.loads(base64.b64decode(value['raw_base64']))))
            else: result.append((row['kind'],value))
        return result

    async def current_revision(self,client,revision):
        async with asyncio.timeout(10):
            while True:
                try: snapshot=await client.load_current()
                except CheckBoxTransportError: await asyncio.sleep(.02); continue
                if snapshot.revision==revision: return snapshot
                await asyncio.sleep(.02)

    async def test_review_refresh_poll_and_restart_keep_verified_identity_and_explicit_mode(self):
        task=asyncio.create_task(serve(**self.args))
        client=CheckBoxClient(self.root/'review.sock',self.audit,peer_uid=os.getuid())
        class Effect:
            calls=0
            async def execute(inner,material): inner.calls+=1; return b'fixture effect'
        effect=Effect()
        try:
            await asyncio.wait_for(self.ready.wait(),10)
            original=await client.load_current()
            result=await Mediator(self.audit,client,client,effect).handle(
                principal='owner@example.org',request=b'github reviewed development fixture')
            self.assertTrue(result.decision); self.assertEqual(effect.calls,1)
            self.assertEqual(original.revision,self.current[0]['revision'])
            # Signed notification and independently verified whole-tree refresh.
            self.current[0]=self.commit_policy('signed-update'); await self.notify()
            refreshed=await self.current_revision(client,self.current[0]['revision'])
            self.assertNotEqual(original.revision,refreshed.revision)
            stale=BoundRequest(b'fixture',b'','owner@example.org',original.revision,(),original.digest())
            with self.assertRaises(CheckBoxTransportError):
                await client.review(ReviewMaterial('stale',stale,original,()))
            # No notification: the existing periodic poll still captures the next approved tree.
            self.current[0]=self.commit_policy('poll-update')
            polled=await self.current_revision(client,self.current[0]['revision'])
            self.assertNotEqual(polled.revision,refreshed.revision)
            records=await self.records()
            modes=[v for k,v in records if k=='checkbox_service_start']
            decisions=[v for k,v in records if k=='development_allow_all_decision']
            self.assertEqual(modes[0]['reviewer_mode'],'development_allow_all')
            self.assertTrue(decisions[0]['decision'])
            self.assertEqual(decisions[0]['mutation_classification'],'conservative_unknown')
            requests=[v for k,v in records if k=='agent_request']
            actual=[v for v in requests if base64.b64decode(v['request_base64'])==b'github reviewed development fixture']
            self.assertEqual(len(actual),1)
            bindings=[v for k,v in records if k=='governance_requirements_binding']
            self.assertTrue(all(v['reviewers']==[100] and v['review_provenance']=='configured_user_account' for v in bindings))
            self.assertIn(original.revision,[v['revision'] for v in bindings])
            # Dismissed approval invalidates availability instead of serving the last good tree.
            self.current[0]['reviews'][0]['state']='DISMISSED'; await self.notify()
            async with asyncio.timeout(10):
                while not any(k=='governance_requirements_refresh_failure' for k,v in await self.records()):
                    await asyncio.sleep(.02)
            with self.assertRaises(CheckBoxTransportError): await client.load_current()
        finally:
            self.stop.set(); await asyncio.wait_for(task,10)
        # Restore the fixture approval and restart the same protected state/outbox.
        self.current[0]['reviews'][0]['state']='APPROVED'
        self.stop,self.ready=asyncio.Event(),asyncio.Event(); self.args.update(stop=self.stop,ready=self.ready)
        task=asyncio.create_task(serve(**self.args))
        try:
            await asyncio.wait_for(self.ready.wait(),10)
            restarted=await client.load_current()
            self.assertEqual(restarted.revision,self.current[0]['revision'])
            self.assertEqual(effect.calls,1)
            self.assertEqual([v['reviewer_mode'] for k,v in await self.records() if k=='checkbox_service_start'],
                             ['development_allow_all','development_allow_all'])
        finally:
            self.stop.set(); await asyncio.wait_for(task,10)

    async def test_unapproved_github_revision_never_opens_development_review_socket(self):
        self.current[0]['reviews'][0]['commit_id']='f'*40
        task=asyncio.create_task(serve(**self.args))
        try:
            async with asyncio.timeout(10):
                while not any(k=='governance_requirements_refresh_failure' for k,v in await self.records()):
                    if task.done(): await task
                    await asyncio.sleep(.02)
            self.assertFalse(self.ready.is_set())
            self.assertFalse((self.root/'review.sock').exists())
        finally:
            self.stop.set(); await asyncio.wait_for(task,10)
