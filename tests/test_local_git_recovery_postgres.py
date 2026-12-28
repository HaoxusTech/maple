"""Synthetic historical approvals; real Git, audit IPC and PostgreSQL effects."""

import asyncio
import base64
import json
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditClient, CheckBoxAuditServer
from maple.checkbox_audit import CheckBoxAuditUnavailable
from maple.checkbox_audit_outbox_postgres import PostgresAuditOutbox
from maple.checkbox_postgres import CheckBoxPostgresAudit
from maple.local_git_question import review_question
from maple.local_git_recovery import recover_local_git_review
from maple.local_git_repository import ReadOnlyGitRepository
from maple.local_git_review import HumanGitApproval, LocalGitReview
from maple.local_requirements_evidence import PostgresApprovalLookup
from maple.mediation import EffectUncertain
from maple.request_binding import BoundRequest
from maple.slack_receipts import ReceiptConflict, StaleAttempt
from maple.slack_receipts_postgres import PostgresSlackReceipts, ReceiptUnavailable
from test_local_git_review import ApprovalResolver, LocalGitReviewTest, git
from test_postgres_bootstrap import PostgresBootstrapTest
from test_slack_interaction import frame


@unittest.skipUnless(os.environ.get('MAPLE_TEST_PG_ADMIN'), 'Disposable PostgreSQL required')
class LocalGitRecoveryTest(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = PostgresBootstrapTest.asyncSetUp
    cleanup_postgres = PostgresBootstrapTest.cleanup_postgres
    provision = PostgresBootstrapTest.provision
    secret = PostgresBootstrapTest.secret
    setUp = LocalGitReviewTest.setUp
    write_policy = LocalGitReviewTest.write_policy

    async def setup_pipeline(self):
        import asyncpg
        await self.provision()
        self.owner = await asyncpg.connect(self.secret('inkbox').read_text().strip())
        self.addAsyncCleanup(self.owner.close)
        self.journal = await CheckBoxPostgresAudit.open(self.secret('audit_writer'),
                                                      allow_insecure_loopback_fixture=True)
        self.addAsyncCleanup(self.journal.close)
        self.audit_path = self.root / 'audit.sock'
        self.server = await CheckBoxAuditServer(AuditLatch(self.journal),peer_uid=os.getuid()).listen(self.audit_path)
        self.addAsyncCleanup(self.close_server)
        self.client = CheckBoxAuditClient(self.audit_path,peer_uid=os.getuid())
        self.lookup = await PostgresApprovalLookup.open(self.secret('audit_reader'),allow_insecure_loopback_fixture=True)
        self.addAsyncCleanup(self.lookup.close)
        self.store = self.outbox = None
        self.addAsyncCleanup(self.close_stores)
        await self.open_stores()
        self.session = str(uuid.uuid4())
        self.event = {'repository':'maple-governance','proposal_ref':self.ref,'base':self.base,'candidate':self.head,
                      'principal':'reviewer@example.org','interaction_id':'interaction:view:V1',
                      'native_session_id':self.session}
        raw=json.loads(frame('view_submission'))
        raw['payload']['view']['state']['values']['0']['answer']['value']='APPROVE'
        await self.store.ingest(json.dumps(raw).encode(),team_id='T1',bot_id='B1')
        # Retain the original button receipt before its view binding, as production does.
        await self.store.ingest(frame(),team_id='T1',bot_id='B1')
        await self.owner.execute('INSERT INTO maple_slack_receipts.question_views '
            '(view_id,interaction_id,worker_event_id,principal,user_id,channel,thread_ts,message_ts,request_id,view_sha256) '
            "VALUES('V1','interaction:action:123.456.fixture','worker-event','reviewer@example.org','U1',"
            "'D1','123.45','123.46','r1',$1)", 'a'*64)
        self.attempt=await self.receipts.begin_interaction(self.event['interaction_id'])
        self.review=await self.prepare_review(self.event)
        # Only the mount flag is mocked. Actual Git reads remain constrained by
        # the production ReadOnlyGitRepository command allowlist.
        with patch('maple.local_git_repository.os.statvfs',return_value=SimpleNamespace(f_flag=os.ST_RDONLY)):
            self.reader=ReadOnlyGitRepository(self.repo,owner_uid=os.getuid())

    async def prepare_review(self,event):
        question,files=review_question(self.review,proposal_ref=event['proposal_ref'],base=event['base'],candidate=event['candidate'])
        request_id=str(uuid.uuid4())
        encode=lambda raw:base64.b64encode(raw).decode()
        interaction_seq=await self.audit.record('slack_question_submission_resolved',json.dumps({
            'principal':event['principal'],'interaction_id':event['interaction_id'],
            'native_thread':event['native_session_id'],'questions':[question],
            'answers':{'answers':{'maple_local_git_review':{'answers':['APPROVE']}}}}).encode())
        request=json.dumps({'operation':'local_git_human_approval',**event}).encode()
        request_seq=await self.audit.record('agent_request',json.dumps({
            'request_id':request_id,'principal':event['principal'],'native_session_id':event['native_session_id'],
            'request_base64':encode(request),'justification_base64':'',
            'files':[{'path':x.path,'content_base64':encode(x.content)} for x in files]}).encode())
        digest=BoundRequest(request,b'',event['principal'],self.base,tuple(x.identity() for x in files)).digest()
        decision_seq=await self.audit.record('checkbox_decision',json.dumps({
            'request_id':request_id,'principal':event['principal'],'native_session_id':event['native_session_id'],
            'digest':digest,'rules_revision':self.base,'requirements_identity':None,
            'decision':True,'explaination':'','mutating':True}).encode())
        approval=HumanGitApproval(**event,governance_request_id=request_id,
            interaction_sequence=interaction_seq,request_sequence=request_seq,decision_sequence=decision_seq)
        return LocalGitReview(self.repo,name='maple-governance',policy_path=self.path,audit=self.audit,
                              approval_resolver=ApprovalResolver(self.audit,approval))

    async def close_server(self):
        self.server.close(); await self.server.wait_closed()

    async def close_stores(self):
        if self.store is not None: await self.store.close(); self.store=None
        if self.outbox is not None: await self.outbox.close(); self.outbox=None

    async def open_stores(self):
        self.outbox=await PostgresAuditOutbox.open(self.secret('inkbox'),self.client,allow_insecure_loopback_fixture=True)
        self.audit=AuditLatch(self.outbox)
        self.store=await PostgresSlackReceipts.open(self.secret('inkbox'),team_id='T1',bot_id='B1',
            principal=getattr(self,'receipt_owner','reviewer@example.org'),allow_insecure_loopback_fixture=True)
        self.receipts=self.store.scope(principal='reviewer@example.org',user_id='U1')

    async def merge(self,*,failure=None):
        original=self.review._git
        def git_failure(*args,**kwargs):
            if args[0]=='update-ref':
                if failure=='before_refs': raise OSError('injected before atomic update')
                result=original(*args,**kwargs)
                if failure=='after_refs': raise OSError('injected after atomic update')
                return result
            return original(*args,**kwargs)
        record=self.outbox.record
        async def audit_failure(kind,raw):
            if kind=='local_git_merge' and failure in ('before_audit','after_audit'):
                if failure=='after_audit': await record(kind,raw)
                raise OSError('injected merge outcome interruption')
            return await record(kind,raw)
        with patch.object(self.review,'_git',side_effect=git_failure),patch.object(self.outbox,'record',side_effect=audit_failure):
            try:
                await self.review.approve(interaction='confirmed-human-interaction',proposal_ref=self.ref,
                                          base=self.base,candidate=self.head)
            except EffectUncertain:
                if failure is None: raise
        await self.receipts.uncertain_question_outcome(self.event['interaction_id'],self.attempt,reason='fixture interrupted')
        await self.close_stores(); await self.open_stores()

    async def recover(self,**kwargs):
        return await recover_local_git_review(self.receipts,self.reader,self.lookup,self.audit,
            expected=kwargs.pop('expected',self.event),attempt=self.attempt,inkbox_uid=os.getuid(),**kwargs)

    async def recovery_count(self):
        return await self.owner.fetchval('SELECT count(*) FROM maple_slack_receipts.local_git_recoveries')

    async def exercise_interruption(self,failure):
        await self.setup_pipeline()
        await self.merge(failure=failure)
        before=git('--git-dir',self.repo,'show-ref')
        if failure=='before_refs':
            with self.assertRaises(ReceiptUnavailable): await self.recover()
            self.assertEqual(await self.recovery_count(),0)
            return
        self.assertTrue(await self.receipts.pending_question_notices())
        first,second=await asyncio.gather(self.recover(),self.recover())
        self.assertEqual(first,second)
        self.assertEqual(first['candidate'],self.head)
        self.assertFalse(first['replayed'])
        self.assertEqual(await self.recovery_count(),1)
        self.assertEqual(git('--git-dir',self.repo,'show-ref'),before)
        self.assertEqual(await self.receipts.pending_question_notices(),[])
        self.assertEqual((await self.receipts.question_outcome(self.event['interaction_id']))['status'],'uncertain')
        with self.assertRaises(StaleAttempt): await self.receipts.begin_question_notice(self.event['interaction_id'])
        count=await self.owner.fetchval("SELECT count(*) FROM maple_audit_outbox.observations WHERE kind='local_git_merge_recovered'")
        self.assertEqual(count,1)
        await self.close_stores(); await self.open_stores()
        self.assertEqual(await self.recover(),first)

    async def test_before_atomic_refs_is_not_proof_of_a_merge(self):
        await self.exercise_interruption('before_refs')

    async def test_after_atomic_refs_recovers_without_replay(self):
        await self.exercise_interruption('after_refs')

    async def test_before_outcome_audit_recovers_without_replay(self):
        await self.exercise_interruption('before_audit')

    async def test_after_outcome_audit_recovers_without_replay(self):
        await self.exercise_interruption('after_audit')

    async def test_receipt_failure_after_audit_reuses_outbox_evidence(self):
        await self.setup_pipeline(); await self.merge(failure='before_audit')
        # Fail the actual receipt transaction after the durable audit acknowledgement.
        admin_uri=os.environ['MAPLE_TEST_PG_ADMIN']
        import asyncpg
        owner=await asyncpg.connect(admin_uri,database=self.layout['databases']['inkbox'])
        try:
            await owner.execute("CREATE FUNCTION maple_slack_receipts.fail_recovery() RETURNS trigger LANGUAGE plpgsql AS $$ "
                "BEGIN RAISE EXCEPTION 'fixture receipt interruption'; END $$; "
                'CREATE TRIGGER fail_recovery BEFORE INSERT ON maple_slack_receipts.local_git_recoveries '
                'FOR EACH ROW EXECUTE FUNCTION maple_slack_receipts.fail_recovery()')
            with self.assertRaises(ReceiptUnavailable): await self.recover()
            self.assertEqual(await self.recovery_count(),0)
            await owner.execute('DROP TRIGGER fail_recovery ON maple_slack_receipts.local_git_recoveries')
        finally: await owner.close()
        await self.close_stores(); await self.open_stores()
        result=await self.recover()
        self.assertTrue(result['recovered'])
        count=await self.owner.fetchval("SELECT count(*) FROM maple_audit_outbox.observations WHERE kind='local_git_merge_recovered'")
        self.assertEqual(count,1)

    async def test_missing_marker_wrong_actor_and_unresolved_notice_preserve_uncertainty(self):
        await self.setup_pipeline(); await self.merge(failure='after_refs')
        marker=git('--git-dir',self.repo,'rev-parse','refs/maple/approved/main')
        git('--git-dir',self.repo,'update-ref','-d','refs/maple/approved/main')
        with self.assertRaises(ReceiptUnavailable): await self.recover()
        self.assertEqual(await self.recovery_count(),0)
        git('--git-dir',self.repo,'update-ref','refs/maple/approved/main',marker)
        await self.close_stores(); await self.open_stores()
        with self.assertRaises(ValueError): await self.recover(expected={**self.event,'principal':'other@example.org'})
        notice=await self.receipts.begin_question_notice(self.event['interaction_id'])
        await self.receipts.uncertain_question_notice(self.event['interaction_id'],notice)
        with self.assertRaises(ReceiptConflict): await self.recover()
        self.assertEqual(await self.recovery_count(),0)
        self.assertEqual((await self.receipts.pending_interactions())[0][2],'uncertain')

    async def test_later_approved_revision_and_removed_proposal_ref(self):
        await self.setup_pipeline(); await self.merge(failure='before_audit')
        (self.source/'rules.md').write_text('later approved revision\n')
        git('add','rules.md',cwd=self.source); git('commit','--quiet','-m','later',cwd=self.source)
        later=git('rev-parse','HEAD',cwd=self.source)
        ref='refs/heads/proposals/later'
        git('--git-dir',self.repo,'fetch','--quiet',self.source,later+':'+ref)
        event={**self.event,'base':self.head,'candidate':later,'proposal_ref':ref,'interaction_id':'interaction:view:V2'}
        review=await self.prepare_review(event)
        await review.approve(interaction='confirmed-human-interaction',proposal_ref=ref,base=self.head,candidate=later)
        git('--git-dir',self.repo,'update-ref','-d',self.ref)
        result=await self.recover()
        self.assertEqual((result['candidate'],result['observed_main']),(self.head,later))
        self.assertEqual(git('--git-dir',self.repo,'rev-parse','refs/heads/main'),later)

    async def test_audit_changed_or_missing_never_settles_receipt(self):
        import asyncpg
        await self.setup_pipeline(); await self.merge(failure='before_audit')
        owner=await asyncpg.connect(os.environ['MAPLE_TEST_PG_ADMIN'],database=self.layout['databases']['audit'])
        try:
            rows=await owner.fetch('SELECT sequence,raw FROM maple_checkbox_audit.observations ORDER BY sequence')
            # Four exact records: resolved interaction, request, decision, approval.
            for row in rows:
                outer=json.loads(bytes(row['raw']))
                if outer.get('kind') not in ('slack_question_submission_resolved','agent_request',
                                              'checkbox_decision','local_git_approval'): continue
                original=bytes(row['raw'])
                for raw in (b'{}',None):
                    if raw is None:
                        await owner.execute('DELETE FROM maple_checkbox_audit.observations WHERE sequence=$1',row['sequence'])
                    else:
                        await owner.execute('UPDATE maple_checkbox_audit.observations SET raw=$1 WHERE sequence=$2',raw,row['sequence'])
                    with self.subTest(kind=outer['kind'],missing=raw is None),self.assertRaises(ReceiptUnavailable):
                        await self.recover()
                    self.assertEqual(await self.recovery_count(),0)
                    if raw is None:
                        await owner.execute('INSERT INTO maple_checkbox_audit.observations(sequence,observed_ns,kind,raw) '
                            "OVERRIDING SYSTEM VALUE VALUES($1,0,'checkbox_observation',$2)",row['sequence'],original)
                    else:
                        await owner.execute('UPDATE maple_checkbox_audit.observations SET raw=$1 WHERE sequence=$2',original,row['sequence'])
                    await self.close_stores(); await self.open_stores()
            self.assertTrue((await self.recover())['recovered'])
        finally: await owner.close()

    async def test_ref_change_during_recovery_audit_does_not_settle_receipt(self):
        await self.setup_pipeline(); await self.merge(failure='before_audit')
        record=self.outbox.record_local_git_recovery
        async def change_refs(raw):
            result=await record(raw)
            git('--git-dir',self.repo,'update-ref','refs/heads/main',self.base,self.head)
            return result
        with patch.object(self.outbox,'record_local_git_recovery',side_effect=change_refs):
            with self.assertRaises(ReceiptUnavailable): await self.recover()
        self.assertEqual(await self.recovery_count(),0)
        self.assertEqual(git('--git-dir',self.repo,'rev-parse','refs/heads/main'),self.base)

    async def test_lost_remote_audit_ack_reuses_same_recovery_identity(self):
        await self.setup_pipeline(); await self.merge(failure='before_audit')
        record=CheckBoxAuditClient.record
        async def lose_ack(client,kind,raw):
            sequence=await record(client,kind,raw)
            if kind=='local_git_merge_recovered': raise CheckBoxAuditUnavailable('fixture acknowledgement lost')
            return sequence
        with patch.object(CheckBoxAuditClient,'record',lose_ack):
            with self.assertRaises(ReceiptUnavailable): await self.recover()
        self.assertEqual(await self.recovery_count(),0)
        await self.close_stores(); await self.open_stores()
        result=await self.recover()
        rows=await self.lookup.connection.fetch('SELECT raw FROM maple_checkbox_audit.observations ORDER BY sequence')
        recovered=[]
        for row in rows:
            outer=json.loads(bytes(row['raw']))
            if outer.get('kind')=='local_git_merge_recovered':
                recovered.append(json.loads(base64.b64decode(outer['raw_base64'])))
        self.assertEqual(len(recovered),2)  # repeated observation, no repeated Git effect
        self.assertEqual(recovered[0],recovered[1])
        self.assertEqual(recovered[0]['recovery_id'],result['recovery_id'])
        self.assertEqual(await self.recovery_count(),1)

    async def test_lost_receipt_commit_ack_returns_same_retained_result(self):
        from contextlib import asynccontextmanager
        await self.setup_pipeline(); await self.merge(failure='before_audit')
        operation=self.receipts._operation
        class Connection:
            def __init__(inner,connection): inner.connection=connection
            def __getattr__(inner,name): return getattr(inner.connection,name)
            @asynccontextmanager
            async def transaction(inner):
                async with inner.connection.transaction(): yield
                raise OSError('fixture receipt committed but acknowledgement lost')
        @asynccontextmanager
        async def lose_ack():
            async with operation() as connection: yield Connection(connection)
        with patch.object(self.receipts,'_operation',lose_ack):
            with self.assertRaises(ReceiptUnavailable): await self.recover()
        self.assertEqual(await self.recovery_count(),1)
        await self.close_stores(); await self.open_stores()
        result=await self.recover()
        self.assertEqual(await self.recover(),result)
        self.assertEqual(await self.recovery_count(),1)

    async def test_recovery_receipt_does_not_replace_missing_recovered_audit(self):
        import asyncpg
        await self.setup_pipeline(); await self.merge(failure='before_audit')
        result=await self.recover()
        owner=await asyncpg.connect(os.environ['MAPLE_TEST_PG_ADMIN'],database=self.layout['databases']['audit'])
        try:
            await owner.execute('DELETE FROM maple_checkbox_audit.observations WHERE sequence=$1',result['audit_sequence'])
            with self.assertRaises(ReceiptUnavailable): await self.recover()
            self.assertEqual(await self.recovery_count(),1)
            self.assertEqual(git('--git-dir',self.repo,'rev-parse','refs/heads/main'),self.head)
        finally: await owner.close()

    async def test_operator_cli_separates_receipt_owner_from_historical_reviewer(self):
        from scripts.recover_local_git_review import run
        self.receipt_owner='coordinator-owner@example.org'
        await self.setup_pipeline(); await self.merge(failure='before_audit')
        await self.close_stores()
        expected=self.root/'expected.json'; expected.write_text(json.dumps(self.event)); expected.chmod(0o600)
        args=SimpleNamespace(expected=str(expected),repository=str(self.repo),repository_owner_uid=os.getuid(),
            audit_reader_secret=self.secret('audit_reader'),state_secret=self.secret('inkbox'),audit_socket=self.audit_path,
            audit_peer_uid=os.getuid(),team_id='T1',bot_id='B1',principal='reviewer@example.org',user_id='U1',
            receipt_owner_principal=self.receipt_owner,attempt=self.attempt,approval_producer_uid=os.getuid())
        # Permit only the dedicated fixture's TCP transport. All real open()
        # checks, persisted owner binding and recovery effects remain intact.
        opens=[(PostgresSlackReceipts,PostgresSlackReceipts.open),
               (PostgresApprovalLookup,PostgresApprovalLookup.open),
               (PostgresAuditOutbox,PostgresAuditOutbox.open)]
        from contextlib import ExitStack
        with ExitStack() as stack:
            for cls,original in opens:
                async def fixture_open(*args,_open=original,**kwargs):
                    return await _open(*args,**kwargs,allow_insecure_loopback_fixture=True)
                stack.enter_context(patch.object(cls,'open',side_effect=fixture_open))
            stack.enter_context(patch('maple.local_git_repository.os.statvfs',return_value=SimpleNamespace(f_flag=os.ST_RDONLY)))
            result=await run(args)
        self.assertEqual(result['principal'],'reviewer@example.org')
        self.assertTrue(result['recovered'])
        self.assertEqual(await self.owner.fetchval('SELECT principal FROM maple_slack_receipts.identity'),self.receipt_owner)
        self.assertEqual(await self.recovery_count(),1)
