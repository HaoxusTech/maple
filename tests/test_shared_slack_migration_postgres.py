"""Exercise the combined single-user to shared Slack database handoff."""

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from urllib.parse import urlsplit
from unittest.mock import patch
import uuid

from aiohttp import web

from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditClient, CheckBoxAuditServer
from maple.checkbox_audit_outbox_postgres import PostgresAuditOutbox
from maple.github_outbox_contract import _binding, _encode, _payload
from maple.github_outbox_postgres import PostgresGitHubOutbox
from maple.github_repository import GitHubRepository, REPOSITORY_ROOT
from maple.native_user_sessions import PostgresNativeUserSessions
from maple.session_ledger_postgres import PostgresSessionLedger
from maple.shared_slack_migration import migrate
from maple.slack_receipts_postgres import PostgresSlackReceipts
from maple.slack_reply_outbox_postgres import PostgresSlackReplyOutbox
from maple.worker_event_inbox_postgres import PostgresWorkerEventInbox
from test_mediation import CheckBox, Loader
from test_model_relay import Audit
from test_slack_receipts_postgres import Audit as SequenceAudit, frame


@unittest.skipUnless(os.environ.get('MAPLE_TEST_PG_ADMIN'), 'Set the disposable PostgreSQL fixture URI')
class SharedSlackMigrationPostgresTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import asyncpg
        uri = os.environ['MAPLE_TEST_PG_ADMIN']; parsed = urlsplit(uri)
        if (parsed.scheme not in ('postgres', 'postgresql') or parsed.hostname != '127.0.0.1'
                or parsed.username != 'postgres' or parsed.path != '/maple_audit_fixture'
                or parsed.query != 'sslmode=disable' or parsed.port is None):
            raise ValueError('A dedicated loopback PostgreSQL fixture administrator is required')
        self.admin = await asyncpg.connect(uri); self.db = None; self.opened = []; self.runner = None
        suffix = uuid.uuid4().hex
        self.database = 'maple_shared_migration_' + suffix
        self.role = 'maple_shared_' + suffix
        self.created_db = self.created_role = False
        self.addAsyncCleanup(self.cleanup)
        await self.admin.execute(f'CREATE ROLE "{self.role}" LOGIN PASSWORD \'fixture-password\'')
        self.created_role = True
        await self.admin.execute(f'CREATE DATABASE "{self.database}"'); self.created_db = True
        self.db = await asyncpg.connect(uri, database=self.database)
        root = Path(__file__).resolve().parents[1]
        for name in ('config/audit-outbox-postgres.sql', 'config/slack-receipts-postgres.sql',
                     'config/slack-replies-postgres.sql', 'tests/fixtures/slack-replies-legacy-scope-postgres.sql',
                     'tests/fixtures/worker-events-legacy-postgres.sql',
                     'tests/fixtures/github-outbox-legacy-postgres.sql', 'tests/fixtures/session-ledger-legacy-postgres.sql'):
            await self.db.execute((root / name).read_text())
        await self.db.execute('DROP TABLE maple_slack_replies.chat_reaction_steps')
        # The deployed legacy receipt schema predates per-user pauses.
        await self.db.execute('DROP TABLE maple_slack_receipts.user_delivery_pause')
        # It also predates the reboot wall-clock columns and triggers.
        await self.db.execute('''
            DROP TRIGGER conversation_activity_wall_time ON maple_slack_receipts.conversation_activity;
            DROP TRIGGER user_conversation_activity_wall_time ON maple_slack_receipts.user_conversation_activity;
            DROP FUNCTION maple_slack_receipts.invalidate_stale_activity_wall_time();
            ALTER TABLE maple_slack_receipts.conversation_activity DROP COLUMN last_wall_ns;
            ALTER TABLE maple_slack_receipts.user_conversation_activity DROP COLUMN last_wall_ns;
        ''')
        await self.db.execute('DROP TRIGGER replies_mark_uncertain ON maple_slack_replies.replies; '
                              'ALTER TABLE maple_slack_replies.replies DROP COLUMN effect_uncertain')
        await self.db.execute(f'''
            GRANT USAGE ON SCHEMA maple_audit_outbox,maple_slack_receipts,maple_slack_replies,
                maple_worker_events,maple_github_outbox,maple_session_ledger TO "{self.role}";
            GRANT SELECT,INSERT ON ALL TABLES IN SCHEMA maple_audit_outbox,maple_slack_receipts,
                maple_slack_replies,maple_worker_events,maple_github_outbox,maple_session_ledger TO "{self.role}";
            GRANT USAGE ON ALL SEQUENCES IN SCHEMA maple_audit_outbox,maple_slack_receipts,maple_slack_replies,
                maple_worker_events,maple_github_outbox,maple_session_ledger TO "{self.role}";
            GRANT UPDATE(state,remote_sequence) ON maple_audit_outbox.observations TO "{self.role}";
            GRANT UPDATE(state,attempt) ON maple_slack_receipts.requests,maple_slack_receipts.interactions TO "{self.role}";
            GRANT UPDATE(refused) ON maple_slack_receipts.native_queue_inputs TO "{self.role}";
            GRANT UPDATE(state,attempt,retry_after_ns,outcome) ON maple_slack_receipts.control_reply_delivery,
                maple_slack_receipts.question_notice_delivery TO "{self.role}";
            GRANT UPDATE(revision,boot_id,last_ns,goal_id,armed) ON maple_slack_receipts.conversation_activity TO "{self.role}";
            GRANT UPDATE(paused) ON maple_slack_receipts.delivery_pause TO "{self.role}";
            GRANT DELETE ON maple_slack_receipts.preservation_goals TO "{self.role}";
            GRANT UPDATE(revision,boot_id,last_ns,goal_id,armed) ON maple_slack_receipts.user_conversation_activity TO "{self.role}";
            GRANT DELETE ON maple_slack_receipts.user_preservation_goals TO "{self.role}";
            GRANT UPDATE(processed) ON maple_worker_events.events TO "{self.role}";
            GRANT UPDATE(state,attempt,retry_after_ns,rotation,outcome) ON maple_slack_replies.replies TO "{self.role}";
            GRANT UPDATE(not_before_ns) ON maple_slack_replies.method_rate_limit,maple_slack_replies.channel_pacing TO "{self.role}";
            GRANT UPDATE(state,attempt,session,retry_after_ns,not_before_epoch_ns,updated_at)
                ON maple_github_outbox.jobs TO "{self.role}";
            GRANT UPDATE(state,audit_sequence) ON maple_session_ledger.events TO "{self.role}";
        ''')
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.secret = self.directory / 'postgres-uri'
        self.secret.write_text(f'postgresql://{self.role}:fixture-password@127.0.0.1:{parsed.port}/'
                               f'{self.database}?sslmode=disable', encoding='ascii')
        self.secret.chmod(0o600)
        self.admin_secret = self.directory / 'owner-uri'
        self.admin_secret.write_text(f'{parsed.scheme}://{parsed.netloc}/{self.database}?{parsed.query}',encoding='ascii')
        self.admin_secret.chmod(0o600)
        self.audit = AuditLatch(Audit()); self.calls = []
        async def endpoint(request):
            self.calls.append((request.method, request.path))
            return web.json_response({'name':'workspace'})
        app = web.Application(); app.router.add_route('*', '/{path:.*}', endpoint)
        self.runner = web.AppRunner(app); await self.runner.setup()
        site = web.TCPSite(self.runner, '127.0.0.1', 0); await site.start()
        self.origin = 'http://127.0.0.1:' + str(site._server.sockets[0].getsockname()[1])
        self.repo = GitHubRepository(self.audit, Loader(self.audit), CheckBox(), owner='owner', repository='workspace',
                                     token='fixture-secret', origin=self.origin, allow_loopback_fixture=True)
        self.thread = '00000000-0000-4000-8000-000000000001'
        self.args = dict(principal='owner@example.org', team_id='T1', bot_id='B1', user_id='U1',
                         thread_id=self.thread, runtime_role=self.role, github_owner='owner',
                         github_repository='workspace', github_origin=self.origin, evidence='fixture:session',
                         legacy_audit_session='old-audit-scope', legacy_audit_evidence='fixture:old-scope')
        await self.seed()
        # Exercise the real legacy schema, whose activity was a singleton.
        await self.db.execute('DROP TABLE maple_slack_receipts.user_conversation_activity; '
                              'DROP TABLE maple_slack_receipts.user_preservation_goals')

    async def seed(self):
        principal = self.args['principal']
        await self.db.execute('INSERT INTO maple_audit_outbox.binding VALUES(true,$1,$2)',
                              str(self.directory / 'audit.sock'),os.getuid())
        await self.db.execute("INSERT INTO maple_audit_outbox.observations(kind,raw,state,remote_sequence) "
                              "VALUES('old_observation',$1,'delivered',1)", b'old audit')
        await self.db.execute("INSERT INTO maple_slack_receipts.identity VALUES(true,'T1','B1',$1)", principal)
        await self.db.execute('UPDATE maple_slack_receipts.delivery_pause SET paused=true')
        await self.db.execute("INSERT INTO maple_slack_receipts.conversation_activity "
                              "VALUES(true,3,'old-boot',100,'legacy-goal',true)")
        await self.db.execute("INSERT INTO maple_slack_receipts.preservation_goals VALUES('legacy-goal'),('older-goal')")
        raw = frame('original message')
        observation = await self.db.fetchval("INSERT INTO maple_slack_receipts.observations(event_id,raw_frame) "
                                             "VALUES('event:Ev1',$1) RETURNING sequence", raw)
        await self.db.execute("INSERT INTO maple_slack_receipts.requests(event_id,payload_sha256,first_observation,state) "
                              "VALUES('event:Ev1',$1,$2,'confirmed')", hashlib.sha256(raw).hexdigest(), observation)
        await self.db.execute("INSERT INTO maple_slack_receipts.turn_bindings(event_id,attempt,correlation,principal,turn_id) "
                              "VALUES('event:Ev1',1,'request-1',$1,'turn-1')", principal)
        await self.db.execute('INSERT INTO maple_worker_events.identity VALUES(true,$1)', principal)
        native = {'id':'old-worker-event', 'event':{'type':'native_user_input', 'turn_id':'turn-1',
                  'params':{'threadId':self.thread, 'item':{'content':[{'text':'original message'}]}}}}
        await self.db.execute('INSERT INTO maple_worker_events.events(event_key,event_id,payload,processed) '
                              'VALUES($1,$2,$3,true)', hashlib.sha256(native['id'].encode()).digest(),
                              native['id'].encode(), json.dumps(native).encode())
        await self.db.execute("INSERT INTO maple_slack_replies.identity VALUES(true,'T1','B1',$1)", principal)
        await self.db.execute("INSERT INTO maple_slack_replies.replies(job_id,principal,worker_event_id,channel,thread_ts,"
            "payload,state,attempt) VALUES('old-reply',$1,'old-worker-event','D1','123.45',$2,'delivered',2)", principal, b'{}')
        await self.db.execute("INSERT INTO maple_github_outbox.binding(queue,value) VALUES('workspace',$1)",
                              _binding(principal, self.repo))
        old = _payload('old-request', 'GET', REPOSITORY_ROOT, b'', b'', None)
        await self.db.execute("INSERT INTO maple_github_outbox.jobs(queue,request_id,payload,state,attempt) "
                              "VALUES('workspace','old-request',$1,'confirmed',1)", old)
        await self.db.execute("INSERT INTO maple_github_outbox.outcomes(queue,request_id,attempt,result) "
                              "VALUES('workspace','old-request',1,$1)", _encode({'decision':True,'body':'old result'}))
        await self.db.execute('INSERT INTO maple_session_ledger.identity VALUES(true,$1)', principal)
        await self.db.execute("INSERT INTO maple_session_ledger.sessions VALUES('old-audit-scope',1)")
        await self.db.execute("INSERT INTO maple_session_ledger.current_session VALUES(true,'old-audit-scope')")
        start = {'version':1,'source':'session_coordinator','principal':principal,
                 'session_id':'old-audit-scope','recorded_ns':1}
        old = {'version':1,'source':'trusted_ingress','principal':principal,'session_id':'old-audit-scope',
               'message_id':'old-event','role':'user','recorded_ns':2,
               'text_base64':base64.b64encode(b'old evidence').decode()}
        await self.db.execute("INSERT INTO maple_session_ledger.events(event_key,session_id,kind,raw,state,audit_sequence) "
            "VALUES('start:old-audit-scope','old-audit-scope','session_context_started',$1,'delivered',1)",json.dumps(start).encode())
        await self.db.execute("INSERT INTO maple_session_ledger.events(event_key,session_id,kind,raw,state,audit_sequence) "
            "VALUES('user:old-event','old-audit-scope','session_chat_message',$1,'delivered',2)",json.dumps(old).encode())

    async def cleanup(self):
        for item in reversed(self.opened): await item.close()
        if self.runner is not None: await self.runner.cleanup()
        if self.db is not None: await self.db.close()
        try:
            if self.created_db: await self.admin.execute(f'DROP DATABASE "{self.database}"')
            if self.created_role: await self.admin.execute(f'DROP ROLE "{self.role}"')
        finally: await self.admin.close()

    async def test_recreates_user_activity_trigger_when_clock_migration_already_exists(self):
        root=Path(__file__).resolve().parents[1]
        await self.db.execute((root/'config'/'slack-receipts-user-activity-postgres.sql').read_text())
        await self.db.execute((root/'config'/'slack-receipts-reboot-clock-postgres.sql').read_text())
        await self.db.execute(f'GRANT UPDATE(last_wall_ns) ON maple_slack_receipts.conversation_activity TO "{self.role}"')
        await self.db.execute('DROP TABLE maple_slack_receipts.user_conversation_activity; '
                              'DROP TABLE maple_slack_receipts.user_preservation_goals')
        await migrate(self.db,**self.args)
        self.assertTrue(await self.db.fetchval("SELECT EXISTS(SELECT 1 FROM pg_trigger WHERE NOT tgisinternal "
            "AND tgname='user_conversation_activity_wall_time' "
            "AND tgrelid='maple_slack_receipts.user_conversation_activity'::regclass)"))

    async def test_migrates_history_and_two_user_github_isolation(self):
        before = bytes(await self.db.fetchval("SELECT payload FROM maple_github_outbox.jobs WHERE request_id='old-request'"))
        sequence = await migrate(self.db, **self.args)
        self.assertIsNotNone(await self.db.fetchval("SELECT to_regclass('maple_slack_receipts.user_delivery_pause')"))
        activity=await self.db.fetchrow('SELECT user_id,revision,goal_id,armed '
                                        'FROM maple_slack_receipts.user_conversation_activity')
        self.assertEqual(tuple(activity),('U1',3,'legacy-goal',True))
        self.assertTrue(await self.db.fetchval("SELECT EXISTS(SELECT 1 FROM pg_trigger WHERE NOT tgisinternal "
            "AND tgname='user_conversation_activity_wall_time' "
            "AND tgrelid='maple_slack_receipts.user_conversation_activity'::regclass)"))
        goals=await self.db.fetch('SELECT user_id,goal_id FROM maple_slack_receipts.user_preservation_goals ORDER BY goal_id')
        self.assertEqual([tuple(row) for row in goals],[('U1','legacy-goal'),('U1','older-goal')])
        self.assertTrue(await self.db.fetchval('SELECT paused FROM maple_slack_receipts.delivery_pause WHERE singleton=true'))
        self.assertEqual(await self.db.fetchval('SELECT state FROM maple_audit_outbox.observations WHERE sequence=$1', sequence),
                         'pending')
        with self.assertRaisesRegex(ValueError,'partially migrated'):
            await migrate(self.db,**self.args)
        self.assertEqual(await self.db.fetchval("SELECT count(*) FROM maple_audit_outbox.observations "
                                               "WHERE kind='shared_slack_migration'"),1)
        record = json.loads(bytes(await self.db.fetchval(
            'SELECT raw FROM maple_audit_outbox.observations WHERE sequence=$1', sequence)))
        self.assertIs(record['delivery_paused'], True)
        sink = SequenceAudit()
        server = await CheckBoxAuditServer(AuditLatch(sink),peer_uid=os.getuid()).listen(self.directory/'audit.sock')
        try:
            client = CheckBoxAuditClient(self.directory/'audit.sock',peer_uid=os.getuid())
            audit_outbox = await PostgresAuditOutbox.open(self.secret,client,allow_insecure_loopback_fixture=True)
            try: self.assertEqual(await audit_outbox.flush(),1)
            finally: await audit_outbox.close()
            self.assertEqual(await self.db.fetchval('SELECT state FROM maple_audit_outbox.observations WHERE sequence=$1',sequence),
                             'delivered')
        finally:
            server.close(); await server.wait_closed()
        self.assertEqual(bytes(await self.db.fetchval("SELECT payload FROM maple_github_outbox.jobs WHERE request_id='old-request'")), before)
        old = json.loads(await self.db.fetchval("SELECT raw FROM maple_session_ledger.events WHERE event_key='user:old-event'"))
        self.assertEqual(base64.b64decode(old['text_base64']),b'old evidence')
        self.assertTrue(await self.db.fetchval("SELECT effect_uncertain FROM maple_slack_replies.replies WHERE job_id='old-reply'"))
        sessions = await PostgresNativeUserSessions.open(self.secret, allow_insecure_loopback_fixture=True); self.opened.append(sessions)
        self.assertEqual(await sessions.lookup(email='owner@example.org', team_id='T1', user_id='U1'), self.thread)
        other_thread = '00000000-0000-4000-8000-000000000002'
        await sessions.bind(email='other@example.org', team_id='T1', user_id='U2', thread_id=other_thread)
        ledger = await PostgresSessionLedger.open(self.secret,AuditLatch(SequenceAudit()),principal='owner@example.org',
            native_sessions=sessions,team_id='T1',allow_insecure_loopback_fixture=True); self.opened.append(ledger)
        self.assertEqual(await ledger.current_session(),'old-audit-scope')
        receipts = await PostgresSlackReceipts.open(self.secret,team_id='T1',bot_id='B1',
            principal='owner@example.org',allow_insecure_loopback_fixture=True); self.opened.append(receipts)
        self.assertTrue(await receipts.delivery_paused())
        inbox = await PostgresWorkerEventInbox.open(self.secret, self.audit, principal='owner@example.org',
                                                    allow_insecure_loopback_fixture=True); self.opened.append(inbox)
        other = await PostgresWorkerEventInbox.open(self.secret, self.audit, principal='other@example.org',
                                                    allow_insecure_loopback_fixture=True); self.opened.append(other)
        self.assertIsNotNone(await inbox.get('old-worker-event'))
        self.assertIsNone(await other.get('old-worker-event'))
        for principal, thread in (('owner@example.org',self.thread), ('other@example.org',other_thread)):
            async def session(value=thread): return value
            box = await PostgresGitHubOutbox.open(self.secret, self.repo, self.audit, principal=principal,
                queue='workspace', session_resolver=session, allow_insecure_loopback_fixture=True)
            self.opened.append(box)
            await box.enqueue(request_id='new-request', method='GET', path=REPOSITORY_ROOT, body=b'')
            result = await box.attempt_one(); self.assertTrue(result['result']['decision'])
            await box.acknowledge('new-request',result['attempt'])
        self.assertEqual(len(self.calls),2)
        replies = await PostgresSlackReplyOutbox.open(self.secret,self.audit,principal='owner@example.org',
            team_id='T1',bot_id='B1',allow_insecure_loopback_fixture=True); self.opened.append(replies)

    async def test_refuses_active_owner_and_rolls_back_all_changes_on_late_failure(self):
        import asyncpg
        owner = await asyncpg.connect(os.environ['MAPLE_TEST_PG_ADMIN'],database=self.database)
        try:
            for lease in (0x4D41504C45534C4B,0x4D41504C454F4258):
                await owner.execute('SELECT pg_advisory_lock($1::bigint)',lease)
                with self.assertRaises(BlockingIOError): await migrate(self.db,**self.args)
                await owner.execute('SELECT pg_advisory_unlock($1::bigint)',lease)
        finally: await owner.close()
        wrong = {**self.args,'legacy_audit_session':None,'legacy_audit_evidence':None}
        with self.assertRaisesRegex(Exception,'Verified legacy scope'): await migrate(self.db,**wrong)
        self.assertIsNotNone(await self.db.fetchval("SELECT to_regclass('maple_github_outbox.binding')"))
        self.assertIsNone(await self.db.fetchval("SELECT to_regclass('maple_session_ledger.native_user_sessions')"))
        self.assertIsNone(await self.db.fetchval("SELECT to_regclass('maple_slack_receipts.user_delivery_pause')"))
        self.assertIsNone(await self.db.fetchval("SELECT to_regclass('maple_slack_receipts.user_conversation_activity')"))
        self.assertIsNone(await self.db.fetchval("SELECT to_regclass('maple_slack_receipts.user_preservation_goals')"))
        self.assertIsNone(await self.db.fetchval("SELECT to_regclass('maple_github_outbox.principal_bindings')"))
        self.assertFalse(await self.db.fetchval("SELECT EXISTS(SELECT 1 FROM information_schema.columns "
            "WHERE table_schema='maple_worker_events' AND table_name='events' AND column_name='principal')"))
        self.assertEqual(await self.db.fetchval("SELECT count(*) FROM maple_audit_outbox.observations"),1)
        self.assertTrue(await self.db.fetchval('SELECT paused FROM maple_slack_receipts.delivery_pause WHERE singleton=true'))

    async def test_refuses_mismatched_session_and_slack_identity(self):
        with self.assertRaisesRegex(ValueError,'different session'):
            await migrate(self.db,**{**self.args,'thread_id':'00000000-0000-4000-8000-000000000003'})
        with self.assertRaisesRegex(ValueError,'matching verified Slack receipt'):
            await migrate(self.db,**{**self.args,'user_id':'U2'})
        self.assertIsNone(await self.db.fetchval("SELECT to_regclass('maple_session_ledger.native_user_sessions')"))
        self.assertIsNone(await self.db.fetchval("SELECT to_regclass('maple_slack_receipts.user_conversation_activity')"))

    async def test_refuses_unconfirmed_github_or_audit_work(self):
        await self.db.execute("UPDATE maple_github_outbox.jobs SET state='uncertain' WHERE request_id='old-request'")
        with self.assertRaisesRegex(ValueError,'requires reconciliation'): await migrate(self.db,**self.args)
        await self.db.execute("UPDATE maple_github_outbox.jobs SET state='confirmed' WHERE request_id='old-request'")
        await self.db.execute("INSERT INTO maple_audit_outbox.observations(kind,raw,state) VALUES('pending',$1,'pending')",b'pending')
        with self.assertRaisesRegex(ValueError,'requires reconciliation'): await migrate(self.db,**self.args)
        self.assertIsNone(await self.db.fetchval("SELECT to_regclass('maple_github_outbox.principal_bindings')"))

    async def test_refuses_incomplete_runtime_grants_without_committing(self):
        await self.db.execute(f'REVOKE UPDATE(processed) ON maple_worker_events.events FROM "{self.role}"')
        with self.assertRaisesRegex(ValueError,'invalid update privileges'): await migrate(self.db,**self.args)
        self.assertIsNotNone(await self.db.fetchval("SELECT to_regclass('maple_github_outbox.binding')"))
        self.assertIsNone(await self.db.fetchval("SELECT to_regclass('maple_session_ledger.native_user_sessions')"))
        self.assertTrue(await self.db.fetchval('SELECT paused FROM maple_slack_receipts.delivery_pause WHERE singleton=true'))

    async def test_refuses_incomplete_session_ledger_grants_without_committing(self):
        await self.db.execute(f'REVOKE UPDATE(audit_sequence) ON maple_session_ledger.events FROM "{self.role}"')
        with self.assertRaisesRegex(ValueError,'invalid update privileges'): await migrate(self.db,**self.args)
        self.assertIsNotNone(await self.db.fetchval("SELECT to_regclass('maple_github_outbox.binding')"))
        self.assertIsNotNone(await self.db.fetchval("SELECT to_regclass('maple_session_ledger.sessions')"))
        self.assertIsNone(await self.db.fetchval("SELECT to_regclass('maple_session_ledger.native_user_sessions')"))
        self.assertTrue(await self.db.fetchval('SELECT paused FROM maple_slack_receipts.delivery_pause WHERE singleton=true'))

    async def test_interrupted_handoff_rolls_back_partial_schema_changes(self):
        entered = asyncio.Event()
        async def interrupted_check(connection):
            entered.set()
            await asyncio.Event().wait()
        with patch('maple.shared_slack_migration._check_github_role',interrupted_check):
            task = asyncio.create_task(migrate(self.db,**self.args))
            await asyncio.wait_for(entered.wait(),5)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError): await task
        self.assertIsNotNone(await self.db.fetchval("SELECT to_regclass('maple_github_outbox.binding')"))
        self.assertIsNone(await self.db.fetchval("SELECT to_regclass('maple_session_ledger.native_user_sessions')"))
        self.assertEqual(await self.db.fetchval('SELECT current_user'),'postgres')
        self.assertTrue(await self.db.fetchval('SELECT paused FROM maple_slack_receipts.delivery_pause WHERE singleton=true'))

    async def test_refuses_unconfirmed_or_incomplete_old_session_audit(self):
        await self.db.execute("UPDATE maple_session_ledger.events SET state='pending',audit_sequence=NULL "
                              "WHERE event_key='user:old-event'")
        with self.assertRaisesRegex(ValueError,'session audit work'): await migrate(self.db,**self.args)
        await self.db.execute("UPDATE maple_session_ledger.events SET state='delivered',audit_sequence=2 "
                              "WHERE event_key='user:old-event'")
        await self.db.execute("DELETE FROM maple_session_ledger.events WHERE event_key='start:old-audit-scope'")
        with self.assertRaisesRegex(ValueError,'session audit scope'): await migrate(self.db,**self.args)
        self.assertIsNone(await self.db.fetchval("SELECT to_regclass('maple_session_ledger.native_user_sessions')"))

    async def test_migrates_empty_legacy_audit_scope_without_inventing_one(self):
        await self.db.execute('DELETE FROM maple_session_ledger.events; DELETE FROM maple_session_ledger.current_session; '
                              'DELETE FROM maple_session_ledger.sessions; DELETE FROM maple_session_ledger.identity')
        command = [sys.executable,'-m','scripts.migrate_shared_slack_postgres',
            '--database-secret-file',str(self.admin_secret),'--principal','owner@example.org',
            '--team-id','T1','--bot-id','B1','--user-id','U1','--thread-id',self.thread,
            '--runtime-role',self.role,'--github-owner','owner','--github-repository','workspace',
            '--github-origin',self.origin,'--evidence','fixture:session','--allow-loopback-fixture']
        process = await asyncio.create_subprocess_exec(*command,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        output,error = await process.communicate()
        self.assertEqual(process.returncode,0,error.decode())
        self.assertIn(b'Shared Slack state migrated',output)
        self.assertIn(b'delivery remains paused',output)
        self.assertEqual(await self.db.fetchval('SELECT count(*) FROM maple_session_ledger.audit_scopes'),0)
        sessions = await PostgresNativeUserSessions.open(self.secret,allow_insecure_loopback_fixture=True)
        self.opened.append(sessions)
        self.assertEqual(await sessions.lookup(email='owner@example.org',team_id='T1',user_id='U1'),self.thread)

    async def test_reuses_existing_native_mapping_without_changing_other_users(self):
        import asyncpg
        root = Path(__file__).resolve().parents[1]
        await self.db.execute((root/'config/native-user-sessions-postgres.sql').read_text())
        await self.db.execute("INSERT INTO maple_session_ledger.native_user_sessions VALUES "
            "('owner@example.org','T1','U1',$1),('other@example.org','T1','U2',$2)",self.thread,
            '00000000-0000-4000-8000-000000000002')
        await migrate(self.db,**self.args)
        rows = await self.db.fetch('SELECT email,thread_id FROM maple_session_ledger.native_user_sessions ORDER BY email')
        self.assertEqual([(row['email'],row['thread_id']) for row in rows],
            [('other@example.org','00000000-0000-4000-8000-000000000002'),('owner@example.org',self.thread)])
        runtime=await asyncpg.connect(self.secret.read_text().strip())
        try:
            with self.assertRaisesRegex(asyncpg.RaiseError,'A bound native session cannot be changed'):
                await runtime.execute("UPDATE maple_session_ledger.native_user_sessions SET thread_id=NULL "
                                      "WHERE email='owner@example.org'")
        finally:
            await runtime.close()

    async def test_refuses_a_conflicting_existing_native_mapping(self):
        root = Path(__file__).resolve().parents[1]
        await self.db.execute((root/'config/native-user-sessions-postgres.sql').read_text())
        await self.db.execute("INSERT INTO maple_session_ledger.native_user_sessions VALUES "
            "('owner@example.org','T1','U1','00000000-0000-4000-8000-000000000003')")
        with self.assertRaisesRegex(ValueError,'mapping conflicts'): await migrate(self.db,**self.args)
        self.assertEqual(await self.db.fetchval('SELECT thread_id FROM maple_session_ledger.native_user_sessions'),
                         '00000000-0000-4000-8000-000000000003')
        self.assertIsNotNone(await self.db.fetchval("SELECT to_regclass('maple_github_outbox.binding')"))

    async def test_completes_an_existing_reservation(self):
        root = Path(__file__).resolve().parents[1]
        await self.db.execute((root/'config/native-user-sessions-postgres.sql').read_text())
        await self.db.execute("INSERT INTO maple_session_ledger.native_user_sessions VALUES "
                              "('owner@example.org','T1','U1',NULL)")
        await migrate(self.db,**self.args)
        self.assertEqual(await self.db.fetchval('SELECT thread_id FROM maple_session_ledger.native_user_sessions'),self.thread)
