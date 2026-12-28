"""Verify the fresh service layout against a dedicated PostgreSQL fixture."""

import asyncio
import base64
from contextlib import asynccontextmanager
import hashlib
import json
import os
import sys
import socket
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import unittest
from urllib.parse import urlsplit
from unittest.mock import patch
import uuid
from aiohttp import web

from maple.agent import InputDeferred, NativeError
from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditClient, CheckBoxAuditServer
from maple.checkbox_audit_outbox_postgres import PostgresAuditOutbox
from maple.checkbox_postgres import CheckBoxPostgresAudit
from maple.checkbox_transport import CheckBoxClient, CheckBoxServer
from maple.decision_notes import DecisionNoteClient
from maple.collector_health import serve as collector_health
from maple.github_outbox_postgres import PostgresGitHubOutbox
from maple.github_repository import GitHubRepository
from maple.live import NativeSession
from maple.governed_model import GovernedModel
from maple.inkbox_runtime import InkBoxRuntime
from maple.model_relay import ModelRelay, ModelRelayClient
from maple.native_user_sessions import PostgresNativeUserSessions, SessionBindingConflict, SlackConversation
from maple.postgres_bootstrap import bootstrap, names
from maple.review_scope_postgres import PostgresReviewScopeResolver
from maple.session_audit_history import PostgresSessionAuditReader
from maple.session_ledger_postgres import PostgresSessionLedger, SessionConflict
from maple.rules_publish import RulesPublisher
from maple.rules_reader import GiteaRulesReader
from maple.rules_snapshot import RulesSnapshot
from maple.sandbox_runtime import serve as sandbox_service
from maple.slack_receipts_postgres import PostgresSlackReceipts
from maple.slack_delivery import SlackDelivery
from maple.slack_coordination import SlackCoordinator
from maple.slack_identity import SlackIdentity
from maple.slack_pause_control import SlackPauseControl, request as pause_request
from maple.slack_ingress import extract
from maple.slack_shared_delivery import SharedSlackDelivery
from maple.slack_socket import SocketIntake
from maple.shared_user_runtime import SharedUserRuntimeFactory, UserRuntimePaths
from maple.slack_reply_outbox_postgres import PostgresSlackReplyOutbox
from maple.slack_reply_service import build_reply_service
from maple.slack_reply_targets import resolve_targets
from maple.worker_event_inbox_postgres import PostgresWorkerEventInbox
from maple.worker_events import WorkerEventClient, WorkerEventServer
from maple.worker_transport import WorkerClient, WorkerServer
from maple.web_read import WebReadClient, WebReadRelay
from test_mediation import CheckBox, Loader
from test_slack_receipts_postgres import Audit, frame


@unittest.skipUnless(os.environ.get('MAPLE_TEST_PG_ADMIN'), 'Set the disposable loopback PostgreSQL fixture URI')
class PostgresBootstrapTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import asyncpg
        uri = os.environ['MAPLE_TEST_PG_ADMIN']
        parsed = urlsplit(uri)
        if (parsed.scheme not in ('postgres', 'postgresql') or parsed.hostname != '127.0.0.1'
                or parsed.username != 'postgres' or parsed.path != '/maple_audit_fixture'
                or parsed.query != 'sslmode=disable' or parsed.port is None):
            raise ValueError('A dedicated loopback PostgreSQL fixture administrator is required')
        self.admin = await asyncpg.connect(uri)
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.admin_secret = self.root / 'admin.uri'
        self.admin_secret.write_text(uri, encoding='ascii')
        self.admin_secret.chmod(0o600)
        self.name = 'fixture_' + uuid.uuid4().hex[:12]
        self.layout = names(self.name)
        self.output = self.root / 'services'
        self.resources_owned = False
        self.collision_role_owned = False
        self.addAsyncCleanup(self.cleanup_postgres)

    async def cleanup_postgres(self):
        try:
            if self.resources_owned:
                for database in self.layout['databases'].values():
                    await self.admin.execute(f'DROP DATABASE IF EXISTS "{database}"')
                for role in self.layout['roles'].values():
                    await self.admin.execute(f'DROP ROLE IF EXISTS "{role}"')
            elif self.collision_role_owned:
                await self.admin.execute(f'DROP ROLE "{self.layout["roles"]["inkbox"]}"')
        finally:
            await self.admin.close()

    async def provision(self):
        # The random namespace is exclusive to this dedicated fixture.
        self.resources_owned = True
        return await bootstrap(self.admin_secret, name=self.name, output_directory=self.output,
                               allow_insecure_loopback_fixture=True)

    def secret(self, key):
        return self.output / (key + '.uri')

    async def test_saved_native_session_cannot_be_rebound_by_the_runtime_role(self):
        import asyncpg
        await self.provision()
        sessions=await PostgresNativeUserSessions.open(self.secret('inkbox'),allow_insecure_loopback_fixture=True)
        identity={'email':'alice@example.org','team_id':'T1','user_id':'U1'}
        thread='00000000-0000-4000-8000-000000000001'
        replacement='00000000-0000-4000-8000-000000000002'
        try:
            self.assertIsNone(await sessions.reserve(**identity))
            self.assertEqual(await sessions.bind(**identity,thread_id=thread),thread)
            db=await asyncpg.connect(self.secret('inkbox').read_text().strip())
            try:
                for value in (None,replacement):
                    with self.subTest(value=value),self.assertRaisesRegex(asyncpg.RaiseError,
                            'A bound native session cannot be changed'):
                        await db.execute('UPDATE maple_session_ledger.native_user_sessions SET thread_id=$1 '
                                         'WHERE email=$2',value,identity['email'])
                await db.execute('UPDATE maple_session_ledger.native_user_sessions SET thread_id=thread_id '
                                 'WHERE email=$1',identity['email'])
                with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                    await db.execute('ALTER TABLE maple_session_ledger.native_user_sessions '
                                     'DISABLE TRIGGER prevent_native_session_rebind')
                bob={'email':'bob@example.org','team_id':'T1','user_id':'U2'}
                await sessions.reserve(**bob)
                second=await asyncpg.connect(self.secret('inkbox').read_text().strip())
                try:
                    first_thread='00000000-0000-4000-8000-000000000003'
                    second_thread='00000000-0000-4000-8000-000000000004'
                    attempts=await asyncio.gather(*(connection.execute(
                        'UPDATE maple_session_ledger.native_user_sessions SET thread_id=$1 WHERE email=$2',
                        value,bob['email']) for connection,value in ((db,first_thread),(second,second_thread))),
                        return_exceptions=True)
                    self.assertEqual(attempts.count('UPDATE 1'),1)
                    self.assertEqual(sum(isinstance(result,asyncpg.RaiseError) for result in attempts),1)
                    self.assertIn(await sessions.lookup(**bob),(first_thread,second_thread))
                finally:
                    await second.close()
            finally:
                await db.close()
            self.assertEqual(await sessions.lookup(**identity),thread)
        finally:
            await sessions.close()

        # The operator can repeat the migration without changing saved sessions.
        owner=await asyncpg.connect(self.admin_secret.read_text().strip(),database=self.layout['databases']['inkbox'])
        try:
            migration=(Path(__file__).resolve().parents[1]/'config'/'native-session-immutable-postgres.sql').read_text()
            async with owner.transaction(): await owner.execute(migration)
            self.assertEqual(await owner.fetchval('SELECT thread_id FROM maple_session_ledger.native_user_sessions '
                                                  'WHERE email=$1',identity['email']),thread)
            with self.assertRaisesRegex(asyncpg.RaiseError,'A bound native session cannot be changed'):
                await owner.execute('UPDATE maple_session_ledger.native_user_sessions SET thread_id=NULL '
                                    'WHERE email=$1',identity['email'])
        finally:
            await owner.close()

    async def test_native_session_bindings_are_unique_and_survive_reopen(self):
        await self.provision()
        first=await PostgresNativeUserSessions.open(self.secret('inkbox'),allow_insecure_loopback_fixture=True)
        second=await PostgresNativeUserSessions.open(self.secret('inkbox'),allow_insecure_loopback_fixture=True)
        a='00000000-0000-4000-8000-000000000001'
        b='00000000-0000-4000-8000-000000000002'
        c='00000000-0000-4000-8000-000000000003'
        d='00000000-0000-4000-8000-000000000004'
        e='00000000-0000-4000-8000-000000000005'
        f='00000000-0000-4000-8000-000000000006'
        alice={'email':'Alice@EXAMPLE.org','team_id':'T1','user_id':'U1','thread_id':a}
        bob={'email':'bob@example.org','team_id':'T1','user_id':'U2','thread_id':b}
        try:
            self.assertEqual(await asyncio.gather(first.bind(**alice),second.bind(**bob)),
                             [a,b])
            self.assertEqual(await first.lookup(email='alice@example.org',team_id='T1',user_id='U1'),
                             a)
            self.assertEqual(await first.lookup_principal(principal='ALICE@example.org',team_id='T1'),a)
            self.assertEqual(await second.lookup_principal(principal='slack:T1:U2',team_id='T1'),b)
            self.assertIsNone(await first.lookup_principal(principal='unknown@example.org',team_id='T1'))
            with self.assertRaises(SessionBindingConflict):
                await first.lookup_principal(principal='alice@example.org',team_id='T2')
            for conflict in (
                {**bob,'thread_id':a},
                {**alice,'email':'different@example.org'},
                {**alice,'user_id':'U2'},
                {**alice,'thread_id':c},
            ):
                with self.subTest(conflict=conflict),self.assertRaises(SessionBindingConflict):
                    await second.bind(**conflict)
            with self.assertRaises(SessionBindingConflict):
                await first.lookup(email='alice@example.org',team_id='T1',user_id='U2')
            results=await asyncio.gather(
                first.bind(email='carol@example.org',team_id='T1',user_id='U3',thread_id=d),
                second.bind(email='dave@example.org',team_id='T1',user_id='U4',thread_id=d),
                return_exceptions=True)
            self.assertEqual(sum(result==d for result in results),1)
            self.assertEqual(sum(isinstance(result,SessionBindingConflict) for result in results),1)
            results=await asyncio.gather(
                first.bind(email='eve@example.org',team_id='T1',user_id='U5',thread_id=e),
                second.bind(email='eve@example.org',team_id='T1',user_id='U5',thread_id=f),
                return_exceptions=True)
            self.assertEqual(sum(result in (e,f) for result in results),1)
            self.assertEqual(sum(isinstance(result,SessionBindingConflict) for result in results),1)
            self.assertIn(await first.lookup(email='eve@example.org',team_id='T1',user_id='U5'),(e,f))
        finally:
            await first.close(); await second.close()
        reopened=await PostgresNativeUserSessions.open(self.secret('inkbox'),allow_insecure_loopback_fixture=True)
        try:
            self.assertEqual(await reopened.lookup(email='bob@example.org',team_id='T1',user_id='U2'),
                             b)
        finally: await reopened.close()

    async def test_cancelled_session_binding_finishes_without_poisoning_shared_connection(self):
        await self.provision()
        sessions=await PostgresNativeUserSessions.open(self.secret('inkbox'),allow_insecure_loopback_fixture=True)
        entered=asyncio.Event(); original=sessions._reserve
        async def delayed(db,email,team_id,user_id):
            entered.set(); await db.fetchval('SELECT pg_sleep(1)')
            return await original(db,email,team_id,user_id)
        sessions._reserve=delayed
        thread='00000000-0000-4000-8000-000000000001'
        try:
            task=asyncio.create_task(sessions.bind(email='alice@example.org',team_id='T1',user_id='U1',thread_id=thread))
            await asyncio.wait_for(entered.wait(),5); task.cancel()
            with self.assertRaises(asyncio.CancelledError): await task
            self.assertFalse(sessions.failed)
            self.assertEqual(await sessions.lookup(email='alice@example.org',team_id='T1',user_id='U1'),thread)
            self.assertIsNone(await sessions.reserve(email='bob@example.org',team_id='T1',user_id='U2'))
        finally:
            await sessions.close()

    async def test_native_identity_reservation_survives_restart_before_thread_creation(self):
        await self.provision()
        first=await PostgresNativeUserSessions.open(self.secret('inkbox'),allow_insecure_loopback_fixture=True)
        second=await PostgresNativeUserSessions.open(self.secret('inkbox'),allow_insecure_loopback_fixture=True)
        try:
            self.assertIsNone(await first.reserve(email='Alice@example.org',team_id='T1',user_id='U1'))
            self.assertIsNone(await first.lookup_principal(principal='alice@example.org',team_id='T1'))
            with self.assertRaises(SessionBindingConflict):
                await second.reserve(email='alice@example.org',team_id='T1',user_id='U2')
            with self.assertRaises(SessionBindingConflict):
                await second.reserve(email='other@example.org',team_id='T1',user_id='U1')
            concurrent=await asyncio.gather(
                first.reserve(email='carol@example.org',team_id='T1',user_id='U3'),
                second.reserve(email='carol@example.org',team_id='T1',user_id='U4'),return_exceptions=True)
            self.assertEqual(sum(result is None for result in concurrent),1)
            self.assertEqual(sum(isinstance(result,SessionBindingConflict) for result in concurrent),1)
        finally:
            await first.close(); await second.close()
        reopened=await PostgresNativeUserSessions.open(self.secret('inkbox'),allow_insecure_loopback_fixture=True)
        try:
            with self.assertRaises(SessionBindingConflict):
                await reopened.reserve(email='alice@example.org',team_id='T1',user_id='U2')
            self.assertIsNone(await reopened.reserve(email='alice@example.org',team_id='T1',user_id='U1'))
            thread='00000000-0000-4000-8000-000000000001'
            self.assertEqual(await reopened.bind(email='alice@example.org',team_id='T1',user_id='U1',thread_id=thread),thread)
            self.assertEqual(await reopened.reserve(email='alice@example.org',team_id='T1',user_id='U1'),thread)
            with self.assertRaises(SessionBindingConflict):
                await reopened.bind(email='alice@example.org',team_id='T1',user_id='U1',
                                    thread_id='00000000-0000-4000-8000-000000000002')
        finally: await reopened.close()

    async def test_native_identity_reservation_migration_preserves_existing_binding(self):
        import asyncpg
        await self.provision()
        sessions=await PostgresNativeUserSessions.open(self.secret('inkbox'),allow_insecure_loopback_fixture=True)
        thread='00000000-0000-4000-8000-000000000001'
        try: await sessions.bind(email='alice@example.org',team_id='T1',user_id='U1',thread_id=thread)
        finally: await sessions.close()
        owner=await asyncpg.connect(os.environ['MAPLE_TEST_PG_ADMIN'],database=self.layout['databases']['inkbox'])
        try:
            await owner.execute('ALTER TABLE maple_session_ledger.native_user_sessions ALTER COLUMN thread_id SET NOT NULL')
            with self.assertRaisesRegex(ValueError,'requires the reservation migration'):
                await PostgresNativeUserSessions.open(self.secret('inkbox'),allow_insecure_loopback_fixture=True)
            migration=(Path(__file__).resolve().parents[1]/'config'/'native-user-session-reservations-postgres.sql').read_text()
            await owner.execute(migration); await owner.execute(migration)
        finally: await owner.close()
        sessions=await PostgresNativeUserSessions.open(self.secret('inkbox'),allow_insecure_loopback_fixture=True)
        try:
            self.assertEqual(await sessions.reserve(email='alice@example.org',team_id='T1',user_id='U1'),thread)
            self.assertIsNone(await sessions.reserve(email='bob@example.org',team_id='T1',user_id='U2'))
        finally: await sessions.close()

    async def test_slack_delivery_binds_the_actual_native_thread_before_sending(self):
        await self.provision()
        sessions=await PostgresNativeUserSessions.open(self.secret('inkbox'),allow_insecure_loopback_fixture=True)
        receipts=await PostgresSlackReceipts.open(self.secret('inkbox'),team_id='T1',bot_id='B1',
            principal='owner@example.org',allow_insecure_loopback_fixture=True)
        audit=Audit()

        native_thread='00000000-0000-4000-8000-000000000001'
        wrong_thread='00000000-0000-4000-8000-000000000002'
        class Worker:
            def __init__(self): self.thread=native_thread; self.messages=[]; self.controls=[]
            async def session_identity(self): return self.thread
            async def send(self,text,correlation,*,expected_session=None):
                if expected_session!=self.thread: raise AssertionError('Unexpected native session')
                self.messages.append(text)
                return {'turn':{'id':'turn-1'}} if len(self.messages)==1 else {'turnId':'turn-1'}
            async def clear(self):
                self.controls.append('clear'); self.thread=wrong_thread
                return 'Cleared.'
            async def stop(self): self.controls.append('stop'); return 'Stopped.'

        worker=Worker(); socket=self.root/'native-session-worker.sock'
        server=await WorkerServer(worker).listen(socket)
        async def users_info(request):
            form=await request.post()
            return web.json_response({'ok':True,'user':{'id':form['user'],'team_id':'T1',
                'is_email_confirmed':True,'profile':{'email':'owner@example.org'}}})
        app=web.Application(); app.router.add_post('/api/users.info',users_info)
        runner=web.AppRunner(app); await runner.setup()
        site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
        endpoint='http://127.0.0.1:%d/api/users.info' % site._server.sockets[0].getsockname()[1]
        identity=SlackIdentity(audit,token='xoxb-fixture',team_id='T1',bot_id='B1',
            principal='owner@example.org',endpoint=endpoint,allow_loopback_fixture=True)
        delivery=SlackDelivery(receipts,audit,identity,WorkerClient(socket,audit),team_id='T1',bot_id='B1',
            principal='owner@example.org',native_sessions=sessions)
        submitted=[]
        delivery.set_submission_notify(lambda request,turn: submitted.append((request.event_id,turn)))
        try:
            await receipts.ingest(frame('first','E1','Ev1'),team_id='T1',bot_id='B1')
            self.assertTrue(await delivery.deliver_next())
            self.assertEqual(await sessions.lookup(email='owner@example.org',team_id='T1',user_id='U1'),
                             native_thread)
            await receipts.ingest(frame('follow-up','E2','Ev2'),team_id='T1',bot_id='B1')
            worker.thread=wrong_thread
            with self.assertRaises(SessionBindingConflict): await delivery.deliver_next()
            self.assertEqual(worker.messages,['[Message ID: u-0001; label the reply [Reply to: u-0001].]\nfirst'])
            self.assertEqual(len(await receipts.pending()),1)
            await sessions.close()
            sessions=await PostgresNativeUserSessions.open(self.secret('inkbox'),allow_insecure_loopback_fixture=True)
            delivery.native_sessions=sessions; worker.thread=native_thread
            self.assertTrue(await delivery.deliver_next())
            self.assertEqual(worker.messages[-1],'[Message ID: u-0002; label the reply [Reply to: u-0002].]\nfollow-up')
            self.assertEqual(submitted,[('event:Ev1','turn-1'),('event:Ev2','turn-1')])
            for event,command in (('new','/new'),('session','/session'),('stop','/stop')):
                raw=json.dumps({'type':'slash_commands','envelope_id':'E'+event,'payload':{
                    'team_id':'T1','trigger_id':event,'user_id':'U1','channel_id':'D1',
                    'command':command,'text':''}}).encode()
                await receipts.ingest(raw,team_id='T1',bot_id='B1')
                self.assertTrue(await delivery.deliver_next())
            self.assertEqual(worker.thread,native_thread)
            self.assertEqual(worker.controls,['stop'])
            outcomes=await receipts.control_outcomes()
            self.assertEqual([(row['operation'],row['status']) for row in outcomes],
                             [('clear','refused'),('clear','refused'),('stop','completed')])
            self.assertTrue(all(b'persistent' in row['result_raw'] for row in outcomes[:2]))
            await receipts.ingest(frame('after controls','E3','Ev3'),team_id='T1',bot_id='B1')
            self.assertTrue(await delivery.deliver_next())
            self.assertEqual(worker.messages[-1],'[Message ID: u-0006; label the reply [Reply to: u-0006].]\nafter controls')
            self.assertEqual(submitted[-1],('event:Ev3','turn-1'))
            self.assertEqual(len(submitted),3)
            self.assertEqual(await sessions.lookup(email='owner@example.org',team_id='T1',user_id='U1'),
                             native_thread)
        finally:
            await sessions.close(); await receipts.close(); await runner.cleanup()
            server.close(); await server.wait_closed()

    async def test_private_followup_uses_saved_session_and_waits_for_matching_worker(self):
        from maple.slack_ingress import extract
        from test_slack_coordination import Client
        await self.provision()
        sessions=await PostgresNativeUserSessions.open(self.secret('inkbox'),allow_insecure_loopback_fixture=True)
        receipts=await PostgresSlackReceipts.open(self.secret('inkbox'),team_id='T1',bot_id='B1',
            principal='alice@example.org',allow_insecure_loopback_fixture=True)
        scope=receipts.scope(principal='alice@example.org',user_id='U1')
        writer=Audit(); audit=AuditLatch(writer)
        inbox=await PostgresWorkerEventInbox.open(self.secret('inkbox'),audit,principal='alice@example.org',
            allow_insecure_loopback_fixture=True)
        outbox=await PostgresSlackReplyOutbox.open(self.secret('inkbox'),audit,principal='alice@example.org',
            team_id='T1',bot_id='B1',allow_insecure_loopback_fixture=True)
        thread='00000000-0000-4000-8000-000000000001'
        other='00000000-0000-4000-8000-000000000002'
        root=self.root
        class Worker(NativeSession):
            def __init__(self):
                import sys
                super().__init__(sys.executable, root, root/'state', root/'home', environment={'HOME':str(root), 'PATH':'/usr/bin'})
                self.thread=thread
                self.calls=[]
            def ensure_ready(self): pass
            async def _call(self, method, params):
                assert method == 'thread/read'
                return {'thread':{'id':self.thread, 'status':{'type':'active' if self.active else 'idle'}}}
            async def call(self,method,params):
                self.calls.append((method,params))
                return {'data':[{'errors':[]}]} if method=='skills/list' else {'turn':{'id':'followup-turn','status':'inProgress'}}
        worker=Worker()
        server=await WorkerServer(worker).listen(self.root/'worker.sock')
        async def users_info(request):
            return web.json_response({'ok':True,'user':{'id':'U1','team_id':'T1','is_email_confirmed':True,
                'profile':{'email':'alice@example.org'}}})
        app=web.Application(); app.router.add_post('/api/users.info',users_info)
        runner=web.AppRunner(app); await runner.setup()
        site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
        api='http://127.0.0.1:%d/api/' % site._server.sockets[0].getsockname()[1]
        service=build_reply_service(Client(),scope,inbox,outbox,audit,Loader(audit),CheckBox(),
            bot_token='xoxb-fixture',team_id='T1',bot_id='B1',principal='alice@example.org',
            worker_socket=self.root/'worker.sock',event_socket=self.root/'events.sock',
            composer_socket=self.root/'composer.sock',identity_endpoint=api+'users.info',
            reply_endpoint=api+'chat.postMessage',allow_loopback_fixture=True,native_sessions=sessions)
        stager=service.reply_staging_supervisor.stager
        event={'id':'no-answer','event':{'type':'turn/completed','turn_id':'original-turn','status':'completed'}}
        class Source:
            principal='alice@example.org'
            def __init__(self): self.audit=audit
            async def next(self): return event
            async def ack(self,event_id): self.acknowledged=event_id
        task=None
        try:
            await sessions.reserve(email='alice@example.org',team_id='T1',user_id='U1')
            await receipts.ingest(frame('question','E1','Ev1'),team_id='T1',bot_id='B1')
            attempt=await scope.begin('event:Ev1')
            await scope.confirm_bound('event:Ev1',attempt,principal='alice@example.org',
                                      correlation='original',result={'turnId':'original-turn'})
            await inbox.receive(Source())
            with self.assertRaises(InputDeferred): await stager.stage_status('no-answer')
            self.assertEqual(worker.calls,[])
            self.assertIsNone(await scope.followup_bound('event:Ev1',principal='alice@example.org'))
            self.assertIsNotNone(await inbox.get_pending('no-answer'))
            await sessions.bind(email='alice@example.org',team_id='T1',user_id='U1',thread_id=thread)
            worker.active='another-turn'
            for _ in range(4):
                with self.assertRaises(InputDeferred):
                    await stager.stage_status('no-answer')
            self.assertEqual(worker.calls, [])
            worker.active=None
            # Native admission may still refuse after the idle snapshot.
            worker.managed_script = object()
            for _ in range(4):
                with self.assertRaises(InputDeferred):
                    await stager.stage_status('no-answer')
            worker.managed_script = None
            self.assertFalse(await scope.retry_exhausted('event:Ev1', max_attempts=2))
            from unittest.mock import AsyncMock, patch
            from maple.agent import UncertainDelivery
            with patch.object(worker, 'send', AsyncMock(side_effect=OSError('Lost response'))):
                with self.assertRaises(UncertainDelivery):
                    await stager.stage_status('no-answer')
            self.assertTrue(await scope.retry_exhausted('event:Ev1', max_attempts=2))
            wrong_worker_start = len(writer.events)
            worker.thread=other
            service.reply_staging_supervisor.idle_delay=.02
            service.reply_staging_supervisor.retry_delay=.05
            task=asyncio.create_task(service.reply_staging_supervisor.run())
            async with asyncio.timeout(5):
                while not any(kind=='slack_reply_staging_failure' for kind,_ in writer.events):
                    if task.done(): await task
                    await asyncio.sleep(.01)
            self.assertEqual(worker.calls,[])
            self.assertIsNone(await scope.followup_bound('event:Ev1',principal='alice@example.org'))
            self.assertIsNotNone(await inbox.get_pending('no-answer'))
            worker.thread=thread
            async with asyncio.timeout(5):
                while await scope.followup_bound('event:Ev1',principal='alice@example.org') is None:
                    if task.done(): await task
                    await asyncio.sleep(.01)
            self.assertEqual([method for method,_ in worker.calls],['skills/list','turn/start'])
            method,params=worker.calls[-1]
            self.assertEqual((method,params['threadId']),('turn/start',thread))
            self.assertIn('u-0001',params['input'][0]['text'])
            self.assertNotIn('question', params['input'][0]['text'])
            await service.coordinator.delivery.request_missing_answer(
                extract(frame('question','E1','Ev1'), team_id='T1', bot_id='B1'), 'original-turn')
            self.assertEqual(len(worker.calls), 2)
            self.assertTrue(any(kind=='slack_answer_followup_failure' for kind,_ in writer.events[wrong_worker_start:]))
        finally:
            if task is not None:
                task.cancel(); await asyncio.gather(task,return_exceptions=True)
            server.close(); await server.wait_closed(); await runner.cleanup()
            await outbox.close(); await inbox.close(); await receipts.close(); await sessions.close()

    async def test_workspace_identity_must_match_the_complete_postgres_session_binding(self):
        await self.provision()
        sessions=await PostgresNativeUserSessions.open(self.secret('inkbox'),allow_insecure_loopback_fixture=True)
        audit=Audit(); accounts={'U1':'Alice@EXAMPLE.org','U2':'bob@example.org','U3':'alice@example.org'}
        async def users_info(request):
            user=(await request.post())['user']
            return web.json_response({'ok':True,'user':{'id':user,'team_id':'T1',
                'is_email_confirmed':True,'profile':{'email':accounts[user]}}})
        app=web.Application(); app.router.add_post('/api/users.info',users_info)
        runner=web.AppRunner(app); await runner.setup()
        site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
        endpoint='http://127.0.0.1:%d/api/users.info' % site._server.sockets[0].getsockname()[1]
        identity=SlackIdentity(audit,token='xoxb-fixture',team_id='T1',bot_id='B1',principal=None,
                               endpoint=endpoint,allow_loopback_fixture=True)
        async def resolve(user):
            raw=json.loads(frame('hello','E'+user,'Ev'+user))
            raw['payload']['event']['user']=user
            request=extract(json.dumps(raw).encode(),team_id='T1',bot_id='B1')
            return await identity.resolve(request)
        try:
            alice,bob=await asyncio.gather(resolve('U1'),resolve('U2'))
            ids=('00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-000000000002')
            self.assertEqual((alice[0],bob[0]),('alice@example.org','bob@example.org'))
            for (_,email),user,thread in zip((alice,bob),('U1','U2'),ids):
                self.assertEqual(await sessions.bind(email=email,team_id='T1',user_id=user,thread_id=thread),thread)
            self.assertEqual(await sessions.lookup(email=alice[1],team_id='T1',user_id='U1'),ids[0])
            self.assertEqual(await sessions.lookup(email=bob[1],team_id='T1',user_id='U2'),ids[1])
            duplicate=await resolve('U3')
            with self.assertRaises(SessionBindingConflict):
                await sessions.lookup(email=duplicate[1],team_id='T1',user_id='U3')
            with self.assertRaises(SessionBindingConflict):
                await sessions.bind(email=duplicate[1],team_id='T1',user_id='U3',thread_id=ids[0])
        finally:
            await sessions.close(); await runner.cleanup()

    async def test_shared_dispatch_refuses_duplicate_identity_and_reuses_saved_session(self):
        from test_slack_coordination import Client
        await self.provision()
        sessions=await PostgresNativeUserSessions.open(self.secret('inkbox'),allow_insecure_loopback_fixture=True)
        receipts=await PostgresSlackReceipts.open(self.secret('inkbox'),team_id='T1',bot_id='B1',
            principal='alice@example.org',allow_insecure_loopback_fixture=True)
        writer=Audit(); audit=AuditLatch(writer); gate=asyncio.Event(); started=asyncio.Event()
        accounts={'U1':'alice@example.org','U2':'alice@example.org','U3':'bob@example.org'}
        async def users_info(request):
            user=(await request.post())['user']
            return web.json_response({'ok':True,'user':{'id':user,'team_id':'T1','is_email_confirmed':True,
                'profile':{'email':accounts[user]}}})
        app=web.Application(); app.router.add_post('/api/users.info',users_info)
        runner=web.AppRunner(app); await runner.setup()
        site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
        endpoint='http://127.0.0.1:%d/api/users.info' % site._server.sockets[0].getsockname()[1]
        class Worker:
            def __init__(self,thread): self.thread=thread; self.messages=asyncio.Queue(); self.count=0
            async def session_identity(self,correlation): return self.thread
            async def send(self,text,correlation,*,expected_session=None):
                if expected_session!=self.thread: raise AssertionError('Wrong native session')
                self.count+=1; await self.messages.put(text)
                return {'turn':{'id':self.thread}} if self.count==1 else {'turnId':self.thread}
        workers={'U1':Worker('00000000-0000-4000-8000-000000000001'),
                 'U3':Worker('00000000-0000-4000-8000-000000000003')}
        calls=[]; coordinator_task=None
        async def factory(*,scope,principal,user_id,native_thread):
            calls.append((user_id,native_thread))
            if user_id=='U1': started.set(); await gate.wait()
            identity=SlackIdentity(audit,token='xoxb-fixture',team_id='T1',bot_id='B1',principal=principal,
                                   endpoint=endpoint,allow_loopback_fixture=True)
            return SlackDelivery(scope,audit,identity,workers[user_id],team_id='T1',bot_id='B1',
                                 principal=principal,native_sessions=sessions)
        def start_coordinator():
            client=Client(); intake=SocketIntake(client,receipts,audit,team_id='T1',bot_id='B1')
            identity=SlackIdentity(audit,token='xoxb-fixture',team_id='T1',bot_id='B1',principal=None,
                                   endpoint=endpoint,allow_loopback_fixture=True)
            delivery=SharedSlackDelivery(receipts,audit,identity,sessions,factory,team_id='T1',bot_id='B1',retry_delay=.05)
            coordinator=SlackCoordinator(intake,delivery,audit,retry_delay=.05)
            return client,coordinator,asyncio.create_task(coordinator.run())
        async def send(client,user,event):
            raw=json.loads(frame(event,'E'+event,'Ev'+event))
            raw['payload']['event'].update(user=user,channel='D'+user,ts=event+'.1')
            await client.emit(json.dumps(raw))
        try:
            client,coordinator,coordinator_task=start_coordinator()
            await asyncio.wait_for(coordinator.supervisor.connected.wait(),5)
            await send(client,'U1','first'); await asyncio.wait_for(started.wait(),5)
            reserved=[json.loads(raw) for kind,raw in writer.events if kind=='native_session_identity_reserved']
            self.assertEqual([(row['user_id'],row['thread_id']) for row in reserved],[('U1',None)])
            await send(client,'U2','imposter'); await send(client,'U3','bob')
            self.assertEqual(await asyncio.wait_for(workers['U3'].messages.get(),5),'[Message ID: u-0001; label the reply [Reply to: u-0001].]\nbob')
            async with asyncio.timeout(5):
                while not any(kind=='shared_slack_sender_refused' for kind,_ in writer.events):
                    await asyncio.sleep(.01)
            self.assertEqual([user for user,_ in calls].count('U2'),0)
            bob_scope=receipts.scope(principal='bob@example.org',user_id='U3')
            async with asyncio.timeout(5):
                while len(await bob_scope.bindings(workers['U3'].thread,principal='bob@example.org'))<1:
                    await asyncio.sleep(.01)
            # Stop before Alice's first worker is created. Her verified identity
            # must remain reserved even though no native thread was bound.
            coordinator_task.cancel(); await asyncio.gather(coordinator_task,return_exceptions=True)
            await receipts.close(); await sessions.close()
            receipts=await PostgresSlackReceipts.open(self.secret('inkbox'),team_id='T1',bot_id='B1',
                principal='alice@example.org',allow_insecure_loopback_fixture=True)
            sessions=await PostgresNativeUserSessions.open(self.secret('inkbox'),allow_insecure_loopback_fixture=True)
            audit=AuditLatch(writer)
            with self.assertRaises(SessionBindingConflict):
                await sessions.reserve(email='alice@example.org',team_id='T1',user_id='U2')
            self.assertIsNone(await sessions.lookup(email='alice@example.org',team_id='T1',user_id='U1'))
            client,coordinator,coordinator_task=start_coordinator()
            await asyncio.wait_for(coordinator.supervisor.connected.wait(),5)
            async with asyncio.timeout(5):
                while [user for user,_ in calls].count('U1')<2: await asyncio.sleep(.01)
            gate.set()
            self.assertEqual(await asyncio.wait_for(workers['U1'].messages.get(),5),'[Message ID: u-0001; label the reply [Reply to: u-0001].]\nfirst')
            await send(client,'U1','followup')
            self.assertEqual(await asyncio.wait_for(workers['U1'].messages.get(),5),'[Message ID: u-0002; label the reply [Reply to: u-0002].]\nfollowup')
            self.assertEqual([user for user,_ in calls].count('U1'),2)
            owner_scope=receipts.scope(principal='alice@example.org',user_id='U1')
            async with asyncio.timeout(5):
                while len(await owner_scope.bindings(workers['U1'].thread,principal='alice@example.org'))<2:
                    await asyncio.sleep(.01)
            coordinator_task.cancel(); await asyncio.gather(coordinator_task,return_exceptions=True)
            await receipts.close(); await sessions.close()
            receipts=await PostgresSlackReceipts.open(self.secret('inkbox'),team_id='T1',bot_id='B1',
                principal='alice@example.org',allow_insecure_loopback_fixture=True)
            sessions=await PostgresNativeUserSessions.open(self.secret('inkbox'),allow_insecure_loopback_fixture=True)
            audit=AuditLatch(writer)
            owner_scope=receipts.scope(principal='alice@example.org',user_id='U1')
            client,coordinator,coordinator_task=start_coordinator()
            await asyncio.wait_for(coordinator.supervisor.connected.wait(),5)
            await send(client,'U1','resumed')
            self.assertEqual(await asyncio.wait_for(workers['U1'].messages.get(),5),'[Message ID: u-0003; label the reply [Reply to: u-0003].]\nresumed')
            self.assertEqual([thread for user,thread in calls if user=='U1'],[None,None,workers['U1'].thread])
            async with asyncio.timeout(5):
                while len(await owner_scope.bindings(workers['U1'].thread,principal='alice@example.org'))<3:
                    await asyncio.sleep(.01)
            self.assertIn('event:Evimposter',[event for event,_ in await receipts.pending()])
            self.assertEqual(await sessions.lookup(email='alice@example.org',team_id='T1',user_id='U1'),workers['U1'].thread)
        finally:
            gate.set()
            if coordinator_task is not None:
                coordinator_task.cancel(); await asyncio.gather(coordinator_task,return_exceptions=True)
            await receipts.close(); await sessions.close(); await runner.cleanup()


    async def test_shared_user_factory_rolls_back_failed_or_cancelled_provisioning(self):
        from test_slack_coordination import Client
        await self.provision()
        sessions=await PostgresNativeUserSessions.open(self.secret('inkbox'),allow_insecure_loopback_fixture=True)
        receipts=await PostgresSlackReceipts.open(self.secret('inkbox'),team_id='T1',bot_id='B1',
            principal='alice@example.org',allow_insecure_loopback_fixture=True)
        scope=receipts.scope(principal='alice@example.org',user_id='U1')
        audit=AuditLatch(Audit()); checkbox=CheckBoxClient(self.root/'checkbox.sock',audit,peer_uid=os.getuid())
        paths=UserRuntimePaths(worker=self.root/'worker.sock',events=self.root/'events.sock',
            composer=self.root/'composer.sock',model=self.root/'model.sock',web=self.root/'web.sock',
            health=self.root/'health.sock',state=self.root/'state',health_state=self.root/'health-state',
            note=self.root/'note.sock')
        entered=asyncio.Event(); exited=asyncio.Event(); gate=asyncio.Event()
        @asynccontextmanager
        async def slow_provision(**kwargs):
            try:
                entered.set(); await gate.wait(); yield paths
            finally: exited.set()
        factory=SharedUserRuntimeFactory(Client(),audit,checkbox,sessions,lambda **kwargs:paths,slow_provision,
            inbox_secret=self.secret('inkbox'),reply_secret=self.secret('inkbox'),bot_token='xoxb-fixture',
            team_id='T1',bot_id='B1',model_endpoint='http://127.0.0.1:1/v1/responses',model_token=None,
            sandbox_uid=os.getuid(),sandbox_gid=os.getgid(),allow_loopback_fixture=True,allow_same_uid_fixture=True,
            session_ledger_secret=self.secret('inkbox'))
        live_notes=SharedUserRuntimeFactory(Client(),audit,checkbox,sessions,lambda **kwargs:paths,slow_provision,
            inbox_secret=self.secret('inkbox'),reply_secret=self.secret('inkbox'),bot_token='xoxb-fixture',
            team_id='T1',bot_id='B1',model_endpoint='https://example.org/v1/responses',model_token=None,
            sandbox_uid=os.getuid(),sandbox_gid=os.getgid(),session_ledger_secret=self.secret('inkbox'))
        self.assertFalse(live_notes.enable_session_preservation)
        live_preservation=SharedUserRuntimeFactory(Client(),audit,checkbox,sessions,lambda **kwargs:paths,slow_provision,
            inbox_secret=self.secret('inkbox'),reply_secret=self.secret('inkbox'),bot_token='xoxb-fixture',
            team_id='T1',bot_id='B1',model_endpoint='https://example.org/v1/responses',model_token=None,
            sandbox_uid=os.getuid(),sandbox_gid=os.getgid(),session_ledger_secret=self.secret('inkbox'),
            enable_session_preservation=True)
        self.assertTrue(live_preservation.enable_session_preservation)
        with self.assertRaisesRegex(ValueError,'requires a session ledger'):
            SharedUserRuntimeFactory(Client(),audit,checkbox,sessions,lambda **kwargs:paths,slow_provision,
                inbox_secret=self.secret('inkbox'),reply_secret=self.secret('inkbox'),bot_token='xoxb-fixture',
                team_id='T1',bot_id='B1',model_endpoint='https://example.org/v1/responses',model_token=None,
                sandbox_uid=os.getuid(),sandbox_gid=os.getgid(),enable_session_preservation=True)
        holder=inbox=task=None
        try:
            await sessions.reserve(email='alice@example.org',team_id='T1',user_id='U1')
            args={'scope':scope,'principal':'alice@example.org','user_id':'U1','native_thread':None}
            with self.assertRaisesRegex(ValueError,'saved native session changed'):
                await factory(**{**args,'native_thread':'00000000-0000-4000-8000-000000000099'})
            missing_note=UserRuntimePaths(**{**vars(paths),'note':None})
            factory.paths_for=lambda **kwargs:missing_note
            with self.assertRaisesRegex(ValueError,'configured together'): await factory(**args)
            factory.paths_for=lambda **kwargs:paths
            self.assertFalse(entered.is_set())
            task=asyncio.create_task(factory(**args))
            await asyncio.wait_for(entered.wait(),5)
            with self.assertRaisesRegex(ValueError,'unique verified user'): await factory(**args)
            task.cancel(); await asyncio.gather(task,return_exceptions=True); task=None
            self.assertTrue(exited.is_set())
            self.assertEqual((factory.active,factory.starting),({},set()))
            self.assertEqual(factory.paths,{})
            holder=await PostgresSlackReplyOutbox.open(self.secret('inkbox'),audit,principal='alice@example.org',
                team_id='T1',bot_id='B1',allow_insecure_loopback_fixture=True)
            exited.clear()
            @asynccontextmanager
            async def fast_provision(**kwargs):
                try: yield paths
                finally: exited.set()
            factory.provision=fast_provision
            with self.assertRaises(BlockingIOError): await factory(**args)
            self.assertTrue(exited.is_set())
            self.assertEqual((factory.active,factory.starting),({},set()))
            self.assertEqual(factory.paths,{})
            inbox=await PostgresWorkerEventInbox.open(self.secret('inkbox'),audit,principal='alice@example.org',
                allow_insecure_loopback_fixture=True)
            ledger=await PostgresSessionLedger.open(self.secret('inkbox'),audit,principal='alice@example.org',
                native_sessions=sessions,team_id='T1',allow_insecure_loopback_fixture=True)
            await ledger.close()
        finally:
            if task is not None:
                task.cancel(); await asyncio.gather(task,return_exceptions=True)
            if inbox is not None: await inbox.close()
            if holder is not None: await holder.close()
            await scope.close(); await receipts.close(); await sessions.close()

    async def test_shared_user_factory_refuses_paths_owned_by_another_user(self):
        from test_slack_coordination import Client
        await self.provision()
        sessions=await PostgresNativeUserSessions.open(self.secret('inkbox'),allow_insecure_loopback_fixture=True)
        receipts=await PostgresSlackReceipts.open(self.secret('inkbox'),team_id='T1',bot_id='B1',
            principal='alice@example.org',allow_insecure_loopback_fixture=True)
        writer=Audit(); path=self.root/'shared-audit.sock'
        server=await CheckBoxAuditServer(AuditLatch(writer),peer_uid=os.getuid()).listen(path)
        audit=AuditLatch(CheckBoxAuditClient(path,peer_uid=os.getuid()))
        checkbox=CheckBoxClient(self.root/'checkbox.sock',audit,peer_uid=os.getuid())
        paths=UserRuntimePaths(worker=self.root/'worker.sock',events=self.root/'events.sock',
            composer=self.root/'composer.sock',model=self.root/'model.sock',web=self.root/'web.sock',
            health=self.root/'health.sock',state=self.root/'state',health_state=self.root/'health-state',
            note=self.root/'note.sock',history=self.root/'history.sock',local_git=self.root/'local-git.sock')
        exited=[]
        @asynccontextmanager
        async def provision(*,principal,user_id,native_thread,paths):
            try: yield paths
            finally: exited.append(user_id)
        factory=SharedUserRuntimeFactory(Client(),audit,checkbox,sessions,lambda **kwargs:paths,provision,
            inbox_secret=self.secret('inkbox'),reply_secret=self.secret('inkbox'),bot_token='xoxb-fixture',
            team_id='T1',bot_id='B1',model_endpoint='http://127.0.0.1:1/v1/responses',model_token=None,
            sandbox_uid=os.getuid(),sandbox_gid=os.getgid(),allow_loopback_fixture=True,allow_same_uid_fixture=True,
            session_ledger_secret=self.secret('inkbox'),model_audit_capture='raw-v1',enable_worker_history=True,
            enable_questions=True,
            local_git_repositories={'maple-governance':self.root/'rules.git'},
            local_git_policy=self.root/'policy.json',local_git_quarantine=self.root/'quarantine')
        scopes=[]
        try:
            for user,email in (('U1','alice@example.org'),('U2','bob@example.org')):
                await sessions.reserve(email=email,team_id='T1',user_id=user)
                scopes.append(receipts.scope(principal=email,user_id=user))
            first=await factory(scope=scopes[0],principal='alice@example.org',user_id='U1',native_thread=None)
            self.assertFalse(hasattr(first,'alert_relay'))
            self.assertEqual(first.model_relay.principal,'alice@example.org')
            self.assertEqual(first.model_relay.model.model_audit_capture,'raw-v1')
            self.assertEqual(first.history_relay.principal,'alice@example.org')
            self.assertIs(first.history_relay.session_resolver,first.model_relay.model.session_resolver)
            self.assertEqual(first.local_git_relay.principal,'alice@example.org')
            self.assertIs(first.local_git_relay.session_resolver,first.model_relay.model.session_resolver)
            with self.assertRaisesRegex(ValueError,'paths overlap'):
                await factory(scope=scopes[1],principal='bob@example.org',user_id='U2',native_thread=None)
            bob_paths=UserRuntimePaths(worker=self.root/'bob-worker.sock',events=self.root/'bob-events.sock',
                composer=self.root/'bob-composer.sock',model=self.root/'bob-model.sock',web=self.root/'bob-web.sock',
                health=self.root/'bob-health.sock',state=self.root/'bob-state',health_state=self.root/'bob-health-state',
                note=paths.note,history=self.root/'bob-history.sock',local_git=self.root/'bob-local-git.sock')
            factory.paths_for=lambda **kwargs:bob_paths
            with self.assertRaisesRegex(ValueError,'paths overlap'):
                await factory(scope=scopes[1],principal='bob@example.org',user_id='U2',native_thread=None)
            factory.paths_for=lambda **kwargs:paths
            self.assertEqual(exited,[])
            await factory.release('U1')
            second=await factory(scope=scopes[1],principal='bob@example.org',user_id='U2',native_thread=None)
            self.assertFalse(hasattr(second,'alert_relay'))
            self.assertEqual(second.model_relay.principal,'bob@example.org')
            self.assertEqual(second.history_relay.principal,'bob@example.org')
            self.assertEqual(second.local_git_relay.principal,'bob@example.org')
            self.assertEqual(second.model_relay.model.model_audit_capture,'raw-v1')
            await factory.release('U2')
            self.assertEqual(factory.paths,{})
        finally:
            await factory.release('U1'); await factory.release('U2')
            for scope in scopes: await scope.close()
            server.close(); await server.wait_closed()
            await receipts.close(); await sessions.close()

    async def test_shared_user_governance_proposals_are_separate_and_session_bound(self):
        from test_slack_coordination import Client
        from maple.github_rules_proposals import GitHubRulesProposals
        await self.provision()
        sessions=await PostgresNativeUserSessions.open(self.secret('inkbox'),allow_insecure_loopback_fixture=True)
        receipts=await PostgresSlackReceipts.open(self.secret('inkbox'),team_id='T1',bot_id='B1',
            principal='alice@example.org',allow_insecure_loopback_fixture=True)
        writer=Audit(); path=self.root/'audit.sock'
        server=await CheckBoxAuditServer(AuditLatch(writer),peer_uid=os.getuid()).listen(path)
        audit=AuditLatch(CheckBoxAuditClient(path,peer_uid=os.getuid()))
        checkbox=CheckBoxClient(self.root/'checkbox.sock',audit,peer_uid=os.getuid())
        common=dict(owner='owner',token='fixture-secret',origin='http://127.0.0.1:1',allow_loopback_fixture=True)
        workspace=GitHubRepository(audit,checkbox,checkbox,repository='workspace',**common)
        rules=GitHubRulesProposals(audit,checkbox,checkbox,repository='maple-governance',**common)
        def paths_for(*,principal,user_id):
            def p(name): return self.root/(user_id+'-'+name)
            return UserRuntimePaths(worker=p('worker'),events=p('events'),composer=p('composer'),
                model=p('model'),web=p('web'),health=p('health'),state=p('state'),health_state=p('health-state'),
                github=p('github'),gh_command=p('command'),gh_executor=p('executor'),gh_relay=p('relay'),
                rules_proposal=p('rules'),gh_rules_executor=p('rules-executor'),gh_rules_relay=p('rules-relay'))
        @asynccontextmanager
        async def provision(**kwargs): yield
        settings=dict(inbox_secret=self.secret('inkbox'),reply_secret=self.secret('inkbox'),bot_token='xoxb-fixture',
            team_id='T1',bot_id='B1',model_endpoint='http://127.0.0.1:1/v1/responses',model_token=None,
            sandbox_uid=os.getuid(),sandbox_gid=os.getgid(),allow_loopback_fixture=True,allow_same_uid_fixture=True,
            github_repository=workspace,gh_executor_uid=os.getuid()+10003,gh_executor_gid=os.getgid()+10012)
        factory=SharedUserRuntimeFactory(Client(),audit,checkbox,sessions,paths_for,provision,
                                         rules_repository=rules,**settings)
        bad=GitHubRulesProposals(audit,checkbox,checkbox,owner='owner',repository='other',token='other-secret',
                                 origin='http://127.0.0.1:1',allow_loopback_fixture=True)
        with self.assertRaisesRegex(ValueError,'same shared GitHub service identity'):
            SharedUserRuntimeFactory(Client(),audit,checkbox,sessions,paths_for,provision,rules_repository=bad,**settings)
        wrong_branch=GitHubRulesProposals(audit,checkbox,checkbox,repository='maple-governance',
                                         protected_branch='other',**common)
        with self.assertRaisesRegex(ValueError,'separate trusted protected repository'):
            SharedUserRuntimeFactory(Client(),audit,checkbox,sessions,paths_for,provision,
                                     rules_repository=wrong_branch,**settings)
        scopes=[]; runtimes=[]
        try:
            for user,email in (('U1','alice@example.org'),('U2','bob@example.org')):
                await sessions.reserve(email=email,team_id='T1',user_id=user)
                scope=receipts.scope(principal=email,user_id=user); scopes.append(scope)
                runtimes.append(await factory(scope=scope,principal=email,user_id=user,native_thread=None))
            for runtime,email in zip(runtimes,('alice@example.org','bob@example.org')):
                self.assertEqual(runtime.rules_proposal_relay.principal,email)
                self.assertIs(runtime.rules_proposal_relay.outbox,runtime.gh_rules_executor_relay.outbox)
                self.assertIsNot(runtime.rules_proposal_relay.outbox,runtime.github_relay.outbox)
                self.assertEqual(runtime.rules_proposal_relay.outbox.queue,'requirements')
                self.assertEqual(runtime.github_relay.outbox.queue,'workspace')
                self.assertIs(runtime.rules_proposal_relay.outbox.session_resolver,
                              runtime.github_relay.outbox.session_resolver)
            self.assertIsNot(runtimes[0].rules_proposal_relay.outbox,runtimes[1].rules_proposal_relay.outbox)
        finally:
            await factory.release('U1'); await factory.release('U2')
            for scope in scopes: await scope.close()
            server.close(); await server.wait_closed()
            await receipts.close(); await sessions.close()

    async def test_shared_account_grants_isolate_read_and_issue_access(self):
        from test_slack_coordination import Client
        await self.provision()
        sessions=await PostgresNativeUserSessions.open(self.secret('inkbox'),allow_insecure_loopback_fixture=True)
        receipts=await PostgresSlackReceipts.open(self.secret('inkbox'),team_id='T1',bot_id='B1',
            principal='alice@example.org',allow_insecure_loopback_fixture=True)
        writer=Audit();audit_path=self.root/'account-audit.sock'
        server=await CheckBoxAuditServer(AuditLatch(writer),peer_uid=os.getuid()).listen(audit_path)
        audit=AuditLatch(CheckBoxAuditClient(audit_path,peer_uid=os.getuid()))
        checkbox=CheckBoxClient(self.root/'checkbox.sock',audit,peer_uid=os.getuid())
        policy=self.root/'account-policy.json'
        policy.write_text(json.dumps({'repositories':{'workspace':{'kind':'workspace','worker':['read','write'],
            'humans':{'alice@example.org':['read','write'],'bob@example.org':['read']}}}}));policy.chmod(0o600)
        workspace=GitHubRepository(audit,checkbox,checkbox,owner='owner',repository='workspace',token='fixture-token',
                                   local_git_policy=policy)
        binary=self.root/'fixture-gh';binary.write_text('fixture');binary.chmod(0o700)
        digest=hashlib.sha256(binary.read_bytes()).hexdigest()
        def paths_for(*,principal,user_id):
            def p(name):return self.root/(user_id+'-'+name)
            return UserRuntimePaths(worker=p('worker'),events=p('events'),composer=p('composer'),
                model=p('model'),web=p('web'),health=p('health'),state=p('state'),health_state=p('health-state'),
                github=p('github'),gh_command=p('command'),gh_executor=p('executor'),gh_relay=p('relay'))
        @asynccontextmanager
        async def provision(**kwargs): yield
        factory=SharedUserRuntimeFactory(Client(),audit,checkbox,sessions,paths_for,provision,
            inbox_secret=self.secret('inkbox'),reply_secret=self.secret('inkbox'),bot_token='xoxb-fixture',
            team_id='T1',bot_id='B1',model_endpoint='http://127.0.0.1:1/v1/responses',model_token=None,
            sandbox_uid=os.getuid(),sandbox_gid=os.getgid(),allow_loopback_fixture=True,allow_same_uid_fixture=True,
            github_repository=workspace,gh_executor_uid=os.getuid()+10003,gh_executor_gid=os.getgid()+10012,
            github_account_principals=['alice@example.org','bob@example.org'],
            github_account_issue_principals=['alice@example.org'],account_gh_binary=binary,account_gh_sha256=digest)
        scopes=[]
        try:
            with patch('maple.github_account._readonly_file',return_value=binary):
                for user,email in (('U1','alice@example.org'),('U2','bob@example.org'),('U3','carol@example.org')):
                    await sessions.reserve(email=email,team_id='T1',user_id=user)
                    scope=receipts.scope(principal=email,user_id=user);scopes.append(scope)
                    runtime=await factory(scope=scope,principal=email,user_id=user,native_thread=None)
                    reader=runtime.gh_command_gateway.account_runner
                    if user in ('U1','U2'):
                        self.assertEqual(reader.principal,email)
                        self.assertEqual(reader.session_resolver.principal,email)
                        self.assertEqual(reader.allow_issue_create,user=='U1')
                        self.assertTrue(reader._allowed('owner','workspace','read'))
                        self.assertEqual(reader._allowed('owner','workspace','write'),user=='U1')
                        self.assertEqual(reader.repositories,(workspace,))
                    else:self.assertIsNone(reader)
                    self.assertEqual(workspace.allows(email,'read'),user!='U3')
        finally:
            await factory.release('U1');await factory.release('U2');await factory.release('U3')
            for scope in scopes:await scope.close()
            server.close();await server.wait_closed()
            await receipts.close();await sessions.close()

    async def test_shared_workspace_refresh_preserves_each_users_worktree(self):
        from test_slack_coordination import Client
        from test_workspace_sync import Worker, git
        from maple.workspace_sync import SHARED_MAIN_REF

        await self.provision()
        source=self.root/'source'; source.mkdir(); git(source,'init','-qb','main')
        (source/'AGENTS.md').write_text('original\n'); git(source,'add','AGENTS.md')
        git(source,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','base')
        base=git(source,'rev-parse','HEAD')
        trees={}
        for user in ('U1','U2'):
            work=self.root/('work-'+user)
            git(self.root,'clone','-q',str(source),str(work))
            (work/'AGENTS.md').write_text('unfinished '+user+'\n')
            (work/'untracked').write_text('keep '+user+'\n')
            trees[user]=work
        (source/'AGENTS.md').write_text('shared guidance\n'); git(source,'add','AGENTS.md')
        git(source,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','update')
        target=git(source,'rev-parse','HEAD')
        async def head(request):
            return web.json_response({'ref':'refs/heads/main','object':{'type':'commit','sha':target},
                'url':origin+'/repos/owner/workspace/git/refs/heads/main'})
        app=web.Application(); app.router.add_get('/repos/owner/workspace/git/ref/heads/main',head)
        runner=web.AppRunner(app); await runner.setup()
        site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
        origin='http://127.0.0.1:%d' % site._server.sockets[0].getsockname()[1]
        sessions=await PostgresNativeUserSessions.open(self.secret('inkbox'),allow_insecure_loopback_fixture=True)
        receipts=await PostgresSlackReceipts.open(self.secret('inkbox'),team_id='T1',bot_id='B1',
            principal='alice@example.org',allow_insecure_loopback_fixture=True)
        sink=Audit(); audit_path=self.root/'audit.sock'
        servers=[await CheckBoxAuditServer(AuditLatch(sink),peer_uid=os.getuid()).listen(audit_path)]
        audit=AuditLatch(CheckBoxAuditClient(audit_path,peer_uid=os.getuid())); gate=CheckBox()
        checkbox_path=self.root/'checkbox.sock'
        servers.append(await CheckBoxServer(gate,Loader(audit),audit,peer_uid=os.getuid()).listen(checkbox_path))
        checkbox=CheckBoxClient(checkbox_path,audit,peer_uid=os.getuid())
        repository=GitHubRepository(audit,checkbox,checkbox,owner='owner',repository='workspace',
            token='fixture-secret',origin=origin,allow_loopback_fixture=True)
        def paths_for(*,principal,user_id):
            def p(name): return self.root/(user_id+'-'+name)
            return UserRuntimePaths(worker=p('worker'),events=p('events'),composer=p('composer'),
                model=p('model'),web=p('web'),health=p('health'),state=p('state'),health_state=p('health-state'),
                github=p('github'),gh_command=p('command'),gh_executor=p('executor'),gh_relay=p('relay'))
        threads={user:str(uuid.uuid4()) for user in ('U1','U2')}
        class WorkspaceWorker(Worker):
            def __init__(worker,worktree,thread):
                super().__init__(worktree); worker.thread=thread
            async def session_identity(worker): return worker.thread
        @asynccontextmanager
        async def provision(**kwargs):
            user=kwargs['user_id']
            server=await WorkerServer(WorkspaceWorker(trees[user],threads[user])).listen(kwargs['paths'].worker)
            try: yield
            finally: server.close(); await server.wait_closed()
        settings=dict(inbox_secret=self.secret('inkbox'),reply_secret=self.secret('inkbox'),bot_token='xoxb-fixture',
            team_id='T1',bot_id='B1',model_endpoint=origin+'/v1/responses',model_token=None,
            sandbox_uid=os.getuid(),sandbox_gid=os.getgid(),allow_loopback_fixture=True,allow_same_uid_fixture=True)
        with self.assertRaisesRegex(ValueError,'Workspace refresh requires'):
            SharedUserRuntimeFactory(Client(),audit,checkbox,sessions,paths_for,provision,
                                     workspace_refresh=True,**settings)
        factory=SharedUserRuntimeFactory(Client(),audit,checkbox,sessions,paths_for,provision,
            github_repository=repository,gh_executor_uid=os.getuid()+10003,gh_executor_gid=os.getgid()+10012,
            workspace_refresh=True,workspace_refresh_fixture_remote=source.as_uri(),**settings)
        scopes=[]
        try:
            for user,email in (('U1','alice@example.org'),('U2','bob@example.org')):
                await sessions.reserve(email=email,team_id='T1',user_id=user)
                scope=receipts.scope(principal=email,user_id=user); scopes.append(scope)
                runtime=await factory(scope=scope,principal=email,user_id=user,native_thread=None)
                supervisor=runtime.workspace_objects_supervisor
                self.assertIs(runtime.github_relay.workspace_refresh,supervisor)
                self.assertIs(runtime.gh_executor_relay.workspace_refresh,supervisor)
                self.assertEqual(supervisor.coordinator.fetcher.principal,email)
                self.assertFalse(await supervisor.tick())  # First message has not bound a native session yet.
                await sessions.bind(email=email,team_id='T1',user_id=user,thread_id=threads[user])
                self.assertTrue(await supervisor.tick())
                self.assertEqual(git(trees[user],'rev-parse','HEAD'),base)
                self.assertEqual(git(trees[user],'rev-parse',SHARED_MAIN_REF),target)
                self.assertEqual((trees[user]/'AGENTS.md').read_text(),'unfinished '+user+'\n')
                self.assertEqual((trees[user]/'untracked').read_text(),'keep '+user+'\n')
                self.assertTrue(await supervisor.tick())
            envelopes=[json.loads(raw) for kind,raw in sink.events if kind=='checkbox_observation']
            observations=[json.loads(base64.b64decode(row['raw_base64'])) for row in envelopes
                          if row['kind']=='workspace_sync_delivery_observed']
            self.assertEqual({row['principal'] for row in observations},{'alice@example.org','bob@example.org'})
            self.assertTrue(all(row['target']==target for row in observations))
            self.assertEqual({row['native_session_id'] for row in observations},set(threads.values()))
            self.assertEqual({(item.bound.principal,item.native_session_id) for item in gate.material},
                             {('alice@example.org',threads['U1']),('bob@example.org',threads['U2'])})
        finally:
            await factory.release('U1'); await factory.release('U2')
            for scope in scopes: await scope.close()
            for server in servers: server.close(); await server.wait_closed()
            await receipts.close(); await sessions.close(); await runner.cleanup()

    async def test_shared_dispatch_releases_a_factory_result_it_cannot_use(self):
        from test_slack_coordination import Client
        await self.provision()
        sessions=await PostgresNativeUserSessions.open(self.secret('inkbox'),allow_insecure_loopback_fixture=True)
        receipts=await PostgresSlackReceipts.open(self.secret('inkbox'),team_id='T1',bot_id='B1',
            principal='alice@example.org',allow_insecure_loopback_fixture=True)
        writer=Audit(); audit_path=self.root/'shared-audit.sock'
        audit_server=await CheckBoxAuditServer(AuditLatch(writer),peer_uid=os.getuid()).listen(audit_path)
        audit=AuditLatch(CheckBoxAuditClient(audit_path,peer_uid=os.getuid()))
        checkbox=CheckBoxClient(self.root/'checkbox.sock',audit,peer_uid=os.getuid())
        paths=UserRuntimePaths(worker=self.root/'worker.sock',events=self.root/'events.sock',
            composer=self.root/'composer.sock',model=self.root/'model.sock',web=self.root/'web.sock',
            health=self.root/'health.sock',state=self.root/'state',health_state=self.root/'health-state')
        released=asyncio.Event()
        @asynccontextmanager
        async def provision(**kwargs):
            try: yield
            finally: released.set()
        assembled=SharedUserRuntimeFactory(Client(),audit,checkbox,sessions,lambda **kwargs:paths,provision,
            inbox_secret=self.secret('inkbox'),reply_secret=self.secret('inkbox'),bot_token='xoxb-fixture',
            team_id='T1',bot_id='B1',model_endpoint='http://127.0.0.1:1/v1/responses',model_token=None,
            sandbox_uid=os.getuid(),sandbox_gid=os.getgid(),allow_loopback_fixture=True,allow_same_uid_fixture=True)
        async def invalid_factory(**kwargs):
            await assembled(**kwargs)
            return object()
        invalid_factory.release=assembled.release
        class Identity:
            principal=None; team_id='T1'; bot_id='B1'
            def __init__(self): self.audit=audit
            async def resolve(self,request): return 'alice@example.org','alice@example.org'
        client=Client()
        shared=SharedSlackDelivery(receipts,audit,Identity(),sessions,invalid_factory,
                                   team_id='T1',bot_id='B1',retry_delay=.05)
        coordinator=SlackCoordinator(SocketIntake(client,receipts,audit,team_id='T1',bot_id='B1'),shared,audit,
                                     retry_delay=.05)
        task=asyncio.create_task(coordinator.run())
        try:
            await asyncio.wait_for(coordinator.supervisor.connected.wait(),5)
            await client.emit(frame('question','E1','Ev1').decode())
            await asyncio.wait_for(released.wait(),10)
            async with asyncio.timeout(5):
                while assembled.active or assembled.paths: await asyncio.sleep(.01)
            self.assertEqual((assembled.active,assembled.paths),({},{}))
            self.assertEqual([event for event,_ in await receipts.pending()],['event:Ev1'])
        finally:
            task.cancel(); await asyncio.gather(task,return_exceptions=True)
            await assembled.release('U1')
            audit_server.close(); await audit_server.wait_closed()
            await receipts.close(); await sessions.close()

    @unittest.skipUnless(os.environ.get('MAPLE_TEST_CODEX_BINARY'),'Set the pinned Codex fixture binary')
    async def test_postgres_binding_resumes_the_pinned_native_codex_session(self):
        from scripts.qualify_codex_session import qualify
        await self.provision()
        sessions=await PostgresNativeUserSessions.open(self.secret('inkbox'),allow_insecure_loopback_fixture=True)
        try:
            await qualify(os.environ['MAPLE_TEST_CODEX_BINARY'],socket_mode_fixture=True,
                          private_followup=True,native_sessions=sessions)
        finally: await sessions.close()

    @unittest.skipUnless(os.environ.get('MAPLE_TEST_CODEX_BINARY'),'Set the pinned Codex fixture binary')
    async def test_existing_codex_conversation_is_adopted_and_resumed_from_postgres(self):
        from scripts.qualify_codex_session import user_texts
        await self.provision()
        sessions=await PostgresNativeUserSessions.open(self.secret('inkbox'),allow_insecure_loopback_fixture=True)
        receipts=await PostgresSlackReceipts.open(self.secret('inkbox'),team_id='T1',bot_id='B1',
            principal='owner@example.org',allow_insecure_loopback_fixture=True)
        audit=AuditLatch(Audit()); requests=asyncio.Queue(); root=self.root
        async def model(request):
            await requests.put(await request.json())
            response=web.StreamResponse(headers={'Content-Type':'text/event-stream'})
            await response.prepare(request)
            event={'type':'response.completed','response':{'id':'fixture-response','object':'response',
                'status':'completed','model':'offline-test','output':[],
                'usage':{'input_tokens':1,'output_tokens':1,'total_tokens':2}}}
            await response.write(('data: '+json.dumps(event)+'\n\n').encode())
            await response.write_eof()
            return response
        async def users_info(request):
            return web.json_response({'ok':True,'user':{'id':'U1','team_id':'T1','is_email_confirmed':True,
                'profile':{'email':'owner@example.org'}}})
        app=web.Application(); app.router.add_post('/v1/responses',model)
        app.router.add_post('/api/users.info',users_info)
        runner=web.AppRunner(app); await runner.setup()
        site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
        port=site._server.sockets[0].getsockname()[1]
        work=root/'owner-worktree'; home=root/'owner-home'; state=root/'owner-state'
        work.mkdir(); home.mkdir(mode=0o700)
        (home/'config.toml').write_text(
            'model_provider = "maple"\nmodel = "offline-test"\n'
            '[model_providers.maple]\nname = "Maple"\n'
            f'base_url = "http://127.0.0.1:{port}/v1"\nwire_api = "responses"\n'
            'requires_openai_auth = false\n'
            f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n')
        binary=os.environ['MAPLE_TEST_CODEX_BINARY']
        environment={'HOME':str(root),'PATH':f'{Path(binary).parent}:/usr/bin:/bin','LANG':'C.UTF-8'}
        identity=SlackIdentity(audit,token='xoxb-fixture',team_id='T1',bot_id='B1',principal='owner@example.org',
            endpoint=f'http://127.0.0.1:{port}/api/users.info',allow_loopback_fixture=True)
        workers=[]; servers=[]
        async def idle(worker):
            async with asyncio.timeout(20):
                while worker.active is not None: await asyncio.sleep(.02)
        async def expect(text):
            async with asyncio.timeout(20):
                while True:
                    values=user_texts(await requests.get())
                    if any(text in value for value in values): return values
        async def deliver(worker,index,text):
            path=root/('owner-worker-'+str(index)+'.sock')
            servers.append(await WorkerServer(worker).listen(path))
            delivery=SlackDelivery(receipts,audit,identity,WorkerClient(path,audit),team_id='T1',bot_id='B1',
                                   principal='owner@example.org',native_sessions=sessions)
            raw=json.loads(frame(text,'E'+str(index),'Ev'+str(index)))
            raw['payload']['event']['ts']=str(123+index)+'.45'
            await receipts.ingest(json.dumps(raw).encode(),team_id='T1',bot_id='B1')
            self.assertTrue(await delivery.deliver_next())
            values=await expect(text)
            await idle(worker)
            return values
        try:
            original=NativeSession(binary,work,state,home,environment=environment,persist_empty=True)
            workers.append(original); await original.start(); thread=original.thread
            await original.send('legacy conversation marker','legacy-input')
            await expect('legacy conversation marker'); await idle(original); await original.close()
            self.assertIsNone(await sessions.lookup(email='owner@example.org',team_id='T1',user_id='U1'))
            adopted=NativeSession(binary,work,state,home,environment=environment,persist_empty=True)
            workers.append(adopted); await adopted.start()
            self.assertEqual(adopted.thread,thread)
            values=await deliver(adopted,1,'first mapped message')
            self.assertTrue(any('legacy conversation marker' in value for value in values))
            self.assertEqual(await sessions.lookup(email='owner@example.org',team_id='T1',user_id='U1'),thread)
            await adopted.close()
            (state/'session.json').unlink()
            saved=await sessions.lookup(email='owner@example.org',team_id='T1',user_id='U1')
            resumed=NativeSession(binary,work,state,home,environment=environment,resume=saved,persist_empty=True)
            workers.append(resumed); await resumed.start()
            self.assertEqual((resumed.thread,resumed.worktree),(thread,work))
            values=await deliver(resumed,2,'after mapped restart')
            self.assertTrue(any('legacy conversation marker' in value for value in values))
            self.assertTrue(any('first mapped message' in value for value in values))
        finally:
            for server in servers: server.close(); await server.wait_closed()
            await asyncio.gather(*(worker.close() for worker in workers),return_exceptions=True)
            await receipts.close(); await sessions.close(); await runner.cleanup()

    @unittest.skipUnless(os.environ.get('MAPLE_TEST_CODEX_BINARY'),'Set the pinned Codex fixture binary')
    async def test_inkbox_lookup_resumes_codex_at_sandbox_startup(self):
        await self.provision()
        sessions=await PostgresNativeUserSessions.open(self.secret('inkbox'),allow_insecure_loopback_fixture=True)
        audit=AuditLatch(Audit()); root=self.root
        work=root/'native-work'; home=root/'native-home'; state=root/'native-state'
        work.mkdir(); home.mkdir(mode=0o700)
        with socket.socket() as reservation:
            reservation.bind(('127.0.0.1',0)); port=reservation.getsockname()[1]
        (home/'config.toml').write_text(
            'model_provider = "maple"\nmodel = "offline-test"\n'
            '[model_providers.maple]\nname = "Maple"\n'
            f'base_url = "http://127.0.0.1:{port}/v1"\nwire_api = "responses"\n'
            'requires_openai_auth = false\n'
            f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n')
        binary=os.environ['MAPLE_TEST_CODEX_BINARY']
        environment={'HOME':str(root),'PATH':f'{Path(binary).parent}:/usr/bin:/bin','LANG':'C.UTF-8'}
        original=NativeSession(binary,work,state,home,environment=environment,persist_empty=True)
        await original.start(); thread=original.thread
        await original.close()
        await sessions.bind(email='owner@example.org',team_id='T1',user_id='U1',thread_id=thread)
        (state/'session.json').unlink()
        event_socket=root/'native-events.sock'; health_socket=root/'native-health.sock'
        source=WorkerEventClient(event_socket,audit,principal='owner@example.org',peer_uid=os.getuid())
        health_stop=asyncio.Event(); health_ready=asyncio.Event()
        health=asyncio.create_task(collector_health(source,audit,path=health_socket,
            state_directory=root/'health-state',peer_uid=os.getuid(),socket_gid=os.getgid(),
            stop=health_stop,ready=health_ready,interval=.05,probe_timeout=.1,
            native_sessions=sessions,team_id='T1'))
        resumed=NativeSession(binary,work,state,home,environment=environment,persist_empty=True)
        stop=asyncio.Event(); ready=asyncio.Event(); worker=None
        try:
            await asyncio.wait_for(health_ready.wait(),5)
            worker=asyncio.create_task(sandbox_service(resumed,worker_socket=root/'native-worker.sock',
                event_socket=event_socket,socket_state_directory=root/'worker-sockets',
                model_socket=root/'model.sock',model_port=port,stop=stop,ready=ready,
                audit_health_socket=health_socket,collector_uid=os.getuid(),inkbox_uid=os.getuid(),
                inkbox_gid=os.getgid()))
            await asyncio.wait_for(ready.wait(),20)
            self.assertEqual(resumed.thread,thread)
            self.assertEqual(await WorkerClient(root/'native-worker.sock',audit).session_identity('fixture'),thread)
        finally:
            stop.set(); health_stop.set()
            await asyncio.gather(*(task for task in (worker,health) if task is not None),return_exceptions=True)
            await sessions.close()

    @unittest.skipUnless(os.environ.get('MAPLE_TEST_CODEX_BINARY'),'Set the pinned Codex fixture binary')
    async def test_two_mapped_native_sessions_keep_inputs_and_restart_separate(self):
        from scripts.qualify_codex_session import user_texts
        from test_slack_coordination import Client
        await self.provision()
        sessions=await PostgresNativeUserSessions.open(self.secret('inkbox'),allow_insecure_loopback_fixture=True)
        receipts=await PostgresSlackReceipts.open(self.secret('inkbox'),team_id='T1',bot_id='B1',
            principal='alice@example.org',allow_insecure_loopback_fixture=True)
        audit=AuditLatch(Audit()); requests=asyncio.Queue(); release=asyncio.Event()
        socket_client=Client(); intake=SocketIntake(socket_client,receipts,audit,team_id='T1',bot_id='B1')
        async def model(request):
            await requests.put(await request.json())
            await release.wait()
            response=web.StreamResponse(headers={'Content-Type':'text/event-stream'})
            await response.prepare(request)
            event={'type':'response.completed','response':{'id':'fixture-response','object':'response',
                'status':'completed','model':'offline-test','output':[],
                'usage':{'input_tokens':1,'output_tokens':1,'total_tokens':2}}}
            await response.write(('data: '+json.dumps(event)+'\n\n').encode())
            await response.write_eof()
            return response
        app=web.Application(); app.router.add_post('/v1/responses',model)
        async def users_info(request):
            user=(await request.post())['user']
            return web.json_response({'ok':True,'user':{'id':user,'team_id':'T1','is_email_confirmed':True,
                'profile':{'email':{'U1':'alice@example.org','U2':'bob@example.org'}[user]}}})
        app.router.add_post('/api/users.info',users_info)
        runner=web.AppRunner(app); await runner.setup()
        site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
        port=site._server.sockets[0].getsockname()[1]
        binary=os.environ['MAPLE_TEST_CODEX_BINARY']; root=self.root
        environment={'HOME':str(root),'PATH':f'{Path(binary).parent}:/usr/bin:/bin','LANG':'C.UTF-8'}
        workers=[]; servers=[]; resumed=contender=coordinator_task=None
        factory_release=asyncio.Event()
        try:
            for name in ('alice','bob'):
                work=root/(name+'-work'); home=root/(name+'-home')
                work.mkdir(); home.mkdir(mode=0o700)
                (home/'config.toml').write_text(
                    'model_provider = "maple"\nmodel = "offline-test"\n'
                    '[model_providers.maple]\nname = "Maple"\n'
                    f'base_url = "http://127.0.0.1:{port}/v1"\nwire_api = "responses"\n'
                    'requires_openai_auth = false\n'
                    f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n')
                workers.append(NativeSession(binary,work,root/(name+'-state'),home,
                                             environment=environment,persist_empty=True))
            await asyncio.gather(*(worker.start() for worker in workers))
            threads=[worker.thread for worker in workers]
            self.assertNotEqual(threads[0],threads[1])
            await asyncio.gather(*(sessions.bind(email=name+'@example.org',team_id='T1',user_id=user,thread_id=thread)
                for name,user,thread in zip(('alice','bob'),('U1','U2'),threads)))
            contender=NativeSession(binary,workers[0].worktree,root/'alice-state',root/'alice-home',
                                    environment=environment,resume=threads[0],persist_empty=True)
            with self.assertRaisesRegex(NativeError,'still holds this session'):
                await contender.start()
            for name,worker in zip(('alice','bob'),workers):
                servers.append(await WorkerServer(worker).listen(root/(name+'-worker.sock')))
            clients=[WorkerClient(root/(name+'-worker.sock'),audit) for name in ('alice','bob')]
            contexts={}; factory_calls=[]
            async def factory(*,scope,principal,user_id,native_thread):
                index={'U1':0,'U2':1}[user_id]
                factory_calls.append(user_id)
                self.assertEqual(native_thread,threads[index])
                if user_id=='U1': await factory_release.wait()
                identity=SlackIdentity(audit,token='xoxb-fixture',team_id='T1',bot_id='B1',
                    principal=principal,endpoint=f'http://127.0.0.1:{port}/api/users.info',
                    allow_loopback_fixture=True)
                delivery=SlackDelivery(scope,audit,identity,clients[index],team_id='T1',bot_id='B1',
                                       principal=principal,native_sessions=sessions)
                contexts[user_id]=(scope,identity)
                return delivery
            workspace_identity=SlackIdentity(audit,token='xoxb-fixture',team_id='T1',bot_id='B1',principal=None,
                endpoint=f'http://127.0.0.1:{port}/api/users.info',allow_loopback_fixture=True)
            shared=SharedSlackDelivery(receipts,audit,workspace_identity,sessions,factory,
                                       team_id='T1',bot_id='B1',retry_delay=.05)
            coordinator=SlackCoordinator(intake,shared,audit,retry_delay=.05)
            coordinator_task=asyncio.create_task(coordinator.run())
            await asyncio.wait_for(coordinator.supervisor.connected.wait(),5)
            async def retain(name,user,event):
                raw=json.loads(frame(name+' '+event,'E'+name+event,'Ev'+name+event))
                raw['payload']['event'].update(user=user,channel='D'+user,ts=str(len(event))+'.'+('1' if name=='alice' else '2'))
                await socket_client.emit(json.dumps(raw))
            await retain('alice','U1','original'); await retain('bob','U2','original')
            originals={'alice':'[Message ID: u-0001; label the reply [Reply to: u-0001].]\nalice original','bob':'[Message ID: u-0001; label the reply [Reply to: u-0001].]\nbob original'}
            steers={'alice':'[Message ID: u-0002; label the reply [Reply to: u-0002].]\nalice steer','bob':'[Message ID: u-0002; label the reply [Reply to: u-0002].]\nbob steer'}
            async with asyncio.timeout(30):
                while True:
                    texts=user_texts(await requests.get())
                    if originals['bob'] in texts: break
            self.assertFalse(workers[0].active)
            factory_release.set()
            async with asyncio.timeout(30):
                while originals['alice'] not in user_texts(await requests.get()): pass
            turn_ids=[worker.active for worker in workers]
            self.assertTrue(all(turn_ids))
            await retain('alice','U1','steer'); await retain('bob','U2','steer')
            self.assertEqual(socket_client.acks,[{'envelope_id':'Ealiceoriginal'},{'envelope_id':'Eboboriginal'},
                                                 {'envelope_id':'Ealicesteer'},{'envelope_id':'Ebobsteer'}])
            scopes=[contexts[user][0] for user in ('U1','U2')]
            identities=[contexts[user][1] for user in ('U1','U2')]
            async with asyncio.timeout(20):
                while True:
                    counts=[len(await scope.bindings(turn,principal=name+'@example.org'))
                            for scope,name,turn in zip(scopes,('alice','bob'),turn_ids)]
                    if all(count>=2 for count in counts): break
                    await asyncio.sleep(.01)
            self.assertCountEqual(factory_calls,['U1','U2'])
            for scope,name,turn in zip(scopes,('alice','bob'),turn_ids):
                bindings=await scope.bindings(turn,principal=name+'@example.org')
                self.assertEqual([row[0] for row in bindings],['event:Ev'+name+'original','event:Ev'+name+'steer'])
            for scope,identity,name,user,turn in zip(scopes,identities,('alice','bob'),('U1','U2'),turn_ids):
                targets=await resolve_targets(scope,{'id':name+'-final','event':{
                    'type':'final_answer','turn_id':turn,'text':'fixture answer'}},audit,identity,
                    principal=name+'@example.org',team_id='T1',bot_id='B1')
                self.assertEqual({target.request.user_id for target in targets},{user})
                self.assertEqual({event for target in targets for event in target.event_ids},
                                 {'event:Ev'+name+'original','event:Ev'+name+'steer'})
            with self.assertRaises(InputDeferred):
                await clients[0].send('wrong session','wrong',expected_session=threads[1])
            release.set()
            observed=set()
            async with asyncio.timeout(30):
                while len(observed)<2:
                    texts=user_texts(await requests.get())
                    for name,other in (('alice','bob'),('bob','alice')):
                        if originals[name] in texts and steers[name] in texts:
                            self.assertFalse(any(text in texts for text in (originals[other],steers[other],'wrong session')))
                            observed.add(name)
            coordinator_task.cancel(); await asyncio.gather(coordinator_task,return_exceptions=True)
            coordinator_task=None
            self.assertTrue(workers[0].ready.is_set()); self.assertTrue(workers[1].ready.is_set())
            servers[0].close(); await servers[0].wait_closed(); servers[0]=None
            await workers[0].close()
            (root/'alice-state'/'session.json').unlink()
            saved=await sessions.lookup(email='alice@example.org',team_id='T1',user_id='U1')
            resumed=NativeSession(binary,workers[0].worktree,root/'alice-state',root/'alice-home',
                                  environment=environment,resume=saved,persist_empty=True)
            await resumed.start()
            self.assertEqual((resumed.thread,workers[1].thread),(threads[0],threads[1]))
        finally:
            release.set(); factory_release.set()
            if coordinator_task is not None:
                coordinator_task.cancel(); await asyncio.gather(coordinator_task,return_exceptions=True)
            for server in servers:
                if server is not None: server.close(); await server.wait_closed()
            await asyncio.gather(*(worker.close() for worker in workers),return_exceptions=True)
            if resumed is not None: await resumed.close()
            if contender is not None: await contender.close()
            await receipts.close(); await sessions.close(); await runner.cleanup()

    async def test_web_capture_policies_survive_postgres_reopen(self):
        import asyncpg
        await self.provision()
        body=b'fixture-web-content\x00'*(1024*1024//20)
        async def download(request): return web.Response(body=body)
        app=web.Application(); app.router.add_get('/download',download)
        runner=web.AppRunner(app); await runner.setup(); site=web.TCPSite(runner,'127.0.0.1',0)
        await site.start(); port=site._server.sockets[0].getsockname()[1]
        journal=await CheckBoxPostgresAudit.open(self.secret('audit_writer'),allow_insecure_loopback_fixture=True)
        audit_socket=self.root/'audit.sock'
        audit_server=await CheckBoxAuditServer(AuditLatch(journal),peer_uid=os.getuid()).listen(audit_socket)
        outbox=None; servers=[]
        try:
            outbox=await PostgresAuditOutbox.open(self.secret('inkbox'),
                CheckBoxAuditClient(audit_socket,peer_uid=os.getuid()),allow_insecure_loopback_fixture=True)
            audit=AuditLatch(outbox)
            for policy in ('metadata-v1','raw-v1'):
                path=self.root/(policy+'.sock')
                relay=WebReadRelay(audit,peer_uid=os.getuid(),principal='owner@example.org',
                                   allow_loopback_fixture=True,body_capture=policy)
                servers.append(await relay.listen(path))
                events=[event async for event in WebReadClient(path,peer_uid=os.getuid()).stream(
                    'fetch',f'http://127.0.0.1:{port}/download')]
                self.assertEqual(b''.join(event['data'] for event in events if event['type']=='chunk'),body)
            await outbox.close(); outbox=None
            await journal.close()
            reader=await asyncpg.connect(self.secret('audit_reader').read_text().strip())
            try:
                rows=await reader.fetch("SELECT raw FROM maple_checkbox_audit.observations "
                                        "WHERE kind='checkbox_observation' ORDER BY sequence")
            finally: await reader.close()
            observations=[json.loads(bytes(row['raw'])) for row in rows]
            parsed=[(row['kind'],json.loads(base64.b64decode(row['raw_base64'])),len(row['raw_base64']))
                    for row in observations]
            for policy in ('metadata-v1','raw-v1'):
                request=next(value for kind,value,_ in parsed if kind=='web_read_request'
                             and value['body_capture']==policy)
                call_id=request['call_id']
                chunks=[value for kind,value,_ in parsed if kind=='web_read_http_chunk' and value['call_id']==call_id]
                complete=next(value for kind,value,_ in parsed if kind=='web_read_http_complete'
                              and value['call_id']==call_id)
                self.assertEqual((complete['bytes'],complete['body_sha256']),
                                 (len(body),hashlib.sha256(body).hexdigest()))
                self.assertEqual(sum(chunk['bytes'] for chunk in chunks),len(body))
                if policy=='raw-v1':
                    self.assertEqual(b''.join(base64.b64decode(chunk['data_base64']) for chunk in chunks),body)
                else:
                    self.assertTrue(all('data_base64' not in chunk for chunk in chunks))
                    self.assertLess(sum(size for kind,value,size in parsed if value.get('call_id')==call_id),32768)
        finally:
            for server in servers: server.close(); await server.wait_closed()
            if outbox is not None: await outbox.close()
            audit_server.close(); await audit_server.wait_closed(); await journal.close(); await runner.cleanup()


    async def test_all_stores_open_together_and_audit_is_isolated(self):
        import asyncpg
        self.assertEqual(await self.provision(), self.layout)
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o700)
        self.assertEqual({p.name for p in self.output.iterdir()},
                         {'audit_writer.uri', 'audit_reader.uri', 'inkbox.uri', 'review.uri', 'scope_reader.uri'})
        for path in self.output.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        ink_uri = self.secret('inkbox').read_text().strip()
        reader_uri = self.secret('audit_reader').read_text().strip()
        writer_uri = self.secret('audit_writer').read_text().strip()
        review_uri = self.secret('review').read_text().strip()
        scope_uri = self.secret('scope_reader').read_text().strip()
        connection = await asyncpg.connect(ink_uri)
        try:
            self.assertIsNone(await connection.fetchval("SELECT to_regnamespace('maple_workspace_sync')"))
        finally:
            await connection.close()
        self.assertEqual(len({ink_uri, reader_uri, writer_uri, review_uri, scope_uri}), 5)
        for uri, database in ((ink_uri, self.layout['databases']['audit']),
                              (review_uri, self.layout['databases']['inkbox']),
                              (writer_uri, self.layout['databases']['inkbox']),
                              (reader_uri, self.layout['databases']['review']),
                              (scope_uri, self.layout['databases']['audit']),
                              (scope_uri, self.layout['databases']['review'])):
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await asyncpg.connect(uri, database=database)

        journal = await CheckBoxPostgresAudit.open(self.secret('audit_writer'), allow_insecure_loopback_fixture=True)
        audit_socket = self.root / 'audit.sock'
        server = await CheckBoxAuditServer(AuditLatch(journal), peer_uid=os.getuid()).listen(audit_socket)
        client = CheckBoxAuditClient(audit_socket, peer_uid=os.getuid())
        opened = []
        try:
            # Both owners use the same advisory-lock number and endpoint, so
            # simultaneous startup proves their outbox databases are distinct.
            ink_outbox = await PostgresAuditOutbox.open(self.secret('inkbox'), client,
                                                        allow_insecure_loopback_fixture=True)
            opened.append(ink_outbox)
            review_outbox = await PostgresAuditOutbox.open(self.secret('review'), client,
                                                           allow_insecure_loopback_fixture=True)
            opened.append(review_outbox)
            await ink_outbox.record('fixture_inkbox', b'inkbox raw\x00')
            await review_outbox.record('fixture_review', b'review raw\xff')
            audit = AuditLatch(ink_outbox)
            receipts = await PostgresSlackReceipts.open(self.secret('inkbox'), team_id='T1', bot_id='B1',
                principal='owner@example.org', allow_insecure_loopback_fixture=True)
            opened.append(receipts)
            inbox = await PostgresWorkerEventInbox.open(self.secret('inkbox'), audit, principal='owner@example.org',
                                                         allow_insecure_loopback_fixture=True)
            opened.append(inbox)
            replies = await PostgresSlackReplyOutbox.open(self.secret('inkbox'), audit, team_id='T1', bot_id='B1',
                principal='owner@example.org', allow_insecure_loopback_fixture=True)
            opened.append(replies)
            native = await PostgresNativeUserSessions.open(self.secret('inkbox'),allow_insecure_loopback_fixture=True)
            opened.append(native)
            await native.bind(email='owner@example.org',team_id='T1',user_id='U1',thread_id=str(uuid.uuid4()))
            ledger = await PostgresSessionLedger.open(self.secret('inkbox'), audit, principal='owner@example.org',
                                                       native_sessions=native,team_id='T1',
                                                       allow_insecure_loopback_fixture=True)
            opened.append(ledger)
            repository = GitHubRepository(audit, Loader(audit), CheckBox(), owner='owner', repository='workspace',
                token='fixture-secret', origin='http://127.0.0.1:1', allow_loopback_fixture=True)
            for queue in ('workspace', 'requirements'):
                github = await PostgresGitHubOutbox.open(self.secret('inkbox'), repository, audit,
                    principal='owner@example.org', queue=queue, allow_insecure_loopback_fixture=True)
                opened.append(github)
                await github.enqueue(request_id=queue, method='GET', path='issues/1', body=b'')
            raw = frame('fixture original')
            await receipts.ingest(raw, team_id='T1', bot_id='B1')
            session = await ledger.record_user_message('Ev1', 'fixture original')
            scope=await PostgresReviewScopeResolver(self.secret('scope_reader'),team_id='T1',
                allow_insecure_loopback_fixture=True).resolve('owner@example.org')
            self.assertEqual(scope.session,session)
            scoped=await asyncpg.connect(scope_uri)
            try:
                for table in ('native_user_sessions','audit_scopes','events'):
                    await scoped.fetchval(f'SELECT count(*) FROM maple_session_ledger.{table}')
                    with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                        await scoped.execute(f'DELETE FROM maple_session_ledger.{table}')
                with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                    await scoped.fetch('SELECT * FROM maple_slack_receipts.requests')
            finally: await scoped.close()
            history = await PostgresSessionAuditReader.capture(self.secret('audit_reader'), audit,
                principal='owner@example.org', session_id=session, allow_insecure_loopback_fixture=True)
            context = await history.initial_context()
            self.assertEqual(base64.b64decode(context['chat'][0]['content_base64']), b'fixture original')
            self.assertEqual((await receipts.pending())[0][1], raw)
            reader = await asyncpg.connect(reader_uri)
            try:
                rows = await reader.fetch("SELECT raw FROM maple_checkbox_audit.observations "
                                          "WHERE kind='checkbox_observation' ORDER BY sequence")
                records = [json.loads(bytes(row['raw'])) for row in rows]
                retained = {(item['kind'], base64.b64decode(item['raw_base64'])) for item in records}
                self.assertIn(('fixture_inkbox', b'inkbox raw\x00'), retained)
                self.assertIn(('fixture_review', b'review raw\xff'), retained)
                with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                    await reader.execute("INSERT INTO maple_checkbox_audit.observations(observed_ns,kind,raw) "
                                         "VALUES(1,'fixture','')")
            finally:
                await reader.close()
        finally:
            for item in reversed(opened):
                await item.close()
            server.close()
            await server.wait_closed()
            await journal.close()

        # Reopening does not replace retained state or rebind it to a different actor.
        reopened = await PostgresSlackReceipts.open(self.secret('inkbox'), team_id='T1', bot_id='B1',
            principal='owner@example.org', allow_insecure_loopback_fixture=True)
        try:
            self.assertEqual((await reopened.pending())[0][1], raw)
        finally:
            await reopened.close()

    async def test_existing_role_stops_before_creating_other_resources(self):
        role = self.layout['roles']['inkbox']
        await self.admin.execute(f'CREATE ROLE "{role}" NOLOGIN')
        self.collision_role_owned = True
        with self.assertRaises(FileExistsError):
            await bootstrap(self.admin_secret, name=self.name, output_directory=self.output,
                            allow_insecure_loopback_fixture=True)
        self.assertFalse(self.output.exists())
        self.assertFalse(await self.admin.fetchval('SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname=ANY($1::text[]))',
                                                   list(self.layout['databases'].values())))
        self.assertFalse(await self.admin.fetchval('SELECT rolcanlogin FROM pg_roles WHERE rolname=$1', role))

    async def test_existing_secret_directory_is_not_overwritten(self):
        self.output.mkdir(mode=0o700)
        marker = self.output / 'marker'
        marker.write_text('retain', encoding='ascii')
        with self.assertRaises(FileExistsError):
            await bootstrap(self.admin_secret, name=self.name, output_directory=self.output,
                            allow_insecure_loopback_fixture=True)
        self.assertEqual(marker.read_text(encoding='ascii'), 'retain')
        self.assertFalse(await self.admin.fetchval('SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=ANY($1::text[]))',
                                                   list(self.layout['roles'].values())))

    async def test_partial_failure_preserves_credentials_and_refuses_automatic_recreation(self):
        import asyncpg
        with patch('maple.postgres_bootstrap._state_grants', side_effect=RuntimeError('fixture failure')):
            with self.assertRaises(RuntimeError):
                await self.provision()
        before = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in self.output.iterdir()}
        self.assertEqual(len(before), 5)
        self.assertTrue(await self.admin.fetchval('SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname=$1)',
                                                  self.layout['databases']['audit']))
        self.assertTrue(await self.admin.fetchval('SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname=$1)',
                                                  self.layout['databases']['inkbox']))
        self.assertFalse(await self.admin.fetchval('SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname=$1)',
                                                   self.layout['databases']['review']))
        owner = await asyncpg.connect(os.environ['MAPLE_TEST_PG_ADMIN'], database=self.layout['databases']['inkbox'])
        try:
            self.assertFalse(await owner.fetchval("SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname='maple_slack_receipts')"))
        finally:
            await owner.close()
        with self.assertRaises(FileExistsError):
            await bootstrap(self.admin_secret, name=self.name, output_directory=self.output,
                            allow_insecure_loopback_fixture=True)
        self.assertEqual(before, {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                                  for path in self.output.iterdir()})


class PostgresBootstrapInputTest(unittest.TestCase):
    def test_names_reject_sql_and_unbounded_identifiers(self):
        for name in ('', 'UPPER', 'a-b', 'a;drop', 'x' * 25, '1first'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                names(name)
