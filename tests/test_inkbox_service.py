"""Exercise InkBox configuration with protected fixture credentials and peers."""

import asyncio
import base64
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import socket
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock, patch

from aiohttp import ClientSession, web

from maple.audit_journal import AuditJournal
from maple.decision_notes import DecisionNoteClient
from maple.mediation import EffectUncertain
from maple.github_relay import GitHubRelayClient, GitHubRelayUncertain
from maple.github_outbox import GitHubOutbox
from maple.inkbox_runtime import InkBoxRuntime
from maple.rules_snapshot import RulesUnavailable
from maple.slack_receipts import SlackReceipts
from maple.slack_reply_outbox import SlackReplyOutbox
from maple.trusted_secret import read_secret
from maple.worker_event_inbox import WorkerEventInbox
from scripts.run_inkbox_service import run as run_service
import test_checkbox_service as fixture_module


class FixtureReceipts(SlackReceipts):
    async def close(self):
        super().close()


class FixtureInbox(WorkerEventInbox):
    async def close(self):
        super().close()


class FixtureOutbox(SlackReplyOutbox):
    async def close(self):
        super().close()

    async def reconcile_normalized_replies(self):
        pass


class FixtureGitHubOutbox(GitHubOutbox):
    async def close(self):
        super().close()


async def run(args, stop, *, github_outbox=None):
    """Use local stores for backend-independent service tests."""
    async def open_receipts(path, **_):
        return FixtureReceipts(Path(path))

    async def open_inbox(path, audit, *, principal, **_):
        return FixtureInbox(Path(path),audit,principal=principal)

    async def open_outbox(path, audit, *, principal, team_id, bot_id, **_):
        return FixtureOutbox(Path(path),audit,principal=principal,team_id=team_id,bot_id=bot_id)

    async def open_github(path, repository, audit, *, principal, **_):
        return FixtureGitHubOutbox(Path(path),repository,audit,principal=principal)

    with patch('scripts.run_inkbox_service.PostgresSlackReceipts.open',new=open_receipts), \
         patch('scripts.run_inkbox_service.PostgresWorkerEventInbox.open',new=open_inbox), \
         patch('scripts.run_inkbox_service.PostgresSlackReplyOutbox.open',new=open_outbox), \
         patch('scripts.run_inkbox_service.PostgresGitHubOutbox.open',new=github_outbox or open_github):
        return await run_service(args,stop)


class InkBoxServiceTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.fixture=fixture_module.Fixture(self.root)
        self.missing_pull=False; self.clients=[]; self.socket_connected=asyncio.Event()
        async def route(request):
            if request.headers.get('Authorization')!='token fixture-rules': return web.Response(status=403)
            facts=self.fixture.facts
            if request.path.endswith('/branches/main'): return web.json_response(facts['branch_record'])
            if request.path.endswith('/pull'):
                return web.Response(status=404) if self.missing_pull else web.json_response(facts['pull'])
            if '/git/commits/' in request.path: return web.json_response(facts['merge_commit'])
            if request.path.endswith('/reviews'):
                return web.json_response(facts['reviews'] if request.query.get('page')=='1' else [])
            return web.Response(status=404)
        async def socket_peer(request):
            connection=web.WebSocketResponse(); await connection.prepare(request)
            self.socket_connected.set(); await connection.send_json({'type':'hello'})
            try:
                async for _ in connection: pass
            finally: await connection.close()
            return connection
        app=web.Application(); app.router.add_get('/socket',socket_peer); app.router.add_get('/{path:.*}',route)
        self.runner=web.AppRunner(app); await self.runner.setup()
        site=web.TCPSite(self.runner,'127.0.0.1',0); await site.start()
        self.port=site._server.sockets[0].getsockname()[1]
        secrets=self.root/'secrets'; secrets.mkdir(mode=0o700)
        for name,value in (('app','xapp-fixture'),('bot','xoxb-fixture'),
                           ('rules','fixture-rules'),('model','fixture-model')):
            path=secrets/name; path.write_text(value+'\n'); path.chmod(0o600)
        evidence_dir=self.root/'published'; evidence_dir.mkdir(mode=0o750); evidence_dir.chmod(0o2750)
        self.args=types.SimpleNamespace(app_token_file=str(secrets/'app'),bot_token_file=str(secrets/'bot'),
            rules_token_file=str(secrets/'rules'),model_token_file=str(secrets/'model'),principal='owner@example.org',
            audit_directory=str(self.root/'audit'),receipt_postgres_secret_file=str(self.root/'receipts'),
            inbox_postgres_secret_file=str(self.root/'inbox'),reply_postgres_secret_file=str(self.root/'outbox'),
            rules_origin=f'http://127.0.0.1:{self.port}',rules_owner='owner',rules_repository='rules',
            rules_branch='main',rules_repository_id=10,human_reviewer_id=[1],rules_cache=str(self.fixture.repo),
            evidence_directory=str(evidence_dir),checkbox_gid=os.getgid(),checkbox_uid=os.getuid()+1,
            checkbox_socket=str(self.root/'check.sock'),responses_endpoint='http://127.0.0.1:1/v1/responses',
            allow_loopback_fixture=True,team_id='T1',bot_id='B1',worker_socket=str(self.root/'worker.sock'),
            event_socket=str(self.root/'events.sock'),composer_socket=str(self.root/'chat.sock'),
            identity_endpoint=f'http://127.0.0.1:{self.port}/api/users.info',
            reply_endpoint=f'http://127.0.0.1:{self.port}/api/chat.postMessage',
            socket_state_directory=str(self.root/'socket-state'),audit_socket=str(self.root/'audit.sock'),
            model_socket=str(self.root/'model.sock'),refresh_interval=30.0,
            health_socket=str(self.root/'health.sock'),health_state_directory=str(self.root/'health-state'),
            sandbox_uid=os.getuid(),sandbox_gid=os.getgid())
        clients=self.clients
        class Web:
            def __init__(self,*,token,proxy): self.proxy=proxy
        class Socket:
            def __init__(self,*,app_token,web_client,proxy):
                self.web_client,self.proxy,self.closed=web_client,proxy,False
                self.on_message_listeners=[]; self.message_listeners=[]; self.socket_mode_request_listeners=[]
                self.connected=asyncio.Event(); clients.append(self)
            async def connect(self): self.connected.set()
            async def close(self): self.closed=True
            async def send_socket_mode_response(self,value): pass
        self.modules={name:types.ModuleType(name) for name in ('slack_sdk','slack_sdk.socket_mode',
            'slack_sdk.socket_mode.aiohttp','slack_sdk.web','slack_sdk.web.async_client')}
        self.modules['slack_sdk.socket_mode.aiohttp'].SocketModeClient=Socket
        self.modules['slack_sdk.web.async_client'].AsyncWebClient=Web

    async def asyncTearDown(self): await self.runner.cleanup()

    async def test_unapproved_policy_never_connects_slack_or_opens_listeners(self):
        self.missing_pull=True
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'):
            with self.assertRaises(RulesUnavailable): await run(self.args,asyncio.Event())
        self.assertTrue(self.clients[0].closed); self.assertFalse(self.clients[0].connected.is_set())
        self.assertFalse(any((self.root/name).exists() for name in ('audit.sock','model.sock')))
        journal=AuditJournal(self.root/'audit'); receipts=SlackReceipts(self.root/'receipts')
        receipts.close(); await journal.close()

    async def test_slack_worker_clients_use_the_configured_sandbox_uid(self):
        captured=[]
        async def inspect(runtime,stop): captured.append(runtime)
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'), \
             patch.object(InkBoxRuntime,'run',new=inspect):
            await run(self.args,asyncio.Event())
        slack=captured[0].slack
        self.assertEqual(slack.coordinator.delivery.worker.peer_uid,self.args.sandbox_uid)
        self.assertEqual(slack.event_collector.source.peer_uid,self.args.sandbox_uid)
        self.assertIsNone(slack.question_supervisor); self.assertIsNone(slack.question_notice_supervisor)

    async def test_model_disclosure_capture_setting_reaches_trusted_model(self):
        captured=[]
        async def inspect(runtime,stop):
            captured.append((runtime.model_relay.model.model_audit_capture,
                             runtime.agent_model_relay.model.model_audit_capture))
        self.args.model_audit_capture='raw-v1'
        self.args.agent_model_socket=str(self.root/'governance-model.sock')
        self.args.agent_model_uid=os.getuid()+2; self.args.agent_model_gid=os.getgid()+2
        self.args.agent_model_name='fixture'
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'), \
             patch.object(InkBoxRuntime,'run',new=inspect):
            await run(self.args,asyncio.Event())
        self.assertEqual(captured,[('raw-v1','raw-v1')])

    async def test_agent_model_is_assembled(self):
        captured=[]
        async def inspect(runtime,stop): captured.append(runtime)
        self.args.agent_model_socket=str(self.root/'governance-model.sock')
        self.args.agent_model_uid=os.getuid()+2; self.args.agent_model_gid=os.getgid()+2
        self.args.agent_model_name='fixture'
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'), \
             patch.object(InkBoxRuntime,'run',new=inspect):
            await run(self.args,asyncio.Event())
        self.assertIsNotNone(captured[0].agent_model_relay)

    def test_cli_no_longer_exposes_the_legacy_gateway(self):
        from scripts.run_inkbox_service import main
        argv=['run_inkbox_service']
        for name in ('app-token-file','bot-token-file','rules-token-file','model-token-file',
                     'socket-state-directory','rules-origin','rules-owner','rules-repository','rules-branch',
                     'responses-endpoint','team-id','bot-id','principal','worker-socket','event-socket',
                     'composer-socket','checkbox-socket','model-socket','health-socket','health-state-directory'):
            argv.extend(('--'+name,'fixture'))
        for name in ('rules-repository-id','checkbox-uid','checkbox-gid','sandbox-uid','sandbox-gid'):
            argv.extend(('--'+name,'10001'))
        argv.extend(('--human-reviewer-id','100'))
        with patch.object(sys,'argv',argv), patch('scripts.run_inkbox_service._main',new_callable=Mock) as run, \
             patch('scripts.run_inkbox_service.asyncio.run'):
            self.assertEqual(main(),0)
        args=run.call_args.args[0]
        self.assertFalse(hasattr(args,'gateway_socket'))
        self.assertFalse(hasattr(args,'governor_model'))
        self.assertFalse(hasattr(args,'governor_endpoint'))
        import io
        with patch.object(sys,'argv',argv+['--gateway-socket','/old.sock']), \
             patch.object(sys,'stderr',new_callable=io.StringIO), self.assertRaises(SystemExit) as rejected:
            main()
        self.assertEqual(rejected.exception.code,2)

    async def test_web_body_capture_setting_reaches_web_relay(self):
        captured=[]
        async def inspect(runtime,stop): captured.append(runtime.web_relay.body_capture)
        self.args.web_socket=str(self.root/'web.sock'); self.args.web_body_capture='raw-v1'
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'), \
             patch.object(InkBoxRuntime,'run',new=inspect):
            await run(self.args,asyncio.Event())
        self.assertEqual(captured,['raw-v1'])

    async def test_native_session_mapping_is_wired_into_slack_delivery(self):
        captured=[]
        class Sessions:
            def __init__(self): self.closed=False
            async def bind(self,**kwargs): pass
            async def lookup(self,**kwargs): return None
            async def close(self): self.closed=True
        sessions=Sessions()
        async def open_sessions(path,**kwargs):
            self.assertEqual(path,'fixture-session-secret')
            return sessions
        async def inspect(runtime,stop): captured.append(runtime.slack.coordinator.delivery.native_sessions)
        self.args.native_session_postgres_secret_file='fixture-session-secret'
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'), \
             patch('scripts.run_inkbox_service.PostgresNativeUserSessions.open',new=open_sessions), \
             patch.object(InkBoxRuntime,'run',new=inspect):
            await run(self.args,asyncio.Event())
        self.assertEqual(captured,[sessions]); self.assertTrue(sessions.closed)

    async def test_terminal_admission_shares_the_slack_delivery_owner(self):
        captured=[]
        async def inspect(runtime,stop): captured.append(runtime)
        self.args.terminal_socket=str(self.root/'terminal.sock')
        self.args.terminal_peer_uid=os.getuid()+10; self.args.terminal_socket_gid=os.getgid()+10
        self.args.slack_pause_socket=str(self.root/'pause.sock')
        self.args.slack_pause_peer_uid=os.getuid()+11; self.args.slack_pause_gid=os.getgid()+11
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'), \
             patch.object(InkBoxRuntime,'run',new=inspect):
            await run(self.args,asyncio.Event())
        self.assertIs(captured[0].terminal_connection.delivery,captured[0].slack.coordinator.delivery)
        self.assertIs(captured[0].slack_pause_control.terminal,captured[0].terminal_connection)

    async def test_slack_terminal_pane_shares_identity_and_starts_on_loopback(self):
        if os.geteuid()!=0 and os.getgid()+10 not in os.getgroups():
            self.skipTest('The real terminal socket needs a supplementary fixture group')
        with socket.socket() as probe:
            probe.bind(('127.0.0.1',0)); port=probe.getsockname()[1]
        key=self.root/'secrets'/'terminal-audit'
        key.write_text(base64.b64encode(b'k'*32).decode()); key.chmod(0o600)
        self.args.terminal_socket=str(self.root/'terminal.sock')
        self.args.terminal_peer_uid=os.getuid()+10; self.args.terminal_socket_gid=os.getgid()+10
        self.args.terminal_web_origin='https://terminal.example'; self.args.terminal_web_port=port
        self.args.terminal_web_session_id='owner'; self.args.terminal_audit_key_file=str(key)
        observed=[]; captured=[]; original_run=InkBoxRuntime.run
        async def inspect(runtime,stop):
            captured.append(runtime)
            slack=runtime.slack
            self.assertIs(slack.terminal_events.handoff.identity,slack.coordinator.delivery.verify)
            entity=slack.reply_supervisor.dispatcher.reply.terminal_metadata['entities'][0]
            self.assertEqual(entity['url'],'https://terminal.example/terminal/owner')
            await original_run(runtime,stop)
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'), \
             patch.object(InkBoxRuntime,'run',new=inspect):
            stop=asyncio.Event(); task=asyncio.create_task(run(self.args,stop))
            try:
                async with asyncio.timeout(5):
                    while not self.clients or not self.clients[0].connected.is_set():
                        if task.done(): await task
                        await asyncio.sleep(.02)
                async with ClientSession() as client:
                    async with client.get(f'http://127.0.0.1:{port}/terminal/owner') as response:
                        observed.append((response.status,await response.text()))
            finally:
                stop.set(); await asyncio.wait_for(task,5)
        self.assertEqual(observed[0][0],200)
        self.assertIn('Live native terminal',observed[0][1])

    async def test_slack_terminal_requires_complete_configuration(self):
        self.args.terminal_web_origin='https://terminal.example'
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'):
            with self.assertRaisesRegex(ValueError,'configured together'): await run(self.args,asyncio.Event())

    async def test_terminal_http_never_starts_when_rules_are_unapproved(self):
        with socket.socket() as probe:
            probe.bind(('127.0.0.1',0)); port=probe.getsockname()[1]
        key=self.root/'secrets'/'terminal-audit'
        key.write_text(base64.b64encode(b'k'*32).decode()); key.chmod(0o600)
        self.args.terminal_socket=str(self.root/'terminal.sock')
        self.args.terminal_peer_uid=os.getuid()+10; self.args.terminal_socket_gid=os.getgid()+10
        self.args.terminal_web_origin='https://terminal.example'; self.args.terminal_web_port=port
        self.args.terminal_web_session_id='owner'; self.args.terminal_audit_key_file=str(key)
        self.missing_pull=True
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'):
            with self.assertRaises(RulesUnavailable): await run(self.args,asyncio.Event())
        with socket.socket() as probe:
            self.assertNotEqual(probe.connect_ex(('127.0.0.1',port)),0)

    async def test_slack_questions_are_opt_in_and_bind_the_sandbox_peer(self):
        captured=[]
        async def inspect(runtime,stop): captured.append(runtime)
        self.args.enable_slack_questions=True
        self.args.modal_endpoint=f'http://127.0.0.1:{self.port}/api/views.open'
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'), \
             patch.object(InkBoxRuntime,'run',new=inspect):
            await run(self.args,asyncio.Event())
        slack=captured[0].slack
        self.assertIsNotNone(slack.question_supervisor); self.assertIsNotNone(slack.question_notice_supervisor)
        self.assertEqual(slack.question_supervisor.answer.worker.peer_uid,self.args.sandbox_uid)
        self.assertEqual(slack.question_supervisor.click.modal.endpoint,self.args.modal_endpoint)

    async def test_slack_questions_reject_an_untrusted_modal_endpoint(self):
        self.args.enable_slack_questions=True; self.args.modal_endpoint='https://example.invalid/api/views.open'
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'):
            with self.assertRaises(ValueError): await run(self.args,asyncio.Event())

    async def test_audit_storage_modes_cannot_be_combined(self):
        self.args.postgres_audit_socket=str(self.root/'postgres.sock')
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'):
            with self.assertRaises(ValueError): await run(self.args,asyncio.Event())
        self.assertEqual(self.clients,[])

    async def test_workspace_object_refresh_requires_complete_governed_configuration(self):
        self.args.workspace_objects_directory=str(self.root/'objects')
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'):
            with self.assertRaisesRegex(ValueError,'Workspace object refresh'):
                await run(self.args,asyncio.Event())
            del self.args.workspace_objects_directory
            self.args.workspace_objects_fixture_remote='file:///tmp/example'
            with self.assertRaisesRegex(ValueError,'fixture workspace remote'):
                await run(self.args,asyncio.Event())
        self.assertEqual(self.clients,[])

    async def test_workspace_object_refresh_binds_github_and_authenticated_worker(self):
        self.args.github_token_file=self.args.rules_token_file
        self.args.github_owner='owner'; self.args.github_repository='workspace'
        self.args.github_socket=str(self.root/'github.sock')
        self.args.github_outbox_postgres_secret_file=str(self.root/'github-outbox')
        self.args.workspace_objects_directory=str(self.root/'objects')
        captured=[]
        async def inspect(runtime,stop): captured.append(runtime)
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'), \
             patch.object(InkBoxRuntime,'run',new=inspect):
            await run(self.args,asyncio.Event())
        runtime=captured[0]; supervisor=runtime.workspace_objects_supervisor
        self.assertIs(supervisor.coordinator.fetcher.repository,runtime.github_relay.repository)
        self.assertEqual(supervisor.coordinator.worker.path,self.args.worker_socket)
        self.assertEqual(supervisor.coordinator.worker.peer_uid,self.args.sandbox_uid)

    async def test_session_note_configuration_is_fixture_only_and_started_with_slack(self):
        self.args.session_ledger_postgres_secret_file=str(self.root/'fixture-postgres')
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'):
            with self.assertRaises(ValueError): await run(self.args,asyncio.Event())
        self.assertEqual(self.clients,[])
        self.args.note_socket=str(self.root/'notes.sock')
        live=types.SimpleNamespace(**vars(self.args))
        live.allow_loopback_fixture=False
        live.audit_directory=live.audit_socket=None
        live.postgres_audit_socket=str(self.root/'postgres.sock')
        live.audit_outbox_postgres_secret_file=str(self.root/'postgres-audit.uri')
        live.native_session_postgres_secret_file=str(self.root/'postgres-native.uri')
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'):
            with self.assertRaisesRegex(ValueError,'Session lifecycle is not yet qualified'):
                await run(live,asyncio.Event())
        self.assertEqual(self.clients,[])
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'):
            with self.assertRaisesRegex(ValueError,'native-session mapping'): await run(self.args,asyncio.Event())
        self.args.native_session_postgres_secret_file=str(self.root/'fixture-native-postgres')
        opened=[]
        class Sessions:
            async def lookup(sessions,**kwargs): return None
            async def lookup_principal(sessions,**kwargs): return None
            async def bind(sessions,**kwargs): return None
            async def close(sessions): pass
        native=Sessions()
        async def open_native(secret,*,allow_insecure_loopback_fixture): return native
        class Ledger:
            def __init__(ledger,audit,principal):
                ledger.audit=audit; ledger.principal=principal; ledger.team_id='T1'
                ledger.native_sessions=native; ledger.closed=False
            async def record_user_message(ledger,*args): pass
            async def record_tool_activity(ledger,*args): pass
            async def prepare_reply(ledger,*args): pass
            async def record_reply(ledger,*args): pass
            async def review_session_for_reply(ledger,*args): raise AssertionError('no reply expected')
            async def record_note(ledger,*args): raise AssertionError('no verified session')
            async def current_session(ledger): raise ValueError('no verified session')
            async def retrospective_for_goal(ledger,*args): raise ValueError('no verified session')
            async def close(ledger): ledger.closed=True
        async def open_ledger(secret,audit,*,principal,native_sessions,team_id,allow_insecure_loopback_fixture):
            self.assertEqual(secret,self.args.session_ledger_postgres_secret_file)
            self.assertIs(native_sessions,native); self.assertEqual(team_id,'T1')
            self.assertTrue(allow_insecure_loopback_fixture)
            ledger=Ledger(audit,principal); opened.append(ledger); return ledger
        stop=asyncio.Event()
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'), \
             patch('scripts.run_inkbox_service.PostgresNativeUserSessions.open',side_effect=open_native), \
             patch('scripts.run_inkbox_service.PostgresSessionLedger.open',side_effect=open_ledger):
            task=asyncio.create_task(run(self.args,stop))
            try:
                async with asyncio.timeout(8):
                    while not self.clients or not self.clients[0].connected.is_set():
                        if task.done(): await task
                        await asyncio.sleep(.02)
                path=Path(self.args.note_socket); self.assertTrue(path.is_socket())
                raw=json.dumps({'kind':'decision_note','action':'inspect','reason':'check','evidence':[]}).encode()
                with self.assertRaises(EffectUncertain):
                    await DecisionNoteClient(path,peer_uid=os.getuid()).record('a'*32,raw)
            finally:
                stop.set(); await asyncio.wait_for(task,5)
        self.assertTrue(opened[0].closed); self.assertFalse(path.exists())

    async def test_legacy_receipt_directory_requires_offline_import(self):
        self.args.receipt_directory=str(self.root/'legacy')
        for password_file in (None, str(self.root/'postgres-uri')):
            with self.subTest(postgres=bool(password_file)):
                self.args.receipt_postgres_secret_file=password_file
                with self.assertRaisesRegex(ValueError,'migrate_sqlite_slack_receipts'):
                    await run_service(self.args,asyncio.Event())
        self.assertFalse((self.root/'legacy').exists())
        self.assertEqual(self.clients,[])

    async def test_missing_postgres_receipt_configuration_is_rejected(self):
        self.args.receipt_postgres_secret_file=None
        with self.assertRaisesRegex(ValueError,'Configure --receipt-postgres-secret-file'):
            await run_service(self.args,asyncio.Event())
        self.assertEqual(self.clients,[])

    async def test_legacy_reply_outbox_requires_offline_import(self):
        self.args.outbox_directory=str(self.root/'legacy-outbox')
        with self.assertRaisesRegex(ValueError,'migrate_sqlite_slack_outbox'):
            await run_service(self.args,asyncio.Event())
        self.assertFalse((self.root/'legacy-outbox').exists())
        self.assertEqual(self.clients,[])

    async def test_legacy_worker_inbox_requires_offline_import(self):
        self.args.inbox_directory=str(self.root/'legacy-inbox')
        with self.assertRaisesRegex(ValueError,'migrate_sqlite_worker_inbox'):
            await run_service(self.args,asyncio.Event())
        self.assertFalse((self.root/'legacy-inbox').exists())
        self.assertEqual(self.clients,[])

    async def test_normal_inkbox_rejects_legacy_audit_state_before_startup(self):
        self.args.allow_loopback_fixture=False
        journal=Path(self.args.audit_directory)
        journal.mkdir()
        snapshot=journal/'audit.sqlite3'
        snapshot.write_bytes(b'preserved legacy journal')
        with self.assertRaisesRegex(ValueError,'Reconcile and archive'):
            await run_service(self.args,asyncio.Event())
        self.assertEqual(snapshot.read_bytes(),b'preserved legacy journal')
        self.assertFalse(Path(self.args.audit_socket).exists())
        self.assertEqual(self.clients,[])

    async def test_normal_inkbox_requires_durable_outbox_with_remote_audit(self):
        self.args.allow_loopback_fixture=False
        self.args.audit_directory=self.args.audit_socket=None
        self.args.postgres_audit_socket=str(self.root/'postgres.sock')
        with self.assertRaisesRegex(ValueError,'audit-outbox-postgres-secret-file'):
            await run_service(self.args,asyncio.Event())
        self.assertEqual(self.clients,[])

    async def test_postgres_outbox_requires_postgres_audit_socket(self):
        self.args.audit_outbox_postgres_secret_file=str(self.root/'postgres-uri')
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'):
            with self.assertRaises(ValueError): await run(self.args,asyncio.Event())
        self.assertEqual(self.clients,[])

    async def test_configured_service_publishes_before_connecting_and_shuts_down(self):
        stop=asyncio.Event()
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'):
            task=asyncio.create_task(run(self.args,stop))
            try:
                async with asyncio.timeout(5):
                    while not self.clients or not self.clients[0].connected.is_set():
                        if task.done(): await task
                        await asyncio.sleep(.02)
                published=self.root/'published'/'evidence.json'
                self.assertEqual(json.loads(published.read_text())['pull']['merge_commit_sha'],
                                 self.fixture.facts['pull']['merge_commit_sha'])
                self.assertTrue(all((self.root/name).is_socket() for name in ('audit.sock','model.sock')))
            finally:
                stop.set(); await asyncio.wait_for(task,5)
        self.assertTrue(self.clients[0].closed)
        self.assertIsNone(self.clients[0].proxy); self.assertIsNone(self.clients[0].web_client.proxy)
        self.assertFalse(any((self.root/name).exists() for name in ('audit.sock','model.sock')))

    async def test_optional_github_configuration_is_fail_closed_and_supervised(self):
        self.args.github_token_file=self.args.rules_token_file
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'):
            with self.assertRaises(ValueError): await run(self.args,asyncio.Event())
        self.assertEqual(self.clients,[])

        self.args.github_owner='owner'; self.args.github_repository='rules'
        self.args.github_socket=str(self.root/'github.sock')
        self.args.github_outbox_postgres_secret_file=str(self.root/'github-outbox')
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'):
            with self.assertRaises(ValueError): await run(self.args,asyncio.Event())
        self.assertEqual(self.clients,[])
        self.args.github_repository='workspace'; self.args.github_origin=f'http://127.0.0.1:{self.port}'
        stop=asyncio.Event()
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'):
            task=asyncio.create_task(run(self.args,stop))
            try:
                async with asyncio.timeout(5):
                    while not self.clients or not self.clients[0].connected.is_set():
                        if task.done(): await task
                        await asyncio.sleep(.02)
                # An unavailable CheckBox leaves the retained request pending,
                # without permitting a GitHub effect or inventing a denial.
                with patch('maple.github_relay._RESULT_TIMEOUT',.5):
                    with self.assertRaises(GitHubRelayUncertain):
                        await GitHubRelayClient(self.args.github_socket).request(
                            method='GET',path='contents/a',body=b'',justification=b'')
            finally:
                stop.set(); await asyncio.wait_for(task,5)
        self.assertFalse((self.root/'github.sock').exists())

    async def test_incomplete_gh_configuration_is_rejected_before_connecting(self):
        self.args.gh_command_socket=str(self.root/'gh.sock')
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'):
            with self.assertRaises(ValueError): await run(self.args,asyncio.Event())
        self.assertEqual(self.clients,[])

    async def test_complete_gh_configuration_shares_the_workspace_outbox(self):
        self.args.github_token_file=self.args.rules_token_file
        self.args.github_owner='owner'; self.args.github_repository='workspace'
        self.args.github_socket=str(self.root/'github.sock')
        self.args.github_outbox_postgres_secret_file=str(self.root/'github-outbox')
        self.args.gh_command_socket=str(self.root/'gh.sock')
        self.args.gh_executor_socket=str(self.root/'executor.sock')
        self.args.gh_executor_relay_socket=str(self.root/'executor-relay.sock')
        self.args.gh_executor_uid=10003; self.args.gh_executor_gid=10012
        self.args.gh_executor_gid=self.args.checkbox_gid
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'):
            with self.assertRaises(ValueError): await run(self.args,asyncio.Event())
        self.assertEqual(self.clients,[])
        self.args.gh_executor_gid=10012
        captured=[]
        async def inspect(runtime,stop): captured.append(runtime)
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'), \
                patch.object(InkBoxRuntime,'run',new=inspect):
            await run(self.args,asyncio.Event())
        runtime=captured[0]
        self.assertIs(runtime.gh_executor_relay.repository,runtime.github_relay.repository)
        self.assertIs(runtime.gh_executor_relay.outbox,runtime.github_relay.outbox)
        self.assertEqual(runtime.gh_command_gateway.executor.peer_uid,10003)

    async def test_rules_gh_route_uses_the_same_protected_repository_and_outbox(self):
        self.args.github_token_file=self.args.rules_token_file
        self.args.github_owner='owner'; self.args.github_repository='workspace'
        self.args.github_socket=str(self.root/'github.sock')
        self.args.github_outbox_postgres_secret_file=str(self.root/'github-outbox')
        self.args.gh_command_socket=str(self.root/'gh.sock')
        self.args.gh_executor_socket=str(self.root/'executor.sock')
        self.args.gh_executor_relay_socket=str(self.root/'executor-relay.sock')
        self.args.gh_executor_uid=10003; self.args.gh_executor_gid=10012
        self.args.gh_rules_executor_socket=str(self.root/'rules-executor.sock')
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'):
            with self.assertRaises(ValueError): await run(self.args,asyncio.Event())
        self.args.gh_rules_executor_relay_socket=str(self.root/'rules-executor-relay.sock')
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'):
            with self.assertRaises(ValueError): await run(self.args,asyncio.Event())
        webhook=Path(self.args.rules_token_file).parent/'webhook'
        webhook.write_text('w'*40); webhook.chmod(0o600)
        self.args.github_rules_socket=str(self.root/'rules.sock')
        self.args.rules_webhook_secret_file=str(webhook); self.args.rules_webhook_port=0
        self.args.rules_proposal_socket=str(self.root/'proposal.sock')
        self.args.rules_proposal_outbox_postgres_secret_file=str(self.root/'proposal-outbox')
        self.args.rules_proposal_token_file=self.args.rules_token_file
        captured=[]
        async def inspect(runtime,stop): captured.append(runtime)
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'), \
                patch.object(InkBoxRuntime,'run',new=inspect):
            await run(self.args,asyncio.Event())
        runtime=captured[0]
        self.assertIsNot(runtime.gh_rules_executor_relay,runtime.rules_proposal_relay)
        self.assertIs(runtime.gh_rules_executor_relay.repository,runtime.rules_proposal_relay.repository)
        self.assertIs(runtime.gh_rules_executor_relay.outbox,runtime.rules_proposal_relay.outbox)
        executor,=runtime.gh_command_gateway.additional_executors
        self.assertEqual((executor.owner,executor.repository,executor.peer_uid),('owner','rules',10003))

    async def test_legacy_github_queues_require_offline_import(self):
        for option in ('github_outbox_directory','rules_proposal_outbox_directory'):
            with self.subTest(option=option):
                path=self.root/option
                setattr(self.args,option,str(path))
                with patch('scripts.run_inkbox_service.version',return_value='3.45.0'):
                    with self.assertRaisesRegex(ValueError,'migrate_sqlite_github_outbox'):
                        await run_service(self.args,asyncio.Event())
                delattr(self.args,option)
                self.assertFalse(path.exists())
        self.assertEqual(self.clients,[])
    async def test_rules_proposal_requires_an_account_token(self):
        secrets=Path(self.args.rules_token_file).parent
        webhook=secrets/'webhook'; webhook.write_text('w'*40); webhook.chmod(0o600)
        self.args.github_rules_socket=str(self.root/'rules.sock')
        self.args.rules_webhook_secret_file=str(webhook); self.args.rules_webhook_port=0
        self.args.rules_proposal_socket=str(self.root/'proposal.sock')
        self.args.rules_proposal_outbox_postgres_secret_file=str(self.root/'proposal-outbox')
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'):
            with self.assertRaises(ValueError): await run(self.args,asyncio.Event())
        self.args.rules_proposal_token_file=self.args.rules_token_file
        captured=[]
        async def inspect(runtime,stop): captured.append(runtime)
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'), \
                patch.object(InkBoxRuntime,'run',new=inspect):
            await run(self.args,asyncio.Event())
        token=captured[0].rules_proposal_relay.repository.token
        self.assertEqual(token,Path(self.args.rules_token_file).read_text().strip())

    async def test_requirements_git_configuration_requires_github_rules_and_both_paths(self):
        self.args.requirements_git_socket=str(self.root/'requirements.sock')
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'):
            with self.assertRaises(ValueError): await run(self.args,asyncio.Event())
        self.args.requirements_cache_directory=str(self.root/'requirements-cache')
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'):
            with self.assertRaises(ValueError): await run(self.args,asyncio.Event())
        webhook=Path(self.args.rules_token_file).parent/'webhook'
        webhook.write_text('w'*40); webhook.chmod(0o600)
        self.args.github_rules_socket=str(self.root/'rules.sock')
        self.args.rules_webhook_secret_file=str(webhook); self.args.rules_webhook_port=0
        self.args.checkbox_gid=10011; self.args.sandbox_gid=10010
        cache=Path(self.args.requirements_cache_directory); cache.mkdir(mode=0o700)
        captured=[]
        async def inspect(runtime,stop): captured.append(runtime)
        with patch.dict(sys.modules,self.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'), \
                patch.object(InkBoxRuntime,'run',new=inspect):
            await run(self.args,asyncio.Event())
        self.assertEqual(captured[0].requirements_cache.remote,'https://github.com/owner/rules.git')
        self.assertIsNone(captured[0].requirements_cache.lease)
        self.assertEqual(captured[0].requirements_gid,10011)

    async def test_secret_paths_reject_shared_files_and_fifo_promptly(self):
        path=Path(self.args.rules_token_file)
        self.assertEqual(read_secret(path),'fixture-rules')
        link=path.with_name('symlink'); link.symlink_to(path)
        with self.assertRaises(OSError): read_secret(link)
        hardlink=path.with_name('hardlink'); os.link(path,hardlink)
        with self.assertRaises(ValueError): read_secret(path)
        hardlink.unlink()
        path.chmod(0o644)
        with self.assertRaises(ValueError): read_secret(path)
        path.unlink(); os.mkfifo(path,0o600)
        code='from maple.trusted_secret import read_secret\nimport sys\nread_secret(sys.argv[1])'
        result=subprocess.run([sys.executable,'-c',code,str(path)],capture_output=True,text=True,timeout=3)
        self.assertNotEqual(result.returncode,0); self.assertIn('ValueError',result.stderr)
        code='from maple.slack_service import read_token\nimport sys\nread_token(sys.argv[1],"xapp-")'
        result=subprocess.run([sys.executable,'-c',code,str(path)],capture_output=True,text=True,timeout=3)
        self.assertNotEqual(result.returncode,0); self.assertIn('ValueError',result.stderr)

    @unittest.skipUnless(importlib.util.find_spec('slack_sdk') is not None, 'pinned Slack SDK fixture required')
    async def test_real_sdk_connects_only_after_fixture_policy_publication(self):
        from slack_sdk.socket_mode.aiohttp import SocketModeClient
        clients=self.clients; url=f'http://127.0.0.1:{self.port}/socket'
        class LocalSocket(SocketModeClient):
            def __init__(self,**kwargs):
                super().__init__(**kwargs); self.wss_uri=url; self.auto_reconnect_enabled=False; clients.append(self)
        stop=asyncio.Event()
        with patch('slack_sdk.socket_mode.aiohttp.SocketModeClient',LocalSocket):
            task=asyncio.create_task(run(self.args,stop))
            try:
                await asyncio.wait_for(self.socket_connected.wait(),10)
                self.assertTrue((self.root/'published'/'evidence.json').is_file())
                self.assertTrue(all((self.root/name).is_socket() for name in ('audit.sock','model.sock')))
            finally:
                stop.set(); await asyncio.wait_for(task,10)
        self.assertTrue(clients[0].closed)
