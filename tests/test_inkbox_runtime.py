"""Exercise trusted InkBox startup and coordinated failure with fixture peers."""

import asyncio
import base64
from contextlib import nullcontext
import json
import os
import fcntl
import pty
import socket
import struct
import termios
import subprocess
import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from aiohttp import web

from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditClient, CheckBoxAuditServer
from maple.checkbox_transport import CheckBoxClient, CheckBoxServer
from maple.decision_notes import DecisionNoteClient, DecisionNoteRelay
from maple.mediation import EffectUncertain
from maple.governed_model import GovernedModel
from maple.governance_agent_model import GovernanceAgentModel, GovernanceAgentRelay
from maple.governance_git_cache import GitObjectCache, GitObjectCacheClient
from maple.governance_requirements_evidence import ApprovedRequirements
from maple.governance_requirements_snapshot import capture
from maple.gh_command_transport import GhCommandGateway, GhExecutorClient
from maple.github_relay import GitHubRelay, GitHubRelayClient, GitHubRelayUncertain
from maple.github_repository import GitHubRepository
from maple.github_rules_gateway import GitHubRulesGateway, GitHubRulesClient
from maple.github_rules_proposals import GitHubRulesProposals
from maple.github_rules_webhook import RulesSignal, RulesWebhook
from maple.github_outbox import GitHubOutbox
from maple.github_outbox_supervision import GitHubOutboxSupervisor
from maple.inkbox_runtime import InkBoxRuntime, ProtectedProposal
from maple.local_terminal_connection import LocalTerminalConnection, connect
from maple.local_git_transport import LocalGitProposalClient, LocalGitProposalRelay
from maple.slack_pause_control import SlackPauseControl, request as pause_request
from maple.model_relay import ModelRelay
from maple.sandbox_runtime import serve as sandbox
from maple.rules_publish import RulesPublisher
from maple.rules_reader import GiteaRulesReader
from maple.rules_snapshot import RulesSnapshot
import hashlib
from maple.slack_receipts import SlackReceipts
from maple.slack_reply_outbox import SlackReplyOutbox
from maple.slack_reply_service import build_reply_service
from maple.worker_event_inbox import WorkerEventInbox
from maple.web_read import WebReadClient, WebReadRelay
from maple.worker_audit_history import WorkerAuditHistoryRelay
from maple.governance_history_tool import GovernanceHistoryClient
from maple.worker_transport import WorkerClient, WorkerServer
from maple.agent import UncertainDelivery
from test_worker_service import Worker


class SlackClient:
    def __init__(self):
        self.on_message_listeners = []; self.message_listeners = []; self.socket_mode_request_listeners = []
        self.acknowledgements = []
    async def connect(self): pass
    async def close(self): pass
    async def send_socket_mode_response(self, value): self.acknowledgements.append(value)


class Writer:
    def __init__(self,journal): self.journal,self.fail=journal,False
    async def record(self,kind,raw):
        if self.fail: raise OSError('fixture audit failure')
        return await self.journal.record(kind,raw)


class InkBoxRuntimeTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.journal=AuditJournal(self.root/'audit'); self.writer=Writer(self.journal); self.audit=AuditLatch(self.writer)
        self.receipts=SlackReceipts(self.root/'receipts')
        self.inbox=WorkerEventInbox(self.root/'inbox',self.audit,principal='owner@example.org')
        self.outbox=SlackReplyOutbox(self.root/'outbox',self.audit,principal='owner@example.org',team_id='T1',bot_id='B1')
        self.reader=GiteaRulesReader('http://127.0.0.1:1','fixture',self.audit,owner='owner',repository='rules',
            branch='main',repository_id=10,human_reviewers=frozenset({1}),cache=self.root,allow_local_http=True)
        self.publisher=object.__new__(RulesPublisher); self.publisher.audit=self.audit; self.publisher.reader=self.reader
        self.publishes=0; self.fail_at=None
        async def publish():
            self.publishes+=1
            if self.publishes==self.fail_at: raise RuntimeError('fixture rules refresh failed')
        self.publisher.publish=publish
        self.checkbox=CheckBoxClient(self.root/'check.sock',self.audit,peer_uid=os.getuid())
        self.audit_server=CheckBoxAuditServer(self.audit,peer_uid=os.getuid())
        model=GovernedModel(self.audit,self.reader,self.checkbox,endpoint='http://127.0.0.1:1/v1/responses',
                            allow_loopback_fixture=True)
        self.relay=ModelRelay(model,self.audit,principal='owner@example.org')
        self.slack=build_reply_service(SlackClient(),self.receipts,self.inbox,self.outbox,self.audit,self.reader,
            self.checkbox,bot_token='xoxb-fixture',team_id='T1',bot_id='B1',principal='owner@example.org',
            worker_socket=self.root/'worker.sock',event_socket=self.root/'events.sock',composer_socket=self.root/'chat.sock')
        self.slack_started=asyncio.Event(); self.slack_stopped=asyncio.Event()
        async def run_slack():
            self.slack_started.set()
            try: await asyncio.Event().wait()
            finally: self.slack_stopped.set()
        self.slack.run=run_slack

    async def asyncTearDown(self):
        self.outbox.close(); self.inbox.close(); self.receipts.close(); await self.journal.close()

    def runtime(self, *, bind_peers=True, **overrides):
        if bind_peers and overrides.get('sandbox_uid') is not None:
            self.slack.coordinator.delivery.worker.peer_uid=overrides['sandbox_uid']
            self.slack.event_collector.source.peer_uid=overrides['sandbox_uid']
        args={'state_directory':self.root/'service-state','audit_socket':self.root/'audit.sock',
              'model_socket':self.root/'model.sock','refresh_interval':.1,
              'allow_same_uid_fixture':True}
        args.update(overrides)
        return InkBoxRuntime(self.publisher,self.checkbox,self.audit_server,self.relay,self.slack,self.audit,**args)

    async def test_slack_worker_and_event_peers_must_match_the_sandbox(self):
        settings={'health_socket':self.root/'health.sock','health_state_directory':self.root/'health-state',
                  'sandbox_uid':os.getuid(),'sandbox_gid':os.getgid()}
        self.slack.coordinator.delivery.worker.peer_uid=os.getuid()
        self.slack.event_collector.source.peer_uid=os.getuid()+1
        with self.assertRaises(ValueError): self.runtime(bind_peers=False,**settings)
        self.slack.event_collector.source.peer_uid=os.getuid()
        self.slack.coordinator.delivery.worker.peer_uid=os.getuid()+1
        with self.assertRaises(ValueError): self.runtime(bind_peers=False,**settings)
        self.slack.coordinator.delivery.worker.peer_uid=os.getuid()
        self.runtime(bind_peers=False,**settings)

    async def test_question_answer_peer_must_match_the_sandbox(self):
        self.slack=build_reply_service(SlackClient(),self.receipts,self.inbox,self.outbox,self.audit,self.reader,
            self.checkbox,bot_token='xoxb-fixture',team_id='T1',bot_id='B1',principal='owner@example.org',
            worker_socket=self.root/'worker.sock',event_socket=self.root/'events.sock',composer_socket=self.root/'chat.sock',
            worker_peer_uid=os.getuid(),enable_questions=True)
        settings={'health_socket':self.root/'health.sock','health_state_directory':self.root/'health-state',
                  'sandbox_uid':os.getuid(),'sandbox_gid':os.getgid()}
        self.slack.question_supervisor.answer.worker.peer_uid=os.getuid()+1
        with self.assertRaises(ValueError): self.runtime(**settings)
        self.slack.question_supervisor.answer.worker.peer_uid=os.getuid()
        self.runtime(**settings)

    async def test_initial_policy_failure_prevents_listening_and_slack(self):
        self.fail_at=1; ready=asyncio.Event()
        with self.assertRaises(RuntimeError): await self.runtime().run(asyncio.Event(),ready=ready)
        self.assertFalse(ready.is_set()); self.assertFalse(self.slack_started.is_set())
        self.assertFalse((self.root/'audit.sock').exists())

    async def test_shared_intake_runs_user_pipeline_without_opening_slack_socket(self):
        started=asyncio.Event(); stopped=asyncio.Event()
        async def pipeline():
            started.set()
            try: await asyncio.Event().wait()
            finally: stopped.set()
        self.slack.run_user_pipeline=pipeline
        stop=asyncio.Event(); ready=asyncio.Event()
        task=asyncio.create_task(self.runtime().run(stop,ready=ready,shared_intake=True))
        try:
            await asyncio.wait_for(ready.wait(),5); await asyncio.wait_for(started.wait(),5)
            self.assertFalse(self.slack_started.is_set())
            self.assertEqual(self.slack.coordinator.supervisor.client.on_message_listeners,[])
            self.assertTrue((self.root/'model.sock').is_socket())
        finally:
            stop.set(); await asyncio.wait_for(task,5)
        self.assertTrue(stopped.is_set())
        self.assertFalse((self.root/'model.sock').exists())

    async def test_shared_intake_rejects_user_intake_before_opening_sockets(self):
        self.slack.terminal_events=object()
        with self.assertRaisesRegex(ValueError,'without per-user intake'):
            await self.runtime().run(asyncio.Event(),shared_intake=True)
        self.assertEqual(self.publishes,0)
        self.assertFalse((self.root/'model.sock').exists())

    async def test_shared_services_reject_duplicate_global_listeners(self):
        with self.assertRaisesRegex(ValueError,'external rules, governance and audit'):
            self.runtime(shared_services=True)

    async def test_local_terminal_is_supervised_and_stopped_with_inkbox(self):
        class Native:
            def __init__(self): self.writes=[]; self.started=asyncio.Event()
            async def send(self,text,correlation): return {'turn':{'id':'fixture'}}
            async def terminal_status(self):
                return {'generation':'fixture','start':0,'end':0,'error':None,'output_complete':False,
                        'columns':80,'rows':24}
            async def terminal_read(self,generation,offset,wait):
                await asyncio.sleep(.05)
                return {'generation':generation,'offset':offset,'next':offset,'data':'',
                        'exit_code':None,'eof':False,'error':None}
            async def terminal_write(self,generation,data):
                self.writes.append(data); self.started.set()
                return {'state':'written','generation':generation,'bytes':len(data)}
            async def terminal_resize(self,generation,columns,rows):
                return {'state':'resized','generation':generation,'columns':columns,'rows':rows}
        native=Native()
        worker_server=await WorkerServer(native,terminal_control=True).listen(self.root/'worker.sock')
        worker=WorkerClient(self.root/'worker.sock',self.audit,peer_uid=os.getuid())
        connection=LocalTerminalConnection(worker,self.audit,principal='owner@example.org',peer_uid=os.getuid(),
                                           delivery=self.slack.coordinator.delivery)
        path=self.root/'terminal.sock'; stop=asyncio.Event(); ready=asyncio.Event()
        master,slave=pty.openpty()
        fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack('HHHH',24,80,0,0))
        runtime=self.runtime(terminal_connection=connection,terminal_socket=path,terminal_socket_gid=os.getgid())
        task=asyncio.create_task(runtime.run(stop,ready=ready)); client=None
        try:
            await asyncio.wait_for(ready.wait(),5)
            client=asyncio.create_task(connect(str(path),peer_uid=os.getuid(),input_fd=slave,output_fd=slave))
            async with asyncio.timeout(3):
                while not connection.lock.locked(): await asyncio.sleep(.01)
                while not any(kind=='terminal_frame_response' for kind,_ in self.journal.db.execute(
                        "SELECT kind,raw FROM observations WHERE kind='terminal_frame_response'")):
                    await asyncio.sleep(.01)
            os.write(master,b'keys\r'); await asyncio.wait_for(native.started.wait(),3)
            self.assertEqual(native.writes,[b'keys\r'])
            stop.set(); await asyncio.wait_for(task,5)
            with self.assertRaises(UncertainDelivery): await asyncio.wait_for(client,3)
            self.assertFalse(path.exists())
        finally:
            stop.set()
            if client is not None and not client.done(): client.cancel(); await asyncio.gather(client,return_exceptions=True)
            if not task.done(): task.cancel(); await asyncio.gather(task,return_exceptions=True)
            worker_server.close(); await worker_server.wait_closed()
            os.close(master); os.close(slave)

    async def test_terminal_settings_require_matching_principal_and_distinct_socket(self):
        worker=WorkerClient(self.root/'worker.sock',self.audit,peer_uid=os.getuid())
        uncoordinated=LocalTerminalConnection(worker,self.audit,principal='owner@example.org',peer_uid=os.getuid())
        with self.assertRaises(ValueError):
            self.runtime(terminal_connection=uncoordinated,terminal_socket=self.root/'terminal.sock',terminal_socket_gid=os.getgid())
        terminal=LocalTerminalConnection(worker,self.audit,principal='owner@example.org',peer_uid=os.getuid(),
                                         delivery=self.slack.coordinator.delivery)
        with self.assertRaises(ValueError): self.runtime(terminal_connection=terminal)
        with self.assertRaises(ValueError):
            self.runtime(terminal_connection=terminal,terminal_socket=self.root/'model.sock',terminal_socket_gid=os.getgid())
        other=LocalTerminalConnection(worker,self.audit,principal='other@example.org',peer_uid=os.getuid())
        with self.assertRaises(ValueError):
            self.runtime(terminal_connection=other,terminal_socket=self.root/'terminal.sock',terminal_socket_gid=os.getgid())

    async def test_slack_pause_control_is_authenticated_and_supervised(self):
        control=SlackPauseControl(self.slack.coordinator,self.audit,peer_uid=os.getuid())
        path=self.root/'pause.sock'; stop=asyncio.Event(); ready=asyncio.Event()
        runtime=self.runtime(slack_pause_control=control,slack_pause_socket=path,slack_pause_gid=os.getgid())
        task=asyncio.create_task(runtime.run(stop,ready=ready))
        try:
            await asyncio.wait_for(ready.wait(),5)
            with self.assertRaises(PermissionError):
                await pause_request(str(path),peer_uid=os.getuid()+1,operation='pause')
            self.assertFalse(self.receipts.delivery_paused())
            await pause_request(str(path),peer_uid=os.getuid(),operation='pause')
            self.assertTrue(self.receipts.delivery_paused())
            self.assertTrue(await pause_request(str(path),peer_uid=os.getuid(),operation='status'))
            cli=await asyncio.create_subprocess_exec(sys.executable,'-m','maple.slack_pause_control',
                '--socket',str(path),'--peer-uid',str(os.getuid()),'status',stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE)
            output,error=await asyncio.wait_for(cli.communicate(),5)
            self.assertEqual((cli.returncode,output,error),(0,b'Message submission paused\n',b''))
            self.assertFalse(await self.slack.coordinator.delivery.deliver_next())
            await pause_request(str(path),peer_uid=os.getuid(),operation='resume')
            self.assertFalse(self.receipts.delivery_paused())
            self.assertFalse(await pause_request(str(path),peer_uid=os.getuid(),operation='status'))
            self.assertTrue(self.slack.coordinator.wake.is_set())
            kinds=[row[0] for row in self.journal.db.execute('SELECT kind FROM observations ORDER BY sequence')]
            self.assertEqual(kinds.count('slack_pause_control_confirmed'),5)
        finally:
            stop.set(); await asyncio.wait_for(task,5)
        self.assertFalse(path.exists())

    async def test_pause_control_reports_existing_terminal_without_interrupting_it(self):
        from test_terminal_bridge import Native
        native=Native(); server=await WorkerServer(native,terminal_control=True).listen(self.root/'worker.sock')
        worker=WorkerClient(self.root/'worker.sock',self.audit,peer_uid=os.getuid())
        terminal=LocalTerminalConnection(worker,self.audit,principal='owner@example.org',peer_uid=os.getuid(),
                                         delivery=self.slack.coordinator.delivery)
        control=SlackPauseControl(self.slack.coordinator,self.audit,peer_uid=os.getuid(),terminal=terminal)
        path=self.root/'pause.sock'; terminal_path=self.root/'terminal.sock'
        stop=asyncio.Event(); ready=asyncio.Event()
        runtime=self.runtime(slack_pause_control=control,slack_pause_socket=path,slack_pause_gid=os.getgid(),
            terminal_connection=terminal,terminal_socket=terminal_path,terminal_socket_gid=os.getgid())
        master,slave=pty.openpty(); fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack('HHHH',24,80,0,0))
        task=asyncio.create_task(runtime.run(stop,ready=ready)); client=None
        try:
            await asyncio.wait_for(ready.wait(),5)
            self.assertEqual(await pause_request(str(path),peer_uid=os.getuid(),operation='terminal-status'),
                             {'paused':False,'terminal_active':False})
            client=asyncio.create_task(connect(str(terminal_path),peer_uid=os.getuid(),input_fd=slave,output_fd=slave))
            async with asyncio.timeout(3):
                while not native.sizes: await asyncio.sleep(.01)
            await pause_request(str(path),peer_uid=os.getuid(),operation='pause')
            self.assertEqual(await pause_request(str(path),peer_uid=os.getuid(),operation='terminal-status'),
                             {'paused':True,'terminal_active':True})
            rows=[json.loads(raw) for kind,raw in self.journal.db.execute(
                "SELECT kind,raw FROM observations WHERE kind='slack_pause_control_confirmed'")]
            self.assertTrue(any(row.get('operation')=='terminal-status' and row.get('paused') is True
                                and row.get('terminal_active') is True for row in rows))
            cli=await asyncio.create_subprocess_exec(sys.executable,'-m','maple.slack_pause_control',
                '--socket',str(path),'--peer-uid',str(os.getuid()),'terminal-status',stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE)
            output,error=await asyncio.wait_for(cli.communicate(),5)
            self.assertEqual((cli.returncode,json.loads(output),error),
                             (0,{'paused':True,'terminal_active':True},b''))
            os.write(master,b'keep working')
            async with asyncio.timeout(3):
                while not native.writes: await asyncio.sleep(.01)
            self.assertEqual(b''.join(native.writes),b'keep working')
            client.cancel(); await asyncio.gather(client,return_exceptions=True); client=None
            async with asyncio.timeout(3):
                while terminal.lock.locked(): await asyncio.sleep(.01)
            self.assertEqual(await pause_request(str(path),peer_uid=os.getuid(),operation='terminal-status'),
                             {'paused':True,'terminal_active':False})
        finally:
            if client is not None: client.cancel(); await asyncio.gather(client,return_exceptions=True)
            stop.set(); await asyncio.wait_for(task,5); server.close(); await server.wait_closed()
            os.close(master); os.close(slave)

    async def test_pause_control_reports_unconfigured_terminal_distinctly(self):
        control=SlackPauseControl(self.slack.coordinator,self.audit,peer_uid=os.getuid())
        path=self.root/'pause.sock'; stop=asyncio.Event(); ready=asyncio.Event()
        runtime=self.runtime(slack_pause_control=control,slack_pause_socket=path,slack_pause_gid=os.getgid())
        task=asyncio.create_task(runtime.run(stop,ready=ready))
        try:
            await asyncio.wait_for(ready.wait(),5)
            self.assertEqual(await pause_request(str(path),peer_uid=os.getuid(),operation='terminal-status'),
                             {'paused':False,'terminal_active':None})
        finally:
            stop.set(); await asyncio.wait_for(task,5)

    async def test_terminal_status_rejects_truncated_response(self):
        async def truncated(reader,writer):
            await reader.readexactly(1)
            writer.write(b'P'); await writer.drain()
            writer.close(); await writer.wait_closed()
        path=self.root/'truncated.sock'
        server=await asyncio.start_unix_server(truncated,path=str(path))
        try:
            with self.assertRaisesRegex(RuntimeError,'uncertain'):
                await pause_request(str(path),peer_uid=os.getuid(),operation='terminal-status')
        finally:
            server.close(); await server.wait_closed()

    async def test_slack_pause_control_rejects_untrusted_operator(self):
        control=SlackPauseControl(self.slack.coordinator,self.audit,peer_uid=os.getuid()+1)
        path=self.root/'pause.sock'; stop=asyncio.Event(); ready=asyncio.Event()
        runtime=self.runtime(slack_pause_control=control,slack_pause_socket=path,slack_pause_gid=os.getgid())
        task=asyncio.create_task(runtime.run(stop,ready=ready))
        try:
            await asyncio.wait_for(ready.wait(),5)
            with self.assertRaises(PermissionError):
                await pause_request(str(path),peer_uid=os.getuid(),operation='pause')
            with self.assertRaises(PermissionError):
                await pause_request(str(path),peer_uid=os.getuid(),operation='terminal-status')
            self.assertFalse(self.receipts.delivery_paused())
            self.assertTrue(any(row[0]=='slack_pause_control_refused' for row in
                                self.journal.db.execute('SELECT kind FROM observations')))
        finally:
            stop.set(); await asyncio.wait_for(task,5)

    async def test_slack_pause_settings_require_shared_coordinator_and_distinct_socket(self):
        control=SlackPauseControl(self.slack.coordinator,self.audit,peer_uid=os.getuid())
        with self.assertRaises(ValueError): self.runtime(slack_pause_control=control)
        with self.assertRaises(ValueError):
            self.runtime(slack_pause_control=control,slack_pause_socket=self.root/'model.sock',slack_pause_gid=os.getgid())

    async def test_timed_out_pause_request_can_finish_without_replay(self):
        control=SlackPauseControl(self.slack.coordinator,self.audit,peer_uid=os.getuid())
        path=self.root/'pause.sock'; stop=asyncio.Event(); ready=asyncio.Event()
        entered=asyncio.Event(); release=asyncio.Event(); original=self.slack.coordinator.pause_delivery
        async def delayed():
            entered.set(); await release.wait(); await original()
        self.slack.coordinator.pause_delivery=delayed
        task=asyncio.create_task(self.runtime(slack_pause_control=control,slack_pause_socket=path,
                                             slack_pause_gid=os.getgid()).run(stop,ready=ready))
        try:
            await asyncio.wait_for(ready.wait(),5)
            client=asyncio.create_task(pause_request(str(path),peer_uid=os.getuid(),operation='pause',timeout=.2))
            await asyncio.wait_for(entered.wait(),3)
            with self.assertRaisesRegex(RuntimeError,'uncertain'): await client
            release.set()
            async with asyncio.timeout(3):
                while not self.receipts.delivery_paused(): await asyncio.sleep(.01)
            self.assertTrue(self.receipts.delivery_paused())
        finally:
            release.set(); stop.set(); await asyncio.wait_for(task,5)

    async def test_slack_pause_does_not_change_state_when_audit_fails(self):
        control=SlackPauseControl(self.slack.coordinator,self.audit,peer_uid=os.getuid())
        path=self.root/'pause.sock'; stop=asyncio.Event(); ready=asyncio.Event()
        task=asyncio.create_task(self.runtime(slack_pause_control=control,slack_pause_socket=path,
                                             slack_pause_gid=os.getgid()).run(stop,ready=ready))
        try:
            await asyncio.wait_for(ready.wait(),5)
            self.writer.fail=True
            with self.assertRaisesRegex(RuntimeError,'uncertain'):
                await pause_request(str(path),peer_uid=os.getuid(),operation='pause')
            self.assertFalse(self.receipts.delivery_paused())
            with self.assertRaises(OSError): await asyncio.wait_for(task,5)
        finally:
            stop.set()
            if not task.done(): task.cancel(); await asyncio.gather(task,return_exceptions=True)

    async def test_terminal_shutdown_failure_is_not_discarded(self):
        async def broken(connection,*,path,state_directory,socket_gid,stop,ready):
            ready.set()
            try: await asyncio.Event().wait()
            finally: raise OSError('fixture terminal shutdown failure')
        worker=WorkerClient(self.root/'worker.sock',self.audit,peer_uid=os.getuid())
        terminal=LocalTerminalConnection(worker,self.audit,principal='owner@example.org',peer_uid=os.getuid(),
                                         delivery=self.slack.coordinator.delivery)
        stop=asyncio.Event(); ready=asyncio.Event()
        runtime=self.runtime(terminal_connection=terminal,terminal_socket=self.root/'terminal.sock',
                             terminal_socket_gid=os.getgid())
        with patch('maple.inkbox_runtime.serve_local_terminal',new=broken):
            task=asyncio.create_task(runtime.run(stop,ready=ready))
            await asyncio.wait_for(ready.wait(),3)
            stop.set()
            with self.assertRaisesRegex(RuntimeError,'Local terminal: OSError'):
                await asyncio.wait_for(task,3)

    @unittest.skipUnless(os.geteuid()==0,'root required for socket group fixture')
    async def test_github_mode_starts_gateways_before_waiting_for_checkbox_policy(self):
        content=b'approved fixture policy'
        snapshot=RulesSnapshot('a'*40,'b'*40,hashlib.sha256(content).hexdigest(),content)
        class Policy:
            def __init__(self,audit): self.audit=audit
            async def load_current(self): return snapshot
        class Reviewer:
            def __init__(self,audit): self.audit=audit
            async def review(self,material): return b'{"decision":true,"explaination":"fixture","mutating":true}'
        checkbox_server=None
        model=GovernedModel(self.audit,self.checkbox,self.checkbox,endpoint='http://127.0.0.1:1/v1/responses',
                            allow_loopback_fixture=True)
        relay=ModelRelay(model,self.audit,principal='owner@example.org')
        slack=build_reply_service(SlackClient(),self.receipts,self.inbox,self.outbox,self.audit,self.checkbox,
            self.checkbox,bot_token='xoxb-fixture',team_id='T1',bot_id='B1',principal='owner@example.org',
            worker_socket=self.root/'worker.sock',event_socket=self.root/'events.sock',composer_socket=self.root/'chat.sock',
            worker_peer_uid=10000)
        slack_started=asyncio.Event()
        async def run_slack():
            slack_started.set(); await asyncio.Event().wait()
        slack.run=run_slack
        signal=RulesSignal()
        rules_gateway=GitHubRulesGateway(self.audit,owner='owner',repository='rules',branch='main',token='fixture',
            peer_uid=os.getuid(),origin='http://127.0.0.1:1',allow_loopback_fixture=True,signal=signal)
        webhook=RulesWebhook(self.audit,signal,repository_id=10,branch='main',secret=b'x'*32)
        source=self.root/'source'; source.mkdir()
        env={'PATH':'/usr/bin:/bin','HOME':str(self.root),'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null'}
        def git(*args):
            return subprocess.check_output(['/usr/bin/git','-C',str(source),'-c','user.name=Fixture',
                '-c','user.email=fixture@example.org','-c','commit.gpgsign=false',*args],env=env).decode().strip()
        git('init','-q'); (source/'policy.md').write_text('Fixture policy.\n')
        git('add','--all'); git('commit','-qm','fixture')
        revision,tree=git('rev-parse','HEAD'),git('rev-parse','HEAD^{tree}')
        cache_dir=self.root/'requirements-cache'; cache_dir.mkdir(mode=0o700)
        cache=GitObjectCache(cache_dir,self.audit,owner='owner',repository='rules',peer_uid=os.getuid(),
            reader_gid=10011,fixture_remote=source.as_uri(),allow_file_fixture=True)
        self.addCleanup(cache.close)
        workspace=GitHubRepository(self.audit,self.checkbox,self.checkbox,owner='owner',repository='workspace',
            token='fixture',origin='http://127.0.0.1:1',allow_loopback_fixture=True)
        requirements=GitHubRulesProposals(self.audit,self.checkbox,self.checkbox,owner='owner',repository='rules',
            token='fixture',origin='http://127.0.0.1:1',allow_loopback_fixture=True)
        workspace_outbox=GitHubOutbox(self.root/'workspace-outbox',workspace,self.audit,principal='owner@example.org')
        requirements_outbox=GitHubOutbox(self.root/'requirements-outbox',requirements,self.audit,principal='owner@example.org')
        self.addCleanup(workspace_outbox.close); self.addCleanup(requirements_outbox.close)
        github=GitHubRelay(workspace,self.audit,principal='owner@example.org',outbox=workspace_outbox)
        github_executor=GitHubRelay(workspace,self.audit,principal='owner@example.org',outbox=workspace_outbox)
        proposals=GitHubRelay(requirements,self.audit,principal='owner@example.org',outbox=requirements_outbox)
        rules_executor=GitHubRelay(requirements,self.audit,principal='owner@example.org',outbox=requirements_outbox)
        primary=GhExecutorClient(self.root/'executor.sock',owner='owner',repository='workspace',peer_uid=10003)
        alternate=GhExecutorClient(self.root/'rules-executor.sock',owner='owner',repository='rules',peer_uid=10003)
        gh=GhCommandGateway(primary,self.audit,principal='owner@example.org',owner='owner',repository='workspace',
                            sandbox_uid=10000,additional_executors=(alternate,))
        self.root.chmod(0o755)
        settings=dict(state_directory=self.root/'service-state',audit_socket=self.root/'audit.sock',
            model_socket=self.root/'model.sock',allow_same_uid_fixture=True,
            rules_gateway=rules_gateway,rules_socket=self.root/'rules.sock',rules_webhook=webhook,
            health_socket=self.root/'health.sock',health_state_directory=self.root/'health-state',
            sandbox_uid=10000,sandbox_gid=10010,requirements_cache=cache,
            requirements_socket=self.root/'requirements.sock',requirements_gid=10011,
            github_relay=github,github_socket=self.root/'github.sock',
            github_supervisor=GitHubOutboxSupervisor(workspace_outbox,self.audit),
            rules_proposal_relay=proposals,rules_proposal_socket=self.root/'proposal.sock',
            rules_proposal_supervisor=GitHubOutboxSupervisor(requirements_outbox,self.audit),
            gh_command_gateway=gh,gh_command_socket=self.root/'gh.sock',gh_executor_relay=github_executor,
            gh_executor_relay_socket=self.root/'gh-relay.sock',gh_executor_gid=10012,
            gh_rules_executor_relay=rules_executor,gh_rules_executor_relay_socket=self.root/'gh-rules-relay.sock')
        def make(**changes):
            return InkBoxRuntime(None,self.checkbox,self.audit_server,relay,slack,self.audit,
                                 **{**settings,**changes})
        with self.assertRaises(ValueError): make(requirements_socket=None)
        with self.assertRaises(ValueError): make(requirements_gid=10010)
        with self.assertRaises(ValueError): make(requirements_socket=self.root/'rules.sock')
        with self.assertRaises(ValueError): make(gh_rules_executor_relay=proposals)
        with self.assertRaises(ValueError): make(gh_rules_executor_relay_socket=self.root/'rules-executor.sock')
        alternate.peer_uid=10004
        try:
            with self.assertRaises(ValueError): make()
        finally: alternate.peer_uid=10003
        cache.identity['repository']='another'
        try:
            with self.assertRaises(ValueError): make()
        finally: cache.identity['repository']='rules'
        skills=GitHubRulesProposals(self.audit,self.checkbox,self.checkbox,owner='owner',repository='skills',
            token='fixture',origin='http://127.0.0.1:1',allow_loopback_fixture=True)
        skills_outbox=GitHubOutbox(self.root/'skills-outbox',skills,self.audit,principal='owner@example.org')
        self.addCleanup(skills_outbox.close)
        skill_relay=GitHubRelay(skills,self.audit,principal='owner@example.org',outbox=skills_outbox)
        skill_executor_relay=GitHubRelay(skills,self.audit,principal='owner@example.org',outbox=skills_outbox)
        skill_client=GhExecutorClient(self.root/'skills-executor.sock',owner='owner',repository='skills',peer_uid=10003)
        with_skills=GhCommandGateway(primary,self.audit,principal='owner@example.org',owner='owner',repository='workspace',
                                     sandbox_uid=10000,additional_executors=(alternate,skill_client))
        skill_route=ProtectedProposal('skills',skill_relay,self.root/'skills.sock',
            GitHubOutboxSupervisor(skills_outbox,self.audit),skill_executor_relay,self.root/'gh-skills-relay.sock')
        with self.assertRaises(ValueError): make(additional_proposals=(skill_route,))
        with self.assertRaises(ValueError):
            make(gh_command_gateway=with_skills,additional_proposals=(
                ProtectedProposal('skills',skill_relay,self.root/'proposal.sock',skill_route.supervisor,
                                  skill_executor_relay,self.root/'gh-skills-relay.sock'),))
        private=GitHubRulesProposals(self.audit,self.checkbox,self.checkbox,owner='owner',repository='private-skills',
            token='fixture',origin='http://127.0.0.1:1',allow_loopback_fixture=True)
        private_outbox=GitHubOutbox(self.root/'private-outbox',private,self.audit,principal='owner@example.org')
        self.addCleanup(private_outbox.close)
        private_relay=GitHubRelay(private,self.audit,principal='owner@example.org',outbox=private_outbox)
        private_executor=GitHubRelay(private,self.audit,principal='owner@example.org',outbox=private_outbox)
        private_client=GhExecutorClient(self.root/'private-executor.sock',owner='owner',
                                        repository='private-skills',peer_uid=10003)
        both=GhCommandGateway(primary,self.audit,principal='owner@example.org',owner='owner',repository='workspace',
                              sandbox_uid=10000,additional_executors=(alternate,skill_client,private_client))
        private_route=ProtectedProposal('skills-0123456789abcdef',private_relay,self.root/'private.sock',
            GitHubOutboxSupervisor(private_outbox,self.audit),private_executor,self.root/'gh-private-relay.sock')
        private.token='other-actor'
        try:
            with self.assertRaises(ValueError):
                make(gh_command_gateway=both,additional_proposals=(skill_route,private_route))
        finally:
            private.token='fixture'
        with self.assertRaises(ValueError):
            make(gh_command_gateway=both,additional_proposals=(skill_route,
                ProtectedProposal('skills',private_relay,private_route.socket,private_route.supervisor,
                                  private_executor,private_route.executor_socket)))
        with self.assertRaises(ValueError):
            make(gh_command_gateway=both,additional_proposals=(skill_route,
                ProtectedProposal('rules',private_relay,private_route.socket,private_route.supervisor,
                                  private_executor,private_route.executor_socket)))
        with self.assertRaises(ValueError):
            make(gh_command_gateway=both,additional_proposals=(skill_route,
                ProtectedProposal('skills-fedcba9876543210',skill_relay,private_route.socket,
                                  skill_route.supervisor,skill_executor_relay,private_route.executor_socket)))
        runtime=make(gh_command_gateway=both,additional_proposals=(skill_route,private_route))
        ready=asyncio.Event(); stop=asyncio.Event(); task=asyncio.create_task(runtime.run(stop,ready=ready))
        try:
            async with asyncio.timeout(5):
                while not (self.root/'requirements.sock').is_socket():
                    if task.done(): await task
                    await asyncio.sleep(.02)
            self.assertTrue(cache.repo.is_dir())
            self.assertFalse(slack_started.is_set())
            self.assertFalse(ready.is_set())
            checkbox_server=await CheckBoxServer(Reviewer(self.audit),Policy(self.audit),self.audit,
                                                 peer_uid=os.getuid()).listen(self.root/'check.sock')
            await asyncio.wait_for(ready.wait(),5); await asyncio.wait_for(slack_started.wait(),5)
            self.assertEqual((await self.checkbox.load_current()).content,content)
            self.assertEqual(await GitHubRulesClient(self.root/'rules.sock',peer_uid=os.getuid()).generation(),0)
            self.assertEqual(((self.root/'requirements.sock').stat().st_gid,
                              (self.root/'requirements.sock').stat().st_mode & 0o777),(10011,0o660))
            path=self.root/'gh-rules-relay.sock'
            self.assertEqual((path.stat().st_gid,path.stat().st_mode & 0o777),(10012,0o660))
            code=('import json,socket,struct,sys\ns=socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect(sys.argv[1])\n'
                  'try:\n s.sendall(struct.pack("!I",2)+b"{}"); h=s.recv(4)\n'
                  ' if not h: print("closed")\n else:\n  n=struct.unpack("!I",h)[0]; data=b""\n'
                  '  while len(data)<n: data+=s.recv(n-len(data))\n  print(json.loads(data)["type"])\n'
                  'except (ConnectionResetError,BrokenPipeError): print("closed")\nfinally: s.close()')
            for uid,expected in ((10003,b'denied\n'),(10000,b'closed\n')):
                def identity(): os.setgroups([10012]); os.setgid(10012); os.setuid(uid)
                peer=await asyncio.create_subprocess_exec(sys.executable,'-c',code,str(path),
                    stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,preexec_fn=identity)
                output,error=await asyncio.wait_for(peer.communicate(),5)
                self.assertEqual((peer.returncode,output,error),(0,expected,b''))
            path=self.root/'skills.sock'
            self.assertEqual((path.stat().st_gid,path.stat().st_mode & 0o777),(10010,0o660))
            for uid,expected in ((10000,b'denied\n'),(10003,b'closed\n')):
                def identity(): os.setgroups([10010]); os.setgid(10010); os.setuid(uid)
                peer=await asyncio.create_subprocess_exec(sys.executable,'-c',code,str(path),
                    stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,preexec_fn=identity)
                output,error=await asyncio.wait_for(peer.communicate(),5)
                self.assertEqual((peer.returncode,output,error),(0,expected,b''))
            path=self.root/'gh-skills-relay.sock'
            self.assertEqual((path.stat().st_gid,path.stat().st_mode & 0o777),(10012,0o660))
            for uid,expected in ((10003,b'denied\n'),(10000,b'closed\n')):
                def identity(): os.setgroups([10012]); os.setgid(10012); os.setuid(uid)
                peer=await asyncio.create_subprocess_exec(sys.executable,'-c',code,str(path),
                    stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,preexec_fn=identity)
                output,error=await asyncio.wait_for(peer.communicate(),5)
                self.assertEqual((peer.returncode,output,error),(0,expected,b''))
            for name,group,allowed_uid,refused_uid in (
                    ('private.sock',10010,10000,10003),('gh-private-relay.sock',10012,10003,10000)):
                path=self.root/name
                self.assertEqual((path.stat().st_gid,path.stat().st_mode & 0o777),(group,0o660))
                for uid,expected in ((allowed_uid,b'denied\n'),(refused_uid,b'closed\n')):
                    def identity(): os.setgroups([group]); os.setgid(group); os.setuid(uid)
                    peer=await asyncio.create_subprocess_exec(sys.executable,'-c',code,str(path),
                        stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,preexec_fn=identity)
                    output,error=await asyncio.wait_for(peer.communicate(),5)
                    self.assertEqual((peer.returncode,output,error),(0,expected,b''))
            await GitObjectCacheClient(self.root/'requirements.sock',peer_uid=os.getuid()).ensure(revision,revision)
            approved=ApprovedRequirements(42,'main',revision,tree,revision,7,(100,))
            snapshot=await asyncio.to_thread(capture,cache.repo,approved)
            self.assertEqual([(item.path,item.content) for item in snapshot.files],[('policy.md',b'Fixture policy.\n')])
            code=('import asyncio,sys\nfrom maple.governance_git_cache import GitObjectCacheClient\n'
                  'async def run():\n'
                  ' try: await GitObjectCacheClient(sys.argv[1],peer_uid=0).ensure(sys.argv[2],sys.argv[2])\n'
                  ' except Exception: print("refused")\n'
                  ' else: print("unexpected success")\n'
                  'asyncio.run(run())\n')
            def sandbox_identity():
                os.setgroups([10011]); os.setgid(10011); os.setuid(10000)
            process=await asyncio.create_subprocess_exec(sys.executable,'-c',code,str(self.root/'requirements.sock'),
                revision,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,preexec_fn=sandbox_identity)
            out,err=await asyncio.wait_for(process.communicate(),10)
            self.assertEqual((process.returncode,out,err),(0,b'refused\n',b''))
            self.assertIn('requirements_git_peer_refused',
                          [row[0] for row in self.journal.db.execute('SELECT kind FROM observations')])
        finally:
            stop.set(); await asyncio.wait_for(task,5)
            if checkbox_server is not None:
                checkbox_server.close(); await checkbox_server.wait_closed()
        self.assertFalse((self.root/'rules.sock').exists())
        self.assertFalse((self.root/'requirements.sock').exists())
        self.assertFalse((self.root/'gh-rules-relay.sock').exists())
        self.assertFalse((self.root/'gh-skills-relay.sock').exists())
        self.assertFalse((self.root/'skills.sock').exists())
        self.assertFalse((self.root/'gh-private-relay.sock').exists())
        self.assertFalse((self.root/'private.sock').exists())
        # A damaged identity record must fail before opening listeners or
        # connecting Slack, even if an earlier startup completed successfully.
        cache.marker.write_text('{}')
        slack_started.clear()
        with self.assertRaises(ValueError):
            await make().run(asyncio.Event())
        self.assertFalse(slack_started.is_set())
        self.assertFalse((self.root/'rules.sock').exists())
        self.assertFalse((self.root/'requirements.sock').exists())

    async def test_start_stop_and_restart_owned_sockets(self):
        for _ in range(2):
            self.slack_started.clear(); self.slack_stopped.clear(); ready=asyncio.Event(); stop=asyncio.Event()
            task=asyncio.create_task(self.runtime().run(stop,ready=ready))
            try:
                await asyncio.wait_for(ready.wait(),3); await asyncio.wait_for(self.slack_started.wait(),3)
                self.assertTrue(all((self.root/name).is_socket() for name in ('audit.sock','model.sock')))
            finally:
                stop.set(); await asyncio.wait_for(task,5)
            self.assertTrue(self.slack_stopped.is_set())
            self.assertFalse(any((self.root/name).exists() for name in ('audit.sock','model.sock')))

    async def test_failed_refresh_stops_slack_and_all_listeners(self):
        self.fail_at=2; ready=asyncio.Event()
        task=asyncio.create_task(self.runtime().run(asyncio.Event(),ready=ready))
        await asyncio.wait_for(ready.wait(),3)
        with self.assertRaises(RuntimeError): await asyncio.wait_for(task,5)
        self.assertTrue(self.slack_stopped.is_set())
        self.assertFalse(any((self.root/name).exists() for name in ('audit.sock','model.sock')))

    async def test_bound_audit_endpoint_writes_exact_checkbox_bytes(self):
        ready=asyncio.Event(); stop=asyncio.Event(); task=asyncio.create_task(self.runtime().run(stop,ready=ready))
        try:
            await asyncio.wait_for(ready.wait(),3)
            raw=b'sensitive\x00fixture\xff'
            sequence=await CheckBoxAuditClient(self.root/'audit.sock',peer_uid=os.getuid()).record('fixture_event',raw)
            row=self.journal.db.execute('SELECT kind,raw FROM observations WHERE sequence=?',(sequence,)).fetchone()
            self.assertEqual(row[0],'checkbox_observation')
            self.assertEqual(base64.b64decode(json.loads(row[1])['raw_base64']),raw)
        finally:
            stop.set(); await asyncio.wait_for(task,5)

    async def test_unowned_path_is_preserved_and_earlier_socket_is_closed(self):
        target=self.root/'model.sock'; target.write_text('preserve')
        with self.assertRaises(ValueError): await self.runtime().run(asyncio.Event())
        self.assertEqual(target.read_text(),'preserve')
        self.assertFalse((self.root/'audit.sock').exists()); self.assertFalse(self.slack_started.is_set())

    async def test_audit_failure_stops_idle_runtime(self):
        ready=asyncio.Event(); task=asyncio.create_task(self.runtime().run(asyncio.Event(),ready=ready))
        await asyncio.wait_for(ready.wait(),3); self.writer.fail=True
        with self.assertRaises(OSError): await self.audit.record('fixture',b'data')
        with self.assertRaises(OSError): await asyncio.wait_for(task,5)
        self.assertTrue(self.slack_stopped.is_set())
        self.assertFalse(any((self.root/name).exists() for name in ('audit.sock','model.sock')))

    async def test_socket_and_policy_mismatches_are_rejected(self):
        with self.assertRaises(ValueError): self.runtime(model_socket=self.root/'worker.sock')
        with self.assertRaises(ValueError): self.runtime(allow_same_uid_fixture=False)
        self.relay.principal='other@example.org'
        with self.assertRaises(ValueError): self.runtime()

    async def test_collector_health_gates_worker_and_runtime_failure_stops_it(self):
        async def run_slack():
            self.slack_started.set()
            try: await self.slack.event_collector.run()
            finally: self.slack_stopped.set()
        self.slack.run=run_slack
        ready=asyncio.Event(); worker_ready=asyncio.Event(); worker_stop=asyncio.Event()
        reservation=socket.socket(); reservation.bind(('127.0.0.1',0)); port=reservation.getsockname()[1]; reservation.close()
        runtime=self.runtime(health_socket=self.root/'health.sock',health_state_directory=self.root/'health-state',
                             sandbox_uid=os.getuid(),sandbox_gid=os.getgid())
        task=asyncio.create_task(runtime.run(asyncio.Event(),ready=ready)); worker_task=None
        worker=Worker()
        try:
            await asyncio.wait_for(ready.wait(),5)
            self.assertTrue((self.root/'health.sock').is_socket())
            worker_task=asyncio.create_task(sandbox(worker,worker_socket=self.root/'worker.sock',
                event_socket=self.root/'events.sock',socket_state_directory=self.root/'worker-state',
                model_socket=self.root/'model-relay.sock',model_port=port,stop=worker_stop,ready=worker_ready,
                audit_health_socket=self.root/'health.sock',collector_uid=os.getuid(),inkbox_uid=os.getuid()))
            await asyncio.wait_for(worker_ready.wait(),8)
            self.fail_at=self.publishes+1
            with self.assertRaises(RuntimeError): await asyncio.wait_for(task,5)
            with self.assertRaises(RuntimeError): await asyncio.wait_for(worker_task,5)
            self.assertTrue(worker.closed); self.assertTrue(self.slack_stopped.is_set())
            self.assertFalse((self.root/'health.sock').exists())
        finally:
            worker_stop.set()
            for pending in (task,worker_task):
                if pending is not None and not pending.done(): pending.cancel()
            await asyncio.gather(*(p for p in (task,worker_task) if p is not None),return_exceptions=True)

    async def test_inkbox_supplies_saved_session_in_the_existing_startup_handshake(self):
        thread='00000000-0000-4000-8000-000000000001'
        class Sessions:
            async def lookup_principal(_,*,principal,team_id):
                self.assertEqual((principal,team_id),('owner@example.org','T1'))
                return thread
        self.slack.coordinator.delivery.native_sessions=Sessions()
        async def run_slack(): await self.slack.event_collector.run()
        self.slack.run=run_slack
        ready=asyncio.Event(); worker_ready=asyncio.Event(); worker_stop=asyncio.Event(); stop=asyncio.Event()
        reservation=socket.socket(); reservation.bind(('127.0.0.1',0)); port=reservation.getsockname()[1]; reservation.close()
        runtime=self.runtime(health_socket=self.root/'health.sock',health_state_directory=self.root/'health-state',
                             sandbox_uid=os.getuid(),sandbox_gid=os.getgid())
        task=asyncio.create_task(runtime.run(stop,ready=ready)); worker_task=None; worker=Worker()
        worker.resume=None
        try:
            await asyncio.wait_for(ready.wait(),5)
            worker_task=asyncio.create_task(sandbox(worker,worker_socket=self.root/'worker.sock',
                event_socket=self.root/'events.sock',socket_state_directory=self.root/'worker-state',
                model_socket=self.root/'model-relay.sock',model_port=port,stop=worker_stop,ready=worker_ready,
                audit_health_socket=self.root/'health.sock',collector_uid=os.getuid(),inkbox_uid=os.getuid()))
            await asyncio.wait_for(worker_ready.wait(),8)
            self.assertEqual(worker.resume,thread)
        finally:
            stop.set(); worker_stop.set()
            await asyncio.gather(*(p for p in (task,worker_task) if p is not None),return_exceptions=True)

    async def test_invalid_health_configuration_is_rejected(self):
        with self.assertRaises(ValueError): self.runtime(health_socket=self.root/'health.sock')
        with self.assertRaises(ValueError):
            self.runtime(health_socket=self.root/'worker.sock',health_state_directory=self.root/'health-state',
                         sandbox_uid=os.getuid(),sandbox_gid=os.getgid())

    async def test_session_note_socket_is_bound_to_same_ledger_and_audits_unbound_requests(self):
        class Sessions:
            async def bind(sessions,**kwargs): return None
            async def lookup(sessions,**kwargs): return None
            async def lookup_principal(sessions,**kwargs): return None
        native=Sessions()
        class Ledger:
            audit=self.audit; team_id='T1'; principal='owner@example.org'; native_sessions=native
            async def record_user_message(ledger,*args): pass
            async def record_tool_activity(ledger,*args): pass
            async def prepare_reply(ledger,*args): pass
            async def review_session_for_reply(ledger,*args): pass
            async def record_reply(ledger,*args): pass
            async def record_note(ledger,*args): raise AssertionError('no verified session')
            async def current_session(ledger): raise ValueError('no verified session')
        ledger=Ledger()
        slack=build_reply_service(SlackClient(),self.receipts,self.inbox,self.outbox,self.audit,self.reader,
            self.checkbox,bot_token='xoxb-fixture',team_id='T1',bot_id='B1',principal='owner@example.org',
            worker_socket=self.root/'worker.sock',event_socket=self.root/'events.sock',composer_socket=self.root/'chat.sock',
            session_ledger=ledger,native_sessions=native)
        slack.run=self.slack.run; self.slack=slack
        relay=DecisionNoteRelay(self.audit,self.reader,self.checkbox,principal='owner@example.org',
                                session_id=None,peer_uid=os.getuid(),session_ledger=ledger)
        path=self.root/'note.sock'
        with self.assertRaises(ValueError): self.runtime(note_relay=relay)
        with self.assertRaises(ValueError): self.runtime(note_relay=relay,note_socket=path)
        runtime=self.runtime(health_socket=self.root/'health.sock',health_state_directory=self.root/'health-state',
            sandbox_uid=os.getuid(),sandbox_gid=os.getgid(),note_relay=relay,note_socket=path)
        ready=asyncio.Event(); stop=asyncio.Event(); task=asyncio.create_task(runtime.run(stop,ready=ready))
        try:
            await asyncio.wait_for(ready.wait(),3)
            self.assertTrue(path.is_socket()); self.assertEqual(path.stat().st_mode & 0o777,0o660)
            raw=json.dumps({'kind':'decision_note','action':'inspect','reason':'check','evidence':[]}).encode()
            with self.assertRaises(EffectUncertain):
                await DecisionNoteClient(path,peer_uid=os.getuid()).record('a'*32,raw)
            self.assertIn('agent_note_unbound_ingress',
                          [row[0] for row in self.journal.db.execute('SELECT kind FROM observations')])
        finally:
            stop.set(); await asyncio.wait_for(task,5)
        self.assertFalse(path.exists())

    async def test_unowned_health_path_prevents_slack_start(self):
        path=self.root/'health.sock'; path.write_text('preserve')
        runtime=self.runtime(health_socket=path,health_state_directory=self.root/'health-state',
                             sandbox_uid=os.getuid(),sandbox_gid=os.getgid())
        with self.assertRaises(ValueError): await runtime.run(asyncio.Event())
        self.assertEqual(path.read_text(),'preserve'); self.assertFalse(self.slack_started.is_set())

    async def test_worker_history_socket_shares_model_session_and_stops_with_runtime(self):
        async def session(): raise ValueError('no verified session')
        self.relay.model.session_resolver=session
        relay=WorkerAuditHistoryRelay(self.audit,self.reader,self.checkbox,principal='owner@example.org',
                                      session_resolver=session,peer_uid=os.getuid())
        path=self.root/'history.sock'
        with self.assertRaises(ValueError): self.runtime(history_relay=relay)
        async def other_session(): return '00000000-0000-4000-8000-000000000001'
        other=WorkerAuditHistoryRelay(self.audit,self.reader,self.checkbox,principal='owner@example.org',
                                      session_resolver=other_session,peer_uid=os.getuid())
        settings=dict(health_socket=self.root/'health.sock',health_state_directory=self.root/'health-state',
                      sandbox_uid=os.getuid(),sandbox_gid=os.getgid(),history_socket=path)
        with self.assertRaises(ValueError): self.runtime(history_relay=other,**settings)
        runtime=self.runtime(history_relay=relay,**settings)
        ready=asyncio.Event(); stop=asyncio.Event(); task=asyncio.create_task(runtime.run(stop,ready=ready))
        try:
            await asyncio.wait_for(ready.wait(),3)
            self.assertTrue(path.is_socket()); self.assertEqual(path.stat().st_mode & 0o777,0o660)
            with self.assertRaises(OSError):
                await GovernanceHistoryClient(path,peer_uid=os.getuid()).call(
                    {'operation':'query','categories':['chat'],'before':None,'limit':10})
            self.assertIn('worker_history_failure',
                          [row[0] for row in self.journal.db.execute('SELECT kind FROM observations')])
        finally:
            stop.set(); await asyncio.wait_for(task,5)
        self.assertFalse(path.exists())

    async def test_local_git_socket_uses_the_same_user_session_and_is_supervised(self):
        from test_local_git_review import git
        source=self.root/'git-source'; source.mkdir()
        git('init','--quiet',cwd=source)
        git('config','user.name','Fixture',cwd=source)
        git('config','user.email','fixture@example.org',cwd=source)
        (source/'rules.md').write_text('before\n')
        git('add','rules.md',cwd=source); git('commit','--quiet','-m','base',cwd=source)
        base=git('rev-parse','HEAD',cwd=source); repo=self.root/'rules.git'
        git('init','--bare','--quiet',repo); repo.chmod(0o750)
        git('--git-dir',repo,'fetch','--quiet',source,base+':refs/heads/main')
        ref='refs/heads/proposals/fixture'
        git('checkout','--quiet','-b','proposals/fixture',cwd=source)
        (source/'rules.md').write_text('after\n')
        git('add','rules.md',cwd=source); git('commit','--quiet','-m','proposal',cwd=source)
        candidate=git('rev-parse','HEAD',cwd=source); bundle=self.root/'proposal.bundle'
        git('bundle','create',bundle,ref,'^'+base,cwd=source)
        policy=self.root/'policy.json'
        policy.write_text(json.dumps({'repositories':{'rules':{'worker':['read','write'],
            'humans':{'owner@example.org':['read','write']}}}})); policy.chmod(0o600)
        if os.environ.get('MAPLE_TEST_GIT_QUARANTINE'):
            quarantine=Path(os.environ['MAPLE_TEST_GIT_QUARANTINE'])
            isolation=nullcontext()
        else:
            quarantine=self.root/'quarantine'; quarantine.mkdir(mode=0o700)
            isolation=patch('maple.local_git_transport.require_git_quarantine')
        content=b'fixture policy'; snapshot=RulesSnapshot('a'*40,'b'*40,hashlib.sha256(content).hexdigest(),content)
        async def load_current(): return snapshot
        self.reader.load_current=load_current
        class Reviewer:
            audit=self.audit
            async def review(self,material):
                return b'{"decision":true,"explaination":"fixture","mutating":true}'
        checkbox_server=await CheckBoxServer(Reviewer(),self.reader,self.audit,
                                             peer_uid=os.getuid()).listen(self.root/'check.sock')
        class Session:
            principal='owner@example.org'
            async def __call__(self): return '00000000-0000-4000-8000-000000000001'
        session=Session()
        self.relay.model.session_resolver=session
        self.slack=build_reply_service(SlackClient(),self.receipts,self.inbox,self.outbox,self.audit,self.reader,
            self.checkbox,bot_token='xoxb-fixture',team_id='T1',bot_id='B1',principal='owner@example.org',
            worker_socket=self.root/'worker.sock',event_socket=self.root/'events.sock',composer_socket=self.root/'chat.sock',
            worker_peer_uid=os.getuid(),enable_questions=True)
        async def run_slack(): await asyncio.Event().wait()
        self.slack.run=run_slack
        def relay(binding):
            return LocalGitProposalRelay(self.audit,self.reader,self.checkbox,principal='owner@example.org',
                session_resolver=binding,peer_uid=os.getuid(),repositories={'rules':str(repo)},
                policy_path=policy,state_directory=quarantine)
        path=self.root/'local-git.sock'
        settings=dict(health_socket=self.root/'health.sock',health_state_directory=self.root/'health-state',
                      sandbox_uid=os.getuid(),sandbox_gid=os.getgid(),local_git_socket=path,
                      web_relay=WebReadRelay(self.audit,peer_uid=os.getuid(),principal='owner@example.org',
                                             session_resolver=session),web_socket=self.root/'web.sock',
                      history_relay=WorkerAuditHistoryRelay(self.audit,self.reader,self.checkbox,
                          principal='owner@example.org',session_resolver=session,peer_uid=os.getuid()),
                      history_socket=self.root/'history.sock')
        with self.assertRaises(ValueError): self.runtime(local_git_relay=relay(Session()),**settings)
        runtime=self.runtime(local_git_relay=relay(session),**settings)
        ready=asyncio.Event(); stop=asyncio.Event()
        with isolation:
            task=asyncio.create_task(runtime.run(stop,ready=ready))
            try:
                await asyncio.wait_for(ready.wait(),3)
                self.assertTrue(path.is_socket())
                self.assertTrue((self.root/'web.sock').is_socket())
                self.assertTrue((self.root/'history.sock').is_socket())
                self.assertEqual(path.stat().st_mode & 0o777,0o660)
                result=await LocalGitProposalClient(path,peer_uid=os.getuid()).propose(
                    repository='rules',base=base,proposal_ref=ref,bundle=bundle.read_bytes())
                self.assertEqual(result['proposal']['candidate'],candidate)
                self.assertEqual(git('--git-dir',repo,'rev-parse',ref),candidate)
                self.assertEqual(git('--git-dir',repo,'rev-parse','refs/heads/main'),base)
            finally:
                stop.set(); await asyncio.wait_for(task,5)
                checkbox_server.close(); await checkbox_server.wait_closed()
        self.assertFalse(path.exists())
        self.assertFalse((self.root/'web.sock').exists())
        self.assertFalse((self.root/'history.sock').exists())

    @unittest.skipUnless(os.geteuid()==0,'root required to exercise distinct Unix identities')
    async def test_session_note_socket_refuses_a_different_sandbox_uid(self):
        sandbox_uid,other_uid,group=10001,10002,10010
        self.root.chmod(0o755)
        class Sessions:
            async def bind(sessions,**kwargs): return None
            async def lookup(sessions,**kwargs): return None
            async def lookup_principal(sessions,**kwargs): return None
        native=Sessions()
        class Ledger:
            audit=self.audit; principal='owner@example.org'; native_sessions=native; team_id='T1'
            async def record_user_message(ledger,*args): pass
            async def record_tool_activity(ledger,*args): pass
            async def prepare_reply(ledger,*args): pass
            async def review_session_for_reply(ledger,*args): raise ValueError('no verified session')
            async def record_reply(ledger,*args): pass
            async def record_note(ledger,*args): raise AssertionError('no verified session')
            async def current_session(ledger): raise ValueError('no verified session')
        ledger=Ledger()
        slack=build_reply_service(SlackClient(),self.receipts,self.inbox,self.outbox,self.audit,self.reader,
            self.checkbox,bot_token='xoxb-fixture',team_id='T1',bot_id='B1',principal='owner@example.org',
            worker_socket=self.root/'worker.sock',event_socket=self.root/'events.sock',composer_socket=self.root/'chat.sock',
            session_ledger=ledger,native_sessions=native)
        slack.run=self.slack.run; self.slack=slack
        relay=DecisionNoteRelay(self.audit,self.reader,self.checkbox,principal='owner@example.org',
                                session_id=None,peer_uid=sandbox_uid,session_ledger=ledger)
        path=self.root/'notes.sock'
        runtime=self.runtime(health_socket=self.root/'health.sock',health_state_directory=self.root/'health-state',
            sandbox_uid=sandbox_uid,sandbox_gid=group,note_relay=relay,note_socket=path)
        ready=asyncio.Event(); stop=asyncio.Event(); task=asyncio.create_task(runtime.run(stop,ready=ready))
        def identity(uid):
            def change(): os.setgroups([group]); os.setgid(group); os.setuid(uid)
            return change
        code='''import json,socket,struct,sys\ns=socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect(sys.argv[1])\ntry:\n s.sendall(struct.pack('!I',2)+b'{}'); h=s.recv(4)\n if not h: print('closed')\n else:\n  n=struct.unpack('!I',h)[0]; data=b''\n  while len(data)<n: data+=s.recv(n-len(data))\n  print(json.loads(data)['type'])\nexcept (ConnectionResetError,BrokenPipeError): print('closed')\nfinally: s.close()'''
        try:
            await asyncio.wait_for(ready.wait(),5)
            self.assertEqual((path.stat().st_gid,path.stat().st_mode & 0o777),(group,0o660))
            for uid,expected in ((sandbox_uid,b'error\n'),(other_uid,b'closed\n')):
                peer=await asyncio.create_subprocess_exec(sys.executable,'-c',code,str(path),
                    stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,preexec_fn=identity(uid))
                output,error=await asyncio.wait_for(peer.communicate(),5)
                self.assertEqual((peer.returncode,output,error),(0,expected,b''))
            rows=self.journal.db.execute("SELECT raw FROM observations WHERE kind='inkbox_socket_peer_refused'").fetchall()
            self.assertIn('note',{json.loads(row[0])['role'] for row in rows})
        finally:
            stop.set(); await asyncio.wait_for(task,5)
        self.assertFalse(any((self.root/name).exists() for name in ('audit.sock','model.sock')))

    @unittest.skipUnless(os.geteuid()==0,'root required to exercise distinct Unix identities')
    async def test_model_github_and_web_sockets_restrict_the_sandbox_peer(self):
        sandbox_uid,other_uid,group=10001,10002,10010
        self.root.chmod(0o755)
        repo=GitHubRepository(self.audit,self.reader,self.checkbox,owner='owner',repository='workspace',
                              token='fixture-secret',origin='http://127.0.0.1:1',allow_loopback_fixture=True)
        github=GitHubRelay(repo,self.audit,principal='owner@example.org',allow_unretained_fixture=True)
        web_relay=WebReadRelay(self.audit,peer_uid=sandbox_uid,principal='owner@example.org')
        runtime=self.runtime(health_socket=self.root/'health.sock',health_state_directory=self.root/'health-state',
            sandbox_uid=sandbox_uid,sandbox_gid=group,github_relay=github,github_socket=self.root/'github.sock',
            web_relay=web_relay,web_socket=self.root/'web.sock')
        ready=asyncio.Event(); stop=asyncio.Event(); task=asyncio.create_task(runtime.run(stop,ready=ready))
        def identity(uid):
            def change(): os.setgroups([group]); os.setgid(group); os.setuid(uid)
            return change
        code='''import json,socket,struct,sys\ns=socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect(sys.argv[1])\ntry:\n s.sendall(struct.pack('!I',2)+b'{}'); h=s.recv(4)\n if not h: print('closed')\n else:\n  n=struct.unpack('!I',h)[0]; data=b''\n  while len(data)<n: data+=s.recv(n-len(data))\n  print(json.loads(data)['type'])\nexcept (ConnectionResetError,BrokenPipeError): print('closed')\nfinally: s.close()'''
        try:
            await asyncio.wait_for(ready.wait(),5)
            for name in ('model.sock','github.sock','web.sock'):
                path=self.root/name
                self.assertEqual((path.stat().st_gid,path.stat().st_mode & 0o777),(group,0o660))
                accepted=b'error\n' if name=='web.sock' else b'denied\n'
                for uid,expected in ((sandbox_uid,accepted),(other_uid,b'closed\n')):
                    peer=await asyncio.create_subprocess_exec(sys.executable,'-c',code,str(path),
                        stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,preexec_fn=identity(uid))
                    output,error=await asyncio.wait_for(peer.communicate(),5)
                    self.assertEqual((peer.returncode,output,error),(0,expected,b''))
            rows=self.journal.db.execute("SELECT raw FROM observations WHERE kind='inkbox_socket_peer_refused'").fetchall()
            self.assertEqual({json.loads(row[0])['role'] for row in rows},{'model','github','web'})
        finally:
            stop.set(); await asyncio.wait_for(task,5)

    @unittest.skipUnless(os.geteuid()==0,'root required to exercise distinct Unix identities')
    async def test_gh_sockets_bind_the_sandbox_and_executor_to_separate_peers(self):
        sandbox_uid,executor_uid,sandbox_gid,executor_gid=10000,10003,10010,10012
        self.root.chmod(0o755)
        repo=GitHubRepository(self.audit,self.reader,self.checkbox,owner='owner',repository='workspace',
                              token='fixture-secret',origin='http://127.0.0.1:1',allow_loopback_fixture=True)
        github=GitHubRelay(repo,self.audit,principal='owner@example.org',allow_unretained_fixture=True)
        relay=GitHubRelay(repo,self.audit,principal='owner@example.org',allow_unretained_fixture=True)
        executor=GhExecutorClient(self.root/'executor.sock',owner='owner',repository='workspace',peer_uid=executor_uid)
        gateway=GhCommandGateway(executor,self.audit,principal='owner@example.org',owner='owner',
                                 repository='workspace',sandbox_uid=sandbox_uid)
        settings=dict(health_socket=self.root/'health.sock',health_state_directory=self.root/'health-state',
            sandbox_uid=sandbox_uid,sandbox_gid=sandbox_gid,github_relay=github,github_socket=self.root/'github.sock',
            gh_command_gateway=gateway,gh_command_socket=self.root/'gh.sock',gh_executor_relay=relay,
            gh_executor_relay_socket=self.root/'gh-relay.sock',gh_executor_gid=executor_gid)
        with self.assertRaises(ValueError): self.runtime(**{**settings,'gh_executor_gid':sandbox_gid})
        with self.assertRaises(ValueError): self.runtime(**{**settings,'gh_executor_relay':github})
        with self.assertRaises(ValueError): self.runtime(**{**settings,'gh_executor_relay_socket':self.root/'executor.sock'})
        runtime=self.runtime(**settings)
        ready=asyncio.Event(); stop=asyncio.Event(); task=asyncio.create_task(runtime.run(stop,ready=ready))
        def identity(uid):
            def change(): os.setgroups([sandbox_gid,executor_gid]); os.setgid(sandbox_gid); os.setuid(uid)
            return change
        code='''import json,socket,struct,sys\ns=socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect(sys.argv[1])\ntry:\n s.sendall(struct.pack('!I',2)+b'{}'); h=s.recv(4)\n if not h: print('closed')\n else:\n  n=struct.unpack('!I',h)[0]; data=b''\n  while len(data)<n: data+=s.recv(n-len(data))\n  print(json.loads(data)['type'])\nexcept (ConnectionResetError,BrokenPipeError): print('closed')\nfinally: s.close()'''
        try:
            await asyncio.wait_for(ready.wait(),5)
            for name,gid,expected in (('gh.sock',sandbox_gid,((sandbox_uid,b'refused\n'),(executor_uid,b'closed\n'))),
                                      ('gh-relay.sock',executor_gid,((executor_uid,b'denied\n'),(sandbox_uid,b'closed\n')))):
                path=self.root/name
                self.assertEqual((path.stat().st_gid,path.stat().st_mode & 0o777),(gid,0o660))
                for uid,result in expected:
                    peer=await asyncio.create_subprocess_exec(sys.executable,'-c',code,str(path),
                        stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,preexec_fn=identity(uid))
                    output,error=await asyncio.wait_for(peer.communicate(),5)
                    self.assertEqual((peer.returncode,output,error),(0,result,b''))
            rows=self.journal.db.execute("SELECT raw FROM observations WHERE kind='inkbox_socket_peer_refused'").fetchall()
            self.assertEqual({json.loads(row[0])['role'] for row in rows},{'gh_command','gh_executor_relay'})
        finally:
            stop.set(); await asyncio.wait_for(task,5)
        self.assertFalse((self.root/'gh.sock').exists())
        self.assertFalse((self.root/'gh-relay.sock').exists())

    async def test_optional_github_relay_shares_policy_and_stops_with_runtime(self):
        repo=GitHubRepository(self.audit,self.reader,self.checkbox,owner='owner',repository='workspace',
                              token='fixture-secret',origin='http://127.0.0.1:1',allow_loopback_fixture=True)
        github=GitHubRelay(repo,self.audit,principal='owner@example.org',allow_unretained_fixture=True)
        path=self.root/'github.sock'
        with self.assertRaises(ValueError): self.runtime(github_relay=github)
        with self.assertRaises(ValueError): self.runtime(github_relay=github,github_socket=self.root/'worker.sock')
        github.principal='other@example.org'
        with self.assertRaises(ValueError): self.runtime(github_relay=github,github_socket=path)
        github.principal='owner@example.org'
        self.checkbox.peer_uid=self.audit_server.peer_uid=os.getuid()+1
        with self.assertRaises(ValueError):
            self.runtime(github_relay=github,github_socket=path,allow_same_uid_fixture=False)
        self.checkbox.peer_uid=self.audit_server.peer_uid=os.getuid()
        ready=asyncio.Event(); stop=asyncio.Event()
        task=asyncio.create_task(self.runtime(github_relay=github,github_socket=path).run(stop,ready=ready))
        try:
            await asyncio.wait_for(ready.wait(),3)
            self.assertTrue(path.is_socket())
            with self.assertRaises(GitHubRelayUncertain):
                await GitHubRelayClient(path).request(method='GET',path='contents/a',body=b'',justification=b'')
        finally:
            stop.set(); await asyncio.wait_for(task,5)
        self.assertFalse(path.exists())

    @unittest.skipUnless(os.geteuid()==0,'root required to exercise distinct Unix identities')
    async def test_governance_agent_model_socket_is_distinct_and_peer_scoped(self):
        calls=[]
        async def model(request):
            calls.append(await request.read())
            return web.Response(content_type='text/event-stream',body=b'data: [DONE]\n\n')
        app=web.Application(); app.router.add_post('/v1/responses',model)
        runner=web.AppRunner(app); await runner.setup()
        site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
        port=site._server.sockets[0].getsockname()[1]
        self.root.chmod(0o755); path=self.root/'agent-model.sock'
        internal=GovernanceAgentModel(self.audit,model='fixture',
            endpoint=f'http://127.0.0.1:{port}/v1/responses',allow_loopback_fixture=True)
        relay=GovernanceAgentRelay(internal,self.audit,agent_uid=10002,sandbox_uid=10000)
        base={'health_socket':self.root/'health.sock','health_state_directory':self.root/'health-state',
              'sandbox_uid':10000,'sandbox_gid':10010}
        with self.assertRaises(ValueError): self.runtime(**base,agent_model_relay=relay)
        with self.assertRaises(ValueError):
            self.runtime(**base,agent_model_relay=relay,agent_model_socket=path,agent_model_gid=10010)
        runtime=self.runtime(**base,agent_model_relay=relay,
                             agent_model_socket=path,agent_model_gid=10011)
        ready=asyncio.Event(); stop=asyncio.Event(); task=asyncio.create_task(runtime.run(stop,ready=ready))
        code=('import asyncio,sys\nfrom maple.governance_agent_model import _PURPOSE\n'
              'from maple.model_relay import ModelRelayClient\n'
              'async def run():\n'
              ' try:\n'
              '  events=[x async for x in ModelRelayClient(sys.argv[1],peer_uid=0).stream('
              'b\'{"model":"fixture","store":false}\',_PURPOSE.encode())]\n'
              '  print("allowed" if any(x.get("type")=="done" for x in events) else "refused")\n'
              ' except Exception: print("refused")\n'
              'asyncio.run(run())\n')
        def identity(uid):
            def change(): os.setgroups([10011]); os.setgid(10011); os.setuid(uid)
            return change
        try:
            await asyncio.wait_for(ready.wait(),5)
            self.assertEqual((path.stat().st_gid,path.stat().st_mode & 0o777),(10011,0o660))
            self.assertFalse((self.root/'gateway.sock').exists())
            for uid,expected in ((10002,b'allowed\n'),(10000,b'refused\n')):
                process=await asyncio.create_subprocess_exec(sys.executable,'-c',code,str(path),
                    stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,preexec_fn=identity(uid))
                out,err=await asyncio.wait_for(process.communicate(),10)
                self.assertEqual((process.returncode,out,err),(0,expected,b''))
            self.assertEqual(len(calls),1)
            kinds=[row[0] for row in self.journal.db.execute('SELECT kind FROM observations')]
            self.assertIn('governance_agent_model_peer_refused',kinds)
        finally:
            stop.set(); await asyncio.wait_for(task,5); await runner.cleanup()
        self.assertFalse(path.exists())

    async def test_optional_web_relay_uses_audit_without_checkbox_review(self):
        async def fetch(_request): return web.Response(body=b'fixture web page')
        app=web.Application(); app.router.add_get('/page',fetch)
        runner=web.AppRunner(app); await runner.setup()
        site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
        port=site._server.sockets[0].getsockname()[1]
        path=self.root/'web.sock'
        relay=WebReadRelay(self.audit,peer_uid=os.getuid(),principal='owner@example.org',
                           allow_loopback_fixture=True)
        with self.assertRaises(ValueError): self.runtime(web_relay=relay)
        with self.assertRaises(ValueError): self.runtime(web_relay=relay,web_socket=path)
        runtime=self.runtime(health_socket=self.root/'health.sock',health_state_directory=self.root/'health-state',
            sandbox_uid=os.getuid(),sandbox_gid=os.getgid(),web_relay=relay,web_socket=path)
        ready=asyncio.Event(); stop=asyncio.Event(); task=asyncio.create_task(runtime.run(stop,ready=ready))
        try:
            await asyncio.wait_for(ready.wait(),5)
            events=[event async for event in WebReadClient(path,peer_uid=os.getuid()).stream(
                'fetch',f'http://127.0.0.1:{port}/page')]
            self.assertEqual(b''.join(item['data'] for item in events if item['type']=='chunk'),b'fixture web page')
            kinds=[row[0] for row in self.journal.db.execute('SELECT kind FROM observations')]
            self.assertIn('web_read_http_complete',kinds)
            self.assertNotIn('checkbox_transport_request',kinds)
        finally:
            stop.set(); await asyncio.wait_for(task,5); await runner.cleanup()
        self.assertFalse(path.exists())

    async def test_github_retry_supervisor_failure_stops_all_services(self):
        repo=GitHubRepository(self.audit,self.reader,self.checkbox,owner='owner',repository='workspace',
                              token='fixture-secret',origin='http://127.0.0.1:1',allow_loopback_fixture=True)
        outbox=GitHubOutbox(self.root/'github-outbox',repo,self.audit,principal='owner@example.org')
        github=GitHubRelay(repo,self.audit,principal='owner@example.org',outbox=outbox)
        supervisor=GitHubOutboxSupervisor(outbox,self.audit,idle_delay=.01)
        with self.assertRaises(ValueError): self.runtime(github_relay=github,github_socket=self.root/'github.sock')
        failure=asyncio.Event()
        async def fail():
            await failure.wait()
            raise RuntimeError('fixture retry supervisor failed')
        supervisor.run=fail
        ready=asyncio.Event(); path=self.root/'github.sock'
        task=asyncio.create_task(self.runtime(github_relay=github,github_socket=path,
                                               github_supervisor=supervisor).run(asyncio.Event(),ready=ready))
        try:
            await asyncio.wait_for(ready.wait(),3); await asyncio.wait_for(self.slack_started.wait(),3)
            failure.set()
            with self.assertRaisesRegex(RuntimeError,'retry supervisor failed'): await asyncio.wait_for(task,5)
            self.assertTrue(self.slack_stopped.is_set())
            self.assertFalse(any((self.root/name).exists() for name in
                                 ('audit.sock','gateway.sock','model.sock','github.sock')))
        finally:
            if not task.done(): task.cancel(); await asyncio.gather(task,return_exceptions=True)
            outbox.close()
