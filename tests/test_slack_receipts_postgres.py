"""Exercise PostgreSQL Slack receipts against disposable loopback databases."""

from contextlib import nullcontext
from followup_fixture import confirm_followup

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from urllib.parse import urlsplit
import uuid

from aiohttp import WSMessage, WSMsgType
from aiohttp import web

from maple.agent import ControlRefused, InputDeferred
from maple.audit_latch import AuditLatch
from maple.native_user_sessions import SlackConversation
from maple.slack_delivery import SlackDelivery
from maple.slack_coordination import SlackCoordinator
from maple.slack_ingress import InvalidIngress, extract, history_event_id
from maple.slack_identity import IdentityUnavailable
from maple.slack_service import SlackService
from maple.slack_pause_control import SlackPauseControl, request as pause_request
from maple.slack_receipt_migration import import_snapshot
from maple.slack_receipts import ReceiptConflict, SlackReceipts, StaleAttempt
from maple.slack_receipts_postgres import PostgresSlackReceipts, ReceiptUnavailable
from maple.receipt_storage import followup_correlation
from maple.slack_reply_targets import resolve_targets
from maple.slack_socket import IntakeFailed, SocketIntake
from maple.slack_question_submission import QuestionRejected
from maple.slack_question_supervision import SlackQuestionSupervisor
from test_slack_interaction import frame as interaction_frame


def frame(text,envelope='E1',event='Ev1'):
    return json.dumps({'type':'events_api','envelope_id':envelope,'payload':{
        'team_id':'T1','event_id':event,'event':{'type':'message','channel_type':'im',
        'user':'U1','channel':'D1','ts':'123.45','text':text}}},ensure_ascii=False).encode()


class Audit:
    def __init__(self): self.events=[]
    async def record(self,kind,raw):
        self.events.append((kind,raw))
        return len(self.events)


@unittest.skipUnless(os.environ.get('MAPLE_TEST_PG_ADMIN'),'Set the disposable loopback PostgreSQL fixture URI')
class PostgresSlackReceiptsTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import asyncpg
        admin_uri=os.environ['MAPLE_TEST_PG_ADMIN']; parsed=urlsplit(admin_uri)
        if (parsed.scheme not in ('postgres','postgresql') or parsed.hostname!='127.0.0.1'
                or parsed.username!='postgres' or parsed.path!='/maple_audit_fixture'
                or parsed.query!='sslmode=disable' or parsed.port is None):
            raise ValueError('A dedicated loopback PostgreSQL fixture administrator is required')
        self.admin=await asyncpg.connect(admin_uri)
        self.owner=self.store=None; self.created_role=self.created_db=False
        suffix=uuid.uuid4().hex
        self.database='maple_receipt_fixture_'+suffix
        self.role='maple_receipt_writer_'+suffix
        self.admin_database_uri=f'{parsed.scheme}://{parsed.netloc}/{self.database}?sslmode=disable'
        self.addAsyncCleanup(self._cleanup_postgres)
        await self.admin.execute(f'CREATE ROLE "{self.role}" LOGIN PASSWORD \'fixture-password\'')
        self.created_role=True
        await self.admin.execute(f'CREATE DATABASE "{self.database}"')
        self.created_db=True
        self.owner=await asyncpg.connect(admin_uri,database=self.database)
        migration=(Path(__file__).resolve().parents[1]/'config'/'slack-receipts-postgres.sql').read_text()
        await self.owner.execute(migration)
        config = Path(__file__).resolve().parents[1]/'config'
        await self.owner.execute((config/'task-queue-postgres.sql').read_text())
        grants = (config/'task-queue-grants-postgres.sql').read_text()
        await self.owner.execute(grants.replace(':"inkbox_role"', f'"{self.role}"'))
        await self.owner.execute((Path(__file__).resolve().parents[1]/'config'/'action-log-postgres.sql').read_text())
        await self.owner.execute(f'''
            GRANT USAGE ON SCHEMA maple_slack_receipts TO "{self.role}";
            GRANT SELECT,INSERT ON ALL TABLES IN SCHEMA maple_slack_receipts TO "{self.role}";
            GRANT UPDATE(state,attempt,lease_until,failure_due) ON maple_slack_receipts.requests TO "{self.role}";
            GRANT UPDATE(refused) ON maple_slack_receipts.native_queue_inputs TO "{self.role}";
            GRANT UPDATE(state,attempt) ON maple_slack_receipts.interactions TO "{self.role}";
            GRANT UPDATE(state,attempt,retry_after_ns,outcome) ON maple_slack_receipts.control_reply_delivery TO "{self.role}";
            GRANT UPDATE(state,attempt,retry_after_ns,outcome) ON maple_slack_receipts.question_notice_delivery TO "{self.role}";
            GRANT UPDATE(revision,boot_id,last_ns,last_wall_ns,goal_id,armed)
                ON maple_slack_receipts.conversation_activity TO "{self.role}";
            GRANT DELETE ON maple_slack_receipts.preservation_goals TO "{self.role}";
            GRANT UPDATE(revision,boot_id,last_ns,last_wall_ns,goal_id,armed) ON maple_slack_receipts.user_conversation_activity TO "{self.role}";
            GRANT DELETE ON maple_slack_receipts.user_preservation_goals TO "{self.role}";
            GRANT UPDATE(paused) ON maple_slack_receipts.delivery_pause TO "{self.role}";
            GRANT UPDATE(paused) ON maple_slack_receipts.user_delivery_pause TO "{self.role}";
            GRANT USAGE ON ALL SEQUENCES IN SCHEMA maple_slack_receipts TO "{self.role}";
        ''')
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.secret=root/'postgres-uri'
        self.secret.write_text(f'postgresql://{self.role}:fixture-password@127.0.0.1:{parsed.port}/'
                               f'{self.database}?sslmode=disable',encoding='ascii')
        self.secret.chmod(0o600)
        self.store=await self._open()

    async def _cleanup_postgres(self):
        if self.store is not None: await self.store.close()
        if self.owner is not None: await self.owner.close()
        try:
            if self.created_db: await self.admin.execute(f'DROP DATABASE "{self.database}"')
            if self.created_role: await self.admin.execute(f'DROP ROLE "{self.role}"')
        finally:
            await self.admin.close()

    async def _open(self,*,principal='owner@example.org',thread_scoped=False):
        return await PostgresSlackReceipts.open(self.secret,team_id='T1',bot_id='B1',principal=principal,
                                                allow_insecure_loopback_fixture=True,thread_scoped=thread_scoped)

    async def test_lost_socket_ack_keeps_postgres_delivery_running(self):
        from aiohttp import WSMessage, WSMsgType, web, ClientSession
        from aiohttp.test_utils import TestServer
        from maple.slack_coordination import SlackCoordinator
        from maple.slack_socket import SocketIntake

        async def socket(request):
            ws = web.WebSocketResponse()
            await ws.prepare(request)
            async for message in ws:
                await ws.send_str(message.data)
            return ws

        app = web.Application()
        app.router.add_get("/",socket)
        server = TestServer(app)
        await server.start_server()
        self.addAsyncCleanup(server.close)
        http = await self.enterAsyncContext(ClientSession())
        url = server.make_url("/")

        class Client:
            def __init__(self):
                self.on_message_listeners = []
                self.message_listeners = []
                self.socket_mode_request_listeners = []

            async def connect(self):
                self.ws = await http.ws_connect(url)

            async def close(self):
                await self.ws.close()

            async def send_socket_mode_response(self, response):
                await self.ws.send_json(response)

            async def submit(self, raw):
                await asyncio.wait_for(self.on_message_listeners[0](
                    WSMessage(WSMsgType.TEXT,raw.decode(),None)),5)

        client, audit = Client(), Audit()
        intake = SocketIntake(client,self.store,audit,team_id='T1',bot_id='B1')
        received = asyncio.Queue()
        async def deliver():
            for event, _ in await self.store.pending():
                attempt = await self.store.begin(event)
                await self.store.confirm(event,attempt)
                received.put_nowait(event)
            return False

        delivery = SimpleNamespace(deliver_next=deliver,audit=audit,receipts=self.store,failed=False)
        coordinator = SlackCoordinator(intake,delivery,audit)
        task = asyncio.create_task(coordinator.run())
        try:
            await asyncio.wait_for(coordinator.supervisor.connected.wait(),5)
            await client.ws.close()
            original = frame("Can you check the opening hours?")
            await client.submit(original)
            self.assertEqual(await asyncio.wait_for(received.get(),5),"event:Ev1")
            self.assertIsNone(intake.failure)
            await client.connect()
            replay = json.loads(original)
            replay["envelope_id"] = "retry"
            await client.submit(json.dumps(replay).encode())
            self.assertEqual(await client.ws.receive_json(timeout=5),{"envelope_id":"retry"})
            await client.submit(frame("What about Sunday?","E2","Ev2"))
            self.assertEqual(await client.ws.receive_json(timeout=5),{"envelope_id":"E2"})
            self.assertEqual(await asyncio.wait_for(received.get(),5),"event:Ev2")
            self.assertTrue(received.empty())
            self.assertFalse(task.done())
        finally:
            task.cancel()
            await asyncio.gather(task,return_exceptions=True)

    async def test_board_tracks_each_schedule_through_edits_and_dispatch(self):
        from datetime import datetime, timedelta, timezone
        from maple.action_log import ActionLog
        from maple.scheduled_actions import claim, due_actions, jobs, register, steer_job

        principal = 'owner@example.org'
        scope = self.store.scope(principal=principal,user_id='U1')
        raw = frame('Remind me about practice and check the signup list every Friday.')
        await self.store.ingest(raw,team_id='T1',bot_id='B1')
        req = extract(raw,team_id='T1',bot_id='B1')
        log = ActionLog(scope,req,principal,Audit())
        await log.append('user',req.event_id,{'text':req.text})
        for name,args in [('say',dict(content='Bring the music.',delay_seconds=60)),
                          ('delegate',dict(task='Check signups.',cron='0 17 * * 5',repeat=True))]:
            await log.reserve(dict(call_id=name,name=name,arguments=json.dumps(args)))
            await log.finish(name,await register(log,name,name,args,'America/Toronto'))

        async def board():
            row, = await log.kanban()
            return row['status'],row['actions']

        first, second = (await jobs(log))['jobs']
        moved = await steer_job(log,dict(job=first['job'],delay_seconds=120))
        status,items = await board()
        self.assertEqual(status,'scheduled')
        self.assertEqual(items[0]['due'],moved['due'])
        self.assertEqual(items[0]['scheduled_message'],'Bring the music.')
        self.assertEqual(items[1]['due'],second['due'])
        await steer_job(log,dict(job=items[0]['job'],task='Check for any changes.'))
        _,items = await board()
        self.assertEqual(items[0]['action'],'delegate')
        self.assertEqual(items[0]['scheduled_task'],'Check for any changes.')
        self.assertEqual(items[0]['due'],moved['due'])
        await steer_job(log,dict(job=items[0]['job'],cancel=True))
        status,items = await board()
        self.assertEqual(status,'scheduled')
        self.assertEqual(items[0],dict(action='say',status='closed'))
        due = datetime.fromisoformat(second['due'])
        occurrence, = await due_actions(self.store,due)
        self.assertTrue(await claim(log,occurrence,due))
        status,items = await board()
        self.assertEqual(status,'scheduled')
        self.assertGreater(datetime.fromisoformat(items[1]['due']),due)
        self.assertNotEqual(items[1]['job'],second['job'])
        self.assertEqual(items[1]['scheduled_task'],'Check signups.')
        await steer_job(log,dict(job=items[1]['job'],delay_seconds=30,task='Check the latest list.'))
        _,items = await board()
        self.assertEqual(items[1]['scheduled_task'],'Check the latest list.')
        later = datetime.now(timezone.utc)+timedelta(minutes=1)
        occurrence, = await due_actions(self.store,later)
        self.assertTrue(await claim(log,occurrence,later))
        status,items = await board()
        self.assertEqual(status,'closed')
        self.assertEqual(items[1],dict(action='delegate',status='closed'))

    async def test_pending_jobs_follow_the_current_revision(self):
        from datetime import datetime, timedelta, timezone
        from maple.action_log import ActionLog
        from maple.scheduled_actions import claim, due_actions, jobs, register, steer_job
        principal = 'owner@example.org'
        scope = self.store.scope(principal=principal,user_id='U1')
        raw = frame('I need a reminder.')
        await self.store.ingest(raw,team_id='T1',bot_id='B1')
        req = extract(raw,team_id='T1',bot_id='B1')
        log = ActionLog(scope,req,principal,Audit())
        fixed_args = dict(content='Pick up the prescription.',delay_seconds=60)
        await log.reserve(dict(call_id='fixed',name='say',arguments=json.dumps(fixed_args)))
        await log.finish('fixed',await register(log,'fixed','say',fixed_args,'UTC'))
        duplicate = await register(log,'retry','say',fixed_args,'UTC')
        self.assertFalse(duplicate['applied'])
        await register(log,'lookup','delegate',dict(task='Check library hours.',cron='0 12 * * 5',repeat=True),'UTC')
        later = datetime.now(timezone.utc)+timedelta(days=8)
        stale = (await due_actions(self.store,later))[0]
        follow = extract(frame('Change the time.','E2','Ev2').replace(b'123.45',b'125.45'),
                         team_id='T1',bot_id='B1')
        manager = ActionLog(scope,follow,principal,Audit())
        listing = (await jobs(manager))['jobs']
        fixed = next(item for item in listing if item['action']=='say')
        lookup = next(item for item in listing if item['action']=='delegate')
        other = ActionLog(scope,req,principal,Audit())
        other.scope = (*other.scope[:2],'another@example.org',*other.scope[3:])
        self.assertEqual((await jobs(other))['jobs'],[])
        self.assertFalse((await steer_job(other,dict(job=fixed['job'],cancel=True)))['applied'])
        edits = {'say': ('content','Collect both prescriptions.'),
                 'delegate': ('task','Check library hours and parking.')}
        for item in (fixed,lookup):
            field, text = edits[item['action']]
            edit = {'job':item['job'],field:text}
            self.assertFalse((await steer_job(other,edit))['applied'])
            result = await steer_job(manager,edit)
            self.assertTrue(result['applied'])
            self.assertEqual(result['due'],item['due'])
            self.assertFalse((await steer_job(manager,edit))['applied'])
        self.assertFalse(await claim(log,stale,later))
        edited = (await jobs(manager))['jobs']
        self.assertEqual(len(edited),2)
        for item in edited:
            key, text = edits[item['action']]
            self.assertEqual(item['args'][key],text)
            result = await steer_job(manager,dict(job=item['job'],cron='0 16 * * 5'))
            self.assertTrue(result['applied'])
            self.assertFalse((await steer_job(manager,dict(job=item['job'],cancel=True)))['applied'])
        self.assertFalse(await claim(log,stale,later))
        moved = (await jobs(manager))['jobs']
        self.assertEqual(len(moved),2)
        self.assertTrue(all(row['thread']==req.thread_ts for row in await due_actions(self.store,later)))
        for item in moved:
            self.assertEqual(item['args']['cron'],'0 16 * * 5')
            self.assertEqual(item['args'].get('repeat',False),item['action']=='delegate')
            self.assertNotIn('delay_seconds',item['args'])
            invalid = dict(job=item['job'],cron='0 25 * * *',task='Do not save this.')
            self.assertFalse((await steer_job(manager,invalid))['applied'])
            self.assertIn(item,(await jobs(manager))['jobs'])
            edit = {'job':item['job'],'delay_seconds':120,edits[item['action']][0]:'Check the updated details.'}
            self.assertTrue((await steer_job(manager,edit))['applied'])
            self.assertFalse((await steer_job(manager,edit))['applied'])
        updated = (await jobs(manager))['jobs']
        self.assertEqual(len(updated),2)
        for item in updated:
            field = edits[item['action']][0]
            self.assertEqual(item['args'],{field:'Check the updated details.','delay_seconds':120})
            self.assertTrue((await steer_job(manager,dict(job=item['job'],cancel=True)))['applied'])
        self.assertEqual((await jobs(manager))['jobs'],[])
        self.assertFalse(await due_actions(self.store,later))

    async def test_immediate_confirmation_follows_acceptance_without_a_timer(self):
        from datetime import datetime, timedelta, timezone
        from unittest.mock import AsyncMock, patch
        from maple.action_log import ActionLog
        from maple.action_session import conversation_actions
        from maple.scheduled_actions import due_actions
        from maple.thread_turn import ThreadTurn
        from jsonschema import validate

        raw = frame('Can you watch the signup list for the next minute?')
        await self.store.ingest(raw,team_id='T1',bot_id='B1')
        req = extract(raw,team_id='T1',bot_id='B1')
        principal = 'owner@example.org'
        scope = self.store.scope(principal=principal,user_id='U1')
        delivery = SimpleNamespace(receipts=scope,principal=principal)
        service = SimpleNamespace(coordinator=SimpleNamespace(delivery=delivery,audit=Audit()),
            composer=Path(__file__),sandbox_uid=os.getuid(),reactions=AsyncMock())
        turn = ThreadTurn(service,None,None,None,zone='America/Toronto')
        turn.deliver = AsyncMock(return_value={'fidelity':'exact','text':'Checking now.'})
        turn.started = True  # A live session still handles a direct continuation.
        turn.forward = AsyncMock(side_effect=[{'accepted':False}, {'accepted':True,'turn':'abc'}])

        async def setup(path,uid,event,log,effect):
            args = dict(task='Watch signups for one minute.',confirmation='Checking now.')
            validate(args,conversation_actions()['delegate'].parameters)
            for key in ('declined','started'):
                await log.reserve(dict(call_id=key,name='delegate',arguments=json.dumps(args)))
                result = await effect(key,'delegate',args)
                await log.finish(key,result)
                if key=='declined':
                    turn.deliver.assert_not_awaited()
                else:
                    self.assertTrue(result['accepted'] and result['delivered'])
                    self.assertEqual(turn.forward.await_args.args[2], {'task':args['task']})

        with patch('maple.thread_turn.run_turn',setup):
            await turn.process(req)
            await turn.process(req)
        self.assertEqual(turn.forward.await_count,2)
        turn.deliver.assert_awaited_once()
        self.assertEqual(turn.deliver.await_args.args[2],'Checking now.')
        log = ActionLog(scope,req,principal,Audit())
        self.assertEqual((await log.kanban())[0]['status'],'working')
        self.assertFalse(await due_actions(self.store,datetime.now(timezone.utc)+timedelta(days=1)))

    async def test_setup_confirmation_and_future_message_are_separate(self):
        from datetime import datetime, timedelta, timezone
        from unittest.mock import AsyncMock, patch
        from maple.action_session import conversation_actions
        from maple.scheduled_actions import due_actions
        from maple.thread_turn import ThreadTurn
        from jsonschema import validate

        raw = frame('Remind me in a minute to take the tea bag out.')
        await self.store.ingest(raw,team_id='T1',bot_id='B1')
        req = extract(raw,team_id='T1',bot_id='B1')
        principal = 'owner@example.org'
        scope = self.store.scope(principal=principal,user_id='U1')
        delivery = SimpleNamespace(receipts=scope,principal=principal)
        service = SimpleNamespace(coordinator=SimpleNamespace(delivery=delivery,audit=Audit()),
            composer=Path(__file__),sandbox_uid=os.getuid(),reactions=AsyncMock())
        turn = ThreadTurn(service,None,None,None,zone='America/Toronto')
        turn.deliver = AsyncMock(return_value={'fidelity':'exact','text':'sent'})

        async def setup(path,uid,event,log,effect):
            args = dict(content='Take the tea bag out.', confirmation='I’ll remind you in a minute.')
            for timing in (dict(cron='invalid'),dict(delay_seconds=60)):
                call = dict(args,**timing)
                validate(call,conversation_actions()['say'].parameters)
                result = await effect('one','say',call)
                if 'cron' in timing:
                    self.assertIn('error',result)
                    turn.deliver.assert_not_awaited()
                else:
                    self.assertTrue(result['scheduled'] and result['delivered'])

        with patch('maple.thread_turn.run_turn',setup):
            await turn.process(req)
        self.assertEqual([c.args[2] for c in turn.deliver.await_args_list],['I’ll remind you in a minute.'])
        future = datetime.now(timezone.utc)+timedelta(seconds=61)
        job, = await due_actions(self.store,future)
        self.assertNotIn('confirmation',job['payload']['args'])
        with patch('maple.thread_turn.datetime') as clock:
            clock.now.return_value = future
            await turn.scheduled(req,job)
            await turn.scheduled(req,job)
        self.assertEqual([c.args[2] for c in turn.deliver.await_args_list],
                         ['I’ll remind you in a minute.','Take the tea bag out.'])

    async def test_user_can_change_an_installed_plugin_via_mcp(self):
        from unittest.mock import AsyncMock, patch
        from maple.plugin_choices import Profiles
        from maple.record_actions import Records
        from maple.plugin_manifest import load_plugin_manifest, plugin_inventory
        from maple.thread_turn import ThreadTurn
        from maple.turn_socket import serve
        from test_maple_actions import call

        principal = 'owner@example.org'
        module = 'maple-syrup'
        profiles = Profiles(frozenset(), {frozenset():"base", frozenset([module]):"plus"})
        replies = []
        for index,(text,enable) in enumerate([("Can you turn on Maple-Syrup?",True),
                                             ("Please switch Syrup off for now.",False)]):
            data = json.loads(frame(text,f'E{index}',f'Ev{index}'))
            data['payload']['event']['ts'] = f'123.{index}'
            raw = json.dumps(data).encode()
            await self.store.ingest(raw,team_id='T1',bot_id='B1')
            req = extract(raw,team_id='T1',bot_id='B1')
            scope = self.store.scope(principal=principal,user_id='U1',conversation=SlackConversation('D1',req.thread_ts))
            self.assertEqual(module in await profiles.current(scope),not enable)
            async def model(source,inputs,tools):
                if inputs[-1].get("type")=="function_call_output":
                    replies.append(json.loads(inputs[-1]["output"]))
                    return [call(2,content="I’ve updated your preference.")]
                names = [t["name"] for t in tools]
                self.assertIn('plugins',names)
                self.assertEqual('holdings_list' in names,not enable)
                return [call(1,'plugins',plugins=[module],action='enable' if enable else 'disable')]
            with tempfile.TemporaryDirectory() as tmp, patch('maple.turn_socket.Path.home',return_value=Path(tmp)):
                path = Path(tmp)/'turn'
                delivery = SimpleNamespace(receipts=scope,principal=principal)
                service = SimpleNamespace(coordinator=SimpleNamespace(delivery=delivery,audit=Audit()),
                    composer=path,sandbox_uid=os.getuid(),reactions=AsyncMock(),active_plugins=frozenset() if enable else frozenset([module]),
                    plugin_profiles=profiles)
                turn = ThreadTurn(service,None,None,None,installed=[module])
                turn.deliver = AsyncMock(return_value={'fidelity':'exact'})
                catalog = Path(__file__).resolve().parents[1]/'config'/'plugin-manifest.json'
                root = Path(tmp)/'skills'/'holdings'/'scripts'
                root.mkdir(parents=True)
                (root/'holdings.py').touch()
                enabled = set() if enable else {module}
                plugins = plugin_inventory(load_plugin_manifest(catalog),{module},enabled)
                server = asyncio.create_task(serve(path,os.getuid(),os.getgid(),model,plugins,
                                                   Records(catalog,tmp,enabled)))
                try:
                    await asyncio.wait_for(turn.process(req),10)
                finally:
                    server.cancel()
                    await asyncio.gather(server,return_exceptions=True)
                turn.deliver.assert_awaited_once()
                self.assertTrue(turn.plugin_changed)
            self.assertEqual(replies[-1]["changed"], [module])
            self.assertTrue(replies[-1]["applied"])
            self.assertEqual(replies[-1]["applies_to"], "next_runtime")
            item = next(p for p in replies[-1]["plugins"] if p["id"] == module)
            self.assertEqual((item["selected"],item["enabled"]), (enable,not enable))
            await self.store.close()
            self.store=await self._open(thread_scoped=True)
            self.assertEqual(module in await profiles.current(self.store.scope(principal=principal,user_id='U1')),enable)
            other = self.store.scope(principal='other@example.org',user_id='U2')
            self.assertFalse(await profiles.current(other))

    async def test_disable_from_older_thread_revokes_account_panes(self):
        from unittest.mock import AsyncMock,patch
        from maple.action_log import ActionLog
        from maple.plugin_choices import Profiles,manage
        from maple.thread_turn import ThreadTurn
        module = "maple-view"
        profiles = Profiles(frozenset(), {frozenset():"base", frozenset([module]):"view"})
        principal = "owner@example.org"
        audit = Audit()
        revoke = AsyncMock()
        async def request(text, i):
            data = json.loads(frame(text, f"E{i}", f"Ev{i}"))
            data["payload"]["event"]["ts"] = f"123.{i}"
            raw = json.dumps(data).encode()
            await self.store.ingest(raw, team_id="T1", bot_id="B1")
            req = extract(raw, team_id="T1", bot_id="B1")
            scope = self.store.scope(principal=principal, user_id="U1", conversation=SlackConversation("D1",req.thread_ts))
            return req, scope
        off, old = await request("Turn off View for me.", 1)
        service = SimpleNamespace(coordinator=SimpleNamespace(audit=audit,
            delivery=SimpleNamespace(receipts=old, principal=principal)), composer=Path(__file__),
            sandbox_uid=os.getuid(), reactions=AsyncMock(), plugin_profiles=profiles,
            active_plugins=frozenset(), revoke_plugin_panes=revoke)
        turn = ThreadTurn(service,None,None,None,installed=[module])
        on, other = await request("Turn on View.", 2)
        await manage(ActionLog(other,on,principal,audit),profiles,frozenset(),[module],"enable",[module])
        self.assertTrue(await turn.profile_stale())
        async def act(path,uid,event,log,effect):
            await effect("off","plugins",dict(action="disable",plugins=[module]))
            await effect("reply","say",dict(content="View is off."))
        turn.deliver = AsyncMock(return_value={"fidelity":"exact"})
        with patch("maple.thread_turn.run_turn",act):
            await turn.process(off)
        revoke.assert_awaited_once_with(principal)
        self.assertFalse(await profiles.current(other))

    async def test_idle_thread_reopens_after_other_thread_changes_profile(self):
        from unittest.mock import patch
        from maple.thread_turn import ThreadTurn
        from maple.plugin_choices import Profiles
        from maple.action_log import ActionLog
        host,_ = self.shared_host(AuditLatch(Audit()))
        host.set_wake(lambda:None)
        owner = "owner@example.org"
        module = "maple-view"
        profiles = Profiles(frozenset(), {frozenset():"base",frozenset([module]):"view"})
        await self.store.ingest(frame("How much did attendance change?"),team_id="T1",bot_id="B1")
        original = host.factory
        async def factory(**args):
            runtime = await original(**args)
            runtime.slack.plugin_profiles = profiles
            runtime.slack.active_plugins = await profiles.current(args["scope"])
            return runtime
        factory.release = original.release
        host.factory = factory
        seen = []
        async def process(turn,req):
            seen.append(turn.service.active_plugins)
            if len(seen)==1:
                turn.turns["work"] = True
        async def finish(turn):
            other = json.loads(frame("Turn on View.","E2","Ev2"))
            other["payload"]["event"]["ts"] = "125.01"
            raw = json.dumps(other).encode()
            await self.store.ingest(raw,team_id="T1",bot_id="B1")
            req = extract(raw,team_id="T1",bot_id="B1")
            scope = self.store.scope(principal=owner,user_id="U1",conversation=SlackConversation("D1",req.thread_ts))
            attempt = await scope.begin(req.event_id,max_attempts=4)
            await ActionLog(scope,req,owner,turn.audit).append("plugin_choice",module,dict(enabled=True))
            await scope.confirm(req.event_id,attempt)
            queued = json.loads(frame("Could you chart it?","E3","Ev3"))
            queued["payload"]["event"].update(ts="125.02",thread_ts="123.45")
            await self.store.ingest(json.dumps(queued).encode(),team_id="T1",bot_id="B1")
            turn.turns.clear()
        with patch.object(ThreadTurn,"process",process), patch.object(ThreadTurn,"poll",finish):
            await self.drain_chat(host)
            self.assertEqual(seen,[set()])
            await self.drain_chat(host)
            self.assertEqual(seen,[set(),{module}])

    async def test_subscription_limit_stops_only_the_unstarted_request(self):
        from unittest.mock import AsyncMock, patch
        from maple.action_log import ActionLog
        from maple.conversation import Responses
        from maple.slack_shared_delivery import SharedSlackDelivery
        from maple.thread_turn import ThreadTurn
        from maple.turn_socket import serve

        class Relay:
            attempts = 0
            async def stream(self, raw, *, source_event_id):
                self.attempts += 1
                yield {"type":"start","status":200}
                error = {"code":"subscription_sharing_usage_limit_exceeded","message":"private"}
                frame = {"type":"response.failed","response":{"error":error}}
                yield {"type":"chunk","data":b"data: "+json.dumps(frame).encode()}
                yield {"type":"done"}

        raw = frame("How many minutes are in two hours?")
        await self.store.ingest(raw,team_id="T1",bot_id="B1")
        req = extract(raw,team_id="T1",bot_id="B1")
        principal = "owner@example.org"
        scope = self.store.scope(principal=principal,user_id="U1")
        audit, relay = Audit(), Relay()
        delivery = SimpleNamespace(receipts=scope,principal=principal,lock=asyncio.Lock())
        with tempfile.TemporaryDirectory() as tmp, patch("maple.turn_socket.Path.home",return_value=Path(tmp)):
            path = Path(tmp)/"turn"
            service = SimpleNamespace(coordinator=SimpleNamespace(delivery=delivery,audit=audit),
                composer=path,sandbox_uid=os.getuid(),reactions=AsyncMock())
            turn = ThreadTurn(service,None,None,None)
            server = asyncio.create_task(serve(path,os.getuid(),os.getgid(),
                Responses(relay,"chat","low"),[],SimpleNamespace(skills={}, actions=lambda: {})))
            try:
                async with asyncio.timeout(8):
                    await SharedSlackDelivery._handle_message(
                        SimpleNamespace(acknowledgements=None),turn,req,verified=True)
            finally:
                server.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await server
        self.assertEqual(relay.attempts,1)
        service.reactions.fail_receipt.assert_awaited_once_with(request=req,principal=principal)
        service.reactions.apply_chat_completion.assert_not_awaited()
        self.assertNotIn(b"private",b"".join(data for _,data in audit.events))
        row = await self.owner.fetchrow("SELECT state,attempt FROM maple_slack_receipts.requests")
        self.assertEqual(tuple(row),("uncertain",1))
        self.assertEqual(await self.store.pending(max_attempts=4),[])
        board = await ActionLog(scope,req,principal,audit).kanban()
        self.assertEqual(board,[dict(source=req.event_id,status="failed",actions=[])])
        await self.store.ingest(frame("And three hours?", "E2","Ev2"),team_id="T1",bot_id="B1")
        self.assertEqual([key for key,_ in await scope.pending(max_attempts=4)],["event:Ev2"])

    async def test_shared_turn_reactions_follow_one_disposition(self):
        from unittest.mock import AsyncMock, patch
        from maple.thread_turn import ThreadTurn

        principal = 'owner@example.org'
        scope = self.store.scope(principal=principal,user_id='U1')
        audit = Audit()
        delivery = SimpleNamespace(receipts=scope,principal=principal)
        inbox = AsyncMock()
        reactions = AsyncMock()
        service = SimpleNamespace(coordinator=SimpleNamespace(delivery=delivery,audit=audit),
            composer=Path(__file__),sandbox_uid=os.getuid(),reactions=reactions,
            event_collector=SimpleNamespace(inbox=inbox))
        turn = ThreadTurn(service,None,None,None)
        turn.started = True
        turn.deliver = AsyncMock(return_value={'fidelity':'exact'})
        reactions.apply_chat_completion.side_effect = [TimeoutError(), True]
        for i, silent in enumerate((False,True)):
            inputs = {}
            for j, text in enumerate(('How much for both rooms?', 'Actually, only the smaller room.')):
                data = json.loads(frame(text,f'E{i}{j}',f'Ev{i}{j}'))
                data['payload']['event'].update(ts=f'12{i}.0{j}',thread_ts=f'12{i}.00')
                raw = json.dumps(data).encode()
                await self.store.ingest(raw,team_id='T1',bot_id='B1')
                req = extract(raw,team_id='T1',bot_id='B1')
                inputs[req.event_id] = req
            turn.turns['active'] = inputs
            inbox.pending.return_value = [dict(id=f'obs{i}',event=dict(
                type='turn/completed',turn_id='active',status='completed'))]
            async def run(path,uid,event,log,effect):
                self.assertEqual(event['text'],'Actually, only the smaller room.')
                await effect('one','say',{'silent':True} if silent else {'content':'The smaller room is $40.'})

            with patch('maple.thread_turn.run_turn',run):
                await turn.poll()
            self.assertFalse(turn.turns)
            method = reactions.finish_silent if silent else reactions.apply_chat_completion
            self.assertCountEqual([c.kwargs['request'].event_id for c in method.await_args_list],inputs)
        self.assertIn('slack_terminal_reaction_failed',[kind for kind,_ in audit.events])
        turn.deliver.assert_awaited_once()
        self.assertEqual(reactions.apply_chat_completion.await_count,2)

    async def test_handoff_sends_new_context_only_after_native_acceptance(self):
        from unittest.mock import AsyncMock
        from maple.action_log import ActionLog
        from maple.thread_turn import ThreadTurn

        principal = "owner@example.org"
        audit, worker = Audit(), AsyncMock()
        worker.path = __file__
        worker.session_identity.return_value = "first"
        worker.send.side_effect = [TimeoutError(), {"turnId": "one"}, {"turnId": "two"},
                                   {"turnId": "three"}, {"turnId": "four"}]

        async def message(index, text):
            raw = json.loads(frame(text, f"E{index}", f"Ev{index}"))
            raw["payload"]["event"].update(ts=f"123.0{index}", thread_ts="123.00")
            raw = json.dumps(raw).encode()
            await self.store.ingest(raw, team_id="T1", bot_id="B1")
            request = extract(raw, team_id="T1", bot_id="B1")
            scope = self.store.scope(principal=principal, user_id="U1")
            log = ActionLog(scope, request, principal, audit)
            await log.append("user", request.event_id, {"text": text})
            await log.history()
            return request, log

        async def send(index, text, late=None):
            request, log = await message(index, text)
            delivery = SimpleNamespace(receipts=log.receipts, principal=principal, worker=worker,
                                       native_sessions=AsyncMock(), session_ledger=AsyncMock())
            turn = ThreadTurn(SimpleNamespace(coordinator=SimpleNamespace(delivery=delivery, audit=audit)),
                              None, None, None)
            turn.started = True
            if late:
                await late.append("maple", "confirmation", {"text": "The deposit was $50."})
            result = await turn.forward(request, "delegate", {"task": text}, log, "send")
            self.assertEqual(set(result), {"accepted", "turn"})
            payload = json.loads(worker.send.await_args.args[0])
            self.assertEqual(payload["original_message"], text)
            self.assertTrue(payload["request_id"])
            self.assertFalse(any(r["source"] == request.event_id for r in payload["history"]))
            return payload["history"]

        original, earlier = await message(0, "The choir trip costs $300.")
        with self.assertRaises(TimeoutError):
            await send(1, "Can you check how much I paid?")
        first = await send(2, "Did you find the receipt?", late=earlier)
        self.assertIn(original.text, str(first))
        self.assertNotIn("deposit", str(first))
        await self.store.close()
        self.store = await self._open()
        second = await send(3, "What do I still owe?")
        self.assertEqual(second, [{"source": original.event_id, "maple": {"text": "The deposit was $50."}}])
        self.assertEqual(await send(4, "When is it due?"), [])
        worker.session_identity.return_value = "replacement"
        fresh = await send(5, "Do I have a receipt for the deposit?")
        self.assertIn(original.text, str(fresh))
        self.assertIn("The deposit was $50.", str(fresh))

    async def test_correction_continues_idle_session_without_replaying_the_old_reply(self):
        from unittest.mock import AsyncMock, patch
        from maple.thread_turn import ThreadTurn

        principal = 'owner@example.org'
        scope = self.store.scope(principal=principal,user_id='U1')
        requests = []
        for i,text in enumerate(('Compare my quotes.', 'Exclude painting.')):
            data = json.loads(frame(text,f'E{i}',f'Ev{i}'))
            data['payload']['event'].update(ts=f'123.0{i}',thread_ts='123.00')
            raw = json.dumps(data).encode()
            await self.store.ingest(raw,team_id='T1',bot_id='B1')
            requests.append(extract(raw,team_id='T1',bot_id='B1'))

        worker = AsyncMock()
        worker.path = __file__
        worker.session_identity.return_value = 'session'
        worker.send.side_effect = [{'turn':{'id':'old'}},{'turn':{'id':'new'}}]
        inbox = AsyncMock()
        inbox.pending.return_value = [dict(id=key,event=dict(
            type='turn/completed',turn_id=key,status='completed')) for key in ('old','new')]
        delivery = SimpleNamespace(receipts=scope,principal=principal,worker=worker,
                                   native_sessions=AsyncMock(),session_ledger=AsyncMock())
        service = SimpleNamespace(coordinator=SimpleNamespace(delivery=delivery,audit=Audit()),
            composer=Path(__file__),sandbox_uid=os.getuid(),reactions=AsyncMock(),
            event_collector=SimpleNamespace(inbox=inbox))
        turn = ThreadTurn(service,None,None,None)
        turn.started = True
        turn.deliver = AsyncMock(return_value={'fidelity':'exact'})
        from maple.action_log import ActionLog
        for request, name, field in zip(requests, ("delegate", "steer"), ("task", "change")):
            log = ActionLog(scope, request, principal, service.coordinator.audit)
            await log.history()
            await turn.forward(request, name, {field: request.text}, log, name)
        self.assertEqual([c.kwargs['expected_session'] for c in worker.send.await_args_list],
                         ['session','session'])
        async def compose(path,uid,event,log,effect):
            self.assertEqual(event['worker']['turn']['turn_id'],'new')
            previous = [row['worker']['turn']['turn_id'] for row in event['history'] if 'worker' in row]
            self.assertEqual(previous,['old'])
            await effect('answer','say',{'content':'Birch costs $200 less.'})
        with patch('maple.thread_turn.run_turn',compose):
            await turn.poll()
        self.assertFalse(turn.turns)
        self.assertFalse(turn.superseded)
        turn.deliver.assert_awaited_once()
        self.assertCountEqual([c.kwargs['request'] for c in service.reactions.apply_chat_completion.await_args_list],
                              requests)

    async def test_wait_after_dispatch_yields_to_worker(self):
        await self._wait_after_dispatch(False)

    async def test_wait_after_schedule_keeps_its_deadline(self):
        await self._wait_after_dispatch(True)

    async def test_scheduled_wait_rejects_extra_timer_in_same_batch(self):
        await self._wait_after_dispatch(True, extra_timer=True)

    async def _wait_after_dispatch(self, scheduled, *, extra_timer=False):
        from unittest.mock import AsyncMock, patch
        from maple.action_log import ActionLog
        from maple.conversation import converse
        from maple.record_actions import Records
        from maple.thread_turn import ThreadTurn

        raw = frame('Did my appointment move earlier or later?')
        await self.store.ingest(raw,team_id='T1',bot_id='B1')
        req = extract(raw,team_id='T1',bot_id='B1')
        principal = 'owner@example.org'
        scope = self.store.scope(principal=principal,user_id='U1')
        audit = Audit()
        home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        catalog = home/'catalog.json'
        catalog.write_text('[]')
        delivery = SimpleNamespace(receipts=scope,principal=principal)
        service = SimpleNamespace(coordinator=SimpleNamespace(delivery=delivery,audit=audit),
            composer=catalog,sandbox_uid=os.getuid(),reactions=AsyncMock())
        turn = ThreadTurn(service,None,None,None,zone='America/Toronto')
        turn.forward = AsyncMock(return_value={'accepted':True,'turn':'t1'})
        turn.deliver = AsyncMock(return_value={'fidelity':'exact'})
        task = {'task':'Check the history'}
        if scheduled:
            task['delay_seconds'] = 60
        calls = iter([('delegate',task), ('wait',{}),
                      ('say',{'content':'I’ll check in a minute.' if scheduled else 'It moved later.'})])

        async def run(path,uid,event,log,effect):
            log.effect = effect
            async def model(source, inputs, tools):
                name, args = next(calls)
                if scheduled and name == 'say':
                    self.assertEqual([t['name'] for t in tools],['say'])
                    self.assertNotIn('cron',tools[0]['parameters']['properties'])
                if not scheduled:
                    self.assertEqual(name=='say',bool(event['worker']))
                response = [dict(type='function_call',name=name,call_id=name,arguments=json.dumps(args))]
                if extra_timer and name == 'wait':
                    response.append(dict(type='function_call',name='say',call_id='extra',
                                         arguments=json.dumps(dict(content='Checking now.',delay_seconds=60))))
                return response
            await converse(event,log,model,home=home,plugins=[],records=Records(catalog,home,[]))

        with patch('maple.thread_turn.run_turn',run):
            await turn.process(req)
            if scheduled:
                turn.forward.assert_not_awaited()
                turn.deliver.assert_awaited_once()
                log = ActionLog(scope,req,principal,audit)
                from maple.scheduled_actions import jobs
                self.assertEqual([job['action'] for job in (await jobs(log))['jobs']],['delegate'])
                self.assertEqual((await log.kanban())[0]['status'],'scheduled')
                if extra_timer:
                    await log.history()
                    self.assertTrue(log.results['extra']['skipped'])
                return
            turn.deliver.assert_not_awaited()
            log = ActionLog(scope,req,principal,audit)
            await log.history()
            self.assertEqual(log.remaining,8)
            self.assertEqual((await log.kanban())[0]['status'],'waiting')
            turn.forward.assert_not_awaited()
            from maple import task_queue
            attempt = await self.store.begin(req.event_id)
            await self.store.confirm(req.event_id,attempt)
            job = await task_queue.claim(self.store,capacity=1)
            self.assertEqual(await turn.run_claimed(req,job),'running')
            await log.append("forwarded",job["key"],{"accepted":True,"turn":"t1"})
            self.assertEqual((await log.kanban())[0]['status'],'working')
            await turn.process(req,outcome={'turn':{'turn_id':'t1','status':'completed'},
                                            'answer':{'text':'Later'}},observation='finished')
        turn.forward.assert_awaited_once()
        turn.deliver.assert_awaited_once()
        self.assertEqual((await log.kanban())[0]['status'],'needs_verification')

    async def test_registration_survives_confirmation_exception(self):
        from unittest.mock import AsyncMock
        from maple.action_log import ActionLog
        from maple.scheduled_actions import jobs
        from maple.thread_turn import ThreadTurn
        from maple.turn_socket import RemoteLog, receive, send

        raw = frame('Please remind me in a minute.')
        await self.store.ingest(raw,team_id='T1',bot_id='B1')
        req = extract(raw,team_id='T1',bot_id='B1')
        principal = 'owner@example.org'
        scope = self.store.scope(principal=principal,user_id='U1')
        audit = Audit()
        path = Path(self.enterContext(tempfile.TemporaryDirectory()))/'chat'
        delivery = SimpleNamespace(receipts=scope,principal=principal)
        service = SimpleNamespace(coordinator=SimpleNamespace(delivery=delivery,audit=audit),
            composer=path,sandbox_uid=os.getuid(),reactions=AsyncMock())
        turn = ThreadTurn(service,None,None,None,zone='America/Toronto')
        turn.deliver = AsyncMock(side_effect=[OSError('lost acknowledgement'),{'fidelity':'exact'}])
        results = []

        async def peer(reader,writer):
            try:
                event, remaining = await receive(reader)
                journal = RemoteLog(reader,writer,remaining)
                args = (dict(content='Tea',delay_seconds=60,confirmation='In a minute.')
                        if not results else dict(content='You have one reminder.'))
                key = str(len(results))
                await journal.reserve(dict(call_id=key,name='say',arguments=json.dumps(args)))
                results.append(await journal.effect(key,'say',args))
                await journal.finish(key,results[-1])
                await send(writer,['done'])
            finally:
                writer.close()
                await writer.wait_closed()

        async with await asyncio.start_unix_server(peer,path):
            await turn.process(req)
            log = ActionLog(scope,req,principal,audit)
            await log.history()
            self.assertTrue(log.results['0']['scheduled'])
            self.assertTrue(log.results['0']['uncertain'])
            self.assertEqual(log.calls.keys(),log.results.keys())
            self.assertEqual((await log.kanban())[0]['status'],'needs_verification')
            await turn.process(req)  # replay must not schedule or post again
            self.assertEqual(turn.deliver.await_count,1)
            await turn.process(req,observation='next')
            self.assertTrue(results[-1]['delivered'])
            self.assertEqual(len((await jobs(log))['jobs']),1)

    async def test_interrupted_delivery_or_schedule_is_not_repeated(self):
        from unittest.mock import AsyncMock, patch
        from maple.action_log import ActionLog
        from maple.thread_turn import ThreadTurn

        principal = 'owner@example.org'
        scope = self.store.scope(principal=principal,user_id='U1')
        audit = Audit()
        delivery = SimpleNamespace(receipts=scope,principal=principal)
        service = SimpleNamespace(coordinator=SimpleNamespace(delivery=delivery,audit=audit))
        turn = ThreadTurn(service,None,None,None)
        for index,(name,args) in enumerate((
            ('say', {'content':'Bring the music.'}),
            ('delegate', {'task':'Check the latest signup list','delay_seconds':60}),
            ('delegate', {'task':'Check signups now','confirmation':'I’ll check now.'}),
            ('note', {'information':{'file':'USER.md','content':'Toronto'}}),
        )):
            raw = frame('Can you help me with rehearsal?',f'E{index}',f'Ev{index}')
            await self.store.ingest(raw,team_id='T1',bot_id='B1')
            req = extract(raw,team_id='T1',bot_id='B1')
            log = ActionLog(scope,req,principal,audit)
            await log.reserve(dict(call_id='unfinished',name=name,arguments=json.dumps(args)))
            with patch('maple.thread_turn.run_turn',new_callable=AsyncMock) as model:
                with self.assertRaisesRegex(RuntimeError,'Reconcile interrupted action'):
                    await turn.process(req)
                model.assert_not_awaited()

    async def test_due_calculations_can_use_idle_capacity(self):
        from unittest.mock import patch
        from maple.thread_turn import ThreadTurn

        host, _ = self.shared_host(AuditLatch(Audit()), worker_limit=5)
        host.set_wake(lambda: None)
        rows = []
        for i in range(7):
            raw = json.loads(frame('Check the latest headcount.', f'Env{i}', f'Ev{i}'))
            raw['payload']['event']['ts'] = f'120.0{i}'
            rows.append(dict(sequence=i+1, source=f'event:Ev{i}', principal='owner@example.org',
                             raw_frame=json.dumps(raw).encode(),
                             payload={'action':'delegate' if i < 6 else 'say'}))
        host.due = rows[:-1]
        rows[-1]["person"] = "U1"
        rows[-1]["payload"]["due"] = "2020-01-01T00:00:00+00:00"
        started = asyncio.Queue()
        finish = [asyncio.Event() for _ in rows]

        async def scheduled(turn, request, row):
            if row['payload']['action']=='delegate':
                await turn.start_worker()
            index = row['sequence']-1
            started.put_nowait(index)
            await finish[index].wait()

        from maple.thread_turn import ScheduledDelivery
        with patch.object(ScheduledDelivery,'scheduled',scheduled):
            try:
                host._arm(rows[-1])
                await host.deliver_next()
                self.assertEqual(len(host.users),5)  # Only calculations start runtimes.
                running = {await asyncio.wait_for(started.get(),3) for _ in range(6)}
                self.assertEqual(running,{0,1,2,3,4,6})
                await host.deliver_next()
                self.assertTrue(started.empty())
                self.assertTrue(host.worker_slots.locked())
                # Retire a borrowed worker while the reserved worker remains busy.
                task = next(e['task'] for e in host.users.values() if e['job']['sequence']==2)
                finish[1].set()
                await asyncio.wait_for(task,3)
                await host.deliver_next()
                self.assertEqual(await asyncio.wait_for(started.get(),3),5)
                self.assertTrue(host.worker_slots.locked())
                self.assertTrue(host.scheduled_worker_slots.locked())
            finally:
                for event in finish:
                    event.set()
                await asyncio.gather(*(e['task'] for e in host.users.values()))
        self.assertFalse(host.users)
        self.assertFalse(host.scheduled_active)
        self.assertFalse(host.scheduled_worker_slots.locked())
        for _ in range(4):
            self.assertFalse(host.worker_slots.locked())
            await host.worker_slots.acquire()
        self.assertTrue(host.worker_slots.locked())

    async def test_due_work_releases_spare_capacity_on_identity_failure(self):
        host, _ = self.shared_host(AuditLatch(Audit()), worker_limit=2)
        host.set_wake(lambda: None)
        host.scheduled_active.add('delegate')
        host.due = [dict(sequence=1,source='event:Ev1',principal='other@example.org',
                         raw_frame=frame('Check my notes.'),payload={'action':'delegate'})]
        await host.deliver_next()
        entry, = host.users.values()
        self.assertTrue(host.worker_slots.locked())
        await asyncio.wait_for(entry['task'],3)
        self.assertFalse(host.worker_slots.locked())
        host.native_sessions.reserve_conversation.assert_not_awaited()
        self.assertEqual(host.scheduled_active,{'delegate'})

    async def test_timed_worker_counts_toward_deployment_limit(self):
        from unittest.mock import AsyncMock, patch
        from maple.slack_shared_delivery import SharedSlackDelivery
        from maple.thread_turn import ThreadTurn

        principal = 'owner@example.org'
        audit = AuditLatch(Audit())
        identity = SimpleNamespace(principal=None, team_id='T1',bot_id='B1',audit=audit,
                                   resolve=AsyncMock(),resolve_chat=AsyncMock(return_value=(principal,'America/Toronto')))
        sessions = SimpleNamespace(reserve=AsyncMock(),bind=AsyncMock(),failed=False,
                                   reserve_conversation=AsyncMock(return_value=None))

        async def run(stop, *, ready, shared_intake):
            ready.set()
            await stop.wait()

        async def factory(**kwargs):
            delivery = SimpleNamespace(receipts=kwargs['scope'],principal=principal,lock=asyncio.Lock())
            service = SimpleNamespace(coordinator=SimpleNamespace(delivery=delivery,audit=audit))
            return SimpleNamespace(slack=service,run=run,start_worker=AsyncMock(),worker_started=started)

        joining = asyncio.Event()

        async def scheduled(turn, request, row):
            joining.set()
            await turn.start_worker()
            await finish.wait()

        factory.release = AsyncMock()
        for limit in (5, 1):
            with self.subTest(limit=limit), patch.object(ThreadTurn,'scheduled',scheduled):
                host = SharedSlackDelivery(self.store,audit,identity,sessions,factory,team_id='T1',bot_id='B1',
                                           worker_limit=limit)
                host.set_wake(lambda: None)
                joining.clear()
                started, finish = asyncio.Event(), asyncio.Event()
                host.due = [dict(sequence=1,source='event:Ev1',principal=principal,
                                 raw_frame=frame('Split the room cost on Friday.'),payload={'action':'delegate'})]
                # Hold every interactive slot while the scheduled worker starts.
                count = 0
                while not host.worker_slots.locked():
                    await host.worker_slots.acquire()
                    count += 1
                try:
                    await host.deliver_next()
                    entry, = host.users.values()
                    if limit == 1:
                        await asyncio.wait_for(joining.wait(),3)
                        self.assertFalse(started.is_set())
                        host.worker_slots.release()
                        count -= 1
                    await asyncio.wait_for(started.wait(),3)
                    self.assertEqual(count + 1, limit)
                    self.assertTrue(host.worker_slots.locked())
                    finish.set()
                    await asyncio.wait_for(entry['task'],3)
                    self.assertFalse(host.scheduled_worker_slots.locked())
                finally:
                    finish.set()
                    await host.close()

    async def test_timer_with_unfinished_initial_reply(self):
        from datetime import datetime
        from unittest.mock import AsyncMock, patch
        from maple.action_log import ActionLog
        from maple.scheduled_actions import register, due_actions
        from maple.slack_shared_delivery import SharedSlackDelivery
        from maple.thread_turn import ThreadTurn

        raw = frame('In a second remind me to stretch.')
        await self.store.ingest(raw,team_id='T1',bot_id='B1')
        principal = 'owner@example.org'
        audit = AuditLatch(Audit())
        identity = SimpleNamespace(principal=None, team_id='T1',bot_id='B1',audit=audit,
                                   resolve=AsyncMock(),resolve_chat=AsyncMock(return_value=(principal,'America/Toronto')))
        sessions = SimpleNamespace(reserve=AsyncMock(),bind=AsyncMock(),failed=False,
                                   reserve_conversation=AsyncMock(return_value=None))
        ready_timer = asyncio.get_running_loop().create_future()
        release = asyncio.Event()
        sent = []

        async def run(stop, *, ready, shared_intake):
            ready.set()
            await stop.wait()

        async def factory(**kwargs):
            delivery = SimpleNamespace(receipts=kwargs['scope'],principal=principal,lock=asyncio.Lock())
            service = SimpleNamespace(coordinator=SimpleNamespace(delivery=delivery,audit=audit))
            return SimpleNamespace(slack=service,run=run)

        async def slow_reply(turn, request):
            log = ActionLog(turn.receipts,request,principal,audit)
            result = await register(log,'timer','say',dict(delay_seconds=1,content='Stretch.'),'America/Toronto')
            ready_timer.set_result(datetime.fromisoformat(result['due']))
            await release.wait()

        async def capture(turn,request,key,content):
            sent.append((request.thread_ts,content))
            return {'delivered':True}

        factory.release = AsyncMock()
        from maple.thread_turn import ScheduledDelivery
        factory.fixed_sender = lambda scope: nullcontext(None)
        host = SharedSlackDelivery(self.store,audit,identity,sessions,factory,team_id='T1',bot_id='B1',chat_limit=1)
        host.set_wake(lambda: None)
        self.addAsyncCleanup(host.close)
        with patch.object(ThreadTurn,'process',slow_reply), patch.object(ScheduledDelivery,'deliver',capture):
            await host.deliver_next()
            entry, = host.users.values()
            try:
                deadline = await asyncio.wait_for(ready_timer,5)
                due = await due_actions(self.store,deadline)
                self.assertEqual(len(due),1)
                for _ in range(2):
                    host._arm(due[0])
                    await asyncio.wait_for(host._timers[due[0]['sequence']],5)
                self.assertFalse(entry['task'].done())
                self.assertEqual(sent,[('123.45','Stretch.')])
            finally:
                release.set()
                await entry['task']

    async def test_inkbox_lookahead_handles_late_registration_and_cancellation(self):
        from datetime import datetime, timezone, timedelta
        from maple.action_log import ActionLog
        from maple.scheduled_actions import due_actions, steer_job

        raw = frame("Remind me to stretch in a minute.")
        await self.store.ingest(raw, team_id="T1", bot_id="B1")
        scope = self.store.scope(principal="owner@example.org", user_id="U1")
        log = ActionLog(scope, extract(raw, team_id="T1", bot_id="B1"), scope.principal, Audit())
        host, sender = self.shared_host(AuditLatch(Audit()))
        host.set_wake(lambda: None)
        poller = asyncio.create_task(host._wake_schedules())
        try:
            await asyncio.sleep(.05)
            due = datetime.now(timezone.utc) + timedelta(seconds=1)
            for content in ("Stretch.", "Take a walk."):
                await log.append("schedule", content, dict(action="say", zone="UTC",
                    due=due.isoformat(), args={"content": content}))
            async with asyncio.timeout(3):
                while len(host._timers) != 2:
                    await asyncio.sleep(.01)
            sender.post.assert_not_awaited()
            first, second = await due_actions(self.store, due)
            host._arm(first)
            self.assertEqual(len(host._timers), 2)
            self.assertTrue((await steer_job(log, dict(job=second["sequence"], cancel=True)))["applied"])
            await asyncio.wait_for(asyncio.gather(*host._timers.values()), 3)
            sender.post.assert_awaited_once()
            self.assertEqual(sender.post.await_args.kwargs["text"], "Stretch.")
            host.native_sessions.reserve_conversation.assert_not_awaited()
            self.assertFalse(await due_actions(self.store, due))
        finally:
            poller.cancel()
            await asyncio.gather(poller, return_exceptions=True)

    async def test_paused_timer_stays_pending_until_the_owner_resumes(self):
        from datetime import datetime, timezone
        from maple.action_log import ActionLog
        from maple.scheduled_actions import due_actions

        raw = frame("Remind me to take a break.")
        await self.store.ingest(raw, team_id="T1", bot_id="B1")
        scope = self.store.scope(principal="owner@example.org", user_id="U1")
        log = ActionLog(scope, extract(raw, team_id="T1", bot_id="B1"), scope.principal, Audit())
        host, sender = self.shared_host(AuditLatch(Audit()))
        now = datetime.now(timezone.utc)
        await log.append("schedule", "break", dict(action="say", zone="UTC",
            due=now.isoformat(), args={"content": "Take a break."}))
        job, = await due_actions(self.store, now)
        for owner in (scope, self.store):
            await owner.set_delivery_paused(True)
            await host._dispatch_at(job)
            sender.post.assert_not_awaited()
            self.assertEqual(await due_actions(self.store, now), [job])
            await owner.set_delivery_paused(False)
        await host._dispatch_at(job)
        sender.post.assert_awaited_once()
        self.assertFalse(await due_actions(self.store, now))

    async def test_due_page_can_pass_a_busy_thread(self):
        from datetime import datetime, timezone
        from maple.action_log import ActionLog
        from maple.scheduled_actions import PAGE_SIZE, due_actions
        principal = 'owner@example.org'
        scope = self.store.scope(principal=principal, user_id='U1')
        now = datetime.now(timezone.utc)
        for event, total in (('Busy', PAGE_SIZE), ('Eligible', 1)):
            raw = frame('A later message', 'Envelope'+event, event)
            if event == 'Eligible':
                raw = raw.replace(b'123.45',b'124.45')
            await self.store.ingest(raw,team_id='T1',bot_id='B1')
            req = extract(raw,team_id='T1',bot_id='B1')
            log = ActionLog(scope, req, principal, Audit())
            for i in range(total):
                await log.append('schedule',str(i),dict(due=now.isoformat(), action='say'))
        first = await due_actions(self.store,now)
        self.assertEqual(len(first),PAGE_SIZE)
        self.assertTrue(all(job['thread']=='123.45' for job in first))
        next_job, = await due_actions(self.store,now,(first[-1]['payload']['due'],first[-1]['sequence']))
        self.assertEqual(next_job['thread'],'124.45')

    async def test_follow_up_sees_completed_web_reads_and_a_delivered_answer(self):
        from maple.action_log import ActionLog
        principal = "owner@example.org"
        scope = self.store.scope(principal=principal, user_id="U1")
        req = extract(frame("What’s the weather in New York City?"), team_id="T1", bot_id="B1")
        log = ActionLog(scope, req, principal, Audit())
        await log.append("user", req.event_id, {"text": req.text})
        for name in ("web_search", "web_read", "say"):
            await log.append("action", name, {"name": name})
            receipt = {"delivered": True} if name == "say" else {"status": 200, "applied": True}
            await log.append("result", name, receipt)

        follow_up = extract(frame("And tomorrow?", "Envelope2", "Ev2"), team_id="T1", bot_id="B1")
        next_turn = ActionLog(scope, follow_up, principal, Audit())
        row, = await next_turn.kanban()
        self.assertEqual(row["status"], "done")
        self.assertEqual([a["status"] for a in row["actions"]], ["done"] * 3)

    async def test_request_board_never_promotes_acceptance_or_a_reply_to_fulfilment(self):
        from maple.action_log import ActionLog
        principal = 'owner@example.org'
        scope = self.store.scope(principal=principal, user_id='U1')
        req = extract(frame('Can you arrange that?'), team_id='T1', bot_id='B1')
        log = ActionLog(scope, req, principal, Audit())
        await log.append('user',req.event_id,{'text':req.text})

        async def status():
            row, = await log.kanban()
            return row['status']

        self.assertEqual(await status(),'waiting')
        await log.append('action','reply',{'name':'say'})
        await log.append('result','reply',{'delivered':True})
        self.assertEqual(await status(),'replied')
        await log.append('action','job',{'name':'delegate'})
        await log.append('result','job',{'accepted':True,'turn':'active'})
        self.assertEqual(await status(),'working')
        await log.append('worker','unrelated',{'turn':{'turn_id':'other','status':'completed'}})
        self.assertEqual(await status(),'working')
        await log.append('action','later',{'name':'wait'})
        await log.append('result','later',{'pending':True})
        await log.append('retro',req.event_id,{})
        await log.append('forwarded',req.event_id,{'accepted':True,'turn':'retro-turn'})
        follow = extract(frame('Please change the time','E2','Ev2'),team_id='T1',bot_id='B1')
        steering = ActionLog(scope,follow,principal,Audit())
        await steering.append('user',follow.event_id,{'text':follow.text})
        await steering.append('action','change',{'name':'steer'})
        await steering.append('result','change',{'accepted':True,'turn':'active'})
        self.assertEqual([r['status'] for r in await log.kanban()],['working','working'])
        await steering.append('worker','outcome',{'turn':{'turn_id':'active','status':'completed'}})
        self.assertEqual((await log.kanban())[0]['actions'][-1]['status'],'working')
        await steering.append('action','update',{'name':'steer'})
        await steering.append('result','update',{'accepted':True,'turn':'retro-turn'})
        await steering.append('worker','final',{'turn':{'turn_id':'retro-turn','status':'completed'}})
        self.assertEqual([r['status'] for r in await log.kanban()],
                         ['needs_verification','needs_verification'])
        await steering.append('action','write',{'name':'note'})
        await steering.append('result','write',{'error':'Interrupted','uncertain':True})
        board = await steering.kanban()
        self.assertEqual(board[0]['actions'][-1]['status'],'needs_verification')
        self.assertEqual(board[0]['status'],'needs_verification')
        other = ActionLog(scope, req, principal, Audit())
        other.scope = (*log.scope[:-1], '999.00')
        self.assertEqual(await other.kanban(),[])

    @unittest.skipUnless(os.environ.get('MAPLE_TEST_DELEGATION_SOCKETS') and
                         os.environ.get('MAPLE_TEST_DISPOSABLE_HOLDINGS_GIT'),
                         'Requires real chat and a disposable Syrup portfolio without Alphabet')
    async def test_cancel_purchase_survives_receipt_restart(self):
        import subprocess
        from maple.action_log import ActionLog, quiet_requests
        from maple.scheduled_actions import jobs

        def positions():
            repo = os.environ['MAPLE_TEST_DISPOSABLE_HOLDINGS_GIT']
            saved = subprocess.check_output(['git', '--git-dir', repo, 'show', 'main:holdings.json'])
            return {row['instrument_id']:row['units'] for row in json.loads(saved)['holdings']}

        before = positions()
        self.assertTrue(before)
        self.assertFalse({'NASDAQ:GOOG', 'NASDAQ:GOOGL'}.intersection(before))
        turn, prompts, _, replies = await self._live_turn()
        turn.installed = ['maple-syrup']
        frames = []
        for i, case in enumerate(('A.8', 'A.8b')):
            data = json.loads(frame(prompts[case], 'Env'+case, 'Ev'+case))
            if i:
                data['payload']['event'].update(ts='124.01',thread_ts='123.45')
            raw = json.dumps(data).encode()
            frames.append(raw)
            await self.store.ingest(raw,team_id='T1',bot_id='B1')
            request = extract(raw,team_id='T1',bot_id='B1')
            attempt = await turn.receipts.begin(request.event_id)
            prior = len(replies)
            start = time.monotonic()
            await turn.process(request)
            await turn.receipts.confirm(request.event_id,attempt)
            async with asyncio.timeout(180):
                while turn.turns:
                    await turn.poll()
                    await asyncio.sleep(.1)
            log = ActionLog(turn.receipts,request,turn.principal,turn.audit)
            await log.history()
            print(case, round(time.monotonic()-start,2), [call['name'] for call in log.calls.values()],
                  replies[prior:], 'Position count', len(positions()), flush=True)
            self.assertTrue(replies[prior:])

        self.assertEqual(positions(), before)
        await self.store.close()
        self.store = await self._open()
        # Advance only this disposable database's quiet period past the retrospective threshold.
        await self.owner.execute("UPDATE maple_slack_receipts.actions SET recorded_at=now()-interval '11 minutes'")
        for index, raw in enumerate(frames):
            data = json.loads(raw)
            data['envelope_id'] = 'retry'+str(index)
            await self.store.ingest(json.dumps(data).encode(),team_id='T1',bot_id='B1')
        self.assertFalse(await self.store.pending())
        self.assertFalse(await quiet_requests(self.store))
        scope = self.store.scope(principal=turn.principal,user_id='U1')
        self.assertFalse((await jobs(ActionLog(scope,request,turn.principal,turn.audit)))['jobs'])
        self.assertEqual(positions(), before)

    @unittest.skipUnless(os.environ.get('MAPLE_TEST_DELEGATION_SOCKETS'),
                         'Requires isolated chat with real inference')
    async def test_full_week_of_reminders(self):
        import csv
        from datetime import datetime, timedelta, timezone
        from unittest.mock import AsyncMock, patch
        from zoneinfo import ZoneInfo
        from maple.scheduled_actions import due_actions
        from maple.thread_turn import ThreadTurn

        plan = Path(__file__).resolve().parents[1]/'docs/agent/UJ-A-F_REGRESSION_PLAN.csv'
        with plan.open() as stream:
            message = next(r['User message'] for r in csv.DictReader(stream) if r['Case']=='R6.week')
        principal = 'owner@example.org'
        zone = ZoneInfo('America/Toronto')
        raw = frame(message)
        await self.store.ingest(raw,team_id='T1',bot_id='B1')
        req = extract(raw,team_id='T1',bot_id='B1')
        store = self.store.scope(principal=principal,user_id='U1')
        delivery = SimpleNamespace(receipts=store,principal=principal)
        service = SimpleNamespace(coordinator=SimpleNamespace(delivery=delivery,audit=AuditLatch(Audit())),
            composer=Path(os.environ['MAPLE_TEST_DELEGATION_SOCKETS'])/'turn',
            sandbox_uid=os.getuid(),reactions=AsyncMock())
        replies = []
        async def capture(turn,request,key,content,**kwargs):
            self.assertEqual(request.thread_ts,req.thread_ts)
            replies.append(content)
            return dict(ts='125.12',text=content,fidelity='exact')

        with patch.object(ThreadTurn,'deliver',capture):
            start = datetime.now(timezone.utc)
            attempt = await store.begin(req.event_id)
            turn = ThreadTurn(service,None,None,None,zone=str(zone))
            from maple.action_log import ActionLog
            log = ActionLog(store,req,principal,service.coordinator.audit)
            try:
                await turn.process(req)
            finally:
                await log.history()
                print("Setup",replies,flush=True)
                for key, call in log.calls.items():
                    print("Action",call,log.results.get(key),flush=True)
            await store.confirm(req.event_id,attempt)
            self.assertFalse(turn.started)
            self.assertEqual(len(replies),1)
            local = start.astimezone(zone)
            expected = []
            for offset in range(15):
                day = local.date()+timedelta(days=offset)
                times = [(14,40)] if day.isoweekday() <= 5 else []
                if day.isoweekday() == 5:
                    times.append((17,0))
                if day.isoweekday() == 6:
                    times.append((9,30))
                for hour, minute in times:
                    target = datetime(day.year,day.month,day.day,hour,minute,tzinfo=zone)
                    if local < target <= local+timedelta(days=14):
                        expected.append(target.astimezone(timezone.utc))
            self.assertEqual(len(expected),14)
            for due in expected:
                self.assertFalse(await due_actions(self.store,due-timedelta(seconds=1)))
                rows = await due_actions(self.store,due)
                self.assertEqual(len(rows),1,due.astimezone(zone))
                row, = rows
                self.assertEqual(row['payload']['action'],'say')
                before = len(replies)
                with patch('maple.thread_turn.datetime') as clock:
                    clock.now.return_value = due
                    for _ in range(2):
                        # Each attempt has a fresh delivery handler and the same persisted job.
                        turn = ThreadTurn(service,None,None,None,zone=str(zone))
                        await turn.scheduled(req,row)
                self.assertEqual(len(replies),before+1)
                print(due.astimezone(zone),replies[-1],flush=True)
            end = (local+timedelta(days=14)).astimezone(timezone.utc)
            self.assertFalse(await due_actions(self.store,end))

    @unittest.skipUnless(os.environ.get('MAPLE_TEST_DELEGATION_SOCKETS'),
                         'Requires an isolated chat socket with real inference')
    async def test_manage_pending_work_in_chat(self):
        await self._manage_schedule('say', [('R2',15),('R3',15),('R3b',16),('R3c',None)])

    @unittest.skipUnless(os.environ.get('MAPLE_TEST_DELEGATION_SOCKETS'),
                         'Requires an isolated chat socket with real inference')
    async def test_reschedule_and_cancel_library_lookup(self):
        await self._manage_schedule('delegate', [('R10',12),('R11',13),('R11b',None)])

    @unittest.skipUnless(os.environ.get('MAPLE_TEST_DELEGATION_SOCKETS'),
                         'Requires an isolated chat socket with real inference')
    async def test_cancel_before_midnight_bus_reminder(self):
        await self._manage_schedule('say', [('R7',23),('R7b',None)])

    async def _manage_schedule(self, action, cases):
        from datetime import datetime, timedelta
        from zoneinfo import ZoneInfo
        from maple.action_log import ActionLog
        from maple.scheduled_actions import due_actions, jobs

        turn, prompts, _, replies = await self._live_turn()
        scope = turn.receipts
        zone = ZoneInfo(turn.zone)
        now = datetime.now(zone)
        deadlines = []
        for index,(case,hour) in enumerate(cases):
            data = json.loads(frame(prompts[case],'Envelope'+case,'Ev'+case))
            event = data['payload']['event']
            event['ts'] = f'200.{index+1:02}'
            if index:
                event['thread_ts'] = '200.01'
            raw = json.dumps(data).encode()
            await self.store.ingest(raw,team_id='T1',bot_id='B1')
            req = extract(raw,team_id='T1',bot_id='B1')
            log = ActionLog(scope,req,turn.principal,turn.audit)
            attempt = await scope.begin(req.event_id)
            before = len(replies)
            try:
                await turn.process(req)
            finally:
                await log.history()
                print(case,list(log.calls.values()),list(log.results.values()),flush=True)
            await scope.confirm(req.event_id,attempt)
            current = (await jobs(log))['jobs']
            print(case,replies[before:],current,flush=True)
            self.assertEqual(len(replies),before+1)
            self.assertFalse(turn.started)
            if hour is None:
                self.assertFalse(current)
                for deadline in deadlines:
                    self.assertFalse(await due_actions(self.store,deadline))
                continue
            self.assertEqual(len(current), 1, current)
            item, = current
            self.assertEqual(item['action'],action)
            # Review the saved message or task by meaning alongside the printed reply.
            self.assertTrue(item['args']['task' if action=='delegate' else 'content'].strip())
            self.assertFalse(item['args'].get('repeat'))
            local = datetime.fromisoformat(item['due']).astimezone(zone)
            if case == 'R7':
                expected = now.replace(hour=23,minute=30,second=0,microsecond=0)
                expected += timedelta(days=(5-now.weekday())%7)
                if expected <= now:
                    expected += timedelta(days=7)
            else:
                expected = (now+timedelta(days=1)).replace(hour=hour,minute=0,second=0,microsecond=0)
            self.assertEqual(local,expected)
            deadlines.append(expected)
            for earlier in deadlines:
                if earlier < expected:
                    self.assertFalse(await due_actions(self.store,earlier))
            due, = await due_actions(self.store,expected)
            self.assertEqual(due['sequence'],item['job'])

    @unittest.skipUnless(os.environ.get('MAPLE_TEST_DELEGATION_SOCKETS'),
                         'Requires isolated chat and native Codex sockets with real inference')
    async def test_choir_delegation_round_trip(self):
        await self._scheduled_split("R13")

    @unittest.skipUnless(os.environ.get('MAPLE_TEST_DELEGATION_SOCKETS'),
                         'Requires isolated chat and native Codex sockets with real inference')
    async def test_scheduled_split_uses_latest_thread(self):
        await self._scheduled_split("R13.now")

    @unittest.skipUnless(os.environ.get('MAPLE_TEST_DELEGATION_SOCKETS') and os.environ.get('MAPLE_TEST_ROSTER_DIR'),
                         'Requires disposable signups and real model and worker sockets')
    async def test_observe_now_for_a_minute(self):
        await self._observe_signups('R17', 60)

    @unittest.skipUnless(os.environ.get('MAPLE_TEST_DELEGATION_SOCKETS') and os.environ.get('MAPLE_TEST_ROSTER_DIR'),
                         'Requires disposable signups and real model and worker sockets')
    async def test_observe_after_a_minute(self):
        await self._observe_signups('R18', 120)

    @unittest.skipUnless(os.environ.get('MAPLE_TEST_DELEGATION_SOCKETS') and os.environ.get('MAPLE_TEST_ROSTER_DIR'),
                         'Requires disposable signups and real model and worker sockets')
    async def test_acknowledge_and_observe_now(self):
        await self._observe_signups('R19', 60)

    @unittest.skipUnless(os.environ.get('MAPLE_TEST_DELEGATION_SOCKETS') and os.environ.get('MAPLE_TEST_ROSTER_DIR'),
                         'Requires disposable signups and real model and worker sockets')
    async def test_report_unchanged_signups(self):
        await self._observe_signups('R20', 60)

    async def _observe_signups(self, case, duration):
        from datetime import datetime, timedelta, timezone
        from maple.scheduled_actions import due_actions

        turn, prompts, received, replies = await self._live_turn()
        roster = Path(os.environ['MAPLE_TEST_ROSTER_DIR']) / 'choir-signups.txt'
        with roster.open('x') as members:
            members.write('Jo\nPat\n')
        self.addCleanup(roster.unlink)
        os.utime(roster, ns=(0, roster.stat().st_mtime_ns))
        raw = frame(prompts[case])
        await self.store.ingest(raw, team_id='T1', bot_id='B1')
        request = extract(raw, team_id='T1', bot_id='B1')
        attempt = await turn.receipts.begin(request.event_id)
        await turn.process(request)
        await turn.receipts.confirm(request.event_id, attempt)
        future = datetime.now(timezone.utc) + timedelta(days=1)
        scheduled = await due_actions(self.store, future)
        print(case, 'Setup', replies, [row['payload'] for row in scheduled], flush=True)
        if case == 'R18':
            self.assertFalse(turn.started)
            row, = scheduled
            self.assertEqual(row['payload']['action'], 'delegate')
            self.assertEqual(row['payload']['args']['delay_seconds'], 60)
            due = datetime.fromisoformat(row['payload']['due'])
            self.assertFalse(await due_actions(self.store, due - timedelta(seconds=1)))
            await asyncio.sleep(max(0, (due - datetime.now(timezone.utc)).total_seconds()))
            await turn.scheduled(request, row)
        else:
            self.assertFalse(scheduled)
        self.assertEqual(len(turn.turns), 1)
        before = len(replies)
        if case in ('R19', 'R20'):
            self.assertEqual(before, 1)
            async with turn.receipts._operation() as db:
                events = await db.fetch("""SELECT kind FROM maple_slack_receipts.actions
                    WHERE source=$1 AND kind IN ('forwarded','maple') ORDER BY sequence""", request.event_id)
            self.assertEqual([r['kind'] for r in events], ['forwarded','maple'])
        # A disposable Linux roster with relatime lets us prove two reads.
        async with asyncio.timeout(duration + 120):
            while not roster.stat().st_atime_ns:
                self.assertTrue(turn.turns, replies)
                await turn.poll()
                await asyncio.sleep(.2)
            first = time.monotonic()
            await asyncio.sleep(duration / 2)
            if case != 'R20':
                with roster.open('a') as members:
                    members.write('Sam\nLee\n')
            os.utime(roster, ns=(0, roster.stat().st_mtime_ns))
            while turn.turns:
                await turn.poll()
                await asyncio.sleep(.2)
        elapsed = time.monotonic() - first
        async with turn.receipts._operation() as db:
            answer = await db.fetchval("""SELECT payload->'answer'->>'text' FROM maple_slack_receipts.actions
                WHERE source=$1 AND kind='worker' ORDER BY sequence DESC LIMIT 1""", request.event_id)
        print(case, 'Seconds from first read', elapsed, 'Expected arrivals', 0 if case == 'R20' else 2,
              'Worker outcome', answer, 'Captured replies', replies, flush=True)
        self.assertTrue(answer)
        self.assertGreater(roster.stat().st_atime_ns, 0)
        self.assertGreaterEqual(elapsed, duration - 1)
        self.assertEqual(len(replies), before + 1)
        self.assertTrue(any(prompts[case] in text for text in received))
        self.assertFalse(await due_actions(self.store, future))

    async def _live_turn(self):
        """Use the actual model and worker sockets. Capture delivery before Slack."""
        import csv
        from unittest.mock import AsyncMock
        from maple.thread_turn import ThreadTurn
        from maple.worker_events import WorkerEventClient
        from maple.worker_transport import WorkerClient

        sockets = Path(os.environ['MAPLE_TEST_DELEGATION_SOCKETS'])
        principal = 'owner@example.org'
        store = self.store.scope(principal=principal, user_id='U1')
        audit = AuditLatch(Audit())
        events = WorkerEventClient(sockets/'events.sock',audit,principal=principal,peer_uid=os.getuid())
        delivery = SimpleNamespace(receipts=store, principal=principal,
            worker=WorkerClient(sockets/'worker.sock',audit,peer_uid=os.getuid()),
            native_sessions=AsyncMock(),session_ledger=AsyncMock())
        received = []
        replies = []

        class Inbox:
            async def pending(self):
                item = await events.next()
                event = item['event']
                if event['type']=='native_user_input':
                    received.extend(part.get('text','') for part in event['params']['item']['content'])
                return [item]

            async def processed(self,key):
                await events.ack(key)

        async def capture(request,key,content,*,deadline=None):
            replies.append(content)
            return dict(ts='125.12',text=content,fidelity='exact')

        service = SimpleNamespace(coordinator=SimpleNamespace(delivery=delivery,audit=audit),
            composer=sockets/'turn',sandbox_uid=os.getuid(),reactions=AsyncMock(),
            event_collector=SimpleNamespace(inbox=Inbox()))
        runtime = SimpleNamespace(start_worker=AsyncMock(),worker_started=asyncio.Event())
        turn = ThreadTurn(service,runtime,asyncio.Semaphore(1),asyncio.Semaphore(1),zone='America/Toronto')
        turn.deliver = capture
        plan = Path(__file__).resolve().parents[1]/'docs/agent/UJ-A-F_REGRESSION_PLAN.csv'
        with plan.open() as stream:
            prompts = {row['Case']:row['User message'] for row in csv.DictReader(stream)}
        return turn, prompts, received, replies

    @unittest.skipUnless(os.environ.get('MAPLE_TEST_DELEGATION_SOCKETS'),
                         'Requires isolated chat with real inference')
    async def test_interrupted_handoff_returns_to_chat_without_repeating_work(self):
        from maple.action_log import ActionLog

        turn, _, _, replies = await self._live_turn()
        raw = frame('What does “market cap” mean?')
        await self.store.ingest(raw,team_id='T1',bot_id='B1')
        req = extract(raw,team_id='T1',bot_id='B1')
        log = ActionLog(turn.receipts,req,turn.principal,turn.audit)
        await log.append('user',req.event_id,{'text':req.text})
        await log.reserve(dict(call_id='interrupted',name='delegate',
                               arguments=json.dumps({'task':req.text,'effort':'low',
                                                     'worker_plugin':'maple-view'})))
        # The previous process stopped without recording a handoff result.
        await turn.process(req)
        await turn.process(req)
        self.assertEqual(len(replies),1)
        print('Captured reply',replies[0])
        turn.runtime.start_worker.assert_not_awaited()
        replay = ActionLog(turn.receipts,req,turn.principal,turn.audit)
        await replay.history()
        self.assertEqual([c['name'] for c in replay.calls.values()],['delegate','say'])
        self.assertTrue(replay.results['interrupted']['uncertain'])
        self.assertEqual((await replay.kanban())[0]['status'],'needs_verification')

    @unittest.skipUnless(os.environ.get('MAPLE_TEST_DELEGATION_SOCKETS'),
                         'Requires isolated chat and native Codex sockets with real inference')
    async def test_change_during_live_lookup(self):
        await self._changed_quote_lookup(wait_until_idle=False)

    @unittest.skipUnless(os.environ.get('MAPLE_TEST_DELEGATION_SOCKETS'),
                         'Requires isolated chat and native Codex sockets with real inference')
    async def test_change_when_completed_lookup_is_still_in_inbox(self):
        await self._changed_quote_lookup(wait_until_idle=True)

    async def _changed_quote_lookup(self, *, wait_until_idle):
        import uuid
        from maple.action_log import ActionLog
        from maple.scheduled_actions import jobs

        turn, prompts, received, replies = await self._live_turn()
        scratch = Path(os.environ["MAPLE_TEST_ROSTER_DIR"])
        for name, quote in (("Birch","Cabinets $900, installation $400, painting $500"),
                            ("Oak","Cabinets $950, installation $550, painting $100")):
            path = scratch / f"Kitchen quote from {name}.txt"
            with path.open("x") as stream:
                stream.write(quote)
            self.addCleanup(path.unlink)

        sources = []
        for i, case in enumerate(("A.quotes","A.quotes.change")):
            data = json.loads(frame(prompts[case],"Env"+case,"Ev"+case))
            if i:
                data["payload"]["event"].update(ts="124.01",thread_ts=req.thread_ts)
            raw = json.dumps(data).encode()
            await self.store.ingest(raw,team_id="T1",bot_id="B1")
            req = extract(raw,team_id="T1",bot_id="B1")
            attempt = await turn.receipts.begin(req.event_id)
            await turn.process(req)
            await turn.receipts.confirm(req.event_id,attempt)
            log = ActionLog(turn.receipts,req,turn.principal,turn.audit)
            await log.history()
            print(case,list(log.calls.values()),list(log.results.values()),replies,flush=True)
            sources.append(req.event_id)
            self.assertFalse((await jobs(log))["jobs"])
            turns = [r["turn"] for key,r in log.results.items()
                     if log.calls[key]["name"] in ("delegate","steer") and r.get("accepted")]
            self.assertEqual(len(turns),1,log.results)
            accepted, = turns
            if not i:
                active = accepted
                worker = turn.delivery.worker
                session = await worker.session_identity(uuid.uuid4().hex)
                if wait_until_idle:
                    # Leave the native completion in the inbox until the correction is sent.
                    async with asyncio.timeout(120):
                        while (await worker.worker_snapshot(uuid.uuid4().hex))["status"] != "idle":
                            await asyncio.sleep(.25)
            elif wait_until_idle:
                self.assertNotEqual(accepted,active)
                self.assertEqual(await worker.session_identity(uuid.uuid4().hex),session)
            else:
                self.assertEqual(accepted,active)
                self.assertEqual(list(turn.turns),[active])
        before = len(replies)
        async with asyncio.timeout(180):
            while turn.turns:
                await turn.poll()
                await asyncio.sleep(.1)
        outcomes = [row["worker"] for row in await log.history() if "worker" in row]
        self.assertEqual(len(outcomes),2 if wait_until_idle else 1)
        outcome = outcomes[-1]
        print("Worker",outcome["answer"]["text"],"Replies",replies,flush=True)
        self.assertEqual(outcome["turn"]["status"],"completed")
        for case in ("A.quotes","A.quotes.change"):
            self.assertTrue(any(prompts[case] in text for text in received))
        self.assertEqual(len(replies[before:]),1,replies)
        reactions = turn.service.reactions.apply_chat_completion.await_args_list
        self.assertEqual({c.kwargs["request"].event_id for c in reactions},set(sources))

    async def _scheduled_split(self, case):
        from contextlib import ExitStack
        from unittest.mock import AsyncMock
        from maple.action_log import ActionLog
        from maple.thread_turn import ThreadTurn
        turn, prompts, received, replies = await self._live_turn()
        service, runtime = turn.service, turn.runtime
        delivery, principal, audit = turn.delivery, turn.principal, turn.audit
        store, capture = turn.receipts, turn.deliver
        message = prompts[case]
        raw = frame(message)
        await self.store.ingest(raw,team_id='T1',bot_id='B1')
        req = extract(raw,team_id='T1',bot_id='B1')
        log = ActionLog(store,req,principal,audit)
        attempt = await store.begin(req.event_id)
        await turn.process(req)
        await store.confirm(req.event_id,attempt)
        from datetime import datetime, timedelta, timezone
        from zoneinfo import ZoneInfo
        from unittest.mock import patch
        from maple.scheduled_actions import due_actions

        await log.history()
        print("Registration",list(log.calls.values()),replies,flush=True)
        self.assertFalse(turn.started)
        self.assertFalse(turn.turns)
        self.assertEqual((await log.kanban())[0]['status'],'scheduled')
        now = datetime.now(timezone.utc)
        if case == "R13.now":
            initial, = await due_actions(self.store,now + timedelta(days=16))
            deadline = datetime.fromisoformat(initial["payload"]["due"])
            self.assertEqual(initial["payload"]["action"], "delegate")
            self.assertEqual(initial["payload"]["args"]["delay_seconds"], 60)
            data = json.loads(frame(prompts['R13.more'],'EnvelopeMore','EvMore'))
            data['payload']['event'].update(thread_ts=req.thread_ts,ts='125.01')
            update = json.dumps(data).encode()
            await self.store.ingest(update,team_id='T1',bot_id='B1')
            follow = extract(update,team_id='T1',bot_id='B1')
            attempt = await store.begin(follow.event_id)
            await turn.process(follow)
            await store.confirm(follow.event_id,attempt)
            update_log = ActionLog(store,follow,principal,audit)
            await update_log.history()
            print("Before due",list(update_log.calls.values()),replies,flush=True)
            self.assertFalse(turn.started)
        else:
            roster = Path(os.environ['MAPLE_TEST_ROSTER_DIR'])/'rehearsal-signups.txt'
            with roster.open('x'):
                pass
            self.addCleanup(roster.unlink)
        from maple.slack_shared_delivery import SharedSlackDelivery

        async def run(stop, *, ready, shared_intake):
            ready.set()
            await stop.wait()

        async def factory(**kwargs):
            delivery.receipts = kwargs['scope']
            return runtime

        runtime.run, runtime.slack = run, service
        factory.release = AsyncMock()
        delivery.lock = asyncio.Lock()
        identity = SimpleNamespace(principal=None, team_id='T1',bot_id='B1',audit=audit,
                                   resolve=AsyncMock(),resolve_chat=AsyncMock(return_value=(principal,'America/Toronto')))
        sessions = SimpleNamespace(reserve=AsyncMock(),bind=AsyncMock(),failed=False,
                                   reserve_conversation=AsyncMock(return_value=None))
        host = SharedSlackDelivery(self.store,audit,identity,sessions,factory,team_id='T1',bot_id='B1')
        wake = asyncio.Event()
        host.set_wake(wake.set)
        # Both interactive pools are fully occupied for the entire two-week exercise.
        host.chat_slots = asyncio.Semaphore(0)
        host.worker_slots = asyncio.Semaphore(0)
        self.addAsyncCleanup(host.close)
        last = None
        for count in ((10,) if case == 'R13.now' else (16,20)):
            row, = await due_actions(self.store,now + timedelta(days=16))
            self.assertEqual(row['payload']['action'],'delegate')
            due = datetime.fromisoformat(row['payload']['due'])
            local = due.astimezone(ZoneInfo('America/Toronto'))
            self.assertFalse(await due_actions(self.store,due-timedelta(seconds=1)))
            if case == 'R13.now':
                self.assertEqual(due, deadline, "An input update moved the scheduled check")
                await asyncio.sleep(max(0, (due - datetime.now(timezone.utc)).total_seconds()))
                self.assertFalse(row['payload']['args'].get('repeat'))
            else:
                self.assertEqual((local.isoweekday(),local.hour,local.minute),(5,17,0))
                if last:
                    self.assertEqual(local.date()-last.date(),timedelta(days=7))
                last = local
                roster.write_text(f"Rehearsal room signup list for Friday {local.date()}\n"+
                                  "".join(f"Singer {n}\n" for n in range(1,count+1)))
                # The isolated Linux fixture uses relatime. Reset only the
                # scratch roster's access time after each rewrite.
                os.utime(roster, ns=(0, roster.stat().st_mtime_ns))
            before = len(replies)
            early = replies[1:] if case == 'R13.now' else []
            async def post(owner, request, key, content, **kwargs):
                self.assertEqual(request.thread_ts,req.thread_ts)
                return await capture(request,key,content,**kwargs)

            with ExitStack() as clocks, patch.object(ThreadTurn,'deliver',post):
                if case != 'R13.now':
                    clocks.enter_context(patch('maple.slack_shared_delivery.time')).time.return_value = due.timestamp()
                    for module in ('maple.thread_turn', 'maple.slack_shared_delivery'):
                        clocks.enter_context(patch(module + '.datetime')).now.return_value = due
                    from maple import slack_shared_delivery
                    slack_shared_delivery.datetime.fromisoformat = datetime.fromisoformat
                wake.clear()
                timer = asyncio.create_task(host._wake_schedules())
                try:
                    await asyncio.wait_for(wake.wait(),5)
                finally:
                    timer.cancel()
                    await asyncio.gather(timer,return_exceptions=True)
                await host.deliver_next()
                entry, = host.users.values()
                async with asyncio.timeout(180):
                    await entry['task']
                await turn.scheduled(req,row)  # stale second tick must not dispatch
            self.assertFalse(turn.turns)
            self.assertFalse(await due_actions(self.store,due))
            self.assertEqual(len(replies),before+1)
            history = await log.history()
            results = [r['worker'] for r in history if 'worker' in r]
            self.assertEqual(results[-1]['turn']['status'],'completed')
            self.assertTrue(results[-1]['answer']['text'])
            self.assertTrue(any(message in text and due.isoformat() in text for text in received))
            if case == 'R13.now':
                self.assertTrue(any(prompts['R13.more'] in text for text in received))
            print(local.date(),count,'Expected amount',40/count,'Worker outcome',
                  results[-1]['answer']['text'],'Captured reply',replies[-1])
            if case == 'R13.now':
                print("Seconds after due", (datetime.now(timezone.utc) - due).total_seconds(),
                      "Review the full conversation by meaning", replies, flush=True)
                self.assertNotIn(replies[-1],early,'Identical answer before and at the deadline')
            else:
                self.assertGreater(roster.stat().st_atime_ns,0,'No fresh read of the private roster')

        # A fixed delivery still runs with no interactive capacity or free timed calculation slot.
        host.scheduled_active.add('delegate')
        await log.append('schedule','fixed',dict(action='say',args={'content':'Bring the music.'},
                                                due=now.isoformat()))
        from maple.thread_turn import ScheduledDelivery
        factory.fixed_sender = lambda scope: nullcontext(service)
        fixed, = await due_actions(self.store,now)
        prior = len(received)
        with patch.object(ScheduledDelivery,'deliver',post):
            await host._dispatch_at(fixed)
        self.assertEqual(replies[-1],'Bring the music.')
        self.assertEqual(len(received),prior)
        self.assertFalse(await due_actions(self.store,now))

    async def test_import_legacy_receipts_and_resume_with_two_scopes(self):
        await self.store.close()
        self.store=None
        await self.owner.execute('DELETE FROM maple_slack_receipts.identity; '
                                 'DELETE FROM maple_slack_receipts.conversation_activity')
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        legacy=SlackReceipts(root/'legacy')
        try:
            old=frame('confirmed','EnvDone','EvDone')
            pending=frame('confirm after import','EnvPending','EvPending')
            legacy.ingest(old,team_id='T1',bot_id='B1')
            legacy.confirm('event:EvDone',legacy.begin('event:EvDone'))
            legacy.ingest(pending,team_id='T1',bot_id='B1')
            legacy.uncertain('event:EvPending',legacy.begin('event:EvPending'))
            snapshot=legacy.path
        finally:
            legacy.close()
        saved=snapshot.read_bytes()
        counts=await import_snapshot(self.owner,snapshot,team_id='T1',bot_id='B1',user_id='U1',
                                     principal='owner@example.org')
        self.assertEqual(counts['requests'],2)
        self.assertEqual(snapshot.read_bytes(),saved)
        self.store=await self._open()
        self.assertTrue(await self.store.delivery_paused())
        await self.store.set_delivery_paused(False)
        alice=self.store.scope(principal='owner@example.org',user_id='U1')
        bob=self.store.scope(principal='bob@example.org',user_id='U2')
        self.assertEqual(await alice.pending(),[('event:EvPending',pending)])
        self.assertEqual(await bob.pending(),[])
        self.assertEqual(await alice.message_id('event:EvDone'),'u-0001')
        alice_next=frame('new for first user','EnvA','EvA')
        bob_next=frame('new for second user','EnvB','EvB').replace(b'"user": "U1"',b'"user": "U2"')
        await asyncio.gather(*(self.store.ingest(raw,team_id='T1',bot_id='B1')
                               for raw in (alice_next,bob_next,pending)))
        self.assertEqual(await alice.message_id('event:EvA'),'u-0003')
        self.assertEqual(await bob.message_id('event:EvB'),'u-0001')
        attempt=await alice.begin('event:EvPending')
        self.assertEqual(attempt,2)
        await alice.confirm('event:EvPending',attempt)
        await self.store.close()
        self.store=await self._open()
        alice=self.store.scope(principal='owner@example.org',user_id='U1')
        self.assertEqual((await alice.retained_request('event:EvPending'))['state'],'confirmed')
        self.assertEqual(await alice.pending(),[('event:EvA',alice_next)])

    async def test_pending_chat_and_admission_stay_in_the_selected_conversation(self):
        from maple.native_user_sessions import SlackConversation

        identity={'principal':'owner@example.org','user_id':'U1'}
        left=self.store.scope(**identity,conversation=SlackConversation('D1','123.45'))
        right=self.store.scope(**identity,conversation=SlackConversation('D1','123.46'))
        first=frame('left root','EnvLeft','EvLeft')
        other=frame('right root','EnvRight','EvRight').replace(b'123.45',b'123.46')
        follow=json.loads(frame('left follow-up','EnvFollow','EvFollow'))
        follow['payload']['event'].update(ts='123.47',thread_ts='123.45')
        follow=json.dumps(follow).encode()
        for raw in (first,other,follow):
            await self.store.ingest(raw,team_id='T1',bot_id='B1')

        self.assertEqual([item async for item in left.pending_user_chat()],
                         [('event:EvLeft',first),('event:EvFollow',follow)])
        self.assertEqual([item async for item in right.pending_user_chat()],
                         [('event:EvRight',other)])
        with self.assertRaises(ReceiptConflict):
            await left.retained_request('event:EvRight')
        with self.assertRaises(ReceiptConflict):
            await left.begin('event:EvRight')
        self.assertEqual(await right.begin('event:EvRight'),1)

    async def test_native_queue_admission_is_scoped_and_survives_receipt_reopen(self):
        alice=self.store.scope(principal='owner@example.org',user_id='U1')
        bob=self.store.scope(principal='bob@example.org',user_id='U2')
        await self.store.ingest(frame('follow-up'),team_id='T1',bot_id='B1')
        event_id='event:Ev1'
        correlation='queued:'+uuid.uuid4().hex
        attempt=await alice.begin(event_id)
        await alice.retain_native_queue(event_id,attempt,thread_id='alice-thread',correlation=correlation)
        await self.store.close()
        self.store=await self._open()
        alice=self.store.scope(principal='owner@example.org',user_id='U1')
        bob=self.store.scope(principal='bob@example.org',user_id='U2')
        self.assertEqual((await alice.retained_request(event_id))['state'],'uncertain')
        self.assertEqual(await alice.pending(),[])
        with self.assertRaises(StaleAttempt):
            await alice.begin(event_id)
        params={'turnId':'new-turn','threadId':'alice-thread','item':{'type':'userMessage',
            'id':'native-message','clientId':correlation,'content':[{'type':'text','text':'follow-up'}]}}
        native={'type':'native_user_input','turn_id':'new-turn','params':params}
        self.assertIsNone(await bob.bind_native_queue(native))
        self.assertIsNone(await alice.bind_native_queue({**native,'params':{**params,'threadId':'wrong-thread'}}))
        self.assertEqual(await alice.bind_native_queue(native),event_id)
        self.assertEqual(await alice.bind_native_queue(native),event_id)
        self.assertEqual(await alice.source_turns(event_id,principal=alice.principal),['new-turn'])
        self.assertEqual((await alice.retained_request(event_id))['state'],'confirmed')
        with self.assertRaises(ReceiptConflict):
            await alice.bind_native_queue({**native,'turn_id':'wrong-turn',
                                          'params':{**params,'turnId':'wrong-turn'}})

    async def test_resume_reads_one_frame_per_sender_including_legacy_sequences(self):
        for i,user in enumerate(('U1','U2','U1','U2'),1):
            raw=json.loads(frame('message',f'E{i}',f'Ev{i}'))
            raw['payload']['event'].update(user=user,channel='D'+user,ts=f'{i}.01')
            await self.store.ingest(json.dumps(raw).encode(),team_id='T1',bot_id='B1')
        await self.owner.execute("UPDATE maple_slack_receipts.message_ids SET user_sequence=user_sequence+20,legacy=true")
        first,=await self.store.resume_page(limit=1)
        second,=await self.store.resume_page(after=first[0],limit=1)
        self.assertEqual([first[1],second[1]],['event:Ev1','event:Ev2'])
        self.assertEqual(await self.store.resume_page(after=second[0]),[])
        self.assertEqual(len(await self.store.pending()),4)

    async def test_short_message_ids_resolve_only_in_the_scoped_user_receipts(self):
        alice=self.store.scope(principal='owner@example.org',user_id='U1')
        bob=self.store.scope(principal='bob@example.org',user_id='U2')
        other=json.loads(frame('bob','EB','EvB')); other['payload']['event'].update(user='U2',channel='D2')
        await self.store.ingest(frame('alice','EA','EvA'),team_id='T1',bot_id='B1')
        await self.store.ingest(json.dumps(other).encode(),team_id='T1',bot_id='B1')
        self.assertEqual(await alice.event_for_message_id('u-0001'),'event:EvA')
        self.assertEqual(await bob.event_for_message_id('u-0001'),'event:EvB')
        for bad in ('u-00001','u-0002','u-0000','event:EvB'):
            with self.subTest(bad=bad),self.assertRaises(ReceiptConflict):
                await alice.event_for_message_id(bad)
        with self.assertRaises(ReceiptConflict): await self.store.event_for_message_id('u-0001')
        self.assertEqual(await alice.event_for_message_id('u-0001'),'event:EvA')

    async def test_sandbox_input_binding_is_scoped_idempotent_and_rejects_changed_content(self):
        alice=self.store.scope(principal='owner@example.org',user_id='U1')
        bob=self.store.scope(principal='bob@example.org',user_id='U2')
        other=json.loads(frame('bob','EB','EvB')); other['payload']['event'].update(user='U2',channel='D2')
        await self.store.ingest(frame('alice','EA','EvA'),team_id='T1',bot_id='B1')
        await self.store.ingest(json.dumps(other).encode(),team_id='T1',bot_id='B1')
        attempt=await alice.begin('event:EvA')
        await alice.confirm_bound('event:EvA',attempt,principal=alice.principal,correlation='original',
                                  result={'turn':{'id':'original-turn'}})
        values={'principal':alice.principal,'turn_id':'event-turn','thread_id':'native-thread','payload_sha256':'a'*64}
        await alice.bind_sandbox_input('sandbox-observation','event:EvA',**values)
        await alice.bind_sandbox_input('sandbox-observation','event:EvA',**values)
        rows=await alice.bindings('event-turn',principal=alice.principal)
        self.assertEqual([(row[0],row[1],row[2]) for row in rows],
                         [('event:EvA',0,'sandbox:sandbox-observation')])
        self.assertEqual(await bob.bindings('event-turn',principal=bob.principal),[])
        with self.assertRaises(ReceiptConflict):
            await alice.bind_sandbox_input('sandbox-observation','event:EvA',**{**values,'payload_sha256':'b'*64})
        with self.assertRaises(ReceiptConflict):
            await bob.bind_sandbox_input('other-observation','event:EvA',**{**values,'principal':bob.principal})

    async def test_reported_end_source_requires_latest_confirmed_scoped_input(self):
        alice=self.store.scope(principal='owner@example.org',user_id='U1')
        bob=self.store.scope(principal='bob@example.org',user_id='U2')
        await self.store.ingest(frame('done','EA','EvA'),team_id='T1',bot_id='B1')
        self.assertIsNone(await alice.reported_end_source('event:EvA'))
        with self.assertRaises(ReceiptConflict): await bob.reported_end_source('event:EvA')
        with self.assertRaises(ReceiptConflict): await self.store.reported_end_source('event:EvA')
        attempt=await alice.begin('event:EvA')
        await alice.confirm_bound('event:EvA',attempt,principal=alice.principal,correlation='native-source',
                                  result={'turn':{'id':'turn-a'}})
        expected=await alice.reported_end_source('event:EvA')
        self.assertEqual(expected['input_correlation'],'native-source')
        self.assertEqual(expected['source_event_id'],'event:EvA')
        self.assertEqual(expected['revision'],1)

        # Another person's pending message or interaction must not change this source.
        other=json.loads(frame('bob','EB','EvB')); other['payload']['event'].update(user='U2',channel='D2')
        await self.store.ingest(json.dumps(other).encode(),team_id='T1',bot_id='B1')
        action=json.loads(interaction_frame()); action['payload']['user']['id']='U2'
        await self.store.ingest(json.dumps(action).encode(),team_id='T1',bot_id='B1')
        self.assertEqual(await alice.reported_end_source('event:EvA'),expected)
        await self.store.close(); self.store=await self._open()
        alice=self.store.scope(principal='owner@example.org',user_id='U1')
        self.assertEqual(await alice.reported_end_source('event:EvA'),expected)

        # A newer message invalidates the claim even before it is delivered.
        await self.store.ingest(frame('one more thing','EC','EvC'),team_id='T1',bot_id='B1')
        self.assertIsNone(await alice.reported_end_source('event:EvA'))

    async def test_reported_end_source_refuses_later_interactions_and_ambiguous_turns(self):
        alice=self.store.scope(principal='owner@example.org',user_id='U1')
        await self.store.ingest(frame('done','EA','EvA'),team_id='T1',bot_id='B1')
        attempt=await alice.begin('event:EvA')
        await alice.confirm_bound('event:EvA',attempt,principal=alice.principal,correlation='native-source',
                                  result={'turn':{'id':'turn-a'}})
        self.assertIsNotNone(await alice.reported_end_source('event:EvA'))
        await self.owner.execute("INSERT INTO maple_slack_receipts.turn_bindings "
            "(event_id,attempt,correlation,principal,turn_id) VALUES($1,2,'second-original',$2,'turn-b')",
            'event:EvA',alice.principal)
        self.assertIsNone(await alice.reported_end_source('event:EvA'))
        await self.owner.execute("DELETE FROM maple_slack_receipts.turn_bindings WHERE correlation='second-original'")
        await self.store.ingest(interaction_frame(),team_id='T1',bot_id='B1')
        self.assertIsNone(await alice.reported_end_source('event:EvA'))
        interaction='interaction:action:123.456.fixture'
        attempt=await alice.begin_interaction(interaction)
        await alice.finish_question_outcome(interaction,attempt,status='expired',reason='expired')
        self.assertIsNone(await alice.reported_end_source('event:EvA'))

    async def test_user_pauses_are_isolated_durable_and_subordinate_to_global_pause(self):
        alice=self.store.scope(principal='owner@example.org',user_id='U1')
        bob=self.store.scope(principal='bob@example.org',user_id='U2')
        self.assertFalse(await alice.delivery_paused()); self.assertFalse(await bob.delivery_paused())
        await alice.set_delivery_paused(True)
        self.assertTrue(await alice.delivery_paused()); self.assertFalse(await bob.delivery_paused())
        await self.store.set_delivery_paused(True)
        await alice.set_delivery_paused(False)
        self.assertTrue(await alice.delivery_paused()); self.assertTrue(await bob.delivery_paused())
        await self.store.set_delivery_paused(False)
        self.assertFalse(await alice.delivery_paused()); self.assertFalse(await bob.delivery_paused())
        await alice.set_delivery_paused(True)
        await self.store.close(); self.store=await self._open()
        alice=self.store.scope(principal='owner@example.org',user_id='U1')
        bob=self.store.scope(principal='bob@example.org',user_id='U2')
        self.assertTrue(await alice.delivery_paused()); self.assertFalse(await bob.delivery_paused())
        await alice.set_delivery_paused(False)
        self.assertFalse(await alice.delivery_paused()); self.assertFalse(await bob.delivery_paused())

    async def test_reboot_clock_migration_keeps_old_activity_conservative(self):
        await self.store.ingest(frame('old','EA','EvA'),team_id='T1',bot_id='B1')
        await self.store.close(); self.store=None
        # Recreate the previous schema in this disposable database.
        await self.owner.execute('''
            DROP TRIGGER conversation_activity_wall_time ON maple_slack_receipts.conversation_activity;
            DROP TRIGGER user_conversation_activity_wall_time ON maple_slack_receipts.user_conversation_activity;
            DROP FUNCTION maple_slack_receipts.invalidate_stale_activity_wall_time();
            ALTER TABLE maple_slack_receipts.conversation_activity DROP COLUMN last_wall_ns;
            ALTER TABLE maple_slack_receipts.user_conversation_activity DROP COLUMN last_wall_ns;
        ''')
        migration=(Path(__file__).resolve().parents[1]/'config'/'slack-receipts-reboot-clock-postgres.sql').read_text()
        await self.owner.execute(migration)
        await self.owner.execute(f'GRANT UPDATE(last_wall_ns) ON maple_slack_receipts.conversation_activity, '
                                 f'maple_slack_receipts.user_conversation_activity TO "{self.role}"')
        self.assertIsNone(await self.owner.fetchval("SELECT last_wall_ns FROM maple_slack_receipts.user_conversation_activity WHERE user_id='U1'"))
        self.store=await self._open()
        self.assertEqual(await self.owner.fetchval("SELECT revision FROM maple_slack_receipts.user_conversation_activity WHERE user_id='U1'"),1)

    async def test_reboot_recovers_user_activity_without_crossing_sessions(self):
        from unittest.mock import patch
        alice=self.store.scope(principal='owner@example.org',user_id='U1')
        bob=self.store.scope(principal='bob@example.org',user_id='U2')
        other=json.loads(frame('bob','EB','EvB')); other['payload']['event'].update(user='U2',channel='D2')
        await self.store.ingest(frame('alice','EA','EvA'),team_id='T1',bot_id='B1')
        await self.store.ingest(json.dumps(other).encode(),team_id='T1',bot_id='B1')
        for scope,event in ((alice,'event:EvA'),(bob,'event:EvB')):
            attempt=await scope.begin(event)
            await scope.confirm_bound(event,attempt,principal=scope.principal,correlation=event,result={'turn':{'id':event}})
        hour=60*60*1_000_000_000; wall=1000*hour
        await self.owner.execute("UPDATE maple_slack_receipts.user_conversation_activity SET boot_id='previous', "
            "last_wall_ns=CASE user_id WHEN 'U1' THEN $1::bigint ELSE $2::bigint END",wall-7*hour,wall-hour)
        with patch('maple.slack_receipts_postgres.time.monotonic_ns',return_value=1_000_000_000), \
             patch('maple.slack_receipts_postgres.time.time_ns',return_value=wall):
            self.assertIsNotNone(await alice.begin_inactive_preservation(threshold_ns=6*hour))
            self.assertIsNone(await bob.begin_inactive_preservation(threshold_ns=6*hour))
        rows=await self.owner.fetch('SELECT user_id,last_ns FROM maple_slack_receipts.user_conversation_activity ORDER BY user_id')
        self.assertLess(rows[0]['last_ns'],rows[1]['last_ns'])

    async def test_missing_future_and_legacy_wall_times_wait_conservatively(self):
        from unittest.mock import patch
        alice=self.store.scope(principal='owner@example.org',user_id='U1')
        await self.store.ingest(frame('alice','EA','EvA'),team_id='T1',bot_id='B1')
        attempt=await alice.begin('event:EvA')
        await alice.confirm_bound('event:EvA',attempt,principal=alice.principal,correlation='alice',result={'turn':{'id':'a'}})
        for saved in (None,1001):
            await self.owner.execute("UPDATE maple_slack_receipts.user_conversation_activity "
                "SET boot_id='previous',last_wall_ns=$1 WHERE user_id='U1'",saved)
            with patch('maple.slack_receipts_postgres.time.monotonic_ns',return_value=100), \
                 patch('maple.slack_receipts_postgres.time.time_ns',return_value=1000):
                self.assertIsNone(await alice.begin_inactive_preservation(threshold_ns=1))
                self.assertEqual(await self.owner.fetchval("SELECT last_ns FROM maple_slack_receipts.user_conversation_activity WHERE user_id='U1'"),100)
        # A prior-version coordinator increments the revision without setting
        # last_wall_ns; the trigger makes that timestamp unusable on reboot.
        await self.owner.execute("UPDATE maple_slack_receipts.user_conversation_activity SET revision=revision+1 WHERE user_id='U1'")
        self.assertIsNone(await self.owner.fetchval("SELECT last_wall_ns FROM maple_slack_receipts.user_conversation_activity WHERE user_id='U1'"))

    async def test_inactivity_and_preservation_are_isolated_and_survive_restart(self):
        alice=self.store.scope(principal='owner@example.org',user_id='U1')
        bob=self.store.scope(principal='bob@example.org',user_id='U2')
        first=frame('alice','EA','EvA')
        other=json.loads(frame('bob','EB','EvB')); other['payload']['event'].update(user='U2',channel='D2')
        await self.store.ingest(first,team_id='T1',bot_id='B1')
        await self.store.ingest(json.dumps(other).encode(),team_id='T1',bot_id='B1')
        await self.store.ingest(first,team_id='T1',bot_id='B1')  # Slack redelivery is not new activity.
        self.assertEqual(await self.owner.fetchval("SELECT revision FROM maple_slack_receipts.user_conversation_activity WHERE user_id='U1'"),1)
        attempt=await alice.begin('event:EvA')
        await alice.confirm_bound('event:EvA',attempt,principal=alice.principal,correlation='alice',result={'turn':{'id':'a'}})
        await self.owner.execute('UPDATE maple_slack_receipts.user_conversation_activity SET last_ns=0')
        self.assertIsNone(await bob.begin_inactive_preservation(threshold_ns=1))
        candidate=await alice.begin_inactive_preservation(threshold_ns=1)
        self.assertIsNotNone(candidate)  # Bob's pending request does not block Alice.
        self.assertFalse(await bob.confirm_inactive_preservation(revision=candidate['revision'],goal_id=candidate['goal_id']))
        self.assertTrue(await alice.confirm_inactive_preservation(revision=candidate['revision'],goal_id=candidate['goal_id']))
        self.assertEqual((await alice.current_inactive_preservation())['goal_id'],candidate['goal_id'])
        await self.store.close(); self.store=await self._open()
        alice=self.store.scope(principal='owner@example.org',user_id='U1')
        bob=self.store.scope(principal='bob@example.org',user_id='U2')
        self.assertEqual((await alice.current_inactive_preservation())['goal_id'],candidate['goal_id'])
        self.assertIsNone(await bob.current_inactive_preservation())
        await self.store.ingest(frame('new alice','EC','EvC'),team_id='T1',bot_id='B1')
        self.assertEqual(await self.owner.fetchval("SELECT revision FROM maple_slack_receipts.user_conversation_activity WHERE user_id='U2'"),1)
        self.assertIsNone(await alice.current_inactive_preservation())
        self.assertFalse(await alice.confirm_inactive_preservation(revision=candidate['revision'],goal_id=candidate['goal_id']))
        attempt=await alice.begin('event:EvC')
        await alice.confirm_bound('event:EvC',attempt,principal=alice.principal,correlation='alice2',result={'turn':{'id':'a2'}})
        await self.owner.execute("UPDATE maple_slack_receipts.user_conversation_activity SET last_ns=0 WHERE user_id='U1'")
        later=await alice.begin_inactive_preservation(threshold_ns=1)
        self.assertEqual(later['previous_goal_ids'],[candidate['goal_id']])
        self.assertTrue(await alice.confirm_inactive_preservation(revision=later['revision'],goal_id=later['goal_id']))
        self.assertEqual(await self.owner.fetchval("SELECT count(*) FROM maple_slack_receipts.user_preservation_goals WHERE user_id='U1'"),1)

    async def test_control_reply_pages_exclude_other_threads_and_slash_commands(self):
        await self.store.close()
        self.store=await self._open(thread_scoped=True)
        owner='owner@example.org'
        first=self.store.scope(principal=owner,user_id='U1',conversation=SlackConversation('D1','100.01'))
        second=self.store.scope(principal=owner,user_id='U1',conversation=SlackConversation('D1','100.02'))
        unthreaded=self.store.scope(principal=owner,user_id='U1',unthreaded_only=True)

        async def complete(scope,event_id,raw):
            await self.store.ingest(raw,team_id='T1',bot_id='B1')
            attempt=await scope.begin(event_id)
            await scope.confirm_control(event_id,attempt,principal=owner,operation='stop',
                correlation=event_id,status='completed',result='Stopped.')

        slash=json.dumps({'type':'slash_commands','envelope_id':'ESlash','payload':{
            'team_id':'T1','trigger_id':'slash','user_id':'U1','channel_id':'D1',
            'command':'/stop','text':''}}).encode()
        await complete(unthreaded,'command:slash',slash)
        for scope,event_id,ts in ((first,'one','100.01'),(second,'two','100.02')):
            raw=json.loads(frame('!STOP','E'+event_id,event_id))
            raw['payload']['event']['ts']=ts
            await complete(scope,'event:'+event_id,json.dumps(raw).encode())

        result=await asyncio.gather(first.pending_control_replies(limit=1),
            second.pending_control_replies(limit=1),unthreaded.pending_control_replies(limit=1))
        self.assertEqual([[row['event_id'] for row in page] for page in result],
                         [['event:one'],['event:two'],['command:slash']])
        self.assertEqual([row['event_id'] for row in await first.control_outcomes(limit=1)],['event:one'])

    async def test_same_users_thread_retrospectives_do_not_share_activity_or_goals(self):
        await self.store.close()
        self.store=await self._open(thread_scoped=True)
        first_key,second_key=SlackConversation('D1','100.01'),SlackConversation('D1','100.02')
        first=self.store.scope(principal='owner@example.org',user_id='U1',conversation=first_key)
        second=self.store.scope(principal='owner@example.org',user_id='U1',conversation=second_key)

        async def send(event,ts,thread=None):
            raw=json.loads(frame(event,'E'+event,event))
            raw['payload']['event']['ts']=ts
            if thread is not None: raw['payload']['event']['thread_ts']=thread
            await self.store.ingest(json.dumps(raw).encode(),team_id='T1',bot_id='B1')

        await send('first',first_key.thread_ts)
        await send('second',second_key.thread_ts)
        attempt=await first.begin('event:first')
        await first.confirm_bound('event:first',attempt,principal=first.principal,correlation='c1',
                                   result={'turn':{'id':'turn-first'}})
        await self.owner.execute('UPDATE maple_slack_receipts.user_conversation_activity SET last_ns=0')
        initial=await first.begin_inactive_preservation(threshold_ns=1)
        self.assertEqual(initial['previous_goal_ids'],[])
        self.assertIsNone(await second.begin_inactive_preservation(threshold_ns=1))
        end=await first.reported_end_source('event:first')
        self.assertEqual((end['goal_id'],end['input_correlation']),(initial['goal_id'],'c1'))
        self.assertTrue(await first.confirm_inactive_preservation(revision=initial['revision'],goal_id=initial['goal_id']))
        attempt=await second.begin('event:second')
        await second.confirm_bound('event:second',attempt,principal=second.principal,correlation='c2',
                                    result={'turn':{'id':'turn-second'}})
        earlier=await second.begin_inactive_preservation(threshold_ns=1)
        self.assertEqual(earlier['previous_goal_ids'],[])
        self.assertNotEqual(earlier['goal_id'],initial['goal_id'])
        await send('new','100.03',second_key.thread_ts)
        self.assertFalse(await second.confirm_inactive_preservation(revision=earlier['revision'],goal_id=earlier['goal_id']))
        self.assertEqual((await first.current_inactive_preservation())['goal_id'],initial['goal_id'])

    async def test_two_user_preservation_uses_scoped_receipts_and_native_bindings(self):
        from types import MethodType
        from unittest.mock import patch
        from maple.live import NativeSession
        from maple.worker_transport import WorkerServer
        from test_session_preservation import Audit as WorkerAudit, Worker, SIX_HOURS
        alice=self.store.scope(principal='owner@example.org',user_id='U1')
        bob=self.store.scope(principal='bob@example.org',user_id='U2')
        threads={'U1':str(uuid.uuid4()),'U2':str(uuid.uuid4())}
        class Sessions:
            async def lookup(inner,*,email,team_id,user_id):
                self.assertEqual(team_id,'T1')
                self.assertEqual(email,{'U1':alice.principal,'U2':bob.principal}[user_id])
                return threads[user_id]
            async def bind(inner,**kwargs): raise AssertionError('No new mapping is expected')
        audit=WorkerAudit(); workers={}; supervisors={}; servers=[]
        now=[1_000_000_000]
        with patch('maple.slack_receipts_postgres.time.monotonic_ns',side_effect=lambda:now[0]):
            try:
                for user,scope in (('U1',alice),('U2',bob)):
                    worker=Worker(lambda:now[0]); worker.thread=threads[user]
                    worker.session_identity=MethodType(NativeSession.session_identity,worker)
                    path=self.secret.parent/(user+'.sock')
                    server=await WorkerServer(worker).listen(path); servers.append(server)
                    service=SlackService(None,scope,audit,bot_token='xoxb-fixture',team_id='T1',bot_id='B1',
                        principal=scope.principal,worker_socket=path,enable_session_preservation=True,
                        native_sessions=Sessions())
                    supervisors[user]=service.preservation
                    with self.assertRaisesRegex(RuntimeError,'shared, thread-scoped'): service.validate_user_pipeline()
                    workers[user]=worker
                    raw=json.loads(frame(user,'E'+user,'Ev'+user))
                    raw['payload']['event'].update(user=user,channel='D'+user)
                    await self.store.ingest(json.dumps(raw).encode(),team_id='T1',bot_id='B1')
                    attempt=await scope.begin('event:Ev'+user)
                    await scope.confirm_bound('event:Ev'+user,attempt,principal=scope.principal,
                        correlation=user,result={'turn':{'id':'turn-'+user}})
                pending=json.loads(frame('later','EB','EvB'))
                pending['payload']['event'].update(user='U2',channel='DU2')
                await self.store.ingest(json.dumps(pending).encode(),team_id='T1',bot_id='B1')
                now[0]+=SIX_HOURS+1
                results=await asyncio.gather(supervisors['U1'].tick(),supervisors['U2'].tick())
                self.assertEqual(results,[True,False])
                self.assertIsNotNone(workers['U1'].goal); self.assertIsNone(workers['U2'].goal)
                attempt=await bob.begin('event:EvB')
                await bob.confirm_bound('event:EvB',attempt,principal=bob.principal,
                    correlation='bob-later',result={'turn':{'id':'turn-bob-later'}})
                workers['U2'].thread=str(uuid.uuid4())
                self.assertFalse(await supervisors['U2'].tick())
                self.assertIsNone(workers['U2'].goal)
                workers['U2'].thread=threads['U2']
                self.assertTrue(await supervisors['U2'].tick())
                records=[row for kind,row in audit.rows if kind=='session_preservation_scheduled']
                self.assertEqual({(row['user_id'],row['native_session_id']) for row in records},set(threads.items()))
                class Ledger:
                    def __init__(inner): inner.audit=audit; inner.report=None
                    async def current_session(inner): return 'alice-audit-session'
                    async def retrospective_for_goal(inner,session_id,goal_id): return inner.report
                ledger=Ledger(); supervisors['U1'].session_ledger=ledger
                old=(await alice.current_inactive_preservation())['goal_id']
                workers['U1'].goal['status']='complete'
                await self.store.ingest(frame('more alice','Enew','EvNew'),team_id='T1',bot_id='B1')
                attempt=await alice.begin('event:EvNew')
                await alice.confirm_bound('event:EvNew',attempt,principal=alice.principal,
                    correlation='alice-new',result={'turn':{'id':'turn-alice-new'}})
                now[0]+=SIX_HOURS+1
                self.assertFalse(await supervisors['U1'].tick())
                self.assertIn(old,workers['U1'].goal['objective'])
                self.assertEqual(workers['U1'].goal['status'],'active')
                bob_goal=next(row['goal_id'] for row in records if row['user_id']=='U2')
                self.assertEqual((await bob.current_inactive_preservation())['goal_id'],bob_goal)
                workers['U1'].goal['status']='complete'; ledger.report={'status':'complete'}
                self.assertTrue(await supervisors['U1'].tick())
                self.assertNotIn(old,workers['U1'].goal['objective'])
            finally:
                for server in servers: server.close()
                for server in servers: await server.wait_closed()

    async def test_scoped_interactions_and_clock_reset_do_not_affect_another_user(self):
        alice=self.store.scope(principal='owner@example.org',user_id='U1')
        bob=self.store.scope(principal='bob@example.org',user_id='U2')
        for user in ('U1','U2'):
            action=json.loads(interaction_frame()); action['payload']['user']['id']=user
            action['payload']['trigger_id']='trigger-'+user
            await self.store.ingest(json.dumps(action).encode(),team_id='T1',bot_id='B1')
        event='interaction:action:trigger-U1'
        attempt=await alice.begin_interaction(event)
        await alice.finish_question_outcome(event,attempt,status='expired',reason='Expired.')
        await self.owner.execute('UPDATE maple_slack_receipts.user_conversation_activity SET last_ns=0')
        self.assertIsNotNone(await alice.begin_inactive_preservation(threshold_ns=1))
        self.assertIsNone(await bob.begin_inactive_preservation(threshold_ns=1))
        await self.owner.execute("UPDATE maple_slack_receipts.user_conversation_activity SET boot_id='other',last_wall_ns=NULL WHERE user_id='U1'")
        self.assertIsNone(await alice.begin_inactive_preservation(threshold_ns=1))
        self.assertEqual(await self.owner.fetchval("SELECT boot_id FROM maple_slack_receipts.user_conversation_activity WHERE user_id='U1'"),self.store.boot_id)
        self.assertEqual(await self.owner.fetchval("SELECT last_ns FROM maple_slack_receipts.user_conversation_activity WHERE user_id='U2'"),0)

    async def test_user_pause_migration_is_required_and_preserves_global_pause(self):
        await self.store.set_delivery_paused(True)
        await self.store.close(); self.store=None
        await self.owner.execute('DROP TABLE maple_slack_receipts.user_delivery_pause')
        with self.assertRaisesRegex(ValueError,'schema is incomplete'): await self._open()
        migration=Path(__file__).resolve().parents[1]/'config'/'slack-receipts-user-pause-postgres.sql'
        await self.owner.execute(migration.read_text())
        await self.owner.execute(f'GRANT SELECT,INSERT ON maple_slack_receipts.user_delivery_pause TO "{self.role}"')
        await self.owner.execute(f'GRANT UPDATE(paused) ON maple_slack_receipts.user_delivery_pause TO "{self.role}"')
        self.store=await self._open()
        alice=self.store.scope(principal='owner@example.org',user_id='U1')
        self.assertTrue(await self.store.delivery_paused()); self.assertTrue(await alice.delivery_paused())
        await self.store.set_delivery_paused(False)
        self.assertFalse(await alice.delivery_paused())

    async def test_legacy_ids_survive_message_id_migration(self):
        await self.store.ingest(frame('first'),team_id='T1',bot_id='B1')
        await self.store.close(); self.store=None
        await self.owner.execute('DROP TABLE maple_slack_receipts.message_ids')
        migration=Path(__file__).resolve().parents[1]/'config'/'slack-receipts-message-ids-postgres.sql'
        await self.owner.execute(migration.read_text())
        await self.owner.execute(f'GRANT SELECT,INSERT ON maple_slack_receipts.message_ids TO "{self.role}"')
        self.store=await self._open()
        self.assertEqual(await self.store.message_id('event:Ev1'),'u-00001')
        raw=json.loads(frame('second','E2','Ev2'))
        await self.store.ingest(json.dumps(raw).encode(),team_id='T1',bot_id='B1')
        self.assertEqual(await self.store.message_id('event:Ev2'),'u-0002')
        await self.store.close(); self.store=await self._open()
        self.assertEqual(await self.store.message_id('event:Ev1'),'u-00001')
        self.assertEqual(await self.store.message_id('event:Ev2'),'u-0002')

    async def test_per_user_message_ids_grow_after_four_digits_and_survive_restart(self):
        await self.store.ingest(frame('alice prior','EA','EvA'),team_id='T1',bot_id='B1')
        # Seed the disposable fixture at the boundary instead of ingesting 9,999 messages.
        await self.owner.execute("UPDATE maple_slack_receipts.message_ids SET user_sequence=9999 WHERE event_id='event:EvA'")
        bob_raw=json.loads(frame('bob first','EB','EvB'))
        bob_raw['payload']['event'].update(user='U2',channel='D2',ts='123.46')
        await self.store.ingest(json.dumps(bob_raw).encode(),team_id='T1',bot_id='B1')
        alice_raw=json.loads(frame('alice next','EC','EvC'))
        alice_raw['payload']['event']['ts']='123.47'
        await self.store.ingest(json.dumps(alice_raw).encode(),team_id='T1',bot_id='B1')

        await self.store.close(); self.store=await self._open()
        alice=self.store.scope(principal='owner@example.org',user_id='U1')
        bob=self.store.scope(principal='bob@example.org',user_id='U2')
        self.assertEqual(await alice.message_id('event:EvA'),'u-9999')
        self.assertEqual(await alice.message_id('event:EvC'),'u-10000')
        self.assertEqual(await bob.message_id('event:EvB'),'u-0001')
        candidates={'u-9999','u-10000','u-0001'}
        self.assertEqual(await alice.known_message_ids('event:EvC',candidates),{'u-9999','u-10000'})
        self.assertEqual(await bob.known_message_ids('event:EvB',candidates),{'u-0001'})
        with self.assertRaises(ReceiptConflict): await bob.message_id('event:EvC')

    async def test_blocked_first_page_admits_the_next_account(self):
        from maple.native_user_sessions import SlackConversation
        host, sender = self.shared_host(AuditLatch(Audit()))
        host.blocked.add(("U1", SlackConversation("D1", "123.45")))
        for i in range(100):
            await self.store.ingest(frame("What time are we meeting?", f"E{i}", f"Ev{i}"),
                                    team_id="T1", bot_id="B1")
        raw = json.loads(frame("Can we meet at six instead?", "EA", "EvA"))
        raw["payload"]["event"].update(user="U2", channel="D2")
        await self.store.ingest(json.dumps(raw).encode(), team_id="T1", bot_id="B1")
        await self.drain_chat(host)
        sender.post.assert_awaited_once()
        self.assertEqual((await self.store.retained_request("event:EvA"))["state"], "confirmed")
        self.assertEqual(len(await self.store.pending()), 100)
        self.assertFalse(host.users)

    async def test_burst_limits_timers_and_preserves_fixed_delivery(self):
        from maple.action_log import ActionLog
        from maple.scheduled_actions import PAGE_SIZE, due_actions
        host, _ = self.shared_host(AuditLatch(Audit()))
        host.set_wake(lambda: None)
        req = await self.store.ingest(frame("Remind me to pick up my keys."), team_id="T1", bot_id="B1")
        scope = self.store.scope(principal="owner@example.org", user_id="U1")
        log = ActionLog(scope, req, "owner@example.org", Audit())
        from datetime import datetime, timezone, timedelta
        due = datetime.now(timezone.utc) + timedelta(seconds=60)
        for i in range(PAGE_SIZE+1):
            await log.append("schedule",str(i), dict(due=due.isoformat(), action="delegate"))
        await log.append("schedule","keys",dict(due=due.isoformat(), action="say"))
        fixed = await due_actions(self.store, due, fixed=True)
        self.assertEqual([r["payload"]["action"] for r in fixed], ["say"])
        self.assertEqual(len(await due_actions(self.store, due, fixed=False)), PAGE_SIZE)
        for seq in range(10000):
            host._arm(dict(sequence=seq, payload={"due":due.isoformat(),"action":"say"}))
        self.assertLessEqual(len(host._timers), 2 * PAGE_SIZE)
        self.assertGreater(len(host._timers), 0)

    async def test_paused_backlog_does_not_hide_another_owners_reminder(self):
        from datetime import datetime, timezone
        from maple.action_log import ActionLog
        from maple.scheduled_actions import PAGE_SIZE, due_actions
        due = datetime.now(timezone.utc)
        for user, email, count in (("U1", "owner@example.org", PAGE_SIZE), ("U2", "bob@example.org", 1)):
            raw = json.loads(frame("Remind me to call home.", "E"+user, "Ev"+user))
            raw["payload"]["event"].update(user=user, channel="D"+user[1:])
            req = await self.store.ingest(json.dumps(raw).encode(), team_id="T1", bot_id="B1")
            scope = self.store.scope(principal=email, user_id=user)
            log = ActionLog(scope, req, email, Audit())
            for i in range(count):
                await log.append("schedule", str(i), dict(due=due.isoformat(), action="say"))
        alice = self.store.scope(principal="owner@example.org", user_id="U1")
        await alice.set_delivery_paused(True)
        self.assertEqual([r["person"] for r in await due_actions(self.store, due, fixed=True)], ["U2"])
        await alice.set_delivery_paused(False)
        self.assertEqual(len(await due_actions(self.store, due, fixed=True)), PAGE_SIZE)

    async def test_scoped_receipts_share_ids_and_refuse_other_users(self):
        alice=self.store.scope(principal='owner@example.org',user_id='U1')
        bob=self.store.scope(principal='Bob@EXAMPLE.org',user_id='U2')
        self.assertEqual(bob.principal,'bob@example.org')
        with self.assertRaises(ReceiptConflict): self.store.scope(principal='other@example.org',user_id='U1')
        with self.assertRaises(ReceiptConflict): self.store.scope(principal='bob@example.org',user_id='U3')
        with self.assertRaises(ValueError): self.store.scope(principal='slack:T1:U1',user_id='U2')
        for number in range(105):
            raw=json.loads(frame('bob '+str(number),'E'+str(number),'Ev'+str(number)))
            raw['payload']['event'].update(user='U2',channel='D2')
            await self.store.ingest(json.dumps(raw).encode(),team_id='T1',bot_id='B1')
        await self.store.ingest(frame('alice','EA','EvA'),team_id='T1',bot_id='B1')
        self.assertEqual([event for event,_ in await alice.pending()],['event:EvA'])
        self.assertEqual(len(await bob.pending()),100)
        self.assertEqual(len([row async for row in bob.pending_user_chat()]),105)
        page=await alice.received_page(limit=1)
        self.assertEqual([item[1] for item in page],['event:EvA'])
        self.assertEqual(await alice.message_id('event:EvA'),'u-0001')
        self.assertEqual(await bob.message_id('event:Ev0'),'u-0001')
        self.assertEqual(await alice.known_message_ids('event:EvA',{'u-0001','u-0105'}),{'u-0001'})
        self.assertEqual(await bob.known_message_ids('event:Ev0',{'u-0001','u-0105'}),{'u-0001','u-0105'})
        with self.assertRaises(ReceiptConflict): await alice.known_message_ids('event:Ev0',{'u-0001'})
        with self.assertRaises(ReceiptConflict): await bob.begin('event:EvA')
        with self.assertRaises(ReceiptConflict): await alice.message_id('event:Ev0')
        self.assertFalse(self.store.failed)
        first,second=await asyncio.gather(alice.begin('event:EvA'),bob.begin('event:Ev0'))
        await asyncio.gather(
            alice.confirm_bound('event:EvA',first,principal='owner@example.org',correlation='alice',
                                result={'turn':{'id':'same-turn'}}),
            bob.confirm_bound('event:Ev0',second,principal='bob@example.org',correlation='bob',
                              result={'turn':{'id':'same-turn'}}))
        self.assertEqual([row[0] for row in await alice.bindings('same-turn',principal='owner@example.org')],['event:EvA'])
        self.assertEqual([row[0] for row in await bob.bindings('same-turn',principal='bob@example.org')],['event:Ev0'])
        self.assertEqual(await alice.bindings('same-turn',principal='bob@example.org'),[])
        for user,event in (('U1','alice'),('U2','bob')):
            command=json.dumps({'type':'slash_commands','envelope_id':'E'+event,'payload':{
                'team_id':'T1','trigger_id':event,'user_id':user,'channel_id':'D'+user,
                'command':'/stop','text':''}}).encode()
            await self.store.ingest(command,team_id='T1',bot_id='B1')
        for scope,event,principal in ((alice,'command:alice','owner@example.org'),(bob,'command:bob','bob@example.org')):
            attempt=await scope.begin(event)
            await scope.confirm_control(event,attempt,principal=principal,operation='stop',correlation=event,
                                        status='completed',result='Stopped.')
        self.assertEqual([row['event_id'] for row in await alice.control_outcomes()],['command:alice'])
        self.assertEqual([row['event_id'] for row in await bob.pending_control_replies()],['command:bob'])
        with self.assertRaises(ReceiptConflict): await bob.begin_control_reply('command:alice')
        attempt=await alice.begin_control_reply('command:alice')
        await alice.uncertain_control_reply('command:alice',attempt,retry_delay=0)
        self.assertEqual([row['event_id'] for row in await alice.pending_control_replies()],['command:alice'])
        class Verifier:
            principal='bob@example.org'
            async def __call__(self,request): return self.principal
        with self.assertRaisesRegex(ValueError,'require the native session mapping'):
            SlackDelivery(bob,Audit(),Verifier(),object(),team_id='T1',bot_id='B1',principal='bob@example.org')
        await self.store.set_delivery_paused(True)
        self.assertTrue(await alice.delivery_paused()); self.assertTrue(await bob.delivery_paused())
        await alice.set_delivery_paused(False)
        self.assertTrue(await alice.delivery_paused()); self.assertTrue(await bob.delivery_paused())
        await self.store.set_delivery_paused(False)
        self.assertIsNone(await alice.begin_inactive_preservation())
        for user,event in (('U2','bob-trigger'),('U1','alice-trigger')):
            action=json.loads(interaction_frame())
            action['payload']['user']['id']=user; action['payload']['trigger_id']=event
            await self.store.ingest(json.dumps(action).encode(),team_id='T1',bot_id='B1')
        self.assertEqual([row[1] for row in await alice.pending_interactions(limit=1)],
                         ['interaction:action:alice-trigger'])
        self.assertEqual([row[1] for row in await bob.pending_interactions(limit=1)],
                         ['interaction:action:bob-trigger'])
        with self.assertRaises(ReceiptConflict): await bob.begin_interaction('interaction:action:alice-trigger')
        for scope,event in ((alice,'interaction:action:alice-trigger'),(bob,'interaction:action:bob-trigger')):
            attempt=await scope.begin_interaction(event)
            await scope.finish_question_outcome(event,attempt,status='expired',reason='Expired.')
        self.assertEqual([row['interaction_id'] for row in await alice.pending_question_notices(limit=1)],
                         ['interaction:action:alice-trigger'])
        self.assertEqual([row['interaction_id'] for row in await bob.pending_question_notices(limit=1)],
                         ['interaction:action:bob-trigger'])
        with self.assertRaises(ReceiptConflict): await bob.begin_question_notice('interaction:action:alice-trigger')
        action=json.loads(interaction_frame()); action['payload']['trigger_id']='alice-view'
        await self.store.ingest(json.dumps(action).encode(),team_id='T1',bot_id='B1')
        event='interaction:action:alice-view'; attempt=await alice.begin_interaction(event)
        options={'view_id':'V1','worker_event_id':'worker-event','principal':'owner@example.org',
                 'user_id':'U1','team_id':'T1','bot_id':'B1','channel':'D1','thread_ts':'100.00',
                 'message_ts':'123.45','request_id':'review-1','view_sha256':'a'*64}
        with self.assertRaises(ValueError):
            await alice.confirm_interaction_view(event,attempt,**{**options,'user_id':'U2'})
        await alice.confirm_interaction_view(event,attempt,**options)
        self.assertEqual((await alice.question_view('V1'))['interaction_id'],event)
        with self.assertRaises(ReceiptConflict): await bob.question_view('V1')
        await alice.close()
        with self.assertRaises(ReceiptUnavailable): await alice.pending()
        self.assertEqual(await bob.message_id('event:Ev1'),'u-0002')
        await self.store.close(); self.store=await self._open()
        bob=self.store.scope(principal='bob@example.org',user_id='U2')
        duplicate=json.loads(frame('bob 0','E0','Ev0'))
        duplicate['payload']['event'].update(user='U2',channel='D2')
        await self.store.ingest(json.dumps(duplicate).encode(),team_id='T1',bot_id='B1')
        self.assertEqual(await bob.message_id('event:Ev0'),'u-0001')
        self.assertEqual(await bob.message_id('event:Ev1'),'u-0002')
        self.assertEqual(len([row async for row in bob.pending_user_chat()]),104)
        self.assertEqual([row[0] for row in await bob.bindings('same-turn',principal='bob@example.org')],['event:Ev0'])

    async def test_question_retirement_verifies_the_owner_on_shared_receipts(self):
        audit=AuditLatch(Audit())
        async def no_effect(*args,**kwargs): raise AssertionError('Unexpected click')
        async def close(): pass
        async def reject(row): raise QuestionRejected('Invalid submission')

        class Verify:
            def __init__(self,principal,user):
                self.principal,self.user,self.failed,self.audit=principal,user,False,audit
            async def __call__(self,interaction):
                if self.failed: raise OSError('identity unavailable')
                if interaction.user_id!=self.user: raise InvalidIngress('Different Slack user')
                return self.principal

        def supervisor(principal,user):
            identity=Verify(principal,user)
            common={'audit':audit,'receipts':self.store,'principal':principal,'team_id':'T1','bot_id':'B1',
                    'verify':identity}
            click=SimpleNamespace(**common,open=no_effect,modal=SimpleNamespace(close=close),
                                  inbox=SimpleNamespace(failed=False),outbox=SimpleNamespace(failed=False))
            answer=SimpleNamespace(**common,submit=reject)
            return SlackQuestionSupervisor(self.store,click,answer,audit,principal=principal,
                                           team_id='T1',bot_id='B1',retry_delay=.01),identity

        alice,alice_identity=supervisor('owner@example.org','U1')
        bob,_=supervisor('bob@example.org','U2')
        click=json.loads(interaction_frame()); click['payload']['user']['id']='U2'
        await self.store.ingest(json.dumps(click).encode(),team_id='T1',bot_id='B1')
        click_id=(await self.store.pending_interactions())[0][1]
        await alice.scan()
        self.assertIsNone(await self.store.question_outcome(click_id))
        self.assertEqual((await self.store.pending_interactions())[0][1],click_id)
        await bob.scan()
        self.assertEqual((await self.store.question_outcome(click_id))['status'],'expired')

        submission=json.loads(interaction_frame('view_submission')); submission['payload']['user']['id']='U2'
        await self.store.ingest(json.dumps(submission).encode(),team_id='T1',bot_id='B1')
        view_id='interaction:view:V1'
        await alice.scan()
        self.assertIsNone(await self.store.question_outcome(view_id))
        await bob.scan()
        self.assertEqual((await self.store.question_outcome(view_id))['status'],'rejected')

        click=json.loads(interaction_frame()); click['payload']['trigger_id']='other-trigger'
        await self.store.ingest(json.dumps(click).encode(),team_id='T1',bot_id='B1')
        alice_identity.failed=True
        await alice.scan()
        self.assertIsNone(await self.store.question_outcome('interaction:action:other-trigger'))
        alice_identity.failed=False
        await asyncio.sleep(.02); await alice.scan()
        self.assertEqual((await self.store.question_outcome('interaction:action:other-trigger'))['status'],'expired')

    async def test_slack_principal_receipts_remain_bound_across_restart(self):
        await self.store.close(); self.store=None
        await self.owner.execute('DELETE FROM maple_slack_receipts.identity')
        self.store=await self._open(principal='slack:T1:U1')
        await self.store.ingest(frame('hello'),team_id='T1',bot_id='B1')
        attempt=await self.store.begin('event:Ev1')
        await self.store.confirm_bound('event:Ev1',attempt,principal='slack:T1:U1',
                                       correlation='correlation',result={'turnId':'turn-1'})
        await self.store.close(); self.store=None
        with self.assertRaises(ValueError): await self._open(principal='slack:T1:U2')
        with self.assertRaises(ValueError): await self._open(principal='slack:T2:U1')
        self.store=await self._open(principal='slack:T1:U1')
        self.assertEqual(await self.store.message_id('event:Ev1'),'u-0001')
        self.assertEqual(await self.store.bindings('turn-1',principal='slack:T1:U2'),[])
        self.assertEqual(len(await self.store.bindings('turn-1',principal='slack:T1:U1')),1)

    def shared_host(self, audit, *, identity=None, **limits):
        from unittest.mock import AsyncMock
        from maple.slack_shared_delivery import SharedSlackDelivery

        if identity is None:
            identity = SimpleNamespace(principal=None, team_id='T1', bot_id='B1', audit=audit,
                resolve=AsyncMock(return_value=('owner@example.org', 'owner@example.org')),
                resolve_chat=AsyncMock(return_value=('owner@example.org', 'America/Toronto')))
        sessions = SimpleNamespace(reserve=AsyncMock(), bind=AsyncMock(), failed=False,
                                   reserve_conversation=AsyncMock(return_value=None))
        sender = AsyncMock()
        sender.post.return_value = dict(delivered=True, thread='confirmed', fidelity='exact', ts='124.01')

        async def run(stop, *, ready, shared_intake):
            ready.set()
            await stop.wait()

        async def factory(*, scope, principal, **kwargs):
            delivery = SimpleNamespace(receipts=scope, principal=principal, lock=asyncio.Lock())
            service = SimpleNamespace(coordinator=SimpleNamespace(delivery=delivery, audit=audit),
                composer=Path(__file__), sandbox_uid=os.getuid(), reactions=AsyncMock(), sender=sender)
            return SimpleNamespace(slack=service, run=run, start_worker=AsyncMock(), worker_started=asyncio.Event())

        factory.release = AsyncMock()
        host = SharedSlackDelivery(self.store, audit, identity, sessions, factory, team_id='T1', bot_id='B1', **limits)
        self.addAsyncCleanup(host.close)
        factory.fixed_sender = lambda scope: nullcontext(SimpleNamespace(sender=sender))
        return host, sender

    async def drain_chat(self, host):
        from unittest.mock import patch
        inputs = []

        async def capture(path, uid, event, log, effect):
            inputs.append(event)
            await effect('reply', 'say', {'content':'Thanks.'})

        if host._wake is None:
            host.set_wake(lambda: None)
        with patch('maple.thread_turn.run_turn', capture):
            await host.deliver_next()
            await asyncio.wait_for(asyncio.gather(*(entry['task'] for entry in host.users.values())),5)
        return inputs

    async def test_queued_confirmation_outlives_chat_runtime_and_dispatches_once(self):
        from unittest.mock import AsyncMock, patch
        audit = AuditLatch(Audit())
        host, sender = self.shared_host(audit, chat_limit=1, worker_limit=1)
        host.set_wake(lambda: None)
        factory = host.factory
        worker = AsyncMock()
        worker.path = __file__
        worker.session_identity.return_value = "session"
        worker.send.return_value = {"turnId":"t1"}
        inbox = AsyncMock()
        inbox.pending.return_value = [dict(id="end", event={
            "turn_id":"t1", "type":"turn/completed", "status":"completed"})]

        async def runtime(**options):
            rt = await factory(**options)
            rt.slack.event_collector = SimpleNamespace(inbox=inbox)
            delivery = rt.slack.coordinator.delivery
            delivery.worker = worker
            delivery.session_ledger = AsyncMock()
            delivery.native_sessions = AsyncMock()
            return rt
        runtime.release = factory.release
        host.factory = runtime
        req = await self.store.ingest(frame("Can you check when I last paid for the room?"),
                                      team_id="T1", bot_id="B1")

        async def action(path, uid, event, log, effect):
            if event["worker"]:
                await effect("answer","say",dict(silent=True))
                return
            args = dict(task=req.text, effort="low", confirmation="I’ll check.")
            await log.reserve(dict(call_id="payment",name="delegate",arguments=json.dumps(args)))
            result = await effect("payment","delegate",args)
            await log.finish("payment", result)

        async def pump():
            await host.deliver_next()
            await asyncio.wait_for(asyncio.gather(*(v["task"] for v in host.users.values())), 5)

        with patch("maple.thread_turn.run_turn", action):
            async with host.worker_slots:
                await pump()
                worker.send.assert_not_awaited()
                self.assertFalse(host.users)
                self.assertEqual(await self.owner.fetchval("SELECT attempt FROM maple_task_queue.tasks"), 0)
                sender.post.assert_awaited_once()
            await pump()
            await pump()
        worker.send.assert_awaited_once()
        self.assertEqual(json.loads(worker.send.await_args.args[0])["original_message"], req.text)
        self.assertEqual(await self.owner.fetchval("SELECT state FROM maple_task_queue.tasks"), "done")
        sender.post.assert_awaited_once()

    async def test_waiting_for_coding_capacity_wakes_queued_direct_chat(self):
        from unittest.mock import patch
        from maple.thread_turn import ThreadTurn

        audit=AuditLatch(Audit())
        host,sender=self.shared_host(audit,chat_limit=1,worker_limit=1)
        intake=SocketIntake(SimpleNamespace(),self.store,audit,team_id='T1',bot_id='B1')
        coordinator=SlackCoordinator(intake,host,audit)
        for index,text in enumerate(('Compare the two kitchen estimates I saved.', 'What is 17 plus 26?')):
            raw=json.loads(frame(text,'Env'+str(index),'Ev'+str(index)))
            raw['payload']['event']['ts']=f'123.0{index}'
            await self.store.ingest(json.dumps(raw).encode(),team_id='T1',bot_id='B1')

        direct=asyncio.Event()
        delegated=asyncio.Event()
        async def process(turn,request):
            if request.event_id=='event:Ev0':
                from maple.action_log import ActionLog
                from maple import task_queue
                log = ActionLog(turn.receipts, request, turn.principal, audit)
                await log.append("user", request.event_id, {"text":request.text})
                await task_queue.enqueue(log, "compare", "delegate", {"task":request.text})
                delegated.set()
            else:
                await turn.deliver(request,'reply','43')
                direct.set()

        # Both receipts already exist. There is no third arrival to wake the coordinator.
        async with host.worker_slots:
            with patch.object(ThreadTurn,'process',process):
                pump=asyncio.create_task(coordinator._deliver())
                try:
                    await asyncio.wait_for(delegated.wait(),3)
                    await asyncio.wait_for(direct.wait(),3)
                    self.assertEqual(sender.post.await_args.kwargs['request'].event_id,'event:Ev1')
                    self.assertTrue(host.worker_slots.locked())
                    pending = await self.owner.fetchrow("SELECT state,attempt FROM maple_task_queue.tasks")
                    self.assertEqual(tuple(pending), ("queued", 0))
                    self.assertFalse(any(key[1].thread_ts == '123.00' for key in host.users))
                finally:
                    pump.cancel()
                    await asyncio.gather(pump,return_exceptions=True)
                    await host.close()

    async def test_slack_user_identity_drives_actual_ingress_and_delivery(self):
        from maple.slack_identity import SlackIdentity
        audit=AuditLatch(Audit()); acknowledged=[]
        async def users_info(request):
            form=await request.post()
            return web.json_response({'ok':True,'user':{'id':form['user'],'team_id':'T1',
                'deleted':False,'is_bot':False,'is_app_user':False,'is_email_confirmed':form['user']=='U1',
                'profile':{'email':'owner@example.org'}}})
        app=web.Application(); app.router.add_post('/api/users.info',users_info)
        runner=web.AppRunner(app); await runner.setup(); self.addAsyncCleanup(runner.cleanup)
        site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
        endpoint='http://127.0.0.1:%d/api/users.info' % site._server.sockets[0].getsockname()[1]
        async def ack(value): acknowledged.append(value)
        client=SimpleNamespace(send_socket_mode_response=ack)
        identity=SlackIdentity(audit,token='xoxb-fixture',team_id='T1',bot_id='B1',
            principal=None,endpoint=endpoint,allow_loopback_fixture=True)
        host,sender=self.shared_host(audit,identity=identity)
        intake=SocketIntake(client,self.store,audit,team_id='T1',bot_id='B1')
        await intake.on_message(WSMessage(WSMsgType.TEXT,frame('keep the original text').decode(),None))
        event,=await self.drain_chat(host)
        self.assertEqual(event['text'],'keep the original text')
        self.assertEqual(acknowledged,[{'envelope_id':'E1'}])
        self.assertEqual(sender.post.await_args.kwargs['principal'],'owner@example.org')
        other=json.loads(frame('other user',envelope='E2',event='Ev2'))
        other['payload']['event'].update(user='U2',channel='D2')
        await intake.on_message(WSMessage(WSMsgType.TEXT,json.dumps(other),None))
        self.assertEqual(await self.drain_chat(host),[])
        sender.post.assert_awaited_once()
        self.assertEqual((await self.store.pending())[0][0],'event:Ev2')

    async def test_intake_delivery_and_reply_binding_use_postgres(self):
        original=frame('A real original message: Ω\nsecond line')
        audit=AuditLatch(Audit()); acknowledged=[]
        class Client:
            async def send_socket_mode_response(_,value):
                row=await self.owner.fetchrow('SELECT raw_frame FROM maple_slack_receipts.observations')
                self.assertEqual(bytes(row['raw_frame']),original)
                acknowledged.append(value)
        host,sender=self.shared_host(audit)
        intake=SocketIntake(Client(),self.store,audit,team_id='T1',bot_id='B1')
        await intake.on_message(SimpleNamespace(type=WSMsgType.TEXT,data=original.decode()))
        self.assertEqual(acknowledged,[{'envelope_id':'E1'}])
        event,=await self.drain_chat(host)
        self.assertEqual(event['text'],'A real original message: Ω\nsecond line')
        self.assertEqual(await self.store.pending(),[])
        target=sender.post.await_args.kwargs['request']
        self.assertEqual((target.channel_id,target.thread_ts,target.event_id),('D1','123.45','event:Ev1'))

    async def test_native_prompt_and_answer_bind_to_original_thread(self):
        audit=AuditLatch(Audit())
        async def verify(_): return 'owner@example.org'
        verify.audit=audit
        await self.store.ingest(frame('hello'),team_id='T1',bot_id='B1')
        attempt=await self.store.begin('event:Ev1')
        await self.store.confirm_bound('event:Ev1',attempt,principal='owner@example.org',
                                       correlation='correlation',result={'turnId':'turn-1'})
        targets=await resolve_targets(self.store,{'id':'worker-event','event':{
            'type':'final_answer','turn_id':'turn-1','text':'answer'}},audit,verify,
            principal='owner@example.org',team_id='T1',bot_id='B1')
        self.assertEqual([(item.request.channel_id,item.request.thread_ts,item.event_ids) for item in targets],
                         [('D1','123.45',('event:Ev1',))])
        prompt={'id':'worker-prompt','event':{'type':'native_prompt','turn_id':'turn-1','prompt':{
            'token':'a'*32,'method':'item/tool/requestUserInput',
            'params':{'threadId':'thread-1','turnId':'turn-1','questions':[{'id':'q1','question':'Which?'}]}}}}
        prompt_targets=await resolve_targets(self.store,prompt,audit,verify,principal='owner@example.org',
                                              team_id='T1',bot_id='B1')
        self.assertEqual([(item.request.channel_id,item.request.thread_ts,item.event_ids) for item in prompt_targets],
                         [('D1','123.45',('event:Ev1',))])
        self.assertEqual(await self.store.bindings('turn-1',principal='other@example.org'),[])

    async def test_live_redelivery_after_history_recovery_does_not_duplicate_request(self):
        recovered_id=history_event_id('D1','123.45')
        recovered=frame('same message',event=recovered_id.removeprefix('event:'))
        await self.store.ingest(recovered,team_id='T1',bot_id='B1')
        live=await self.store.ingest(frame('same message',envelope='E2',event='Ev2'),team_id='T1',bot_id='B1')
        self.assertIsNone(live)
        pending=await self.store.pending()
        self.assertEqual([item[0] for item in pending],[recovered_id])
        self.assertEqual(await self.owner.fetchval('SELECT count(*) FROM maple_slack_receipts.observations'),2)

    async def test_paused_owner_retains_postgres_receipt_until_resumed(self):
        raw=frame('message during pause'); acknowledged=[]; audit=AuditLatch(Audit())
        class Client:
            async def send_socket_mode_response(_,value): acknowledged.append(value)
        host,sender=self.shared_host(audit)
        intake=SocketIntake(Client(),self.store,audit,team_id='T1',bot_id='B1')
        host.set_wake(lambda: None)
        await host.pause()
        await intake.on_message(SimpleNamespace(type=WSMsgType.TEXT,data=raw.decode()))
        self.assertEqual(acknowledged,[{'envelope_id':'E1'}])
        self.assertEqual(await self.drain_chat(host),[])
        self.assertEqual(await self.store.pending(),[('event:Ev1',raw)])
        sender.post.assert_not_awaited()
        await host.close()
        await self.store.close(); self.store=None
        self.store=await self._open()
        host,sender=self.shared_host(audit)
        self.assertEqual(await self.drain_chat(host),[])
        self.assertTrue(await host.pause_status())
        sender.post.assert_not_awaited()
        await host.resume()
        event,=await self.drain_chat(host)
        self.assertEqual(event['text'],'message during pause')
        sender.post.assert_awaited_once()
        self.assertEqual(await self.store.pending(),[])

    async def test_postgres_pause_blocks_new_terminal_without_interrupting_existing_one(self):
        import fcntl,pty,socket,struct,termios
        from maple.local_terminal_connection import LocalTerminalConnection,connect
        from maple.worker_transport import WorkerClient,WorkerServer
        from test_terminal_bridge import Native
        root=self.secret.parent; audit=AuditLatch(Audit()); native=Native()
        worker_server=await WorkerServer(native,terminal_control=True).listen(root/'worker.sock')
        worker=WorkerClient(root/'worker.sock',audit,peer_uid=os.getuid())
        async def verify(_): return 'owner@example.org'
        delivery=SlackDelivery(self.store,audit,verify,worker,team_id='T1',bot_id='B1',principal='owner@example.org')
        gateway=LocalTerminalConnection(worker,audit,principal='owner@example.org',peer_uid=os.getuid(),delivery=delivery)
        path=str(root/'terminal.sock'); listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        listener.bind(path); listener.listen(); stop=asyncio.Event()
        service=asyncio.create_task(gateway.serve(listener,stop)); master,slave=pty.openpty()
        fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack('HHHH',24,80,0,0))
        client=None
        try:
            await delivery.pause()
            with self.assertRaisesRegex(RuntimeError,'Terminal access is paused'):
                await connect(path,peer_uid=os.getuid(),input_fd=slave,output_fd=slave)
            await delivery.resume()
            client=asyncio.create_task(connect(path,peer_uid=os.getuid(),input_fd=slave,output_fd=slave))
            async with asyncio.timeout(3):
                while not native.sizes: await asyncio.sleep(.01)
            await delivery.pause()
            os.write(master,b'keep working')
            async with asyncio.timeout(3):
                while not native.writes: await asyncio.sleep(.01)
            self.assertEqual(b''.join(native.writes),b'keep working')
            with self.assertRaisesRegex(RuntimeError,'Terminal access is paused'):
                await connect(path,peer_uid=os.getuid(),input_fd=slave,output_fd=slave)
        finally:
            if client is not None: client.cancel(); await asyncio.gather(client,return_exceptions=True)
            stop.set(); await service; listener.close(); os.close(master); os.close(slave)
            worker_server.close(); await worker_server.wait_closed()

    async def test_local_control_keeps_postgres_receipt_until_resume(self):
        raw=frame('queued by socket control'); acknowledged=[]; audit=AuditLatch(Audit())
        class Client:
            async def send_socket_mode_response(_,value): acknowledged.append(value)
        delivery,sender=self.shared_host(audit)
        client=Client()
        intake=SocketIntake(client,self.store,audit,team_id='T1',bot_id='B1')
        control=SlackPauseControl(SlackCoordinator(intake,delivery,audit),audit,peer_uid=os.getuid())
        path=self.secret.parent/'control.sock'; server=await control.listen(path)
        try:
            await pause_request(str(path),peer_uid=os.getuid(),operation='pause')
            await intake.on_message(SimpleNamespace(type=WSMsgType.TEXT,data=raw.decode()))
            self.assertEqual(acknowledged,[{'envelope_id':'E1'}])
            self.assertTrue(await pause_request(str(path),peer_uid=os.getuid(),operation='status'))
            self.assertEqual(await self.drain_chat(delivery),[])
            self.assertEqual(await self.store.pending(),[('event:Ev1',raw)])
            await pause_request(str(path),peer_uid=os.getuid(),operation='resume')
            event,=await self.drain_chat(delivery)
            self.assertEqual(event['text'],'queued by socket control')
            sender.post.assert_awaited_once()
        finally:
            server.close(); await server.wait_closed(); path.unlink(missing_ok=True)

    async def test_missing_durable_pause_row_refuses_delivery(self):
        await self.store.ingest(frame('do not submit'),team_id='T1',bot_id='B1')
        await self.owner.execute('DELETE FROM maple_slack_receipts.delivery_pause')
        audit=AuditLatch(Audit())
        delivery,sender=self.shared_host(audit)
        with self.assertRaises(ReceiptUnavailable): await delivery.deliver_next()
        self.assertFalse(delivery.users)
        sender.post.assert_not_awaited()
        self.assertTrue(delivery.failed)

    async def test_existing_database_accepts_delivery_pause_migration(self):
        await self.store.ingest(frame('retained before migration'),team_id='T1',bot_id='B1')
        await self.store.close(); self.store=None
        await self.owner.execute('DROP TABLE maple_slack_receipts.delivery_pause')
        with self.assertRaises(ValueError): await self._open()
        migration=Path(__file__).resolve().parents[1]/'config'/'slack-receipts-delivery-pause-postgres.sql'
        await self.owner.execute(migration.read_text())
        await self.owner.execute(f'GRANT SELECT,INSERT ON maple_slack_receipts.delivery_pause TO "{self.role}"')
        await self.owner.execute(f'GRANT UPDATE(paused) ON maple_slack_receipts.delivery_pause TO "{self.role}"')
        self.store=await self._open()
        self.assertFalse(await self.store.delivery_paused())
        self.assertEqual(len(await self.store.pending()),1)

    async def test_duplicate_conflict_is_retained_without_replacing_original(self):
        import asyncpg
        first=frame('first'); duplicate=frame('first','E2'); conflict=frame('different','E3')
        await self.store.ingest(first,team_id='T1',bot_id='B1')
        await self.store.ingest(duplicate,team_id='T1',bot_id='B1')
        self.assertEqual(await self.store.message_id('event:Ev1'),'u-0001')
        with self.assertRaises(ReceiptConflict): await self.store.ingest(conflict,team_id='T1',bot_id='B1')
        rows=await self.owner.fetch('SELECT raw_frame FROM maple_slack_receipts.observations ORDER BY sequence')
        self.assertEqual([bytes(row['raw_frame']) for row in rows],[first,duplicate,conflict])
        self.assertEqual(await self.store.pending(),[('event:Ev1',first)])
        with self.assertRaises(asyncpg.InsufficientPrivilegeError):
            await self.store.connection.execute('DELETE FROM maple_slack_receipts.observations')

    async def test_exclusive_owner_restart_and_stale_attempt(self):
        raw=frame('work')
        await self.store.ingest(raw,team_id='T1',bot_id='B1')
        self.assertEqual(await self.store.message_id('event:Ev1'),'u-0001')
        first=await self.store.begin('event:Ev1')
        with self.assertRaises(BlockingIOError): await self._open()
        await self.store.close(); self.store=None
        with self.assertRaises(ValueError): await self._open(principal='other@example.org')
        self.store=await self._open()
        self.assertEqual(await self.store.message_id('event:Ev1'),'u-0001')
        self.assertEqual(await self.store.pending(),[('event:Ev1',raw)])
        second=await self.store.begin('event:Ev1')
        self.assertEqual((first,second),(1,2))
        with self.assertRaises(StaleAttempt): await self.store.confirm('event:Ev1',first)
        await self.store.confirm('event:Ev1',second)
        self.assertEqual(await self.store.pending(),[])

    async def test_internal_followup_binds_the_same_message_after_reopen(self):
        await self.store.ingest(frame('work'),team_id='T1',bot_id='B1')
        with self.assertRaises(StaleAttempt):
            await confirm_followup(self.store,'event:Ev1',principal='owner@example.org',result={'turnId':'later'})
        attempt=await self.store.begin('event:Ev1')
        await self.store.confirm_bound('event:Ev1',attempt,principal='owner@example.org',
                                       correlation='original',result={'turnId':'first'})
        self.assertIsNone(await self.store.followup_bound('event:Ev1',principal='owner@example.org'))
        await confirm_followup(self.store,'event:Ev1',principal='owner@example.org',result={'turnId':'later'})
        await confirm_followup(self.store,'event:Ev1',principal='owner@example.org',result={'turnId':'later'})
        with self.assertRaises(ReceiptConflict):
            await confirm_followup(self.store,'event:Ev1',principal='owner@example.org',result={'turnId':'different'})
        second=followup_correlation('event:Ev1','followup-final')
        await confirm_followup(self.store,'event:Ev1',principal='owner@example.org',
                                          result={'turnId':'clarification'},correlation=second)
        await self.store.close(); self.store=await self._open()
        self.assertEqual(await self.store.followup_bound('event:Ev1',principal='owner@example.org'),'later')
        self.assertEqual(await self.store.followup_origin('event:Ev1',principal='owner@example.org',turn_id='later'),
                         'first')
        self.assertEqual(await self.store.followup_bound('event:Ev1',principal='owner@example.org',correlation=second),
                         'clarification')
        self.assertEqual(await self.store.followup_origin('event:Ev1',principal='owner@example.org',
                                                          turn_id='clarification'),'first')
        self.assertIsNone(await self.store.followup_origin('event:Ev1',principal='owner@example.org',turn_id='first'))
        self.assertIsNone(await self.store.followup_origin('event:Ev1',principal='other@example.org',turn_id='later'))
        same=followup_correlation('event:Ev1','same-turn-fixture')
        await confirm_followup(self.store,'event:Ev1',principal='owner@example.org',
                                          result={'turnId':'first'},correlation=same)
        self.assertIsNone(await self.store.followup_origin('event:Ev1',principal='owner@example.org',turn_id='first'))
        self.assertEqual(await self.store.followup_origin('event:Ev1',principal='owner@example.org',
                                                         turn_id='first',allow_same=True),'first')
        self.assertIsNone(await self.store.followup_origin('event:Ev1',principal='other@example.org',
                                                            turn_id='first',allow_same=True))
        self.assertEqual([row[0] for row in await self.store.bindings('later',principal='owner@example.org')],['event:Ev1'])
        self.assertIsNone(await self.store.followup_bound('event:Ev1',principal='other@example.org'))

    async def test_followup_admission_survives_restart_and_binds_only_its_attempt(self):
        import asyncpg
        await self.store.ingest(frame('work'),team_id='T1',bot_id='B1')
        first=await self.store.begin('event:Ev1')
        await self.store.confirm_bound('event:Ev1',first,principal='owner@example.org',
                                       correlation='original',result={'turnId':'first'})
        correlation=followup_correlation('event:Ev1')
        second=await self.store.begin_followup('event:Ev1',principal='owner@example.org',correlation=correlation)
        self.assertEqual(second,2)
        await self.store.close(); self.store=await self._open()
        third=await self.store.begin_followup('event:Ev1',principal='owner@example.org',correlation=correlation)
        self.assertEqual(third,3)
        with self.assertRaises(StaleAttempt):
            await self.store.confirm_followup('event:Ev1',principal='owner@example.org',
                result={'turnId':'later'},correlation=correlation,attempt=4)
        with self.assertRaises(StaleAttempt):
            await self.store.confirm_followup('event:Ev1',principal='owner@example.org',
                result={'turnId':'later'},correlation=followup_correlation('event:Ev1','other'),attempt=second)
        await self.store.confirm_followup('event:Ev1',principal='owner@example.org',
                                           result={'turnId':'later'},correlation=correlation,attempt=third)
        self.assertIsNone(await self.store.begin_followup('event:Ev1',principal='owner@example.org',correlation=correlation))
        rows=await self.owner.fetch('SELECT attempt,correlation FROM maple_slack_receipts.followup_attempts ORDER BY attempt')
        self.assertEqual([(row['attempt'],row['correlation']) for row in rows],[(2,correlation),(3,correlation)])
        with self.assertRaises(asyncpg.InsufficientPrivilegeError):
            await self.store.connection.execute('DELETE FROM maple_slack_receipts.followup_attempts')

    async def test_control_outcome_is_immutable_and_survives_reopen(self):
        import asyncpg
        raw=frame('control source')
        await self.store.ingest(raw,team_id='T1',bot_id='B1')
        attempt=await self.store.begin('event:Ev1')
        options={'principal':'owner@example.org','operation':'stop','correlation':'fixture',
                 'status':'completed','result':'exact \ud800 result'}
        await self.store.confirm_control('event:Ev1',attempt,**options)
        with self.assertRaises(StaleAttempt): await self.store.confirm_control('event:Ev1',attempt,**options)
        with self.assertRaises(asyncpg.InsufficientPrivilegeError):
            await self.store.connection.execute('DELETE FROM maple_slack_receipts.control_outcomes')
        await self.store.close(); self.store=None
        self.store=await self._open()
        outcome=(await self.store.control_outcomes())[0]
        self.assertEqual(outcome['result_raw'],'exact \ud800 result'.encode('utf-8','surrogatepass'))
        self.assertEqual(outcome['raw_frame'],raw)
        self.assertEqual(await self.store.pending(),[])

    async def test_interaction_receipt_recovers_as_uncertain_without_replay(self):
        raw=interaction_frame('view_submission')
        await self.store.ingest(raw,team_id='T1',bot_id='B1')
        page=await self.store.pending_interactions()
        self.assertEqual((page[0][1],page[0][2],page[0][4]),('interaction:view:V1','received',raw))
        attempt=await self.store.begin_interaction(page[0][1])
        await self.store.close(); self.store=await self._open()
        page=await self.store.pending_interactions()
        self.assertEqual((page[0][2],page[0][3]),('uncertain',attempt))
        with self.assertRaises(StaleAttempt): await self.store.begin_interaction(page[0][1])
        with self.assertRaises(StaleAttempt): await self.store.reconcile_interaction(page[0][1],attempt+1)
        await self.store.reconcile_interaction(page[0][1],attempt)
        self.assertEqual(await self.store.pending_interactions(),[])

    async def test_cancellation_waits_for_postgres_uncertainty_and_propagates(self):
        await self.store.ingest(interaction_frame(),team_id='T1',bot_id='B1')
        row=(await self.store.pending_interactions())[0]
        entered,release=asyncio.Event(),asyncio.Event()
        store=self.store
        class Receipts:
            requires_native_sessions=True
            def __getattr__(self,name): return getattr(store,name)
            async def finish_question_outcome(self,*args,**kwargs):
                raise OSError('fixture outcome unavailable')
            async def finish_interaction(self,*args,**kwargs):
                entered.set()
                await release.wait()
                return await store.finish_interaction(*args,**kwargs)
        receipts=Receipts(); audit=AuditLatch(Audit())
        class Verify:
            principal='owner@example.org'
            async def __call__(self,interaction): return self.principal
        verify=Verify(); verify.audit=audit
        async def unused(*args,**kwargs): pass
        common={'audit':audit,'receipts':receipts,'principal':'owner@example.org',
                'team_id':'T1','bot_id':'B1','verify':verify}
        click=SimpleNamespace(**common,open=unused,modal=SimpleNamespace(close=unused))
        answer=SimpleNamespace(**common,submit=unused)
        supervisor=SlackQuestionSupervisor(receipts,click,answer,audit,
            principal='owner@example.org',team_id='T1',bot_id='B1')
        task=asyncio.create_task(supervisor.retire(row,'slack_question_trigger_expired'))
        try:
            await asyncio.wait_for(entered.wait(),2)
            task.cancel(); await asyncio.sleep(0)
            self.assertFalse(task.done())
            release.set()
            with self.assertRaises(asyncio.CancelledError): await asyncio.wait_for(task,2)
            self.assertEqual((await self.store.pending_interactions())[0][2:4],('uncertain',1))
        finally:
            release.set()
            await asyncio.gather(task,return_exceptions=True)

    async def test_view_submission_deferral_does_not_requeue_uncertainty(self):
        await self.store.ingest(interaction_frame('view_submission'),team_id='T1',bot_id='B1')
        event_id=(await self.store.pending_interactions())[0][1]
        first=await self.store.begin_interaction(event_id)
        await self.store.defer_interaction(event_id,first)
        self.assertEqual((await self.store.pending_interactions())[0][2:4],('received',1))
        second=await self.store.begin_interaction(event_id)
        await self.store.finish_interaction(event_id,second,confirmed=False)
        with self.assertRaises(StaleAttempt): await self.store.defer_interaction(event_id,second)
        with self.assertRaises(StaleAttempt): await self.store.begin_interaction(event_id)

    async def test_unconfirmed_interaction_blocks_inactivity_preservation(self):
        await self.store.ingest(interaction_frame(),team_id='T1',bot_id='B1')
        await self.owner.execute('UPDATE maple_slack_receipts.conversation_activity SET last_ns=0')
        self.assertIsNone(await self.store.begin_inactive_preservation(threshold_ns=1))
        event_id=(await self.store.pending_interactions())[0][1]
        attempt=await self.store.begin_interaction(event_id)
        await self.store.finish_interaction(event_id,attempt,confirmed=True)
        self.assertIsNotNone(await self.store.begin_inactive_preservation(threshold_ns=1))

    async def test_question_outcome_survives_reopen_with_restricted_role(self):
        await self.store.ingest(interaction_frame(),team_id='T1',bot_id='B1')
        event_id=(await self.store.pending_interactions())[0][1]
        attempt=await self.store.begin_interaction(event_id)
        await self.store.finish_question_outcome(event_id,attempt,status='expired',reason='trigger\0expired')
        await self.store.close(); self.store=await self._open()
        self.assertEqual(await self.store.question_outcome(event_id),{'interaction_id':event_id,'attempt':1,
            'status':'expired','reason':'trigger\0expired'})
        self.assertEqual(await self.store.pending_interactions(),[])

    async def test_question_notice_recovers_after_interrupted_attempt(self):
        await self.store.ingest(interaction_frame(),team_id='T1',bot_id='B1')
        event_id=(await self.store.pending_interactions())[0][1]
        attempt=await self.store.begin_interaction(event_id)
        await self.store.finish_question_outcome(event_id,attempt,status='expired',reason='trigger expired')
        self.assertEqual((await self.store.pending_question_notices())[0]['interaction_id'],event_id)
        self.assertEqual(await self.store.begin_question_notice(event_id),1)
        await self.store.close(); self.store=await self._open()
        self.assertEqual((await self.store.pending_question_notices())[0]['reason'],'trigger expired')
        second=await self.store.begin_question_notice(event_id)
        result={'decision':True,'delivered':True,'ts':'123.46','thread':'confirmed',
                'fidelity':'exact','request_id':'review-1'}
        await self.store.finish_question_notice(event_id,second,result)
        self.assertEqual(await self.store.pending_question_notices(),[])

    async def test_uncertain_question_is_retained_and_can_have_a_notice(self):
        await self.store.ingest(interaction_frame(),team_id='T1',bot_id='B1')
        event_id=(await self.store.pending_interactions())[0][1]
        attempt=await self.store.begin_interaction(event_id)
        await self.store.uncertain_question_outcome(event_id,attempt,reason='Check before retrying.')
        await self.store.close(); self.store=await self._open()
        self.assertEqual((await self.store.pending_interactions())[0][2],'uncertain')
        self.assertEqual((await self.store.pending_question_notices())[0]['status'],'uncertain')
        with self.assertRaises(StaleAttempt): await self.store.begin_interaction(event_id)

    async def test_interrupted_question_creates_uncertain_notice_on_reopen(self):
        await self.store.ingest(interaction_frame(),team_id='T1',bot_id='B1')
        event_id=(await self.store.pending_interactions())[0][1]
        await self.store.begin_interaction(event_id)
        await self.store.close(); self.store=await self._open()
        self.assertEqual((await self.store.pending_interactions())[0][2],'uncertain')
        notice=(await self.store.pending_question_notices())[0]
        self.assertEqual((notice['interaction_id'],notice['status']),(event_id,'uncertain'))
        self.assertIn('before trying again',notice['reason'])

    async def test_earlier_uncertain_question_gets_missing_notice_on_reopen(self):
        await self.store.ingest(interaction_frame(),team_id='T1',bot_id='B1')
        event_id=(await self.store.pending_interactions())[0][1]
        attempt=await self.store.begin_interaction(event_id)
        await self.store.finish_interaction(event_id,attempt,confirmed=False)
        self.assertIsNone(await self.store.question_outcome(event_id))
        await self.store.close(); self.store=await self._open()
        self.assertEqual((await self.store.question_outcome(event_id))['status'],'uncertain')
        self.assertEqual((await self.store.pending_question_notices())[0]['interaction_id'],event_id)

    async def test_existing_question_outcome_constraint_accepts_uncertain_migration(self):
        await self.store.close(); self.store=None
        await self.owner.execute('ALTER TABLE maple_slack_receipts.question_outcomes DROP CONSTRAINT question_outcomes_status_check')
        await self.owner.execute("ALTER TABLE maple_slack_receipts.question_outcomes ADD CONSTRAINT question_outcomes_status_check "
                                 "CHECK(status IN ('expired','denied','rejected','refused'))")
        migration=(Path(__file__).resolve().parents[1]/'config'/'slack-receipts-question-uncertain-postgres.sql').read_text()
        await self.owner.execute(migration); await self.owner.execute(migration)
        self.store=await self._open()
        await self.store.ingest(interaction_frame(),team_id='T1',bot_id='B1')
        event_id=(await self.store.pending_interactions())[0][1]
        attempt=await self.store.begin_interaction(event_id)
        await self.store.uncertain_question_outcome(event_id,attempt,reason='Check before retrying.')
        self.assertEqual((await self.store.question_outcome(event_id))['status'],'uncertain')

    async def test_question_outcome_insert_failure_does_not_confirm_receipt(self):
        await self.store.ingest(interaction_frame(),team_id='T1',bot_id='B1')
        event_id=(await self.store.pending_interactions())[0][1]
        attempt=await self.store.begin_interaction(event_id)
        await self.owner.execute('''CREATE FUNCTION maple_slack_receipts.fail_question_outcome() RETURNS trigger AS $$
            BEGIN RAISE EXCEPTION 'fixture failure'; END; $$ LANGUAGE plpgsql''')
        await self.owner.execute('''CREATE TRIGGER fail_question_outcome BEFORE INSERT ON
            maple_slack_receipts.question_outcomes FOR EACH ROW EXECUTE FUNCTION maple_slack_receipts.fail_question_outcome()''')
        with self.assertRaises(ReceiptUnavailable):
            await self.store.finish_question_outcome(event_id,attempt,status='expired',reason='trigger expired')
        self.assertEqual(await self.owner.fetchval('SELECT state FROM maple_slack_receipts.interactions'),'inflight')
        self.assertEqual(await self.owner.fetchval('SELECT count(*) FROM maple_slack_receipts.question_outcomes'),0)

    async def test_existing_database_accepts_interaction_migration_and_restricted_grants(self):
        raw=frame('preserved'); await self.store.ingest(raw,team_id='T1',bot_id='B1')
        await self.store.close(); self.store=None
        await self.owner.execute('DROP TABLE maple_slack_receipts.question_views')
        await self.owner.execute('DROP TABLE maple_slack_receipts.question_notice_delivery')
        await self.owner.execute('DROP TABLE maple_slack_receipts.question_outcomes')
        await self.owner.execute('DROP TABLE maple_slack_receipts.local_git_recoveries')
        await self.owner.execute('DROP TABLE maple_slack_receipts.interactions')
        migration=(Path(__file__).resolve().parents[1]/'config'/'slack-receipts-interactions-postgres.sql').read_text()
        await self.owner.execute(migration); await self.owner.execute(migration)
        with self.assertRaises(ValueError): await self._open()
        await self.owner.execute(f'GRANT SELECT,INSERT ON maple_slack_receipts.interactions TO "{self.role}"')
        await self.owner.execute(f'GRANT UPDATE(state,attempt) ON maple_slack_receipts.interactions TO "{self.role}"')
        await self.owner.execute(f'GRANT USAGE ON SEQUENCE maple_slack_receipts.interactions_sequence_seq TO "{self.role}"')
        migration=(Path(__file__).resolve().parents[1]/'config'/'slack-receipts-question-views-postgres.sql').read_text()
        await self.owner.execute(migration); await self.owner.execute(migration)
        await self.owner.execute(f'GRANT SELECT,INSERT ON maple_slack_receipts.question_views TO "{self.role}"')
        migration=(Path(__file__).resolve().parents[1]/'config'/'slack-receipts-question-outcomes-postgres.sql').read_text()
        await self.owner.execute(migration); await self.owner.execute(migration)
        await self.owner.execute(f'GRANT SELECT,INSERT ON maple_slack_receipts.question_outcomes TO "{self.role}"')
        migration=(Path(__file__).resolve().parents[1]/'config'/'slack-receipts-question-notices-postgres.sql').read_text()
        await self.owner.execute(migration); await self.owner.execute(migration)
        await self.owner.execute(f'GRANT SELECT,INSERT ON maple_slack_receipts.question_notice_delivery TO "{self.role}"')
        await self.owner.execute(f'GRANT UPDATE(state,attempt,retry_after_ns,outcome) ON maple_slack_receipts.question_notice_delivery TO "{self.role}"')
        migration=(Path(__file__).resolve().parents[1]/'config'/'slack-local-git-recovery-upgrade.sql').read_text()
        await self.owner.execute(migration)
        with self.assertRaises(ValueError): await self._open()
        await self.owner.execute(f'GRANT SELECT,INSERT ON maple_slack_receipts.local_git_recoveries TO "{self.role}"')
        self.store=await self._open()
        self.assertEqual(await self.store.pending(),[('event:Ev1',raw)])
        self.assertEqual(await self.store.pending_interactions(),[])

    async def test_confirmed_question_view_is_immutable_and_survives_reopen(self):
        import asyncpg
        await self.store.ingest(interaction_frame(),team_id='T1',bot_id='B1')
        event_id=(await self.store.pending_interactions())[0][1]
        attempt=await self.store.begin_interaction(event_id)
        options={'view_id':'V1','worker_event_id':'worker-event','principal':'owner@example.org',
                 'user_id':'U1','team_id':'T1','bot_id':'B1','channel':'D1',
                 'thread_ts':'100.00','message_ts':'123.45','request_id':'review-1','view_sha256':'a'*64}
        with self.assertRaises(ValueError):
            await self.store.confirm_interaction_view(event_id,attempt,**{**options,'message_ts':'999.99'})
        self.assertIsNone(await self.store.question_view('V1'))
        await self.store.confirm_interaction_view(event_id,attempt,**options)
        with self.assertRaises(StaleAttempt): await self.store.confirm_interaction_view(event_id,attempt,**options)
        with self.assertRaises(asyncpg.InsufficientPrivilegeError):
            await self.store.connection.execute("DELETE FROM maple_slack_receipts.question_views")
        await self.store.close(); self.store=await self._open()
        view=await self.store.question_view('V1')
        self.assertEqual((view['interaction_id'],view['worker_event_id'],view['request_id']),
                         (event_id,'worker-event','review-1'))
        self.assertEqual(view['view_sha256'],'a'*64)
        self.assertEqual(await self.store.pending_interactions(),[])

    async def test_newer_follow_up_is_distinct_from_prior_context(self):
        host,sender=self.shared_host(AuditLatch(Audit()))
        for index, text in enumerate(('Before', 'Update', 'Change of plans'), 1):
            raw = json.loads(frame(text, f'E{index}', f'Ev{index}'))
            raw['payload']['event'].update(ts=f'100.0{index}', thread_ts='100.01')
            await self.store.ingest(json.dumps(raw).encode(), team_id='T1', bot_id='B1')
        events=await self.drain_chat(host)
        self.assertEqual([event['text'] for event in events],['Before','Update','Change of plans'])
        self.assertEqual([[row['user']['text'] for row in event['history'] if 'user' in row]
                          for event in events],[[],['Before'],['Before','Update']])
        self.assertEqual([row['maple']['text'] for row in events[-1]['history'] if 'maple' in row],
                         ['Thanks.', 'Thanks.'])
        self.assertEqual(sender.post.await_count,3)

    def bind_reminder_runtime(self, shared):
        from maple.slack_shared_delivery import SharedSlackDelivery
        shared.thread_scoped = True
        shared._conversation = SharedSlackDelivery._conversation.__get__(shared)
        shared._runtime_key = SharedSlackDelivery._runtime_key.__get__(shared)

    async def test_saved_worker_answer_returns_once_without_worker_capacity(self):
        await self.exercise_saved_answer(scheduled=False)

    async def test_saved_scheduled_answer_retains_occurrence_after_reopen(self):
        await self.exercise_saved_answer(scheduled=True)

    async def exercise_saved_answer(self, *, scheduled):
        from unittest.mock import AsyncMock, patch
        from maple.action_log import ActionLog, saved_completions
        from maple.slack_shared_delivery import SharedSlackDelivery
        from maple.worker_event_inbox_postgres import PostgresWorkerEventInbox

        await self._provision_worker_events()
        principal = "owner@example.org"
        await self.owner.execute("INSERT INTO maple_worker_events.identity VALUES ($1)",principal)
        raw = frame("Every Friday tell me when choir starts." if scheduled else "When does choir practice start?")
        await self.store.ingest(raw,team_id="T1",bot_id="B1")
        req = extract(raw,team_id="T1",bot_id="B1")
        conv = SlackConversation(req.channel_id,req.thread_ts)
        scope = self.store.scope(principal=principal,user_id=req.user_id,conversation=conv)
        attempt = await scope.begin(req.event_id)
        audit = AuditLatch(Audit())
        log = ActionLog(scope,req,principal,audit)
        await log.append("user",req.event_id,{"text":req.text})
        if scheduled:
            log.source = "occurrence:1"
            await log.append("occurrence",log.source,{"origin":req.event_id,"due":"2026-12-25T22:00:00+00:00"})
        await log.append("forwarded","one",{"accepted":True,"turn":"choir"})
        await scope.confirm(req.event_id,attempt)
        inbox = PostgresWorkerEventInbox(self.owner,audit,principal=principal,
            conversation=conv,conversation_key=conv.storage_key)
        source = SimpleNamespace(principal=principal,conversation=conv,audit=audit,
            next=AsyncMock(),ack=AsyncMock())
        async def emit(key,kind,turn,**extra):
            source.next.return_value = dict(id=key,event=dict(type=kind,turn_id=turn,**extra))
            await inbox.receive(source)
        await emit("unbound","turn/completed","other",status="completed")
        await emit("answer","final_answer","choir",text="Thursday at 7:30 pm.")
        await inbox.processed("answer")
        self.assertEqual(await saved_completions(self.store),[])
        await emit("end","turn/completed","choir",status="completed")
        await self.store.close()
        self.store = await self._open(thread_scoped=True)
        scope = self.store.scope(principal=principal,user_id=req.user_id,conversation=conv)
        saved = await saved_completions(self.store)
        self.assertEqual(len(saved),1)

        delivery = SimpleNamespace(lock=asyncio.Lock(),receipts=scope,principal=principal)
        service = SimpleNamespace(coordinator=SimpleNamespace(delivery=delivery,audit=audit),
            composer=Path(__file__),sandbox_uid=os.getuid(),reactions=AsyncMock(),
            event_collector=SimpleNamespace(inbox=inbox))
        async def run(stop,*,ready,shared_intake):
            ready.set()
            await stop.wait()
        runtime = SimpleNamespace(slack=service,run=run,start_worker=AsyncMock())
        factory = AsyncMock(return_value=runtime)
        identity = SimpleNamespace(audit=audit,principal=None,team_id='T1',bot_id='B1',
            resolve=AsyncMock(),resolve_chat=AsyncMock(return_value=(principal,'America/Toronto')))
        sessions = SimpleNamespace(reserve=AsyncMock(),bind=AsyncMock(),reserve_conversation=AsyncMock(return_value='old'))
        shared = SharedSlackDelivery(self.store,audit,identity,sessions,factory,team_id='T1',bot_id='B1',worker_limit=1)
        shared.set_wake(lambda: None)
        self.addAsyncCleanup(shared.close)
        await shared.worker_slots.acquire()
        compose = []
        async def reply(path,uid,event,log,effect):
            compose.append(event)
            await effect("report","say",{"content":"Practice starts Thursday at 7:30 pm."})
        with patch('maple.thread_turn.run_turn',reply), patch('maple.thread_turn.ThreadTurn.deliver',
                new=AsyncMock(return_value={"fidelity":"exact"})) as post:
            for attempt in range(3):
                if attempt == 1:
                    # Crash window after recording a disposition but before marking
                    # the inbox completion processed. Only the receipt is replayed.
                    await self.owner.execute("UPDATE maple_worker_events.events SET processed=false WHERE event_id=$1",b"end")
                shared.saved = list(saved)
                await shared.deliver_next()
                await asyncio.wait_for(shared.users[(req.user_id,conv)]["task"],5)
                self.assertIsNone(await inbox.get_pending("end"))
            post.assert_awaited_once()
            self.assertEqual(post.await_args.args[0].event_id,req.event_id)
        self.assertEqual(len(compose),1)
        self.assertEqual(compose[0]["worker"]["answer"]["text"],"Thursday at 7:30 pm.")
        self.assertEqual(compose[0]["scheduled_occurrence"],scheduled)
        self.assertFalse(shared.failed)
        runtime.start_worker.assert_not_awaited()
        self.assertTrue(shared.worker_slots.locked())
        self.assertIsNotNone(await inbox.get_pending("unbound"))
        self.assertEqual(await saved_completions(self.store),[])

    async def test_repeated_completion_failure_releases_only_the_failed_turn(self):
        from unittest.mock import AsyncMock
        from maple.thread_turn import ThreadTurn
        from maple.worker_event_inbox_postgres import PostgresWorkerEventInbox

        await self._provision_worker_events()
        principal = "owner@example.org"
        await self.owner.execute("INSERT INTO maple_worker_events.identity VALUES ($1)", principal)
        audit = Audit()
        audit.failed = False
        inbox = PostgresWorkerEventInbox(self.owner, audit,
            principal=principal, conversation=None, conversation_key="D1:123.45")
        completion = dict(id="last", event=dict(turn_id="turn-1", type="turn/completed"))
        await inbox.receive(SimpleNamespace(audit=audit, principal=principal, conversation=None,
                                            next=AsyncMock(return_value=completion), ack=AsyncMock()))
        raw = frame("How much do I still owe for the trip?")
        await self.store.ingest(raw, team_id="T1", bot_id="B1")
        request = extract(raw, team_id="T1", bot_id="B1")
        delivery = SimpleNamespace(principal=principal, receipts=self.store.scope(principal=principal, user_id="U1"))
        service = SimpleNamespace(coordinator=SimpleNamespace(delivery=delivery, audit=audit),
                                  event_collector=SimpleNamespace(inbox=inbox))
        turn = ThreadTurn(service, None, None, None)
        turn.started = True
        turn.turns = {"turn-1": {request.event_id: request}, "other": {}}
        turn.process = AsyncMock(side_effect=TimeoutError())
        for attempt in range(1, 5):
            await turn.poll()
            self.assertEqual("turn-1" in turn.turns, attempt < 4)
            self.assertEqual(await inbox.blocks_retirement(), attempt < 4)
        await turn.poll()
        self.assertEqual(turn.process.await_count, 4)
        self.assertEqual(turn.turns, {"other": {}})
        self.assertEqual(audit.events[-1][0], "worker_result_unresolved")

    async def test_orphan_completion_does_not_pin_worker(self):
        from types import SimpleNamespace
        from maple.worker_event_inbox_postgres import PostgresWorkerEventInbox
        await self._provision_worker_events()
        principal = 'owner@example.org'
        await self.owner.execute("INSERT INTO maple_worker_events.identity VALUES ($1)", principal)
        await self.owner.execute("""
            INSERT INTO maple_worker_events.events(principal,conversation_key,event_key,event_id,payload)
            VALUES ($1,'D1:123.45',$2,$3,$4)""", principal, b'a'*32, b'old',
            b'{"event":{"turn_id":"turn-1","type":"turn/completed"}}')
        inbox = PostgresWorkerEventInbox(self.owner, SimpleNamespace(failed=False),
            principal=principal, conversation=None, conversation_key='D1:123.45')
        self.assertTrue(await inbox.blocks_retirement())
        await self.owner.execute("UPDATE maple_worker_events.events SET received_at=now()-interval '2 hours'")
        self.assertFalse(await inbox.blocks_retirement())
        self.assertTrue(await inbox.has_pending_replies())
        await self.store.ingest(frame("hello"), team_id='T1', bot_id='B1')
        await self.owner.execute("""INSERT INTO maple_slack_receipts.turn_bindings
            (event_id,attempt,correlation,principal,turn_id) VALUES ('event:Ev1',1,'abc',$1,'turn-1')""",principal)
        self.assertTrue(await inbox.blocks_retirement())


    async def test_simultaneous_question_receipts_are_scoped_to_their_slack_threads(self):
        first=self.store.scope(principal='owner@example.org',user_id='U1',conversation=SlackConversation('D1','100.00'))
        second=self.store.scope(principal='owner@example.org',user_id='U1',conversation=SlackConversation('D1','101.00'))
        for index,root in enumerate(('100.00','101.00'),1):
            raw=json.loads(interaction_frame())
            raw['envelope_id']=f'E{index}'
            raw['payload']['trigger_id']=f'123.456.{index}'
            raw['payload']['message']['thread_ts']=root
            await self.store.ingest(json.dumps(raw).encode(),team_id='T1',bot_id='B1')
        [first_click]=await first.pending_interactions()
        [second_click]=await second.pending_interactions()
        self.assertEqual(first_click[1],'interaction:action:123.456.1')
        self.assertEqual(second_click[1],'interaction:action:123.456.2')
        with self.assertRaises(ReceiptConflict):
            await second.begin_interaction(first_click[1])
        attempt=await first.begin_interaction(first_click[1])
        await first.confirm_interaction_view(first_click[1],attempt,view_id='V1',worker_event_id='worker-event',
            principal='owner@example.org',user_id='U1',team_id='T1',bot_id='B1',channel='D1',
            thread_ts='100.00',message_ts='123.45',request_id='review-1',view_sha256='a'*64)
        await self.store.ingest(interaction_frame('view_submission'),team_id='T1',bot_id='B1')
        self.assertEqual([row[1] for row in await first.pending_interactions()],['interaction:view:V1'])
        self.assertEqual([row[1] for row in await second.pending_interactions()],[second_click[1]])

    async def test_failed_view_insert_does_not_confirm_the_interaction(self):
        await self.store.ingest(interaction_frame(),team_id='T1',bot_id='B1')
        event_id=(await self.store.pending_interactions())[0][1]
        attempt=await self.store.begin_interaction(event_id)
        await self.owner.execute('''CREATE FUNCTION maple_slack_receipts.fail_question_view() RETURNS trigger
            LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture failure'; END $$;
            CREATE TRIGGER fail_question_view BEFORE INSERT ON maple_slack_receipts.question_views
            FOR EACH ROW EXECUTE FUNCTION maple_slack_receipts.fail_question_view();''')
        with self.assertRaises(ReceiptUnavailable):
            await self.store.confirm_interaction_view(event_id,attempt,view_id='V1',worker_event_id='worker-event',
                principal='owner@example.org',user_id='U1',team_id='T1',bot_id='B1',channel='D1',
                thread_ts='100.00',message_ts='123.45',request_id='review-1',view_sha256='a'*64)
        self.assertEqual(await self.owner.fetchval('SELECT state FROM maple_slack_receipts.interactions'),'inflight')
        self.assertEqual(await self.owner.fetchval('SELECT count(*) FROM maple_slack_receipts.question_views'),0)

    async def test_failed_control_outcome_insert_does_not_confirm_receipt(self):
        raw=frame('control source')
        await self.store.ingest(raw,team_id='T1',bot_id='B1')
        attempt=await self.store.begin('event:Ev1')
        await self.owner.execute('''CREATE FUNCTION maple_slack_receipts.fail_control() RETURNS trigger
            LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture failure'; END $$;
            CREATE TRIGGER fail_control BEFORE INSERT ON maple_slack_receipts.control_outcomes
            FOR EACH ROW EXECUTE FUNCTION maple_slack_receipts.fail_control();''')
        with self.assertRaises(ReceiptUnavailable):
            await self.store.confirm_control('event:Ev1',attempt,principal='owner@example.org',
                operation='stop',correlation='fixture',status='completed',result='observed')
        self.assertEqual(await self.owner.fetchval('SELECT state FROM maple_slack_receipts.requests'),'inflight')
        await self.owner.execute('DROP TRIGGER fail_control ON maple_slack_receipts.control_outcomes')
        await self.store.close(); self.store=None
        self.store=await self._open()
        self.assertEqual(await self.store.pending(),[('event:Ev1',raw)])
        self.assertEqual(await self.store.control_outcomes(),[])

    async def test_control_outcome_pagination_follows_confirmation_order(self):
        first=frame('first',event='Ev1'); second=frame('second',envelope='E2',event='Ev2')
        await self.store.ingest(first,team_id='T1',bot_id='B1')
        await self.store.ingest(second,team_id='T1',bot_id='B1')
        one=await self.store.begin('event:Ev1'); two=await self.store.begin('event:Ev2')
        options={'principal':'owner@example.org','operation':'stop','correlation':'fixture',
                 'status':'completed','result':'done'}
        await self.store.confirm_control('event:Ev2',two,**options)
        page=await self.store.control_outcomes(limit=1)
        await self.store.confirm_control('event:Ev1',one,**options)
        later=await self.store.control_outcomes(after=page[0]['sequence'])
        self.assertEqual([row['event_id'] for row in page+later],['event:Ev2','event:Ev1'])

    async def test_control_reply_recovery_and_top_level_outcome(self):
        raw=json.dumps({'type':'slash_commands','envelope_id':'E1','payload':{'team_id':'T1',
            'trigger_id':'one','user_id':'U1','channel_id':'D1','command':'/stop','text':''}}).encode()
        await self.store.ingest(raw,team_id='T1',bot_id='B1')
        attempt=await self.store.begin('command:one')
        await self.store.confirm_control('command:one',attempt,principal='owner@example.org',operation='stop',
                                         correlation='fixture',status='refused',result='Not available')
        self.assertEqual(len(await self.store.pending_control_replies()),1)
        first=await self.store.begin_control_reply('command:one')
        await self.store.close(); self.store=await self._open()
        self.assertEqual(len(await self.store.pending_control_replies()),1)
        second=await self.store.begin_control_reply('command:one')
        self.assertEqual((first,second),(1,2))
        delivered={'decision':True,'delivered':True,'ts':'123.45','thread':'not_applicable',
                   'fidelity':'exact','request_id':'review'}
        with self.assertRaises(StaleAttempt): await self.store.finish_control_reply('command:one',first,delivered)
        await self.store.finish_control_reply('command:one',second,delivered)
        self.assertEqual(await self.store.pending_control_replies(),[])
        self.assertEqual(json.loads(bytes(await self.owner.fetchval(
            'SELECT outcome FROM maple_slack_receipts.control_reply_delivery'))),delivered)

    async def test_existing_database_accepts_idempotent_control_outcome_migration(self):
        await self.store.close(); self.store=None
        await self.owner.execute('DROP TABLE maple_slack_receipts.control_reply_delivery')
        await self.owner.execute('DROP TABLE maple_slack_receipts.control_outcomes')
        migration=(Path(__file__).resolve().parents[1]/'config'/'slack-receipts-control-outcomes-postgres.sql').read_text(encoding='utf-8-sig')
        await self.owner.execute(migration); await self.owner.execute(migration)
        with self.assertRaises(ValueError): await self._open()
        await self.owner.execute(f'GRANT SELECT,INSERT ON maple_slack_receipts.control_outcomes TO "{self.role}"')
        with self.assertRaises(ValueError): await self._open()
        await self.owner.execute(f'GRANT USAGE ON SEQUENCE maple_slack_receipts.control_outcomes_sequence_seq TO "{self.role}"')
        migration=(Path(__file__).resolve().parents[1]/'config'/'slack-receipts-control-replies-postgres.sql').read_text()
        await self.owner.execute(migration); await self.owner.execute(migration)
        await self.owner.execute(f'GRANT SELECT,INSERT ON maple_slack_receipts.control_reply_delivery TO "{self.role}"')
        await self.owner.execute(f'GRANT UPDATE(state,attempt,retry_after_ns,outcome) ON maple_slack_receipts.control_reply_delivery TO "{self.role}"')
        self.store=await self._open()
        self.assertEqual(await self.store.control_outcomes(),[])

    async def test_queue_dead_letter_does_not_retry_work_or_duplicate_status(self):
        from unittest.mock import AsyncMock
        from maple.request_queue import notify_exhausted, sweep
        from maple.slack_reaction import SlackReaction, SlackReactionLifecycle
        reactions = SlackReaction.__new__(SlackReaction)
        reactions.lifecycle = SlackReactionLifecycle()
        reactions.audit = Audit()
        # First failure status is accepted, but removing eyes times out.
        reactions._apply = AsyncMock(side_effect=[True, TimeoutError(), True, True, True, True])
        from maple.receipt_storage import SLACK_DELIVERY_ATTEMPTS
        service = SimpleNamespace(receipts=self.store, team_id="T1", bot_id="B1",
            pause_status=self.store.delivery_paused, acknowledgements=SimpleNamespace(
                identity=AsyncMock(return_value="owner@example.org"),
                reactions=reactions))
        for event in ("Ev1", "Ev2"):
            await self.store.ingest(frame("Is my meeting still on?", event=event, envelope=event),
                                    team_id="T1", bot_id="B1")
            for n in range(SLACK_DELIVERY_ATTEMPTS):
                attempt = await self.store.begin("event:"+event, leased=True)
                if event == "Ev2" and n+1 == SLACK_DELIVERY_ATTEMPTS:
                    await self.owner.execute("UPDATE maple_slack_receipts.requests SET lease_until=now() "
                                             "WHERE state='inflight'")
                    await sweep(self.store.connection)
                else:
                    await self.store.uncertain("event:"+event, attempt)
        self.assertFalse(await self.store.pending(max_attempts=SLACK_DELIVERY_ATTEMPTS))
        await notify_exhausted(service)
        await notify_exhausted(service)
        self.assertEqual(reactions._apply.await_count, 4)
        retry = reactions._apply.await_args_list[0].kwargs["request"].event_id
        self.assertEqual(await self.owner.fetchval(
            "SELECT event_id FROM maple_slack_receipts.requests WHERE failure_due IS NOT NULL"), retry)
        await self.owner.execute("UPDATE maple_slack_receipts.requests SET failure_due=now() "
                                 "WHERE failure_due IS NOT NULL")
        await notify_exhausted(service)
        calls = [call.kwargs for call in reactions._apply.await_args_list]
        self.assertEqual([(c["action"], c["name"]) for c in calls],
                         [("add", "x"), ("remove", "eyes")] * 3)
        self.assertEqual(calls[-1]["request"].event_id, retry)
        self.assertFalse(await self.store.pending(max_attempts=SLACK_DELIVERY_ATTEMPTS))
        self.assertFalse(await self.owner.fetchval(
            "SELECT count(*) FROM maple_slack_receipts.requests WHERE failure_due IS NOT NULL"))

    async def test_queue_shutdown_recovers_through_chat_delivery(self):
        from maple.slack_shared_delivery import SharedSlackDelivery
        from maple.request_queue import maintain
        raw = frame("Has that happened before?")
        req = await self.store.ingest(raw, team_id="T1", bot_id="B1")
        ready = asyncio.Event()
        async def interrupted(request):
            ready.set()
            await asyncio.Event().wait()
        service = SimpleNamespace(acknowledgements=None, plugin_manifest={}, receipts=self.store, audit=Audit())
        turn = SimpleNamespace(receipts=self.store, process=interrupted, delivery=SimpleNamespace(lock=asyncio.Lock()))
        task = asyncio.create_task(SharedSlackDelivery._handle_message(service, turn, req, verified=True))
        await asyncio.wait_for(ready.wait(), 5)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        await self.store.close()
        service.receipts = turn.receipts = self.store = await self._open()
        await self.owner.execute("UPDATE maple_slack_receipts.requests SET lease_until=now()")
        wake = asyncio.Event()
        service._wake = wake.set
        monitor = asyncio.create_task(maintain(service))
        try:
            await asyncio.wait_for(wake.wait(), 5)
            self.assertEqual(await self.store.pending(), [(req.event_id, raw)])
        finally:
            monitor.cancel()
            await asyncio.gather(monitor, return_exceptions=True)
        handled = []
        async def finish(request):
            handled.append(request.event_id)
        turn.process = finish
        await SharedSlackDelivery._handle_message(service, turn, req, verified=True)
        self.assertEqual(handled, [req.event_id])
        self.assertFalse(await self.store.pending())

    async def test_queue_handoff_and_expired_attempt_fencing(self):
        from maple.request_queue import check_queue, renew, sweep
        raw = frame("Can you remind me what we talked about yesterday?")
        await self.store.ingest(raw, team_id="T1", bot_id="B1")
        key = "event:Ev1"
        first = await self.store.begin(key, leased=True)
        queue = await self.owner.fetchval("SELECT queue_id::text FROM maple_slack_receipts.delivery_pause")
        await self.store.close()
        with self.assertRaisesRegex(ValueError, "queue mismatch"):
            await PostgresSlackReceipts.open(self.secret, team_id="T1", bot_id="B1",
                principal="owner@example.org", allow_insecure_loopback_fixture=True, queue_id=str(uuid.uuid4()))
        self.store = await self._open()
        await check_queue(self.store.connection, queue)
        self.assertEqual(await self.store.pending(), [])
        self.assertEqual(await sweep(self.owner), [])
        await self.owner.execute("UPDATE maple_slack_receipts.requests SET lease_until=now()-interval '1 second'")
        with self.assertRaises(StaleAttempt):
            await renew(self.store, key, first)
        self.assertEqual([r["event_id"] for r in await sweep(self.store.connection)], [key])
        with self.assertRaises(StaleAttempt):
            await self.store.confirm(key, first, leased=True)
        self.assertEqual(await self.store.pending(), [(key, raw)])
        second = await self.store.begin(key, leased=True)
        with self.assertRaises(StaleAttempt):
            await renew(self.store, key, first)
        await renew(self.store, key, second)
        await self.store.confirm(key, second, leased=True)
        self.assertFalse(await sweep(self.owner))
        self.assertFalse(await self.store.pending())

    async def test_queue_concurrent_sweepers_skip_live_and_locked_rows(self):
        import asyncpg
        from maple.request_queue import BATCH, sweep
        await self.store.ingest(frame("Is the library open?"), team_id="T1", bot_id="B1")
        await self.store.begin("event:Ev1", leased=True)
        await self.owner.execute("""
            INSERT INTO maple_slack_receipts.requests
                (event_id,payload_sha256,first_observation,state,attempt,lease_until)
            SELECT 'queued-'||i,'fixture',1,'inflight',1, now()-interval '5 seconds'
            FROM generate_series(1, $1::int) i
        """, BATCH * 8)
        clients = []
        try:
            for _ in range(8):
                clients.append(await asyncpg.connect(self.secret.read_text()))
            async with self.owner.transaction():
                await self.owner.execute("SELECT sequence FROM maple_slack_receipts.requests "
                                         "WHERE event_id='queued-1' FOR UPDATE")
                pages = await asyncio.wait_for(asyncio.gather(*(sweep(c) for c in clients)), 10)
                ids = [r["event_id"] for page in pages for r in page]
                self.assertTrue(all(len(page) <= BATCH for page in pages))
                self.assertEqual(len(ids), len(set(ids)))
                self.assertEqual(set(ids), {f"queued-{i}" for i in range(2, BATCH*8+1)})
            self.assertEqual([r["event_id"] for r in await sweep(clients[0])], ["queued-1"])
            self.assertFalse(await sweep(clients[1]))
        finally:
            await asyncio.gather(*(c.close() for c in clients))

    async def test_received_page_excludes_inflight_and_uncertain_attempts(self):
        raw=frame('work')
        await self.store.ingest(raw,team_id='T1',bot_id='B1')
        page=await self.store.received_page()
        self.assertEqual([(event,data) for _,event,data in page],[('event:Ev1',raw)])
        self.assertTrue(await self.store.is_received('event:Ev1'))
        attempt=await self.store.begin('event:Ev1')
        self.assertEqual(await self.store.received_page(),[])
        self.assertFalse(await self.store.is_received('event:Ev1'))
        await self.store.uncertain('event:Ev1',attempt)
        self.assertEqual(await self.store.received_page(),[])
        self.assertFalse(await self.store.is_received('event:Ev1'))

    async def test_deferred_receipt_is_retryable_and_preserves_prior_uncertainty(self):
        raw=frame('work')
        await self.store.ingest(raw,team_id='T1',bot_id='B1')
        first=await self.store.begin('event:Ev1')
        await self.store.defer('event:Ev1',first)
        state=await self.owner.fetchval("SELECT state FROM maple_slack_receipts.requests WHERE event_id='event:Ev1'")
        self.assertEqual(state,'received')
        self.assertEqual(await self.store.pending(),[('event:Ev1',raw)])
        second=await self.store.begin('event:Ev1')
        with self.assertRaises(StaleAttempt): await self.store.defer('event:Ev1',first)
        await self.store.uncertain('event:Ev1',second)
        third=await self.store.begin('event:Ev1')
        await self.store.defer('event:Ev1',third)
        self.assertEqual(await self.owner.fetchval("SELECT state FROM maple_slack_receipts.requests WHERE event_id='event:Ev1'"),
                         'uncertain')
        await self.store.close(); self.store=None
        self.store=await self._open()
        self.assertEqual(await self.store.pending(),[('event:Ev1',raw)])

    async def test_worker_transport_refusal_and_lost_response(self):
        from maple.agent import InputDeferred, UncertainDelivery
        from maple.worker_transport import WorkerClient, WorkerServer
        class Native:
            def __init__(self): self.messages=[]; self.fail=False
            async def send(self,text,correlation):
                self.messages.append(text)
                if self.fail: raise RuntimeError('response lost')
                return {'turn':{'id':'turn-1'}}
        native=Native(); admission=asyncio.Event(); audit=AuditLatch(Audit())
        path=self.secret.parent/'starting-worker.sock'
        server=await WorkerServer(native,admission=admission).listen(path)
        client=WorkerClient(path,audit)
        host,_=self.shared_host(audit)
        async def submit(request):
            await client.send(request.text,request.event_id)
        turn=SimpleNamespace(delivery=SimpleNamespace(lock=asyncio.Lock()), receipts=self.store,process=submit)
        async def deliver(request):
            await host._handle_message(turn,request,verified=True)
        try:
            first=frame('startup')
            await self.store.ingest(first,team_id='T1',bot_id='B1')
            request=extract(first,team_id='T1',bot_id='B1')
            for _ in range(3):
                with self.assertRaises(InputDeferred): await deliver(request)
                self.assertTrue(await self.store.has_unconfirmed_submission())
                self.assertEqual(native.messages,[])
            admission.set()
            await deliver(request)
            self.assertEqual(native.messages,['startup'])
            self.assertFalse(await self.store.pending())
            raw=json.loads(frame('uncertain',envelope='E2',event='Ev2'))
            raw['payload']['event']['ts']='123.46'
            second=json.dumps(raw).encode()
            await self.store.ingest(second,team_id='T1',bot_id='B1')
            request=extract(second,team_id='T1',bot_id='B1')
            native.fail=True
            with self.assertRaises(UncertainDelivery): await deliver(request)
            admission.clear()
            with self.assertRaises(InputDeferred): await deliver(request)
            self.assertEqual(await self.owner.fetchval(
                "SELECT state FROM maple_slack_receipts.requests WHERE event_id='event:Ev2'"),'uncertain')
            self.assertTrue(await self.store.has_unconfirmed_submission())
            self.assertEqual(len(native.messages),2)
        finally:
            server.close(); await server.wait_closed()

    async def check_refusal_recovery(self, *, persisted):
        await self.store.close(); self.store=None
        code='''
import asyncio,sys
from pathlib import Path
from maple.agent import InputDeferred
from maple.slack_receipts_postgres import PostgresSlackReceipts
from maple.worker_transport import WorkerClient,WorkerServer
class Audit:
    def __init__(self): self.kinds=[]
    async def record(self,kind,raw): self.kinds.append(kind)
class Native:
    async def send(self,*args): raise AssertionError('Input was attempted')
async def main():
    raw=sys.stdin.buffer.read()
    store=await PostgresSlackReceipts.open(sys.argv[1],team_id='T1',bot_id='B1',
        principal='owner@example.org',allow_insecure_loopback_fixture=True)
    await store.ingest(raw,team_id='T1',bot_id='B1')
    audit=Audit(); server=await WorkerServer(Native(),admission=asyncio.Event()).listen(Path(sys.argv[2]))
    attempt,previous=await store.begin('event:Ev1',include_previous=True)
    try:
        await WorkerClient(sys.argv[2],audit).send('interrupted refusal','attempt')
    except InputDeferred:
        assert 'worker_transport_response' in audit.kinds
        if sys.argv[3]=='after':
            await store.defer('event:Ev1',attempt,previous_state=previous)
        print('refusal observed',flush=True)
        await asyncio.Event().wait()
asyncio.run(main())
'''
        process=await asyncio.create_subprocess_exec(sys.executable,'-c',code,str(self.secret),
            str(self.secret.parent/'crash-worker.sock'),'after' if persisted else 'before',
            stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        raw=frame('interrupted refusal')
        try:
            process.stdin.write(raw); await process.stdin.drain(); process.stdin.close()
            await process.stdin.wait_closed()
            self.assertEqual(await asyncio.wait_for(process.stdout.readline(),10),b'refusal observed\n')
        finally:
            if process.returncode is None: process.kill()
            await asyncio.wait_for(process.communicate(),5)
        async with asyncio.timeout(5):
            while self.store is None:
                try: self.store=await self._open()
                except BlockingIOError: await asyncio.sleep(.05)
        self.assertEqual(await self.store.pending(),[('event:Ev1',raw)])
        self.assertEqual(await self.store.is_received('event:Ev1'),persisted)
        self.assertEqual(await self.store.has_unconfirmed_submission(),not persisted)

    async def test_crash_before_refusal_restoration_remains_uncertain(self):
        await self.check_refusal_recovery(persisted=False)

    async def test_crash_after_refusal_restoration_retains_unattempted_state(self):
        await self.check_refusal_recovery(persisted=True)

    async def test_killed_owner_releases_lease_and_recovers_unconfirmed_work(self):
        await self.store.close(); self.store=None
        code='''
import asyncio,sys
from maple.slack_receipts_postgres import PostgresSlackReceipts
async def main():
    raw=sys.stdin.buffer.read()
    store=await PostgresSlackReceipts.open(sys.argv[1],team_id='T1',bot_id='B1',
        principal='owner@example.org',allow_insecure_loopback_fixture=True)
    await store.ingest(raw,team_id='T1',bot_id='B1')
    await store.begin('event:Ev1')
    print('ready',flush=True)
    await asyncio.Event().wait()
asyncio.run(main())
'''
        process=await asyncio.create_subprocess_exec(sys.executable,'-c',code,str(self.secret),
            stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        raw=frame('interrupted work')
        try:
            process.stdin.write(raw); await process.stdin.drain(); process.stdin.close()
            await process.stdin.wait_closed()
            self.assertEqual(await asyncio.wait_for(process.stdout.readline(),10),b'ready\n')
        finally:
            if process.returncode is None: process.kill()
            await asyncio.wait_for(process.communicate(),5)
        async with asyncio.timeout(5):
            while self.store is None:
                try: self.store=await self._open()
                except BlockingIOError: await asyncio.sleep(.05)
        self.assertEqual(await self.store.pending(),[('event:Ev1',raw)])
        self.assertEqual(await self.store.begin('event:Ev1'),2)

    async def test_preservation_rechecks_new_input_and_pending_work(self):
        await self.store.ingest(frame('first'),team_id='T1',bot_id='B1')
        first=await self.store.begin('event:Ev1'); await self.store.confirm('event:Ev1',first)
        self.assertIsNone(await self.store.begin_inactive_preservation())
        await self.owner.execute('UPDATE maple_slack_receipts.conversation_activity SET last_ns=$1',
                                 time.monotonic_ns()-1_000_000_000)
        candidate=await self.store.begin_inactive_preservation(threshold_ns=10_000)
        self.assertIsNotNone(candidate)
        await self.store.ingest(frame('new input','E2','Ev2'),team_id='T1',bot_id='B1')
        self.assertFalse(await self.store.confirm_inactive_preservation(**{
            'revision':candidate['revision'],'goal_id':candidate['goal_id']}))
        await self.owner.execute('UPDATE maple_slack_receipts.conversation_activity SET last_ns=$1',
                                 time.monotonic_ns()-1_000_000_000)
        self.assertIsNone(await self.store.begin_inactive_preservation(threshold_ns=10_000))

    async def test_database_failure_prevents_ack_and_latches(self):
        audit=AuditLatch(Audit()); sent=[]
        class Client:
            async def send_socket_mode_response(_,value): sent.append(value)
        await self.owner.execute(f'REVOKE INSERT ON maple_slack_receipts.observations FROM "{self.role}"')
        intake=SocketIntake(Client(),self.store,audit,team_id='T1',bot_id='B1')
        with self.assertRaises(IntakeFailed):
            await intake.on_message(SimpleNamespace(type=WSMsgType.TEXT,data=frame('unconfirmed').decode()))
        self.assertEqual(sent,[])
        self.assertTrue(self.store.failed)
        with self.assertRaises(ReceiptUnavailable): await self.store.pending()

    async def test_cancelled_unconfirmed_attempt_latches_and_recovers(self):
        await self.store.ingest(frame('cancelled'),team_id='T1',bot_id='B1')
        async with self.owner.transaction():
            await self.owner.execute('LOCK TABLE maple_slack_receipts.requests IN ACCESS EXCLUSIVE MODE')
            task=asyncio.create_task(self.store.begin('event:Ev1'))
            try:
                async with asyncio.timeout(5):
                    while not await self.admin.fetchval("SELECT EXISTS (SELECT 1 FROM pg_stat_activity "
                        "WHERE application_name='maple-slack-receipts' AND datname=$1 AND wait_event_type='Lock')",
                        self.database):
                        await asyncio.sleep(.01)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError): await task
            finally:
                if not task.done():
                    task.cancel(); await asyncio.gather(task,return_exceptions=True)
        self.assertTrue(self.store.failed)
        with self.assertRaises(ReceiptUnavailable): await self.store.pending()
        await self.store.close(); self.store=await self._open()
        self.assertEqual(await self.store.pending(),[('event:Ev1',frame('cancelled'))])

    async def test_immutable_receipt_column_privilege_is_refused(self):
        await self.store.close(); self.store=None
        await self.owner.execute(f'GRANT UPDATE(raw_frame) ON maple_slack_receipts.observations TO "{self.role}"')
        with self.assertRaises(ValueError): await self._open()
        await self.owner.execute(f'REVOKE UPDATE(raw_frame) ON maple_slack_receipts.observations FROM "{self.role}"')
        self.store=await self._open()

    async def test_privileged_writer_and_cross_store_audit_access_are_rejected(self):
        admin_secret=self.secret.with_name('admin-uri')
        admin_secret.write_text(self.admin_database_uri,encoding='ascii'); admin_secret.chmod(0o600)
        with self.assertRaises(ValueError):
            await PostgresSlackReceipts.open(admin_secret,team_id='T1',bot_id='B1',principal='owner@example.org',
                                            allow_insecure_loopback_fixture=True)
        await self.store.close(); self.store=None
        await self.owner.execute('CREATE SCHEMA maple_checkbox_audit; '
                                 'CREATE TABLE maple_checkbox_audit.observations(raw bytea)')
        await self.owner.execute(f'GRANT USAGE ON SCHEMA maple_checkbox_audit TO "{self.role}"; '
                                 f'GRANT INSERT(raw) ON maple_checkbox_audit.observations TO "{self.role}"')
        with self.assertRaises(ValueError): await self._open()

    async def _provision_worker_events(self):
        events=(Path(__file__).resolve().parents[1]/'config'/'worker-events-postgres.sql').read_text()
        await self.owner.execute(events)
        await self.owner.execute(f'''
            GRANT USAGE ON SCHEMA maple_worker_events TO "{self.role}";
            GRANT SELECT,INSERT ON ALL TABLES IN SCHEMA maple_worker_events TO "{self.role}";
            GRANT UPDATE(processed) ON maple_worker_events.events TO "{self.role}";
            GRANT USAGE ON ALL SEQUENCES IN SCHEMA maple_worker_events TO "{self.role}";
        ''')

    async def _provision_slack_replies(self):
        replies=(Path(__file__).resolve().parents[1]/'config'/'slack-replies-postgres.sql').read_text()
        await self.owner.execute(replies)
        await self.owner.execute(f'''
            GRANT USAGE ON SCHEMA maple_slack_replies TO "{self.role}";
            GRANT SELECT,INSERT ON ALL TABLES IN SCHEMA maple_slack_replies TO "{self.role}";
            GRANT UPDATE(state,attempt,retry_after_ns,rotation,outcome) ON maple_slack_replies.replies TO "{self.role}";
            GRANT UPDATE(not_before_ns) ON maple_slack_replies.method_rate_limit TO "{self.role}";
            GRANT UPDATE(not_before_ns) ON maple_slack_replies.channel_pacing TO "{self.role}";
            GRANT USAGE ON ALL SEQUENCES IN SCHEMA maple_slack_replies TO "{self.role}";
        ''')

    async def test_shared_coordinator_recovers_accepted_postgres_receipt(self):
        from unittest.mock import AsyncMock
        audit=AuditLatch(Audit())
        host,sender=self.shared_host(audit)
        client=SimpleNamespace(on_message_listeners=[],message_listeners=[],socket_mode_request_listeners=[],
                               connect=AsyncMock(),close=AsyncMock(),send_socket_mode_response=AsyncMock())
        intake=SocketIntake(client,self.store,audit,team_id='T1',bot_id='B1')
        coordinator=SlackCoordinator(intake,host,audit)
        await coordinator.pause_delivery()
        raw=frame('Can you remind me what stocks I own?')
        task=asyncio.create_task(coordinator.run())
        try:
            await asyncio.wait_for(coordinator.supervisor.connected.wait(),5)
            await asyncio.wait_for(client.on_message_listeners[0](WSMessage(WSMsgType.TEXT,raw.decode(),None)),5)
            async with asyncio.timeout(5):
                while not client.send_socket_mode_response.await_count:
                    await asyncio.sleep(.01)
            client.send_socket_mode_response.assert_awaited_once_with({'envelope_id':'E1'})
            row=await self.owner.fetchrow('SELECT raw_frame FROM maple_slack_receipts.observations')
            self.assertEqual(bytes(row['raw_frame']),raw)
            sender.post.assert_not_awaited()
        finally:
            task.cancel()
            with self.assertRaises(asyncio.CancelledError): await task
        client.close.assert_awaited_once()
        await self.store.close(); self.store=None
        self.store=await self._open()
        self.assertEqual(await self.store.pending(),[('event:Ev1',raw)])

    @unittest.skipUnless(os.environ.get('MAPLE_TEST_PG_WRITER'),'Set the disposable PostgreSQL audit writer URI')
    async def test_inkbox_audits_and_receives_the_same_frame_in_postgres(self):
        from maple.checkbox_postgres_service import serve as serve_audit
        from maple.checkbox_audit import CheckBoxAuditClient
        from maple.checkbox_audit_outbox_postgres import PostgresAuditOutbox

        writer=urlsplit(os.environ['MAPLE_TEST_PG_WRITER'])
        if (writer.hostname!='127.0.0.1' or writer.username!='maple_audit_writer'
                or writer.path!='/maple_audit_fixture' or writer.query!='sslmode=disable'):
            raise ValueError('A dedicated loopback PostgreSQL audit writer is required')
        await self.store.close(); self.store=None
        migration=(Path(__file__).resolve().parents[1]/'config'/'audit-outbox-postgres.sql').read_text()
        await self.owner.execute(migration)
        await self.owner.execute(f'''
            GRANT USAGE ON SCHEMA maple_audit_outbox TO "{self.role}";
            GRANT SELECT,INSERT ON ALL TABLES IN SCHEMA maple_audit_outbox TO "{self.role}";
            GRANT UPDATE(state,remote_sequence) ON maple_audit_outbox.observations TO "{self.role}";
            GRANT USAGE ON ALL SEQUENCES IN SCHEMA maple_audit_outbox TO "{self.role}";
        ''')
        root=self.secret.parent; audit_secret=root/'audit-uri'
        audit_secret.write_text(os.environ['MAPLE_TEST_PG_WRITER'],encoding='ascii'); audit_secret.chmod(0o600)
        uid=os.getuid(); audit_stop=asyncio.Event(); audit_ready=asyncio.Event()
        inkbox_audit=root/'inkbox-audit.sock'; checkbox_audit=root/'checkbox-audit.sock'
        audit_task=asyncio.create_task(serve_audit(secret_path=audit_secret,state_directory=root/'audit-state',
            inkbox_socket=inkbox_audit,checkbox_socket=checkbox_audit,inkbox_uid=uid,checkbox_uid=uid,
            sandbox_uid=uid,socket_gid=os.getgid(),sandbox_gid=os.getgid(),stop=audit_stop,ready=audit_ready,
            allow_insecure_loopback_fixture=True,allow_same_uid_fixture=True))
        raw=frame('same frame in both stores'); acknowledged=[]
        try:
            await asyncio.wait_for(audit_ready.wait(),5)
            self.store=await self._open(thread_scoped=True)
            client=CheckBoxAuditClient(inkbox_audit,peer_uid=uid)
            outbox=await PostgresAuditOutbox.open(self.secret,client,allow_insecure_loopback_fixture=True)
            try:
                await outbox.flush()
                previous=await self.admin.fetchval('SELECT COALESCE(MAX(sequence),0) '
                                                   'FROM maple_checkbox_audit.observations')
                async def ack(value):
                    receipt=await self.owner.fetchval('SELECT raw_frame FROM maple_slack_receipts.observations')
                    records=await self.admin.fetch("SELECT raw FROM maple_checkbox_audit.observations "
                        "WHERE kind='checkbox_observation' AND sequence>$1",previous)
                    observations=[json.loads(bytes(record['raw'])) for record in records]
                    queued=await self.owner.fetch("SELECT raw,state,remote_sequence FROM maple_audit_outbox.observations "
                                                  "WHERE kind='slack_frame'")
                    self.assertEqual(bytes(receipt),raw)
                    self.assertTrue(any(item['kind']=='slack_frame' and
                        base64.b64decode(item['raw_base64'])==raw for item in observations))
                    self.assertTrue(any(bytes(item['raw'])==raw and item['state']=='delivered' and
                        item['remote_sequence'] is not None for item in queued))
                    acknowledged.append(value)
                intake=SocketIntake(SimpleNamespace(send_socket_mode_response=ack),self.store,AuditLatch(outbox),
                                    team_id='T1',bot_id='B1')
                await asyncio.wait_for(intake.on_message(WSMessage(WSMsgType.TEXT,raw.decode(),None)),10)
                self.assertEqual(acknowledged,[{'envelope_id':'E1'}])
            finally:
                await outbox.close()
        finally:
            audit_stop.set()
            await asyncio.wait_for(audit_task,5)


if __name__=='__main__': unittest.main()
