"""Exercise shared terminal handoff and raw input through local service APIs."""

import asyncio
import json
import os
from pathlib import Path
import tempfile
import unittest
from urllib.parse import urlsplit

from aiohttp import WSMsgType, web
from aiohttp.test_utils import TestClient, TestServer

from maple.agent import ControlRefused, UncertainDelivery
from maple.audit_latch import AuditLatch
from maple.checkbox_transport import CheckBoxClient, CheckBoxServer
from maple.slack_identity import SlackIdentity
from maple.slack_shared_terminal import SharedSlackTerminal
from test_mediation import CheckBox, Loader
from test_terminal_web import Audit, Worker


def frame(user):
    return json.dumps({'envelope_id':'envelope-'+user,'type':'events_api','payload':{
        'team_id':'T1','event_id':'Ev'+user,'event':{'type':'entity_details_requested',
        'user':user,'channel':'D'+user,'entity_url':'https://terminal.example/terminal/'+user,
        'external_ref':{'id':user,'type':'maple-session'},'trigger_id':'trigger-'+user}}}).encode()


class TerminalWorker(Worker):
    def __init__(self,audit,thread):
        super().__init__(audit); self.thread=thread
    async def session_identity(self,correlation): return self.thread
    async def terminal_attach(self,generation,correlation,*,expected_session=None):
        if expected_session!=self.thread: raise ControlRefused('Native session changed')
        return await super().terminal_attach(generation,correlation)


class Sessions:
    def __init__(self): self.threads={'U1':'00000000-0000-4000-8000-000000000001',
                                      'U2':'00000000-0000-4000-8000-000000000002'}
    async def lookup(self,*,email,team_id,user_id):
        if (email,team_id)!=(user_id.lower()+'@example.org','T1'): return None
        return self.threads.get(user_id)


class Delivery:
    def __init__(self,audit,verify,principal,thread):
        self.audit,self.verify,self.principal=audit,verify,principal
        self.failed=False
        self.worker=TerminalWorker(audit,thread)
    async def reserve_terminal(self,lock):
        if lock.locked(): return 'busy'
        await lock.acquire(); return 'admitted'


class SharedDelivery:
    def __init__(self,audit,identity,sessions,users):
        self.audit,self.identity,self.native_sessions,self.users=audit,identity,sessions,users
        self.wait={}
    async def terminal_delivery(self,interaction):
        if interaction.user_id in self.wait: await self.wait[interaction.user_id].wait()
        return self.users[interaction.user_id]


class SharedTerminalTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.audit=Audit(); self.requests={}
        async def identity(request):
            user=(await request.post())['user']
            return web.json_response({'ok':True,'user':{'id':user,'team_id':'T1','deleted':False,
                'is_bot':False,'is_app_user':False,'is_email_confirmed':True,
                'profile':{'email':user.lower()+'@example.org'}}})
        async def present(request):
            value=await request.json(); self.requests[value['trigger_id']]=value
            return web.json_response({'ok':True})
        app=web.Application(); app.router.add_post('/api/users.info',identity)
        app.router.add_post('/api/entity.presentDetails',present)
        self.api=TestClient(TestServer(app)); await self.api.start_server()
        base=str(self.api.make_url('/api/'))
        self.identity=SlackIdentity(self.audit,token='xoxb-fixture',team_id='T1',bot_id='B1',principal=None,
            endpoint=base+'users.info',allow_loopback_fixture=True)
        self.sessions=Sessions(); self.users={}
        for user,thread in self.sessions.threads.items():
            principal=user.lower()+'@example.org'
            verify=SlackIdentity(self.audit,token='xoxb-fixture',team_id='T1',bot_id='B1',principal=principal,
                endpoint=base+'users.info',allow_loopback_fixture=True)
            self.users[user]=Delivery(self.audit,verify,principal,thread)
        self.delivery=SharedDelivery(self.audit,self.identity,self.sessions,self.users)
        checkbox=CheckBox(); checkbox.audit=self.audit; checkbox.load_current=Loader(self.audit).load_current
        self.checkbox=checkbox
        self.hub=SharedSlackTerminal(self.audit,self.identity,self.sessions,self.delivery,checkbox,team_id='T1',
            origin='https://terminal.example',bot_token='xoxb-fixture',audit_key=b'k'*32,
            endpoint=base+'entity.presentDetails',allow_loopback_fixture=True)
        app=web.Application(); self.hub.routes(app)
        self.client=TestClient(TestServer(app)); await self.client.start_server()

    async def asyncTearDown(self):
        await self.client.close(); await self.hub.close(); await self.api.close()

    async def request(self,user):
        await self.hub.offer(frame(user))
        await asyncio.gather(*tuple(self.hub.tasks))
        preview=self.requests['trigger-'+user]['metadata']['entity_payload']['attributes']['full_size_preview']['preview_url']
        return urlsplit(preview).fragment

    async def attach(self,user,token):
        ws=await self.client.ws_connect('/terminal-ws/'+user)
        await ws.send_json({'grant':token,'columns':80,'rows':24})
        while True:
            message=await ws.receive(timeout=5)
            if message.type==WSMsgType.TEXT and json.loads(message.data)=={'type':'ready'}: return ws
            if message.type not in (WSMsgType.TEXT,WSMsgType.BINARY): self.fail('Terminal did not attach')

    async def test_two_users_get_separate_raw_terminals_and_one_use_grants(self):
        tokens=await asyncio.gather(self.request('U1'),self.request('U2'))
        self.assertEqual({material.bound.principal:material.native_session_id for material in self.checkbox.material},
                         {user.lower()+'@example.org':thread for user,thread in self.sessions.threads.items()})
        for material in self.checkbox.material:
            rows=[value for kind,value in self.audit.rows if kind in
                  ('agent_request','checkbox_decision','effect_result') and value.get('request_id')==material.request_id]
            self.assertEqual(len(rows),3)
            self.assertTrue(all(row.get('native_session_id')==material.native_session_id for row in rows))
        first=await self.attach('U1',tokens[0]); second=await self.attach('U2',tokens[1])
        await first.send_bytes(b'first\r'); await second.send_bytes(b'second\x1b[A\r')
        async with asyncio.timeout(5):
            while not self.users['U1'].worker.inputs or not self.users['U2'].worker.inputs: await asyncio.sleep(.01)
        self.assertEqual(b''.join(self.users['U1'].worker.inputs),b'first\r')
        self.assertEqual(b''.join(self.users['U2'].worker.inputs),b'second\x1b[A\r')
        await first.close(); await second.close()
        replay=await self.client.ws_connect('/terminal-ws/U1')
        await replay.send_json({'grant':tokens[0],'columns':80,'rows':24})
        self.assertIn((await replay.receive(timeout=5)).type,(WSMsgType.CLOSE,WSMsgType.CLOSED))

    async def test_changed_session_after_review_never_presents_or_issues_a_grant(self):
        original=self.checkbox.review
        first='00000000-0000-4000-8000-000000000001'
        changed='00000000-0000-4000-8000-000000000003'
        for source in ('mapping','worker','unavailable'):
            with self.subTest(source=source):
                self.sessions.threads['U1']=first; self.users['U1'].worker.thread=first
                self.checkbox.material.clear(); self.audit.rows.clear()
                async def change_session(material):
                    result=await original(material)
                    if source=='mapping': self.sessions.threads['U1']=changed
                    elif source=='worker': self.users['U1'].worker.thread=changed
                    else: self.sessions.threads['U1']=None
                    return result
                self.checkbox.review=change_session
                await self.hub.offer(frame('U1')); await asyncio.gather(*tuple(self.hub.tasks))
                self.assertNotIn('trigger-U1',self.requests)
                self.assertEqual(self.hub.grants.grants,{})
                self.assertEqual(self.checkbox.material[0].native_session_id,first)
                self.assertTrue(any(kind=='effect_not_applied' for kind,_ in self.audit.rows))
                self.assertFalse(any(kind=='terminal_details_http_request' for kind,_ in self.audit.rows))

    async def test_shared_handoff_sends_each_native_session_through_checkbox_transport(self):
        audit=AuditLatch(Audit()); sessions=Sessions(); users={}
        base=str(self.api.make_url('/api/'))
        identity=SlackIdentity(audit,token='xoxb-fixture',team_id='T1',bot_id='B1',principal=None,
                               endpoint=base+'users.info',allow_loopback_fixture=True)
        for user,thread in sessions.threads.items():
            principal=user.lower()+'@example.org'
            verify=SlackIdentity(audit,token='xoxb-fixture',team_id='T1',bot_id='B1',principal=principal,
                                 endpoint=base+'users.info',allow_loopback_fixture=True)
            users[user]=Delivery(audit,verify,principal,thread)
        delivery=SharedDelivery(audit,identity,sessions,users)
        loader=Loader(audit); reviewer=CheckBox()
        class Binder:
            def __init__(self): self.audit=audit; self.sessions={}
            async def bind(self,material):
                self.sessions[material.bound.principal]=material.native_session_id
                return material
        binder=Binder()
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'checkbox.sock'
            server=await CheckBoxServer(reviewer,loader,audit,peer_uid=os.getuid(),context_binder=binder).listen(path)
            try:
                checkbox=CheckBoxClient(path,audit,peer_uid=os.getuid())
                hub=SharedSlackTerminal(audit,identity,sessions,delivery,checkbox,team_id='T1',
                    origin='https://terminal.example',bot_token='xoxb-fixture',audit_key=b'k'*32,
                    endpoint=base+'entity.presentDetails',allow_loopback_fixture=True)
                try:
                    await hub.offer(frame('U1')); await hub.offer(frame('U2'))
                    await asyncio.gather(*tuple(hub.tasks))
                    self.assertEqual(binder.sessions,{user.lower()+'@example.org':thread
                                                      for user,thread in sessions.threads.items()})
                    self.assertEqual(set(self.requests),{'trigger-U1','trigger-U2'})
                finally:
                    await hub.close()
            finally:
                server.close(); await server.wait_closed()

    async def test_shared_terminal_assets_load_with_security_headers(self):
        for asset in ('terminal.js','terminal.css','xterm.js','xterm.css','addon-fit.js'):
            response=await self.client.get('/terminal-assets/'+asset)
            self.assertEqual(response.status,200,asset)
            self.assertEqual(response.headers['Cache-Control'],'no-store')
            self.assertIn('connect-src wss://terminal.example',response.headers['Content-Security-Policy'])
            self.assertTrue(await response.read())
        self.assertEqual((await self.client.get('/terminal-assets/unknown')).status,404)

    async def test_other_users_grant_and_changed_native_session_are_refused(self):
        first=await self.request('U1'); await self.request('U2')
        wrong=await self.client.ws_connect('/terminal-ws/U2')
        await wrong.send_json({'grant':first,'columns':80,'rows':24})
        self.assertIn((await wrong.receive(timeout=5)).type,(WSMsgType.CLOSE,WSMsgType.CLOSED))
        self.assertEqual(self.users['U2'].worker.inputs,[])
        self.requests.clear(); self.users['U1'].worker.thread='different'
        await self.hub.offer(frame('U1')); await asyncio.gather(*tuple(self.hub.tasks))
        self.assertNotIn('trigger-U1',self.requests)
        self.assertTrue(any(kind=='shared_terminal_event_failed' for kind,_ in self.audit.rows))

    async def test_native_session_change_after_grant_refuses_terminal_input(self):
        token=await self.request('U1')
        self.users['U1'].worker.thread='changed-after-grant'
        ws=await self.client.ws_connect('/terminal-ws/U1')
        await ws.send_json({'grant':token,'columns':80,'rows':24})
        self.assertIn((await ws.receive(timeout=5)).type,(WSMsgType.CLOSE,WSMsgType.CLOSED))
        self.assertEqual(self.users['U1'].worker.inputs,[])

    async def test_slow_user_does_not_block_another_terminal_handoff(self):
        gate=asyncio.Event(); self.delivery.wait['U1']=gate
        await self.hub.offer(frame('U1')); await self.hub.offer(frame('U2'))
        async with asyncio.timeout(5):
            while 'trigger-U2' not in self.requests: await asyncio.sleep(.01)
        self.assertNotIn('trigger-U1',self.requests)
        gate.set(); await asyncio.gather(*tuple(self.hub.tasks))
        self.assertIn('trigger-U1',self.requests)

    async def test_handoff_retries_read_only_identity_while_worker_starts(self):
        worker=self.users['U1'].worker; original=worker.session_identity; attempts=[]
        async def starting(correlation):
            attempts.append(correlation)
            if len(attempts)==1: raise UncertainDelivery('Worker is still starting')
            return await original(correlation)
        worker.session_identity=starting
        token=await self.request('U1')
        self.assertTrue(token); self.assertEqual(len(attempts),3)
