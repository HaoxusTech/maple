"""Verify identity, governed Slack handoff and private grant handling."""

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from urllib.parse import urlsplit
from unittest.mock import patch

from aiohttp import WSMsgType, web
from aiohttp.test_utils import TestClient, TestServer
from nacl.secret import SecretBox

from maple.mediation import EffectUncertain
from maple.local_terminal_connection import LocalTerminalConnection
from maple.slack_coordination import SlackCoordinator
from maple.slack_delivery import SlackDelivery
from maple.slack_identity import SlackIdentity
from maple.slack_ingress import InvalidIngress
from maple.slack_terminal_handoff import SlackTerminalEvents, SlackTerminalHandoff, terminal_entity
from maple.slack_receipts import SlackReceipts
from maple.slack_socket import SocketIntake
from maple.terminal_grants import TerminalGrants
from maple.terminal_web import SlackTerminalPane
from test_mediation import CheckBox, Loader
from test_slack_coordination import Client, Worker as DeliveryWorker
from test_terminal_web import Worker as TerminalWorker


class Audit:
    def __init__(self): self.rows=[]
    async def record(self,kind,raw): self.rows.append((kind,json.loads(raw)))


def frame():
    return {'envelope_id':'envelope-1','type':'events_api','payload':{
        'team_id':'T1','event_id':'Ev1','event':{'type':'entity_details_requested',
        'user':'U1','channel':'D1','entity_url':'https://terminal.example/terminal/owner',
        'external_ref':{'id':'owner','type':'maple-session'},'trigger_id':'123.456.fixture'}}}


class SlackTerminalHandoffTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.audit=Audit(); self.requests=[]; self.status=200; self.reply=None
        self.user={'id':'U1','team_id':'T1','deleted':False,'is_bot':False,'is_app_user':False,
                   'is_email_confirmed':True,'profile':{'email':'owner@example.org'}}

        async def identity(request):
            return web.json_response({'ok':True,'user':self.user})

        async def present(request):
            body=await request.read()
            self.requests.append((body,request.headers.get('Authorization')))
            # Echo the private body to verify responses are protected as well.
            return web.Response(status=self.status,body=self.reply if self.reply is not None
                                else json.dumps({'ok':True,'echo':body.decode()}).encode())

        app=web.Application(); app.router.add_post('/api/users.info',identity)
        app.router.add_post('/api/entity.presentDetails',present)
        self.runner=web.AppRunner(app); await self.runner.setup()
        site=web.TCPSite(self.runner,'127.0.0.1',0); await site.start()
        base='http://127.0.0.1:%d/api/' % site._server.sockets[0].getsockname()[1]
        self.identity=SlackIdentity(self.audit,token='xoxb-fixture',team_id='T1',bot_id='B1',
            principal='owner@example.org',endpoint=base+'users.info',allow_loopback_fixture=True)
        self.loader=Loader(self.audit); self.checkbox=CheckBox(); self.grants=TerminalGrants(self.audit)
        self.key=b'k'*SecretBox.KEY_SIZE
        self.handoff=SlackTerminalHandoff(self.audit,self.identity,self.loader,self.checkbox,self.grants,
            principal='owner@example.org',team_id='T1',session_id='owner',origin='https://terminal.example',
            bot_token='xoxb-fixture',audit_key=self.key,endpoint=base+'entity.presentDetails',allow_loopback_fixture=True)

    async def asyncTearDown(self): await self.runner.cleanup()

    def raw(self, event=None): return json.dumps(frame() if event is None else event).encode()

    def decrypt(self,row): return SecretBox(self.key).decrypt(base64.b64decode(row['sealed_base64']))

    async def test_verified_reviewed_single_use_grant_and_encrypted_exact_exchange(self):
        self.assertTrue(await self.handoff.handle(self.raw()))
        self.assertEqual(len(self.requests),1)
        body,authorization=self.requests[0]
        self.assertEqual(authorization,'Bearer xoxb-fixture')
        request=json.loads(body)
        self.assertEqual(request['trigger_id'],'123.456.fixture')
        preview=request['metadata']['entity_payload']['attributes']['full_size_preview']['preview_url']
        token=urlsplit(preview).fragment
        self.assertEqual(len(token),43)
        intent=json.loads(self.checkbox.material[0].bound.request)
        self.assertEqual(intent['grant_sha256'],hashlib.sha256(token.encode()).hexdigest())
        self.assertNotIn(token,repr(self.audit.rows))
        self.assertNotIn(token,self.checkbox.material[0].bound.request.decode())
        records=dict(self.audit.rows)
        self.assertEqual(self.decrypt(records['terminal_details_http_request']),body)
        self.assertIn(token.encode(),self.decrypt(records['terminal_details_http_response']))
        self.assertLess([kind for kind,_ in self.audit.rows].index('checkbox_decision'),
                        [kind for kind,_ in self.audit.rows].index('terminal_details_http_request'))
        subject=await self.grants.consume(token,session_id='owner')
        self.assertEqual((subject.principal,subject.team_id,subject.user_id),('owner@example.org','T1','U1'))
        with self.assertRaises(ValueError): await self.grants.consume(token,session_id='owner')

    async def test_denial_and_unconfirmed_slack_response_revoke_grants(self):
        self.checkbox.raw=b'{"decision":false,"explaination":"No","mutating":true}'
        self.assertFalse(await self.handoff.handle(self.raw()))
        self.assertEqual(self.requests,[])
        self.assertEqual(self.grants.grants,{})
        self.checkbox.raw=b'{"decision":true,"explaination":"","mutating":true}'
        self.reply=b'{"ok":false}'
        with self.assertRaises(EffectUncertain): await self.handoff.handle(self.raw())
        token=urlsplit(json.loads(self.requests[-1][0])['metadata']['entity_payload']['attributes']
                       ['full_size_preview']['preview_url']).fragment
        with self.assertRaises(ValueError): await self.grants.consume(token,session_id='owner')
        self.assertNotIn(token,repr(self.audit.rows))

    async def test_slow_review_does_not_spend_the_grant_lifetime(self):
        clock=SimpleNamespace(now=100.0)
        original=self.checkbox.review
        async def delayed(material):
            self.assertEqual(self.grants.grants,{})
            clock.now+=60
            return await original(material)
        self.checkbox.review=delayed
        with patch('maple.terminal_grants.time',SimpleNamespace(monotonic=lambda:clock.now)):
            self.assertTrue(await self.handoff.handle(self.raw()))
            token=urlsplit(json.loads(self.requests[-1][0])['metadata']['entity_payload']['attributes']
                           ['full_size_preview']['preview_url']).fragment
            clock.now+=29
            self.assertEqual((await self.grants.consume(token,session_id='owner')).user_id,'U1')
        kinds=[kind for kind,_ in self.audit.rows]
        self.assertLess(kinds.index('checkbox_decision'),kinds.index('terminal_grant_issued'))

    async def test_other_user_and_mismatched_events_are_refused_before_issuance(self):
        self.user['profile']['email']='other@example.org'
        with self.assertRaises(InvalidIngress): await self.handoff.handle(self.raw())
        self.user['profile']['email']='owner@example.org'
        for location,value in [('team_id','T2'),('channel','C1'),('user','bad'),
                               ('entity_url','https://evil.example/terminal/owner'),
                               ('external_ref',{'id':'other','type':'maple-session'})]:
            event=frame()
            target=event['payload'] if location=='team_id' else event['payload']['event']
            target[location]=value
            with self.assertRaises(InvalidIngress): await self.handoff.handle(self.raw(event))
        self.assertFalse(await self.handoff.handle(b'{"type":"hello"}'))
        self.assertEqual(self.requests,[])
        self.assertEqual(self.grants.grants,{})
        self.assertFalse(any(kind=='terminal_grant_issued' for kind,_ in self.audit.rows))

    async def test_configuration_requires_matching_identity_and_review_dependencies(self):
        kwargs=dict(principal='owner@example.org',team_id='T1',session_id='owner',origin='https://terminal.example',
                    bot_token='xoxb-fixture',audit_key=self.key,endpoint=self.handoff.endpoint,allow_loopback_fixture=True)
        for changes in ({'principal':'other@example.org'},{'team_id':'T2'},{'audit_key':b'bad'},
                        {'endpoint':'http://example.org/api/entity.presentDetails'},
                        {'native_session_id':'not-a-native-session'},
                        {'native_session_id':'00000000-0000-4000-8000-000000000001'},
                        {'session_resolver':lambda:None}):
            with self.assertRaises(ValueError):
                SlackTerminalHandoff(self.audit,self.identity,self.loader,self.checkbox,self.grants,**(kwargs|changes))
        self.assertNotIn('preview_url',terminal_entity('https://terminal.example','owner')
                         ['entity_payload']['attributes']['full_size_preview'])

    async def test_supervised_events_do_not_block_after_identity_or_effect_failure(self):
        events=SlackTerminalEvents(self.handoff)
        task=asyncio.create_task(events.run())
        try:
            self.user['profile']['email']='other@example.org'
            await events.offer(self.raw())
            await asyncio.wait_for(events.queue.join(),5)
            self.assertTrue(any(kind=='terminal_event_failed' for kind,_ in self.audit.rows))
            self.user['profile']['email']='owner@example.org'
            await events.offer(self.raw())
            await asyncio.wait_for(events.queue.join(),5)
            self.assertEqual(len(self.requests),1)
        finally:
            task.cancel()
            with self.assertRaises(asyncio.CancelledError): await task

    async def test_event_queue_is_bounded_and_invalid_events_are_refused(self):
        events=SlackTerminalEvents(self.handoff)
        bad=frame(); bad['payload']['event']['channel']='C1'
        await events.offer(self.raw(bad))
        for _ in range(33): await events.offer(self.raw())
        self.assertEqual(events.queue.qsize(),32)
        self.assertTrue(any(kind=='terminal_event_refused' for kind,_ in self.audit.rows))
        self.assertTrue(any(kind=='terminal_event_dropped' for kind,_ in self.audit.rows))

    async def test_socket_event_to_native_terminal_journey(self):
        with tempfile.TemporaryDirectory() as temp:
            receipts=SlackReceipts(Path(temp)/'receipts')
            socket_client=Client()
            intake=SocketIntake(socket_client,receipts,self.audit,team_id='T1',bot_id='B1')
            delivery=SlackDelivery(receipts,self.audit,self.identity,DeliveryWorker(),team_id='T1',bot_id='B1',
                                   principal='owner@example.org')
            # This journey exercises the card listener, with no pending chat turns.
            # Legacy SlackDelivery itself no longer implements the shared chat queue.
            from types import SimpleNamespace
            from unittest.mock import AsyncMock
            queue = SimpleNamespace(receipts=receipts, audit=self.audit, deliver_next=AsyncMock(return_value=False))
            coordinator=SlackCoordinator(intake,queue,self.audit,retry_delay=.01)
            events=SlackTerminalEvents(self.handoff); coordinator.set_event_notify(events.offer)
            worker=TerminalWorker(self.audit)
            terminal=LocalTerminalConnection(worker,self.audit,principal='owner@example.org',
                                             peer_uid=os.getuid(),delivery=delivery)
            application=web.Application()
            SlackTerminalPane(terminal,self.grants,session_id='owner',public_origin='https://terminal.example').routes(application)
            client=TestClient(TestServer(application)); await client.start_server()
            tasks=[asyncio.create_task(coordinator.run()),asyncio.create_task(events.run())]
            try:
                await asyncio.wait_for(coordinator.supervisor.connected.wait(),5)
                await socket_client.emit(self.raw().decode())
                await asyncio.wait_for(events.queue.join(),5)
                self.assertEqual(socket_client.acks,[{'envelope_id':'envelope-1'}])
                body=json.loads(self.requests[0][0])
                token=urlsplit(body['metadata']['entity_payload']['attributes']['full_size_preview']['preview_url']).fragment
                ws=await client.ws_connect('/terminal-ws/owner')
                await ws.send_json({'grant':token,'columns':80,'rows':24})
                while True:
                    message=await ws.receive(timeout=5)
                    if message.type==WSMsgType.TEXT and json.loads(message.data)=={'type':'ready'}: break
                    if message.type not in (WSMsgType.TEXT,WSMsgType.BINARY): self.fail('Terminal closed before ready')
                await ws.send_bytes(b'hello from Slack terminal\r')
                async with asyncio.timeout(5):
                    while not worker.inputs: await asyncio.sleep(.01)
                self.assertEqual(b''.join(worker.inputs),b'hello from Slack terminal\r')
                self.assertNotIn(token,repr(self.audit.rows))
                await ws.close()
            finally:
                for task in tasks: task.cancel()
                await asyncio.gather(*tasks,return_exceptions=True)
                await client.close()
                receipts.close()
