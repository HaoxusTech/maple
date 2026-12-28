"""Exercise a one-use pane through real WebSockets and the PTY bridge."""

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import unittest

from aiohttp import WSMsgType, web
from aiohttp.test_utils import TestClient, TestServer

from maple.local_terminal_connection import LocalTerminalConnection
from maple.terminal_grants import TerminalGrants
from maple.terminal_web import SlackTerminalPane


class Audit:
    def __init__(self): self.rows=[]
    async def record(self,kind,raw): self.rows.append((kind,json.loads(raw)))


class Lease:
    def __init__(self,worker): self.worker=worker; self.failed=False
    async def resize(self,columns,rows): self.worker.sizes.append((columns,rows))
    async def write(self,data): self.worker.inputs.append(data)
    async def close(self): self.worker.closed=True


class Worker:
    def __init__(self,audit):
        self.audit=audit; self.peer_uid=os.getuid(); self.inputs=[]; self.sizes=[]; self.closed=False
        self.output=b'Native prompt> '
    async def terminal_status(self,correlation):
        return {'generation':'generation-1','start':0,'end':len(self.output),'error':None,'output_complete':False,
                'columns':80,'rows':24}
    async def terminal_attach(self,generation,correlation): return Lease(self)
    async def terminal_read(self,generation,offset,correlation):
        if offset>=len(self.output): await asyncio.sleep(.02)
        data=self.output[offset:]
        return {'generation':generation,'offset':offset,'next':offset+len(data),
                'data':base64.b64encode(data).decode(),'eof':False,'error':None,'exit_code':None}


class TerminalPaneTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.audit=Audit(); self.worker=Worker(self.audit)
        self.terminal=LocalTerminalConnection(self.worker,self.audit,principal='owner@example.org',peer_uid=os.getuid())
        self.grants=TerminalGrants(self.audit)
        app=web.Application(); SlackTerminalPane(self.terminal,self.grants,session_id='owner',
                                                 public_origin='https://terminal.example').routes(app)
        self.client=TestClient(TestServer(app)); await self.client.start_server()

    async def asyncTearDown(self): await self.client.close()

    async def grant(self,session='owner'):
        return await self.grants.issue(principal='owner@example.org',team_id='T123',user_id='U123',session_id=session)

    async def test_raw_keyboard_output_and_single_use_reconnect(self):
        token=await self.grant()
        ws=await self.client.ws_connect('/terminal-ws/owner')
        await ws.send_json({'grant':token,'columns':80,'rows':24})
        output=b''; ready=False
        while not ready or b'Native prompt>' not in output:
            message=await ws.receive(timeout=5)
            if message.type==WSMsgType.BINARY: output+=message.data
            elif message.type==WSMsgType.TEXT: ready=json.loads(message.data)=={'type':'ready'}
            else: self.fail('Terminal closed before ready')
        await ws.send_bytes(b'hello\x1b[A\r')
        async with asyncio.timeout(5):
            while not self.worker.inputs: await asyncio.sleep(.01)
        self.assertEqual(b''.join(self.worker.inputs),b'hello\x1b[A\r')
        self.assertIn((80,24),self.worker.sizes)
        await ws.send_json({'type':'resize','columns':100,'rows':30})
        async with asyncio.timeout(5):
            while (100,30) not in self.worker.sizes: await asyncio.sleep(.01)
        await ws.close()
        async with asyncio.timeout(5):
            while self.terminal.lock.locked(): await asyncio.sleep(.01)
        self.assertTrue(self.worker.closed)
        replay=await self.client.ws_connect('/terminal-ws/owner')
        await replay.send_json({'grant':token,'columns':80,'rows':24})
        result=await replay.receive(timeout=5)
        self.assertIn(result.type,(WSMsgType.CLOSE,WSMsgType.CLOSED))
        self.assertNotIn(token,json.dumps(self.audit.rows))

    async def test_wrong_session_and_invalid_grant_do_not_attach(self):
        token=await self.grant('different')
        ws=await self.client.ws_connect('/terminal-ws/owner')
        await ws.send_json({'grant':token,'columns':80,'rows':24})
        self.assertIn((await ws.receive(timeout=5)).type,(WSMsgType.CLOSE,WSMsgType.CLOSED))
        self.assertEqual(self.worker.inputs,[])
        self.assertFalse(self.terminal.lock.locked())

    async def test_large_chunked_paste_and_attachment_resize_reach_native_worker(self):
        token=await self.grant()
        ws=await self.client.ws_connect('/terminal-ws/owner')
        await ws.send_json({'grant':token,'columns':80,'rows':24})
        # The pane can resize while the native attachment is still in progress.
        await ws.send_json({'type':'resize','columns':111,'rows':37})
        while True:
            message=await ws.receive(timeout=5)
            if message.type==WSMsgType.TEXT and json.loads(message.data)=={'type':'ready'}: break
            if message.type not in (WSMsgType.TEXT,WSMsgType.BINARY): self.fail('Terminal closed before ready')
        payload=('Hello 🌲' * 12000).encode()
        for offset in range(0,len(payload),16384):
            await ws.send_bytes(payload[offset:offset+16384])
        async with asyncio.timeout(10):
            while sum(map(len,self.worker.inputs))<len(payload) or (111,37) not in self.worker.sizes:
                await asyncio.sleep(.01)
        self.assertEqual(b''.join(self.worker.inputs),payload)
        await ws.close()

    async def test_a_grant_for_another_principal_cannot_attach(self):
        token=await self.grants.issue(principal='other@example.org',team_id='T123',user_id='U123',session_id='owner')
        ws=await self.client.ws_connect('/terminal-ws/owner')
        await ws.send_json({'grant':token,'columns':80,'rows':24})
        self.assertIn((await ws.receive(timeout=5)).type,(WSMsgType.CLOSE,WSMsgType.CLOSED))
        self.assertFalse(self.terminal.lock.locked())
        self.assertEqual(self.worker.sizes,[])

    async def test_public_assets_have_no_session_data_and_restrict_framing(self):
        response=await self.client.get('/terminal/owner')
        self.assertEqual(response.status,200)
        self.assertIn("frame-ancestors https://*.slack.com",response.headers['Content-Security-Policy'])
        self.assertIn('connect-src wss://terminal.example',response.headers['Content-Security-Policy'])
        body=await response.text()
        self.assertIn('Live native terminal',body)
        self.assertNotIn('owner@example.org',body)
        for asset in ('terminal.js','terminal.css','xterm.js','xterm.css','addon-fit.js'):
            response=await self.client.get('/terminal-assets/'+asset)
            self.assertEqual(response.status,200,asset)
            self.assertEqual(response.headers['Cache-Control'],'no-store')
            self.assertIn('connect-src wss://terminal.example',response.headers['Content-Security-Policy'])
            self.assertTrue(await response.read())
        self.assertEqual((await self.client.get('/terminal-assets/unknown')).status,404)

    def test_vendored_terminal_assets_match_pins(self):
        root=Path(__file__).resolve().parents[1]
        for lockname in ('terminal-viewer.lock.json','terminal-fit.lock.json'):
            lock=json.loads((root/'config'/lockname).read_text())
            for name,digest in lock['assets'].items():
                self.assertEqual(hashlib.sha256((root/'maple'/'terminal_web'/name).read_bytes()).hexdigest(),digest)
