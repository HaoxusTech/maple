"""Exercise the configured bridge process against a governed local relay."""

import asyncio
import os
from pathlib import Path
import signal
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

import aiohttp
from aiohttp import web

from maple.audit_latch import AuditLatch
from maple.governed_model import GovernedModel
from maple.model_relay import ModelRelay
from maple.model_http import ModelHTTP
from scripts.run_model_bridge import run
from test_mediation import CheckBox, Loader
from test_model_relay import Audit


@unittest.skipUnless(hasattr(asyncio, 'start_unix_server'), 'Unix sockets required')
class ModelBridgeServiceTest(unittest.IsolatedAsyncioTestCase):
    async def test_listener_failure_stops_service(self):
        reservation = socket.socket(); reservation.bind(('127.0.0.1', 0))
        port = reservation.getsockname()[1]; reservation.close()
        bound = asyncio.Event(); listeners = []
        original = ModelHTTP.listen
        async def capture(bridge, *, port):
            runner, site = await original(bridge, port=port)
            listeners.append(site._server); bound.set()
            return runner, site
        with patch.object(ModelHTTP, 'listen', capture):
            task = asyncio.create_task(run('/tmp/maple-test-model.sock', port, asyncio.Event()))
            await asyncio.wait_for(bound.wait(), 5)
            await asyncio.sleep(0)
            listeners[0].close()
            with self.assertRaisesRegex(RuntimeError, 'listener stopped'):
                await asyncio.wait_for(task, 5)

    async def test_process_accepts_requests_without_justification_and_stops_on_signal(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        audit = AuditLatch(Audit()); gate = CheckBox(); calls = []
        entered, release = asyncio.Event(), asyncio.Event()
        async def endpoint(request):
            body = await request.read(); calls.append(body)
            if body == b'{"input":"hold"}':
                entered.set(); await release.wait()
            return web.Response(body=b'fixture answer', content_type='text/plain')
        app = web.Application(); app.router.add_post('/v1/responses', endpoint)
        provider = web.AppRunner(app); await provider.setup()
        site = web.TCPSite(provider, '127.0.0.1', 0); await site.start()
        provider_port = site._server.sockets[0].getsockname()[1]
        model = GovernedModel(audit, Loader(audit), gate,
            endpoint=f'http://127.0.0.1:{provider_port}/v1/responses', allow_loopback_fixture=True)
        path = Path(tmp)/'relay.sock'
        relay = await ModelRelay(model, audit, principal='owner@example.org').listen(path)
        reservation = socket.socket(); reservation.bind(('127.0.0.1', 0))
        port = reservation.getsockname()[1]; reservation.close()
        process = await asyncio.create_subprocess_exec(sys.executable, '-m', 'scripts.run_model_bridge',
            '--model-socket', str(path), '--port', str(port), '--inkbox-uid',str(os.getuid()), stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE)
        url = f'http://127.0.0.1:{port}/v1/responses'
        try:
            async with aiohttp.ClientSession(trust_env=False) as client:
                async with asyncio.timeout(5):
                    while True:
                        if process.returncode is not None: self.fail('bridge exited before binding')
                        try:
                            async with client.post(url, data=b'{}', headers={'Content-Type':'application/json'}) as response:
                                self.assertEqual(response.status, 200)
                                self.assertEqual(await response.read(), b'fixture answer'); break
                        except aiohttp.ClientConnectorError: await asyncio.sleep(.02)
                self.assertEqual(gate.material[0].bound.justification, b'')
                self.assertEqual(calls, [b'{}'])
                async with client.post(url, data=b'{}', headers={'Content-Type':'application/json',
                                        'X-Maple-Justification':'fixture agent reason'}) as response:
                    self.assertEqual(response.status, 200); self.assertEqual(await response.read(), b'fixture answer')
                self.assertEqual(gate.material[1].bound.justification, b'fixture agent reason')
                self.assertEqual(calls, [b'{}', b'{}'])
            async with aiohttp.ClientSession(trust_env=False) as client:
                pending = asyncio.create_task(client.post(url, data=b'{"input":"hold"}', headers={
                    'Content-Type':'application/json', 'X-Maple-Justification':'fixture agent reason'}))
                reader, writer = await asyncio.open_connection('127.0.0.1', port)
                try:
                    await asyncio.wait_for(entered.wait(), 5)
                    writer.write(b'POST /v1/responses HTTP/1.1\r\nHost: localhost\r\n')
                    await writer.drain()
                    process.send_signal(signal.SIGTERM)
                    await asyncio.wait_for(process.wait(), 5)
                    self.assertEqual(process.returncode, 0)
                    self.assertEqual(await asyncio.wait_for(reader.read(), 2), b'')
                finally:
                    release.set(); writer.close(); await writer.wait_closed()
                    pending.cancel(); await asyncio.gather(pending, return_exceptions=True)
        finally:
            release.set()
            if process.returncode is None: process.kill(); await process.wait()
            relay.close(); await relay.wait_closed(); await provider.cleanup()

    async def test_untrusted_model_peer_receives_no_request(self):
        tmp=self.enterContext(tempfile.TemporaryDirectory())
        audit=AuditLatch(Audit()); gate=CheckBox(); calls=[]
        async def endpoint(request):
            calls.append(await request.read()); return web.Response(body=b'fixture answer')
        app=web.Application(); app.router.add_post('/v1/responses',endpoint)
        provider=web.AppRunner(app); await provider.setup()
        site=web.TCPSite(provider,'127.0.0.1',0); await site.start()
        model=GovernedModel(audit,Loader(audit),gate,
            endpoint=f'http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}/v1/responses',
            allow_loopback_fixture=True)
        relay=await ModelRelay(model,audit,principal='owner@example.org').listen(Path(tmp)/'relay.sock')
        reservation=socket.socket(); reservation.bind(('127.0.0.1',0))
        port=reservation.getsockname()[1]; reservation.close()
        ready=asyncio.Event(); stop=asyncio.Event()
        bridge=asyncio.create_task(run(Path(tmp)/'relay.sock',port,stop,ready=ready,peer_uid=os.getuid()+1))
        try:
            await asyncio.wait_for(ready.wait(),5)
            async with aiohttp.ClientSession(trust_env=False) as client:
                async with client.post(f'http://127.0.0.1:{port}/v1/responses',data=b'{"input":"private fixture"}',
                                       headers={'Content-Type':'application/json'}) as response:
                    self.assertEqual(response.status,503)
            self.assertEqual(calls,[]); self.assertEqual(gate.material,[])
        finally:
            stop.set(); await asyncio.wait_for(bridge,5)
            relay.close(); await relay.wait_closed(); await provider.cleanup()


if __name__ == '__main__': unittest.main()
