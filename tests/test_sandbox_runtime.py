"""Exercise worker and governed bridge supervision with local fixtures."""

import asyncio
import os
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

import aiohttp
from aiohttp import web

from maple.audit_latch import AuditLatch
from maple.governed_model import GovernedModel
from maple.model_http import ModelHTTP
from maple.model_relay import ModelRelay
from maple.sandbox_runtime import serve
from maple.worker_transport import WorkerClient
from test_mediation import CheckBox, Loader
from test_model_relay import Audit
from test_worker_service import Worker


@unittest.skipUnless(hasattr(asyncio,'start_unix_server'),'Unix sockets required')
class SandboxRuntimeTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp=self.enterContext(tempfile.TemporaryDirectory()); self.root=Path(self.tmp)
        self.audit=AuditLatch(Audit()); self.gate=CheckBox(); self.worker=Worker(); self.calls=[]
        async def provider(request):
            self.calls.append(await request.read()); return web.Response(body=b'fixture model result')
        app=web.Application(); app.router.add_post('/v1/responses',provider)
        self.provider=web.AppRunner(app); await self.provider.setup()
        site=web.TCPSite(self.provider,'127.0.0.1',0); await site.start()
        model=GovernedModel(self.audit,Loader(self.audit),self.gate,
            endpoint=f'http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}/v1/responses',
            allow_loopback_fixture=True)
        self.model_socket=self.root/'model.sock'
        self.relay=await ModelRelay(model,self.audit,principal='owner@example.org').listen(self.model_socket)
        reservation=socket.socket(); reservation.bind(('127.0.0.1',0))
        self.port=reservation.getsockname()[1]; reservation.close()
        self.stop=asyncio.Event(); self.ready=asyncio.Event()

    async def asyncTearDown(self):
        self.relay.close(); await self.relay.wait_closed(); await self.provider.cleanup()

    def service(self):
        return serve(self.worker,worker_socket=self.root/'worker.sock',event_socket=self.root/'events.sock',
                     socket_state_directory=self.root/'socket-state',model_socket=self.model_socket,
                     model_port=self.port,stop=self.stop,ready=self.ready,allow_unmonitored_fixture=True)

    async def test_worker_and_bridge_start_together_and_stop_cleanly(self):
        task=asyncio.create_task(self.service())
        try:
            await asyncio.wait_for(self.ready.wait(),5)
            result=await WorkerClient(self.root/'worker.sock',self.audit).send('original input','correlation')
            self.assertEqual(result['text'],'original input')
            url=f'http://127.0.0.1:{self.port}/v1/responses'
            async with aiohttp.ClientSession(trust_env=False) as client:
                async with client.post(url,data=b'{}',headers={'Content-Type':'application/json'}) as response:
                    self.assertEqual(response.status,200); self.assertEqual(await response.read(),b'fixture model result')
                self.assertEqual(self.gate.material[0].bound.justification,b'')
                self.assertEqual(self.calls,[b'{}'])
                async with client.post(url,data=b'{}',headers={'Content-Type':'application/json',
                        'X-Maple-Justification':'fixture agent reason'}) as response:
                    self.assertEqual(response.status,200); self.assertEqual(await response.read(),b'fixture model result')
            self.assertEqual(self.gate.material[1].bound.justification,b'fixture agent reason')
            self.stop.set(); await asyncio.wait_for(task,5)
            self.assertTrue(self.worker.closed)
            self.assertFalse((self.root/'worker.sock').exists() or (self.root/'events.sock').exists())
            with self.assertRaises(OSError): await asyncio.open_connection('127.0.0.1',self.port)
        finally:
            if not task.done(): task.cancel(); await asyncio.gather(task,return_exceptions=True)

    async def test_opt_in_terminal_control_reaches_the_supervised_worker(self):
        writes=[]
        async def status(): return {'generation':'fixture'}
        async def write(generation,data):
            writes.append(data); return {'state':'written','generation':generation,'bytes':len(data)}
        self.worker.terminal_status=status; self.worker.terminal_write=write
        task=asyncio.create_task(serve(self.worker,worker_socket=self.root/'worker.sock',
            event_socket=self.root/'events.sock',socket_state_directory=self.root/'socket-state',
            model_socket=self.model_socket,model_port=self.port,stop=self.stop,ready=self.ready,
            allow_unmonitored_fixture=True,terminal_control=True,inkbox_uid=os.getuid()))
        try:
            await asyncio.wait_for(self.ready.wait(),5)
            client=WorkerClient(self.root/'worker.sock',self.audit)
            lease=await client.terminal_attach('fixture','attach')
            await lease.write(b'\x1b[A'); await lease.close()
            self.assertEqual(writes,[b'\x1b[A'])
        finally:
            self.stop.set(); await asyncio.wait_for(task,5)

    async def test_bridge_failure_prevents_worker_start(self):
        server=await asyncio.start_server(lambda r,w:None,'127.0.0.1',self.port)
        try:
            with self.assertRaises(RuntimeError): await self.service()
            self.assertFalse(self.worker.started); self.assertFalse(self.ready.is_set())
        finally:
            server.close(); await server.wait_closed()

    async def test_supervised_bridge_refuses_an_untrusted_model_peer(self):
        task=asyncio.create_task(serve(self.worker,worker_socket=self.root/'worker.sock',
            event_socket=self.root/'events.sock',socket_state_directory=self.root/'socket-state',
            model_socket=self.model_socket,model_port=self.port,stop=self.stop,ready=self.ready,
            inkbox_uid=os.getuid()+1,allow_unmonitored_fixture=True))
        try:
            await asyncio.wait_for(self.ready.wait(),5)
            async with aiohttp.ClientSession(trust_env=False) as client:
                async with client.post(f'http://127.0.0.1:{self.port}/v1/responses',
                                       data=b'{"input":"private fixture"}',
                                       headers={'Content-Type':'application/json'}) as response:
                    self.assertEqual(response.status,503)
            self.assertEqual(self.calls,[]); self.assertEqual(self.gate.material,[])
        finally:
            self.stop.set(); await asyncio.wait_for(task,5)

    async def test_worker_failure_shuts_down_the_bridge(self):
        task=asyncio.create_task(self.service())
        try:
            await asyncio.wait_for(self.ready.wait(),5)
            self.worker.failure='fixture worker failed'; self.worker.failed.set()
            with self.assertRaises(RuntimeError): await asyncio.wait_for(task,5)
            self.assertTrue(self.worker.closed)
            with self.assertRaises(OSError): await asyncio.open_connection('127.0.0.1',self.port)
        finally:
            if not task.done(): task.cancel(); await asyncio.gather(task,return_exceptions=True)

    async def test_stop_during_worker_startup_cancels_startup(self):
        entered=asyncio.Event()
        async def start():
            entered.set()
            try: await asyncio.Event().wait()
            finally: self.worker.closed=True
        self.worker.start=start
        task=asyncio.create_task(self.service())
        try:
            await asyncio.wait_for(entered.wait(),5); self.stop.set()
            await asyncio.wait_for(task,5)
            self.assertTrue(self.worker.closed); self.assertFalse(self.ready.is_set())
        finally:
            if not task.done(): task.cancel(); await asyncio.gather(task,return_exceptions=True)

    async def test_bridge_failure_during_worker_startup_cancels_worker(self):
        entered=asyncio.Event(); listeners=[]; original=ModelHTTP.listen
        async def listen(bridge,*,port):
            runner,site=await original(bridge,port=port)
            listeners.append(site._server); return runner,site
        async def start():
            entered.set()
            try: await asyncio.Event().wait()
            finally: self.worker.closed=True
        self.worker.start=start
        with patch.object(ModelHTTP,'listen',listen):
            task=asyncio.create_task(self.service())
            try:
                await asyncio.wait_for(entered.wait(),5)
                listeners[0].close()
                with self.assertRaises(RuntimeError): await asyncio.wait_for(task,5)
                self.assertTrue(self.worker.closed); self.assertFalse(self.ready.is_set())
            finally:
                if not task.done(): task.cancel(); await asyncio.gather(task,return_exceptions=True)

    async def test_stale_readiness_and_colliding_sockets_fail_before_start(self):
        self.ready.set()
        with self.assertRaises(ValueError): await self.service()
        self.ready.clear()
        with self.assertRaises(ValueError):
            await serve(self.worker,worker_socket=self.model_socket,event_socket=self.root/'events.sock',
                        socket_state_directory=self.root/'state',model_socket=self.model_socket,
                        model_port=self.port,stop=self.stop,allow_unmonitored_fixture=True)
        with self.assertRaises(ValueError):
            await serve(self.worker,worker_socket=self.root/'worker.sock',event_socket=self.root/'events.sock',
                        socket_state_directory=self.root/'state',model_socket=self.model_socket,
                        model_port=self.port,stop=self.stop,audit_health_socket=self.root/'health.sock',
                        collector_uid=os.getuid())
        self.assertFalse(self.worker.started)


if __name__=='__main__': unittest.main()
