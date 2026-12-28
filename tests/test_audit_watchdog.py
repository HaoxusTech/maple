"""Exercise collector liveness and Sandbox admission across real sockets."""

import asyncio
import base64
import json
import os
from pathlib import Path
import socket
import sqlite3
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.agent import InputDeferred
from maple.collector_watch import CollectorHeartbeatTimeout, watch
from maple.collector_health import serve as health_service
from maple.event_collector_service import serve as collect
from maple.sandbox_runtime import serve as sandbox
from maple.worker_transport import WorkerClient, _read, _write
from maple.worker_events import WorkerEventClient
from test_model_relay import Audit
from test_worker_service import Worker


@unittest.skipUnless(hasattr(asyncio,'start_unix_server'),'Unix sockets required')
class AuditWatchdogTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp=self.enterContext(tempfile.TemporaryDirectory()); self.root=Path(self.tmp)
        self.event=self.root/'events.sock'; self.worker_path=self.root/'worker.sock'
        self.health=self.root/'health.sock'; self.model=self.root/'model.sock'
        reservation=socket.socket(); reservation.bind(('127.0.0.1',0))
        self.port=reservation.getsockname()[1]; reservation.close()
        self.worker=Worker(); self.worker_stop=asyncio.Event(); self.worker_ready=asyncio.Event()
        self.collector_stop=asyncio.Event(); self.collector_ready=asyncio.Event()

    def worker_service(self):
        return sandbox(self.worker,worker_socket=self.worker_path,event_socket=self.event,
            socket_state_directory=self.root/'worker-state',model_socket=self.model,model_port=self.port,
            stop=self.worker_stop,ready=self.worker_ready,audit_health_socket=self.health,collector_uid=os.getuid(),
            inkbox_uid=os.getuid())

    def collector_service(self):
        return collect(event_socket=self.event,audit_directory=self.root/'audit',inbox_directory=self.root/'inbox',
            allow_loopback_fixture=True,
            principal='owner@example.org',stop=self.collector_stop,ready=self.collector_ready,retry_delay=.02,
            health_socket=self.health,health_state_directory=self.root/'health-state',sandbox_uid=os.getuid(),sandbox_gid=os.getgid(),
            health_interval=.05)

    async def test_worker_starts_after_probe_and_stops_when_collector_stops(self):
        collector=asyncio.create_task(self.collector_service()); worker=None
        try:
            await asyncio.wait_for(self.collector_ready.wait(),5)
            worker=asyncio.create_task(self.worker_service())
            await asyncio.wait_for(self.worker_ready.wait(),5)
            client=WorkerClient(self.worker_path,AuditLatch(Audit()))
            result=await client.send('original','test-correlation')
            self.assertEqual(result['text'],'original')
            self.worker.events.put_nowait(('item/completed',{'threadId':'thread','turnId':'turn',
                'item':{'id':'command','type':'commandExecution','command':'printf fixture','status':'completed'}}))
            async with asyncio.timeout(5):
                while True:
                    with sqlite3.connect(self.root/'inbox'/'worker-events.sqlite3') as db:
                        rows=db.execute('SELECT payload FROM events').fetchall()
                    if rows: break
                    if collector.done(): await collector
                    await asyncio.sleep(.01)
            self.assertEqual(json.loads(rows[0][0])['event']['params']['item']['command'],'printf fixture')
            self.collector_stop.set(); await asyncio.wait_for(collector,5)
            with self.assertRaises(RuntimeError): await asyncio.wait_for(worker,5)
            self.assertTrue(self.worker.closed); self.assertFalse(self.worker_path.exists())
            self.assertFalse(self.health.exists())
        finally:
            self.collector_stop.set(); self.worker_stop.set()
            for task in (worker,collector):
                if task is not None and not task.done(): task.cancel()
            await asyncio.gather(*(task for task in (worker,collector) if task is not None),return_exceptions=True)

    async def test_worker_waits_for_collector_without_admitting_input(self):
        worker=asyncio.create_task(self.worker_service()); collector=None
        try:
            await asyncio.sleep(.2)
            self.assertFalse(worker.done()); self.assertFalse(self.worker.started)
            self.assertFalse(self.worker_ready.is_set()); self.assertFalse(self.worker_path.exists())
            collector=asyncio.create_task(self.collector_service())
            await asyncio.wait_for(self.collector_ready.wait(),5)
            await asyncio.wait_for(self.worker_ready.wait(),5)
            result=await WorkerClient(self.worker_path,AuditLatch(Audit())).send('fixture','after-wait')
            self.assertEqual(result['text'],'fixture')
        finally:
            self.collector_stop.set(); self.worker_stop.set()
            await asyncio.gather(*(task for task in (worker,collector) if task is not None),return_exceptions=True)

    async def _native_session_health(self,thread_id):
        audit=AuditLatch(Audit())
        source=WorkerEventClient(self.event,audit,principal='owner@example.org')
        class Sessions:
            async def lookup_principal(_,*,principal,team_id):
                self.assertEqual((principal,team_id),('owner@example.org','T1'))
                return thread_id
        health=asyncio.create_task(health_service(source,audit,path=self.health,
            state_directory=self.root/'health-state',peer_uid=os.getuid(),socket_gid=os.getgid(),
            stop=self.collector_stop,ready=self.collector_ready,interval=.05,probe_timeout=.1,
            native_sessions=Sessions(),team_id='T1'))
        await asyncio.wait_for(self.collector_ready.wait(),5)
        return health

    async def test_saved_native_id_reaches_the_worker_before_it_starts(self):
        thread='00000000-0000-4000-8000-000000000001'
        health=await self._native_session_health(thread); worker=None
        self.worker.resume=None; seen=[]; original=self.worker.start
        async def start():
            seen.append(self.worker.resume)
            await original()
        self.worker.start=start
        try:
            worker=asyncio.create_task(self.worker_service())
            await asyncio.wait_for(self.worker_ready.wait(),5)
            self.assertEqual(seen,[thread])
        finally:
            self.collector_stop.set(); self.worker_stop.set()
            await asyncio.gather(*(task for task in (worker,health) if task is not None),return_exceptions=True)

    async def test_configured_resume_mismatch_fails_before_worker_start(self):
        thread='00000000-0000-4000-8000-000000000001'
        health=await self._native_session_health(thread)
        self.worker.resume='00000000-0000-4000-8000-000000000002'
        try:
            with self.assertRaisesRegex(ValueError,'differs from InkBox'):
                await self.worker_service()
            self.assertFalse(self.worker.started); self.assertFalse(self.worker_ready.is_set())
        finally:
            self.collector_stop.set(); await asyncio.gather(health,return_exceptions=True)

    async def test_unexpected_session_handshake_is_not_treated_as_legacy_health(self):
        async def health(reader,writer):
            writer.write(b'\x04\x00'); await writer.drain()
            await reader.read(); writer.close(); await writer.wait_closed()
        server=await asyncio.start_unix_server(health,path=str(self.health))
        storage=asyncio.Event(); connected=asyncio.Event()
        try:
            with self.assertRaisesRegex(ValueError,'storage was not confirmed'):
                await watch(self.health,peer_uid=os.getuid(),storage_ready=storage,connected=connected)
            self.assertFalse(storage.is_set())
        finally:
            server.close(); await server.wait_closed()

    async def test_failed_session_lookup_stops_worker_before_start(self):
        audit=AuditLatch(Audit()); source=WorkerEventClient(self.event,audit,principal='owner@example.org')
        class Sessions:
            async def lookup_principal(_,**kwargs): raise OSError('fixture lookup failure')
        health=asyncio.create_task(health_service(source,audit,path=self.health,
            state_directory=self.root/'health-state',peer_uid=os.getuid(),socket_gid=os.getgid(),
            stop=self.collector_stop,ready=self.collector_ready,interval=.05,probe_timeout=.1,
            native_sessions=Sessions(),team_id='T1'))
        try:
            await asyncio.wait_for(self.collector_ready.wait(),5)
            with self.assertRaises(RuntimeError) as failure: await self.worker_service()
            self.assertIsInstance(failure.exception.__cause__,asyncio.IncompleteReadError)
            self.assertFalse(self.worker.started); self.assertFalse(self.worker_ready.is_set())
        finally:
            self.collector_stop.set(); await asyncio.gather(health,return_exceptions=True)

    async def test_missing_collector_times_out_without_admission(self):
        storage=asyncio.Event(); connected=asyncio.Event(); admission=asyncio.Event()
        with self.assertRaises(TimeoutError):
            await watch(self.health,peer_uid=os.getuid(),storage_ready=storage,connected=connected,
                        admission=admission,heartbeat_timeout=.1,startup_timeout=.2)
        self.assertFalse(storage.is_set()); self.assertFalse(connected.is_set()); self.assertFalse(admission.is_set())

    async def test_stale_socket_can_be_replaced_by_trusted_collector(self):
        stale=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        stale.bind(str(self.health)); stale.close()
        storage=asyncio.Event(); connected=asyncio.Event(); active=set()
        async def health(reader,writer):
            task=asyncio.current_task(); active.add(task)
            try:
                writer.write(b'\x01\x02\x03'); await writer.drain()
                await reader.read()
            finally:
                active.discard(task); writer.close(); await writer.wait_closed()
        task=asyncio.create_task(watch(self.health,peer_uid=os.getuid(),storage_ready=storage,
                                       connected=connected,heartbeat_timeout=1,startup_timeout=2))
        server=None
        try:
            await asyncio.sleep(.2); self.assertFalse(task.done()); self.assertFalse(storage.is_set())
            self.health.unlink(); server=await asyncio.start_unix_server(health,path=str(self.health))
            await asyncio.wait_for(connected.wait(),1)
            self.assertTrue(storage.is_set())
        finally:
            task.cancel(); await asyncio.gather(task,return_exceptions=True)
            if server is not None: server.close(); await server.wait_closed()
            for item in tuple(active): item.cancel()
            await asyncio.gather(*tuple(active),return_exceptions=True)

    async def test_worker_rejects_input_until_collector_confirms_connection(self):
        allow=asyncio.Event(); active=set()
        async def health(reader,writer):
            task=asyncio.current_task(); active.add(task)
            try:
                writer.write(b'\x01'); await writer.drain(); await allow.wait()
                writer.write(b'\x02'); await writer.drain(); await reader.read()
            finally:
                active.discard(task); writer.close(); await writer.wait_closed()
        server=await asyncio.start_unix_server(health,path=str(self.health))
        received=[]
        async def send(text,correlation): received.append(text); return {'turn':{'id':'turn'}}
        self.worker.send=send; task=asyncio.create_task(self.worker_service())
        try:
            async with asyncio.timeout(5):
                while not self.worker_path.exists():
                    if task.done(): await task
                    await asyncio.sleep(.01)
            client=WorkerClient(self.worker_path,AuditLatch(Audit()))
            with self.assertRaises(InputDeferred): await client.send('too early','early')
            self.assertEqual(received,[]); self.assertFalse(self.worker_ready.is_set())
            allow.set(); await asyncio.wait_for(self.worker_ready.wait(),5)
            await client.send('admitted','later'); self.assertEqual(received,['admitted'])
            self.worker_stop.set(); await asyncio.wait_for(task,5)
        finally:
            allow.set()
            if not task.done(): task.cancel(); await asyncio.gather(task,return_exceptions=True)
            server.close(); await server.wait_closed()
            for item in tuple(active): item.cancel()
            await asyncio.gather(*tuple(active),return_exceptions=True)

    async def test_untrusted_collector_peer_cannot_start_worker(self):
        async def health(reader,writer): writer.close(); await writer.wait_closed()
        server=await asyncio.start_unix_server(health,path=str(self.health))
        try:
            with self.assertRaises(RuntimeError):
                await sandbox(self.worker,worker_socket=self.worker_path,event_socket=self.event,
                    socket_state_directory=self.root/'state',model_socket=self.model,model_port=self.port,
                    stop=self.worker_stop,audit_health_socket=self.health,collector_uid=os.getuid()+1,
                    inkbox_uid=os.getuid())
            self.assertFalse(self.worker.started)
        finally:
            server.close(); await server.wait_closed()

    async def test_missing_heartbeats_clear_connection(self):
        async def health(reader,writer):
            writer.write(b'\x01\x02'); await writer.drain()
            await reader.read(); writer.close(); await writer.wait_closed()
        server=await asyncio.start_unix_server(health,path=str(self.health))
        storage=asyncio.Event(); connected=asyncio.Event(); admission=asyncio.Event(); admission.set()
        try:
            with self.assertRaises(CollectorHeartbeatTimeout) as failure:
                await watch(self.health,peer_uid=os.getuid(),storage_ready=storage,connected=connected,
                            admission=admission,heartbeat_timeout=.1,startup_timeout=1)
            self.assertIsInstance(failure.exception.__cause__,TimeoutError)
            self.assertTrue(storage.is_set()); self.assertFalse(connected.is_set()); self.assertFalse(admission.is_set())
        finally:
            server.close(); await server.wait_closed()

    async def test_sandbox_reports_collector_heartbeat_timeout(self):
        async def health(reader,writer):
            try:
                writer.write(b'\x01\x02'); await writer.drain(); await reader.read()
            finally:
                writer.close(); await writer.wait_closed()
        server=await asyncio.start_unix_server(health,path=str(self.health))
        async def fast_watch(*args,**kwargs):
            return await watch(*args,heartbeat_timeout=.3,**kwargs)
        worker=None
        try:
            with patch('maple.sandbox_runtime.watch_collector',side_effect=fast_watch):
                worker=asyncio.create_task(self.worker_service())
                await asyncio.wait_for(self.worker_ready.wait(),5)
                with self.assertRaises(RuntimeError) as failure:
                    await asyncio.wait_for(worker,5)
            self.assertIsInstance(failure.exception.__cause__,CollectorHeartbeatTimeout)
            self.assertTrue(self.worker.closed); self.assertFalse(self.worker_path.exists())
        finally:
            self.worker_stop.set()
            if worker is not None and not worker.done(): worker.cancel()
            if worker is not None: await asyncio.gather(worker,return_exceptions=True)
            server.close(); await server.wait_closed()

    async def _slow_probe_audit_does_not_stop_healthy_worker(self, delay, *, service_timing, watch_timing, expect_pause=False, repeats=1):
        class SlowAudit(Audit):
            def __init__(self):
                super().__init__(); self.remaining=0; self.started=asyncio.Event(); self.finished=asyncio.Event()
            async def record(self, kind, raw):
                if self.remaining and kind=='worker_event_response':
                    self.remaining-=1
                    self.started.set()
                    await asyncio.sleep(delay)
                    if not self.remaining: self.finished.set()
                return await super().record(kind,raw)

        async def event_peer(reader,writer):
            try:
                self.assertEqual(json.loads(await _read(reader)),{'operation':'probe'})
                await _write(writer,b'{"ready":true}')
            finally:
                writer.close(); await writer.wait_closed()

        event_server=await asyncio.start_unix_server(event_peer,path=str(self.event))
        raw=SlowAudit(); audit=AuditLatch(raw)
        source=WorkerEventClient(self.event,audit,principal='owner@example.org')
        ready=asyncio.Event(); stop=asyncio.Event()
        service=asyncio.create_task(health_service(source,audit,path=self.health,
            state_directory=self.root/'health-state',peer_uid=os.getuid(),socket_gid=os.getgid(),
            stop=stop,ready=ready,**service_timing))
        storage=asyncio.Event(); connected=asyncio.Event(); admission=asyncio.Event(); admission.set()
        watcher=None
        try:
            await asyncio.wait_for(ready.wait(),2)
            watcher=asyncio.create_task(watch(self.health,peer_uid=os.getuid(),storage_ready=storage,
                connected=connected,admission=admission,startup_timeout=3,**watch_timing))
            await asyncio.wait_for(connected.wait(),2)
            raw.remaining=repeats
            await asyncio.wait_for(raw.started.wait(),3)
            if expect_pause:
                await asyncio.sleep(watch_timing.get('heartbeat_timeout', 15) + .04)
                self.assertFalse(admission.is_set())
                self.assertFalse(watcher.done())
            await asyncio.wait_for(raw.finished.wait(),delay*repeats+1)
            if expect_pause:
                await asyncio.wait_for(admission.wait(),5)
            await asyncio.sleep(.1)
            self.assertFalse(audit.failed)
            self.assertFalse(service.done())
            self.assertFalse(watcher.done())
            self.assertTrue(connected.is_set()); self.assertTrue(admission.is_set())
        finally:
            stop.set()
            for task in (service,watcher):
                if task is not None and not task.done(): task.cancel()
            await asyncio.gather(*(task for task in (service,watcher) if task is not None),return_exceptions=True)
            event_server.close(); await event_server.wait_closed()

    async def test_untrusted_worker_peer_is_audited_without_a_heartbeat(self):
        async def event_peer(reader,writer):
            try: await reader.read()
            finally: writer.close(); await writer.wait_closed()
        event_server=await asyncio.start_unix_server(event_peer,path=str(self.event))
        raw=Audit(); audit=AuditLatch(raw)
        source=WorkerEventClient(self.event,audit,principal='owner@example.org',peer_uid=os.getuid()+1)
        release=asyncio.Event(); original=source.probe
        async def delayed_probe(**kwargs):
            await release.wait()
            return await original(**kwargs)
        source.probe=delayed_probe
        ready=asyncio.Event(); stop=asyncio.Event()
        service=asyncio.create_task(health_service(source,audit,path=self.health,
            state_directory=self.root/'health-state',peer_uid=os.getuid(),socket_gid=os.getgid(),
            stop=stop,ready=ready,interval=.05,probe_timeout=.1))
        storage=asyncio.Event(); connected=asyncio.Event(); admission=asyncio.Event(); admission.set()
        watcher=None
        try:
            await asyncio.wait_for(ready.wait(),2)
            watcher=asyncio.create_task(watch(self.health,peer_uid=os.getuid(),storage_ready=storage,
                connected=connected,admission=admission,heartbeat_timeout=.3,startup_timeout=2))
            await asyncio.wait_for(storage.wait(),2)
            self.assertFalse(connected.is_set())
            release.set()
            with self.assertRaisesRegex(ValueError,'Untrusted worker-event peer'):
                await asyncio.wait_for(service,2)
            await asyncio.gather(watcher,return_exceptions=True)
            self.assertFalse(connected.is_set()); self.assertFalse(admission.is_set())
            failure=[row for kind,row in raw.rows if kind=='collector_health_probe_failure']
            self.assertEqual([(row['operation'],row['type'],row['phase']) for row in failure],
                             [('probe','ValueError','peer_check')])
            self.assertNotIn('worker_event_response',[kind for kind,_ in raw.rows])
        finally:
            release.set(); stop.set()
            for task in (service,watcher):
                if task is not None and not task.done(): task.cancel()
            await asyncio.gather(*(task for task in (service,watcher) if task is not None),return_exceptions=True)
            event_server.close(); await event_server.wait_closed()

    async def test_slow_probe_response_audit_does_not_stop_healthy_worker(self):
        await self._slow_probe_audit_does_not_stop_healthy_worker(
            .25, service_timing={'interval': .05, 'probe_timeout': .1}, watch_timing={'heartbeat_timeout': 1},
        )

    async def test_consecutive_slow_audits_keep_confirmed_responses(self):
        await self._slow_probe_audit_does_not_stop_healthy_worker(
            .36, service_timing={'interval': .04, 'probe_timeout': .1},
            watch_timing={'heartbeat_timeout': .3}, expect_pause=True, repeats=2,
        )

    async def test_delayed_audit_pauses_admission_and_recovers_the_same_worker(self):
        await self._slow_probe_audit_does_not_stop_healthy_worker(
            18, service_timing={}, watch_timing={}, expect_pause=True,
        )

    async def test_deployed_heartbeat_allows_a_six_second_audit_append(self):
        await self._slow_probe_audit_does_not_stop_healthy_worker(6, service_timing={}, watch_timing={})

    async def test_stalled_probe_audit_still_clears_sandbox_admission(self):
        class BlockedAudit(Audit):
            def __init__(self):
                super().__init__(); self.block=False; self.started=asyncio.Event(); self.release=asyncio.Event()
            async def record(self,kind,raw):
                if self.block and kind=='worker_event_response':
                    self.block=False; self.started.set(); await self.release.wait()
                await super().record(kind,raw)
        async def event_peer(reader,writer):
            try: await _read(reader); await _write(writer,b'{"ready":true}')
            finally: writer.close(); await writer.wait_closed()
        event_server=await asyncio.start_unix_server(event_peer,path=str(self.event))
        raw=BlockedAudit(); audit=AuditLatch(raw)
        source=WorkerEventClient(self.event,audit,principal='owner@example.org')
        ready=asyncio.Event(); stop=asyncio.Event()
        service=asyncio.create_task(health_service(source,audit,path=self.health,
            state_directory=self.root/'health-state',peer_uid=os.getuid(),socket_gid=os.getgid(),
            stop=stop,ready=ready,interval=.05,probe_timeout=.1))
        storage=asyncio.Event(); connected=asyncio.Event(); admission=asyncio.Event(); admission.set()
        watcher=None
        try:
            await asyncio.wait_for(ready.wait(),2)
            watcher=asyncio.create_task(watch(self.health,peer_uid=os.getuid(),storage_ready=storage,
                connected=connected,admission=admission,heartbeat_timeout=.3,startup_timeout=2))
            await asyncio.wait_for(connected.wait(),2); raw.block=True
            await asyncio.wait_for(raw.started.wait(),2)
            with self.assertRaises(TimeoutError): await asyncio.wait_for(watcher,2)
            self.assertFalse(connected.is_set()); self.assertFalse(admission.is_set())
            self.assertFalse(audit.failed)
        finally:
            raw.release.set(); await asyncio.sleep(.05); stop.set()
            for task in (service,watcher):
                if task is not None and not task.done(): task.cancel()
            await asyncio.gather(*(task for task in (service,watcher) if task is not None),return_exceptions=True)
            event_server.close(); await event_server.wait_closed()

    async def test_pending_unrelated_audit_blocks_probe_backed_heartbeats(self):
        class BlockingAudit(Audit):
            def __init__(self):
                super().__init__(); self.started=asyncio.Event(); self.release=asyncio.Event()
            async def record(self,kind,raw):
                if kind=='fixture_pending':
                    self.started.set(); await self.release.wait()
                await super().record(kind,raw)
        async def event_peer(reader,writer):
            try: await _read(reader); await _write(writer,b'{"ready":true}')
            finally: writer.close(); await writer.wait_closed()
        event_server=await asyncio.start_unix_server(event_peer,path=str(self.event))
        raw=BlockingAudit(); audit=AuditLatch(raw)
        source=WorkerEventClient(self.event,audit,principal='owner@example.org')
        original=source.probe; block=asyncio.Event(); pending=None
        async def probe(**kwargs):
            nonlocal pending
            await original(**kwargs)
            if block.is_set():
                block.clear(); pending=asyncio.create_task(audit.record('fixture_pending',b'pending'))
                await raw.started.wait()
        source.probe=probe
        ready=asyncio.Event(); stop=asyncio.Event()
        service=asyncio.create_task(health_service(source,audit,path=self.health,
            state_directory=self.root/'health-state',peer_uid=os.getuid(),socket_gid=os.getgid(),
            stop=stop,ready=ready,interval=.05,probe_timeout=.1))
        storage=asyncio.Event(); connected=asyncio.Event(); admission=asyncio.Event(); admission.set(); watcher=None
        try:
            await asyncio.wait_for(ready.wait(),2)
            watcher=asyncio.create_task(watch(self.health,peer_uid=os.getuid(),storage_ready=storage,
                connected=connected,admission=admission,heartbeat_timeout=.3,startup_timeout=2))
            await asyncio.wait_for(connected.wait(),2); block.set()
            await asyncio.wait_for(raw.started.wait(),2)
            with self.assertRaises(CollectorHeartbeatTimeout): await asyncio.wait_for(watcher,2)
            self.assertFalse(admission.is_set())
        finally:
            raw.release.set(); stop.set()
            if pending is not None: await asyncio.gather(pending,return_exceptions=True)
            for task in (service,watcher):
                if task is not None and not task.done(): task.cancel()
            await asyncio.gather(*(task for task in (service,watcher) if task is not None),return_exceptions=True)
            event_server.close(); await event_server.wait_closed()

    async def test_one_audited_probe_keeps_multiple_watchers_live(self):
        async def event_peer(reader,writer):
            try: await _read(reader); await _write(writer,b'{"ready":true}')
            finally: writer.close(); await writer.wait_closed()
        event_server=await asyncio.start_unix_server(event_peer,path=str(self.event))
        audit=AuditLatch(Audit()); source=WorkerEventClient(self.event,audit,principal='owner@example.org')
        ready=asyncio.Event(); stop=asyncio.Event()
        service=asyncio.create_task(health_service(source,audit,path=self.health,
            state_directory=self.root/'health-state',peer_uid=os.getuid(),socket_gid=os.getgid(),
            stop=stop,ready=ready,interval=.05,probe_timeout=.5))
        states=[(asyncio.Event(),asyncio.Event(),asyncio.Event()) for _ in range(2)]; watchers=[]
        try:
            await asyncio.wait_for(ready.wait(),2)
            for storage,connected,admission in states:
                admission.set()
                watchers.append(asyncio.create_task(watch(self.health,peer_uid=os.getuid(),storage_ready=storage,
                    connected=connected,admission=admission,heartbeat_timeout=.5,startup_timeout=2)))
            await asyncio.wait_for(asyncio.gather(*(connected.wait() for _,connected,_ in states)),2)
            await asyncio.sleep(.2)
            self.assertTrue(all(connected.is_set() and admission.is_set() for _,connected,admission in states))
            self.assertFalse(any(task.done() for task in watchers))
        finally:
            stop.set()
            for task in (service,*watchers):
                if not task.done(): task.cancel()
            await asyncio.gather(service,*watchers,return_exceptions=True)
            event_server.close(); await event_server.wait_closed()

    async def test_malformed_probe_response_is_audited_and_fences_admission(self):
        calls=0
        async def event_peer(reader,writer):
            nonlocal calls
            try:
                await _read(reader); calls+=1
                if calls==1:
                    while not any(kind=='collector_health_connected' for kind,_ in raw.rows): await asyncio.sleep(.005)
                await _write(writer,b'{"ready":true}' if calls==1 else b'{"ready":false}')
            finally: writer.close(); await writer.wait_closed()
        event_server=await asyncio.start_unix_server(event_peer,path=str(self.event))
        raw=Audit(); audit=AuditLatch(raw)
        source=WorkerEventClient(self.event,audit,principal='owner@example.org')
        ready=asyncio.Event(); stop=asyncio.Event()
        service=asyncio.create_task(health_service(source,audit,path=self.health,
            state_directory=self.root/'health-state',peer_uid=os.getuid(),socket_gid=os.getgid(),
            stop=stop,ready=ready,interval=.05,probe_timeout=.5))
        storage=asyncio.Event(); connected=asyncio.Event(); admission=asyncio.Event(); admission.set(); watcher=None
        try:
            await asyncio.wait_for(ready.wait(),2)
            watcher=asyncio.create_task(watch(self.health,peer_uid=os.getuid(),storage_ready=storage,
                connected=connected,admission=admission,heartbeat_timeout=.5,startup_timeout=2))
            await asyncio.wait_for(connected.wait(),2)
            with self.assertRaises(ValueError): await asyncio.wait_for(service,2)
            await asyncio.gather(watcher,return_exceptions=True)
            responses=[base64.b64decode(row['raw_base64']) for kind,row in raw.rows if kind=='worker_event_response']
            self.assertIn(b'{"ready":false}',responses)
            failure=[row for kind,row in raw.rows if kind=='collector_health_probe_failure']
            self.assertEqual([(row['operation'],row['type'],row['phase']) for row in failure],
                             [('probe','ValueError','validate')])
            self.assertFalse(admission.is_set()); self.assertFalse(audit.failed)
        finally:
            stop.set()
            for task in (service,watcher):
                if task is not None and not task.done(): task.cancel()
            await asyncio.gather(*(task for task in (service,watcher) if task is not None),return_exceptions=True)
            event_server.close(); await event_server.wait_closed()

    async def test_stalled_probe_records_transport_phase_and_still_fails_closed(self):
        blocked=asyncio.Event(); release=asyncio.Event(); calls=0; peers=set()
        async def event_peer(reader,writer):
            nonlocal calls
            task=asyncio.current_task(); peers.add(task)
            try:
                self.assertEqual(json.loads(await _read(reader)),{'operation':'probe'})
                calls+=1
                if calls==1: await _write(writer,b'{"ready":true}')
                else:
                    writer.write(struct.pack('!I',14)+b'{"rea'); await writer.drain()
                    blocked.set(); await release.wait()
            finally:
                peers.discard(task); writer.close(); await writer.wait_closed()
        event_server=await asyncio.start_unix_server(event_peer,path=str(self.event))
        class PartialAudit(Audit):
            async def record(self,kind,raw):
                if kind=='worker_event_response_partial': await asyncio.sleep(.25)
                await super().record(kind,raw)
        raw=PartialAudit(); audit=AuditLatch(raw)
        source=WorkerEventClient(self.event,audit,principal='owner@example.org')
        ready=asyncio.Event(); stop=asyncio.Event()
        service=asyncio.create_task(health_service(source,audit,path=self.health,
            state_directory=self.root/'health-state',peer_uid=os.getuid(),socket_gid=os.getgid(),
            stop=stop,ready=ready,interval=.05,probe_timeout=.4))
        storage=asyncio.Event(); connected=asyncio.Event(); admission=asyncio.Event(); admission.set()
        watcher=None
        try:
            await asyncio.wait_for(ready.wait(),2)
            watcher=asyncio.create_task(watch(self.health,peer_uid=os.getuid(),storage_ready=storage,
                connected=connected,admission=admission,heartbeat_timeout=1,startup_timeout=2))
            await asyncio.wait_for(connected.wait(),2)
            await asyncio.wait_for(blocked.wait(),2)
            with self.assertRaises(RuntimeError): await asyncio.wait_for(service,2)
            await asyncio.gather(watcher,return_exceptions=True)
            failure=[row for kind,row in raw.rows if kind=='collector_health_probe_failure']
            self.assertEqual([(row['type'],row['phase']) for row in failure],[('TimeoutError','receive')])
            self.assertEqual(failure[0]['operation'],'probe')
            partial=[row for kind,row in raw.rows if kind=='worker_event_response_partial']
            self.assertEqual([base64.b64decode(row['raw_base64']) for row in partial],
                             [struct.pack('!I',14)+b'{"rea'])
            self.assertFalse(audit.failed)
            self.assertFalse(admission.is_set())
        finally:
            release.set(); stop.set()
            for task in (service,watcher):
                if task is not None and not task.done(): task.cancel()
            await asyncio.gather(*(task for task in (service,watcher) if task is not None),return_exceptions=True)
            event_server.close(); await event_server.wait_closed()
            for task in tuple(peers): task.cancel()
            await asyncio.gather(*tuple(peers),return_exceptions=True)

    @unittest.skipUnless(os.geteuid()==0,'root required to exercise distinct Unix identities')
    async def test_distinct_sandbox_uid_starts_and_other_group_peer_is_refused(self):
        sandbox_uid,other_uid,shared_gid=10001,10002,10010
        self.root.chmod(0o755)
        sandbox_dir=self.root/'sandbox'; sandbox_dir.mkdir(mode=0o770)
        os.chown(sandbox_dir,sandbox_uid,shared_gid); sandbox_dir.chmod(0o770)
        event=sandbox_dir/'events.sock'
        collector=asyncio.create_task(collect(event_socket=event,audit_directory=self.root/'audit',
            inbox_directory=self.root/'inbox',allow_loopback_fixture=True,principal='owner@example.org',stop=self.collector_stop,
            ready=self.collector_ready,retry_delay=.05,health_socket=self.health,
            health_state_directory=self.root/'health-state',sandbox_uid=sandbox_uid,sandbox_gid=shared_gid,
            health_interval=.05))
        def identity(uid):
            def change(): os.setgroups([shared_gid]); os.setgid(shared_gid); os.setuid(uid)
            return change
        worker_code='''import asyncio, os, sys\nfrom pathlib import Path\nfrom maple.sandbox_runtime import serve\nfrom test_worker_service import Worker\nasync def main():\n p=Path(sys.argv[1]); stop=asyncio.Event(); ready=asyncio.Event()\n task=asyncio.create_task(serve(Worker(),worker_socket=p/'worker.sock',event_socket=p/'events.sock',socket_state_directory=p/'state',model_socket=p/'model.sock',model_port=int(sys.argv[3]),stop=stop,ready=ready,audit_health_socket=sys.argv[2],collector_uid=0,inkbox_uid=0,inkbox_gid=int(sys.argv[4])))\n await asyncio.wait_for(ready.wait(),8); print('ready',flush=True)\n try: await task\n except RuntimeError: print('lost',flush=True)\nasyncio.run(main())'''
        source=Path(__file__).resolve().parents[1]
        environment=dict(os.environ,PYTHONPATH=os.pathsep.join((str(source/'tests'),str(source))))
        child=None
        try:
            await asyncio.wait_for(self.collector_ready.wait(),5)
            child=await asyncio.create_subprocess_exec(sys.executable,'-c',worker_code,str(sandbox_dir),str(self.health),
                str(self.port),str(shared_gid),stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,env=environment,preexec_fn=identity(sandbox_uid))
            self.assertEqual(await asyncio.wait_for(child.stdout.readline(),10),b'ready\n')
            for path in (sandbox_dir/'events.sock',sandbox_dir/'worker.sock',self.health):
                self.assertEqual(path.stat().st_gid,shared_gid); self.assertEqual(path.stat().st_mode & 0o777,0o660)
            audit=AuditLatch(Audit())
            result=await WorkerClient(sandbox_dir/'worker.sock',audit).send('fixture','authorized-peer')
            self.assertEqual(result['text'],'fixture')
            await WorkerEventClient(event,audit,principal='owner@example.org').probe()
            connect_code="import socket,sys; s=socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect(sys.argv[1]); print(s.recv(1).hex(),flush=True)"
            for target in (sandbox_dir/'events.sock',sandbox_dir/'worker.sock'):
                for uid in (sandbox_uid,other_uid):
                    # The sandbox can submit attributed events on the input socket.
                    # It must still be refused when it attempts worker control.
                    if uid == sandbox_uid and target.name == "worker.sock":
                        code = """import asyncio, sys
from maple.worker_transport import _write, _read, _json
async def main():
    reader, writer = await asyncio.open_unix_connection(sys.argv[1])
    await _write(writer, b'{"operation":"stop","correlation":"denied"}')
    print(_json(await _read(reader)))
    writer.close()
    await writer.wait_closed()
asyncio.run(main())"""
                        expected = b"{'ok': False}\n"
                    else:
                        code, expected = connect_code, b'\n'
                    peer=await asyncio.create_subprocess_exec(sys.executable,'-c',code,str(target),
                        stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,preexec_fn=identity(uid))
                    output,error=await asyncio.wait_for(peer.communicate(),5)
                    self.assertEqual((peer.returncode,output,error),(0,expected,b''))
            peer_code="import socket,sys; s=socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect(sys.argv[1]); print(s.recv(1).hex(),flush=True)"
            peer=await asyncio.create_subprocess_exec(sys.executable,'-c',peer_code,str(self.health),
                stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,preexec_fn=identity(other_uid))
            output,error=await asyncio.wait_for(peer.communicate(),5)
            self.assertEqual((peer.returncode,output,error),(0,b'\n',b''))
            self.collector_stop.set(); await asyncio.wait_for(collector,5)
            output,error=await asyncio.wait_for(child.communicate(),5)
            self.assertEqual((child.returncode,output,error),(0,b'lost\n',b''))
        finally:
            if child is not None and child.returncode is None:
                child.kill(); await child.wait()
            self.collector_stop.set()
            if not collector.done(): await asyncio.wait_for(collector,5)

    async def test_audit_failure_closes_watch_and_stops_worker(self):
        failing=asyncio.Event(); original=AuditJournal.record
        async def record(journal,kind,raw):
            if kind=='worker_event_response' and failing.is_set(): raise OSError('fixture audit outage')
            return await original(journal,kind,raw)
        with patch.object(AuditJournal,'record',record):
            collector=asyncio.create_task(self.collector_service()); worker=None
            try:
                await asyncio.wait_for(self.collector_ready.wait(),5)
                worker=asyncio.create_task(self.worker_service())
                await asyncio.wait_for(self.worker_ready.wait(),5)
                failing.set()
                with self.assertRaises(RuntimeError): await asyncio.wait_for(collector,5)
                with self.assertRaises(RuntimeError): await asyncio.wait_for(worker,5)
                self.assertTrue(self.worker.closed); self.assertFalse(self.worker_path.exists())
            finally:
                self.collector_stop.set(); self.worker_stop.set()
                for task in (worker,collector):
                    if task is not None and not task.done(): task.cancel()
                await asyncio.gather(*(task for task in (worker,collector) if task is not None),return_exceptions=True)

    async def test_unknown_health_socket_is_not_removed(self):
        peer=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); peer.bind(str(self.health))
        try:
            with self.assertRaises(RuntimeError): await self.collector_service()
            self.assertTrue(self.health.is_socket())
        finally: peer.close()

    async def test_killed_collector_recovers_its_recorded_health_socket(self):
        process=await asyncio.create_subprocess_exec(sys.executable,'-m','scripts.run_event_collector',
            '--event-socket',str(self.event),'--audit-directory',str(self.root/'audit'),
            '--inbox-directory',str(self.root/'inbox'),'--allow-loopback-fixture','--principal','owner@example.org',
            '--health-socket',str(self.health),'--health-state-directory',str(self.root/'health-state'),
            '--sandbox-gid',str(os.getgid()),
            '--sandbox-uid',str(os.getuid()),stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        try:
            async with asyncio.timeout(5):
                while not (self.root/'health-state'/'checkbox-socket.json').is_file():
                    if process.returncode is not None: self.fail('collector exited before startup')
                    await asyncio.sleep(.02)
            process.kill(); await process.wait(); self.assertTrue(self.health.is_socket())
            task=asyncio.create_task(self.collector_service())
            try:
                await asyncio.wait_for(self.collector_ready.wait(),5)
                self.assertTrue(self.health.is_socket())
                self.collector_stop.set(); await asyncio.wait_for(task,5)
                self.assertFalse(self.health.exists())
            finally:
                if not task.done(): task.cancel(); await asyncio.gather(task,return_exceptions=True)
        finally:
            if process.returncode is None: process.kill(); await process.wait()


if __name__=='__main__': unittest.main()
