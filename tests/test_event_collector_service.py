"""Exercise standalone trusted collection with the real worker socket."""

import asyncio
import base64
import json
from pathlib import Path
import signal
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

from maple.audit_journal import AuditJournal
from maple.event_collector_service import serve
from maple.worker_events import WorkerEventServer
from test_worker_events import Worker


@unittest.skipUnless(hasattr(asyncio,'start_unix_server'),'Unix sockets required')
class EventCollectorServiceTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp=self.enterContext(tempfile.TemporaryDirectory()); self.root=Path(self.tmp)
        self.socket=self.root/'events.sock'; self.worker=Worker(); self.server=None; self.source=None
        self.stop=asyncio.Event(); self.ready=asyncio.Event()

    async def asyncTearDown(self):
        if self.server is not None: self.server.close(); await self.server.wait_closed()

    async def listen(self):
        self.source=WorkerEventServer(self.worker); self.server=await self.source.listen(self.socket)

    def service(self):
        return serve(event_socket=self.socket,audit_directory=self.root/'audit',inbox_directory=self.root/'inbox',
                     allow_loopback_fixture=True,principal='owner@example.org',
                     stop=self.stop,ready=self.ready,retry_delay=.02)

    async def wait_ack(self,task):
        async with asyncio.timeout(5):
            while self.source.last_ack is None:
                if task.done(): await task
                await asyncio.sleep(.01)

    async def test_tool_event_is_audited_and_retained_before_ack(self):
        await self.listen(); task=asyncio.create_task(self.service())
        try:
            await asyncio.wait_for(self.ready.wait(),5)
            self.worker.events.put_nowait(('item/reasoning/textDelta',{'delta':'hidden fixture'}))
            params={'threadId':'thread','turnId':'turn','item':{'id':'command','type':'commandExecution',
                      'command':'printf sensitive-value','status':'completed'}}
            self.worker.events.put_nowait(('item/completed',params))
            await self.wait_ack(task); self.stop.set(); await asyncio.wait_for(task,5)
            with sqlite3.connect(self.root/'inbox'/'worker-events.sqlite3') as db:
                rows=db.execute('SELECT principal,payload,processed FROM events').fetchall()
            self.assertEqual(len(rows),1); self.assertEqual(rows[0][0],'owner@example.org')
            self.assertEqual(json.loads(rows[0][1])['event']['params'],params); self.assertEqual(rows[0][2],0)
            with sqlite3.connect(self.root/'audit'/'audit.sqlite3') as db:
                observations=[json.loads(row[0]) for row in db.execute(
                    "SELECT raw FROM observations WHERE kind='worker_event_response'")]
            raw=[base64.b64decode(item['raw_base64']) for item in observations]
            self.assertTrue(any(b'sensitive-value' in item for item in raw))
            self.assertFalse(any(b'hidden fixture' in item for item in raw))
        finally:
            if not task.done(): task.cancel(); await asyncio.gather(task,return_exceptions=True)

    async def test_collector_recovers_when_worker_socket_appears(self):
        task=asyncio.create_task(self.service())
        try:
            await asyncio.wait_for(self.ready.wait(),5)
            async with asyncio.timeout(5):
                while True:
                    if task.done(): await task
                    with sqlite3.connect(self.root/'audit'/'audit.sqlite3') as db:
                        failures=db.execute("SELECT COUNT(*) FROM observations WHERE kind='worker_event_collect_failure'").fetchone()[0]
                    if failures: break
                    await asyncio.sleep(.01)
            await self.listen()
            self.worker.events.put_nowait(('turn/started',{'turn':{'id':'turn'}}))
            await self.wait_ack(task); self.stop.set(); await asyncio.wait_for(task,5)
        finally:
            if not task.done(): task.cancel(); await asyncio.gather(task,return_exceptions=True)

    async def test_audit_failure_stops_collector_and_releases_storage(self):
        await self.listen()
        async def fail(*_): raise OSError('fixture audit failure')
        with patch.object(AuditJournal,'record',fail):
            task=asyncio.create_task(self.service())
            with self.assertRaises(RuntimeError): await asyncio.wait_for(task,5)
        journal=AuditJournal(self.root/'audit'); await journal.close()

    async def test_standalone_launcher_refuses_a_legacy_journal_before_startup(self):
        legacy=self.root/'audit'
        legacy.mkdir()
        database=legacy/'audit.sqlite3'
        database.write_bytes(b'old journal')
        process=await asyncio.create_subprocess_exec(
            sys.executable,'-m','scripts.run_event_collector','--event-socket',str(self.socket),
            '--audit-directory',str(legacy),'--inbox-postgres-secret-file',str(self.root/'inbox.uri'),
            '--principal','owner@example.org',stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        _,error=await asyncio.wait_for(process.communicate(),5)
        self.assertNotEqual(process.returncode,0)
        self.assertIn(b'Reconcile and archive',error)
        self.assertEqual(database.read_bytes(),b'old journal')

    async def test_command_stops_on_sigterm(self):
        process=await asyncio.create_subprocess_exec(sys.executable,'-m','scripts.run_event_collector',
            '--event-socket',str(self.socket),'--audit-directory',str(self.root/'audit'),
            '--inbox-directory',str(self.root/'inbox'),'--allow-loopback-fixture','--principal','owner@example.org',
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        try:
            async with asyncio.timeout(5):
                while not (self.root/'inbox'/'worker-events.sqlite3').exists():
                    if process.returncode is not None: self.fail('collector exited before startup')
                    await asyncio.sleep(.02)
            process.send_signal(signal.SIGTERM)
            await asyncio.wait_for(process.wait(),5)
            self.assertEqual(process.returncode,0)
        finally:
            if process.returncode is None: process.kill(); await process.wait()


if __name__=='__main__': unittest.main()
