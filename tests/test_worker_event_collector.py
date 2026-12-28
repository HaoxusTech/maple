"""Check supervised collection and fail-closed audit behavior."""

import asyncio
import json
from pathlib import Path
import tempfile
import unittest

from maple.audit_latch import AuditLatch
from maple.slack_service import SlackService
from maple.worker_event_collector import WorkerEventCollector
from maple.worker_event_inbox import WorkerEventInbox
from maple.worker_events import WorkerEventClient, WorkerEventServer


class Audit:
    def __init__(self): self.rows, self.fail = [], None
    async def record(self, kind, raw):
        if self.fail == kind: raise OSError('audit failure')
        self.rows.append((kind, json.loads(raw)))


class Worker:
    def __init__(self): self.events = asyncio.Queue()


@unittest.skipUnless(hasattr(asyncio, 'start_unix_server'), 'Unix sockets required')
class CollectorTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory()); self.root = Path(self.tmp)
        self.path = self.root/'events.sock'; self.raw = Audit(); self.audit = AuditLatch(self.raw)
        self.inbox = WorkerEventInbox(self.root/'inbox', self.audit, principal='owner@example.org')
        self.source = WorkerEventClient(self.path, self.audit, principal='owner@example.org')
        self.collector = WorkerEventCollector(self.inbox, self.source, self.audit, retry_delay=.05)
        self.worker, self.server = Worker(), None

    async def asyncTearDown(self):
        if self.server is not None: self.server.close(); await self.server.wait_closed()
        self.inbox.close()

    async def test_retries_missing_socket_and_retains_event(self):
        task = asyncio.create_task(self.collector.run())
        try:
            async with asyncio.timeout(3):
                while not any(kind == 'worker_event_collect_failure' for kind, _ in self.raw.rows):
                    await asyncio.sleep(.01)
            self.server = await WorkerEventServer(self.worker).listen(self.path)
            self.worker.events.put_nowait(('turn/started', {'turn':{'id':'one'}}))
            async with asyncio.timeout(3):
                while not self.inbox.pending(): await asyncio.sleep(.01)
            self.assertEqual(self.inbox.pending()[0]['event']['turn_id'], 'one')
        finally:
            task.cancel(); await asyncio.gather(task, return_exceptions=True)

    async def test_audit_failure_stops_collection_without_removing_event(self):
        self.server = await WorkerEventServer(self.worker).listen(self.path)
        self.worker.events.put_nowait(('turn/started', {'turn':{'id':'one'}}))
        self.raw.fail = 'worker_event_request'
        with self.assertRaises(OSError): await asyncio.wait_for(self.collector.run(), 3)
        self.assertTrue(self.audit.failed)
        self.assertTrue(self.inbox.pending() == [])
        self.assertEqual(self.worker.events.qsize(), 1)

    async def test_collector_failure_stops_slack_coordinator(self):
        stopped = asyncio.Event()
        class Coordinator:
            async def run(self):
                try: await asyncio.Event().wait()
                finally: stopped.set()
        class Collector:
            async def run(self): raise ValueError('invalid observation')
        service = SlackService.__new__(SlackService)
        service.terminal_events = None
        service.coordinator, service.event_collector, service.reply_supervisor = Coordinator(), Collector(), None
        service.reply_staging_supervisor = service.preservation = None
        service.acknowledgements = service.control_reply_supervisor = None
        service.question_supervisor = service.question_notice_supervisor = None
        with self.assertRaisesRegex(ValueError, 'invalid observation'): await service.run()
        self.assertTrue(stopped.is_set())
