"""Check trusted retention before worker event acknowledgement."""

import asyncio
import json
from pathlib import Path
import tempfile
import unittest

from maple.audit_latch import AuditLatch
from maple.worker_event_contract import EventConflict
from maple.worker_event_inbox import WorkerEventInbox
from maple.worker_events import WorkerEventClient, WorkerEventServer


class Audit:
    def __init__(self): self.rows, self.fail = [], None
    async def record(self, kind, raw):
        if kind == self.fail: raise OSError('audit unavailable')
        self.rows.append((kind, json.loads(raw)))


class Worker:
    def __init__(self): self.events = asyncio.Queue()


@unittest.skipUnless(hasattr(asyncio, 'start_unix_server'), 'Unix sockets required')
class WorkerEventInboxTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(self.temporary); self.worker = Worker(); self.raw = Audit(); self.audit = AuditLatch(self.raw)
        self.source = WorkerEventServer(self.worker)
        self.server = await self.source.listen(self.root/'events.sock')
        self.client = WorkerEventClient(self.root/'events.sock', self.audit, principal='owner@example.test')
        self.inbox = WorkerEventInbox(self.root/'inbox', self.audit, principal='owner@example.test')

    async def asyncTearDown(self):
        self.inbox.close(); self.server.close(); await self.server.wait_closed()

    async def test_ack_failure_retains_event_and_duplicate_is_deduplicated_after_restart(self):
        self.worker.events.put_nowait(('item/completed', {'turnId':'turn', 'item':{
            'type':'agentMessage', 'phase':'final_answer', 'text':'exact Ω\n'}}))
        original_ack = self.client.ack
        async def lost_ack(event_id): raise OSError('ack not confirmed')
        self.client.ack = lost_ack
        with self.assertRaises(OSError): await self.inbox.receive(self.client)
        retained = self.inbox.pending()
        self.assertEqual(retained[0]['event']['text'], 'exact Ω\n')
        self.inbox.close()
        self.inbox = WorkerEventInbox(self.root/'inbox', self.audit, principal='owner@example.test')
        self.client.ack = original_ack
        self.assertEqual(await self.inbox.receive(self.client), retained[0])
        self.assertEqual(self.inbox.pending(), retained)
        self.inbox.processed(retained[0]['id'])
        self.assertEqual(self.inbox.pending(), [])
        self.inbox.close()
        self.inbox = WorkerEventInbox(self.root/'inbox', self.audit, principal='owner@example.test')
        self.assertEqual(self.inbox.pending(), [])

    async def test_audit_failure_does_not_acknowledge(self):
        self.worker.events.put_nowait(('turn/started', {'turn':{'id':'one'}}))
        self.raw.fail = 'worker_event_response'
        with self.assertRaises(OSError): await self.inbox.receive(self.client)
        self.assertEqual(self.inbox.pending(), [])
        replacement = WorkerEventClient(self.root/'events.sock', AuditLatch(Audit()), principal='owner@example.test')
        self.assertEqual((await replacement.next())['event']['turn_id'], 'one')

    async def test_conflicting_id_is_retained_in_audit_and_not_acknowledged(self):
        self.worker.events.put_nowait(('turn/started', {'turn':{'id':'one'}}))
        event = await self.inbox.receive(self.client)
        self.source.pending = {'id':event['id'], 'event':{'type':'turn/started','turn_id':'different'}}
        with self.assertRaises(EventConflict): await self.inbox.receive(self.client)
        self.assertEqual(self.inbox.pending(), [event])
        self.assertEqual(self.source.pending['event']['turn_id'], 'different')
        self.assertGreaterEqual(sum(kind == 'worker_event_response' for kind, _ in self.raw.rows), 3)

    async def test_source_principal_and_single_owner_are_enforced(self):
        wrong = WorkerEventClient(self.root/'events.sock', self.audit, principal='other@example.test')
        with self.assertRaises(ValueError): await self.inbox.receive(wrong)
        with self.assertRaises(BlockingIOError):
            WorkerEventInbox(self.root/'inbox', self.audit, principal='owner@example.test')
        with self.assertRaises(KeyError): self.inbox.processed('unknown')
        with self.assertRaises(ValueError): self.inbox.pending(limit=0)

    async def test_retained_final_lookup_is_principal_scoped_after_restart(self):
        self.worker.events.put_nowait(('item/completed', {'turnId':'turn', 'item':{
            'type':'agentMessage','phase':'final_answer','text':'done'}}))
        event=await self.inbox.receive(self.client)
        self.assertTrue(self.inbox.has_final('turn'))
        self.inbox.processed(event['id']); self.inbox.close()
        self.inbox=WorkerEventInbox(self.root/'inbox',self.audit,principal='other@example.test')
        self.assertFalse(self.inbox.has_final('turn'))
        self.inbox.close()
        self.inbox=WorkerEventInbox(self.root/'inbox',self.audit,principal='owner@example.test')
        self.assertTrue(self.inbox.has_final('turn'))

    async def test_output_batches_are_principal_scoped_after_restart(self):
        events=[]
        for text in ('one','two'):
            self.worker.events.put_nowait(('item/commandExecution/outputDelta',{
                'threadId':'thread','turnId':'turn','itemId':'command','delta':text}))
            events.append(await self.inbox.receive(self.client))
        ids=tuple(event['id'] for event in events)
        batch=self.inbox.claim_output_batch(ids[0],lambda _:True)
        self.assertEqual(batch['event_ids'],ids); self.assertEqual(batch['text'],'onetwo')
        self.inbox.close(); self.inbox=WorkerEventInbox(self.root/'inbox',self.audit,principal='other@example.test')
        self.assertIsNone(self.inbox.output_batch(ids[0]))
        with self.assertRaises(KeyError): self.inbox.processed_many(ids)
        self.inbox.close(); self.inbox=WorkerEventInbox(self.root/'inbox',self.audit,principal='owner@example.test')
        self.assertEqual(self.inbox.output_batch(ids[1])['event_ids'],ids)
        self.assertEqual(len(self.inbox.pending()),2)

    async def test_positions_survive_processing_and_are_principal_scoped(self):
        events=[]
        for text in ('one','two'):
            self.worker.events.put_nowait(('item/commandExecution/outputDelta',{
                'threadId':'thread','turnId':'turn','itemId':'command','delta':text}))
            events.append(await self.inbox.receive(self.client))
        first,second=(event['id'] for event in events)
        self.assertLess(self.inbox.position(first),self.inbox.position(second))
        self.inbox.processed(first); position=self.inbox.position(first)
        self.inbox.close(); self.inbox=WorkerEventInbox(self.root/'inbox',self.audit,principal='other@example.test')
        self.assertIsNone(self.inbox.position(first))
        self.inbox.close(); self.inbox=WorkerEventInbox(self.root/'inbox',self.audit,principal='owner@example.test')
        self.assertEqual(self.inbox.position(first),position)
        self.assertIsNone(self.inbox.position('missing'))
