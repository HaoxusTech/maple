"""CheckBox adapter authenticates and audits isolated-agent event delivery."""

import asyncio
import base64
from contextlib import asynccontextmanager
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditClient, CheckBoxAuditServer
from maple.governance_agent_reviewer import GovernanceAgentReviewer
from maple.governance_remote_session import RemoteGovernanceSession
from maple.governance_requirements_evidence import ApprovedRequirements
from maple.governance_requirements_reference import RequirementsReference
from maple.governance_requirements_snapshot import RequirementsFile, RequirementsSnapshot
from maple.mediation import CapturedFile, ReviewMaterial
from maple.request_binding import BoundRequest
from maple.worker_events import WorkerEventClient, WorkerEventServer
from maple.worker_event_spool import WorkerEventSpool
from maple.worker_service import serve
from test_governance_agent_reviewer import answer, tool, turn
from test_model_relay import Audit
from test_worker_service import Worker


class RemoteGovernanceSessionTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.raw=Audit(); self.audit=AuditLatch(self.raw); self.worker=Worker(); self.received=[]
        self.stop,self.ready,self.terminated=asyncio.Event(),asyncio.Event(),asyncio.Event()
        async def send(_text,correlation):
            self.received.append((_text,correlation))
            for event in (tool('item/started',status='inProgress'),tool('item/completed'),answer(),turn()):
                self.worker.events.put_nowait(event)
            return {'turn':{'id':'turn-1'}}
        self.worker.send=send
        self.task=asyncio.create_task(serve(self.worker,self.root/'input.sock',self.root/'events.sock',self.stop,
            socket_state_directory=self.root/'state',ready=self.ready,socket_gid=os.getgid(),
            input_peer_uid=os.getuid(),event_peer_uid=os.getuid(),governance_events=True))
        await asyncio.wait_for(self.ready.wait(),5)

    async def asyncTearDown(self):
        self.stop.set(); await asyncio.wait_for(self.task,5)

    def session(self,*,uid=None,capture='metadata-v1',review_request_id='request-1'):
        return RemoteGovernanceSession(self.root/'input.sock',self.root/'events.sock',self.audit,
            agent_uid=os.getuid() if uid is None else uid,terminated=self.terminated,
            review_audit_capture=capture,review_request_id=review_request_id)

    async def test_review_consumes_audited_events_before_acknowledgement(self):
        approval=ApprovedRequirements(42,'main','a'*40,'b'*40,'c'*40,7,(100,))
        snapshot=RequirementsSnapshot(approval,'d'*64,(RequirementsFile('policy.md','100644',b'policy'),))
        reference=RequirementsReference.from_snapshot(snapshot); files=(CapturedFile('/workspace/item',b'fixture'),)
        bound=BoundRequest(b'fixture',b'reason','owner@example.org',reference.revision,
                           tuple(item.identity() for item in files),reference.digest())
        material=ReviewMaterial('request-1',bound,snapshot,files); created=[]
        @asynccontextmanager
        async def factory(_snapshot):
            session=self.session(); created.append(session)
            try: yield session
            finally: await session.close()
        result=await GovernanceAgentReviewer(factory,self.audit,timeout=5).review(material)
        self.assertEqual(result,b'{"decision":true,"explaination":"reviewed","mutating":true}')
        self.assertTrue(created[0].closed); self.assertFalse(created[0].failed.is_set())
        kinds=[kind for kind,_ in self.raw.rows]
        self.assertEqual(kinds.count('governance_review_event'),4)
        self.assertGreaterEqual(kinds.count('worker_event_response'),4)
        self.assertEqual(kinds[-1],'governance_review_decision')
        internal=[row for kind,row in self.raw.rows if kind in ('worker_transport_request','worker_transport_response',
                     'worker_event_request','worker_event_response')]
        self.assertTrue(internal)
        self.assertTrue(all(row['review_request_id']=='request-1' and row['content']=='omitted'
                            and 'raw_base64' not in row for row in internal))
        self.assertNotIn('cat policy.md',repr(internal))

    async def test_raw_internal_capture_reconstructs_worker_observations(self):
        approval=ApprovedRequirements(42,'main','a'*40,'b'*40,'c'*40,7,(100,))
        snapshot=RequirementsSnapshot(approval,'d'*64,(RequirementsFile('policy.md','100644',b'policy'),))
        reference=RequirementsReference.from_snapshot(snapshot)
        bound=BoundRequest(b'fixture',b'','owner@example.org',reference.revision,(),reference.digest())
        @asynccontextmanager
        async def factory(_snapshot):
            session=self.session(capture='raw-v1')
            try: yield session
            finally: await session.close()
        await GovernanceAgentReviewer(factory,self.audit,timeout=5,review_audit_capture='raw-v1').review(
            ReviewMaterial('request-1',bound,snapshot,()))
        requests=[row for kind,row in self.raw.rows if kind=='worker_transport_request']
        self.assertTrue(requests)
        self.assertEqual(requests[0]['review_request_id'],'request-1')
        self.assertIn('Evidence JSON:',json.loads(base64.b64decode(requests[0]['raw_base64']))['text'])
        replies=[json.loads(base64.b64decode(row['raw_base64'])) for kind,row in self.raw.rows
                 if kind=='worker_event_response']
        self.assertTrue(any(value.get('event',{}).get('type')=='final_answer' for value in replies))

    async def test_remote_review_omits_large_internal_output_through_audit_socket(self):
        class Sink(Audit):
            async def record(self,kind,raw):
                await super().record(kind,raw)
                return len(self.rows)
        sink=Sink(); path=self.root/'audit.sock'
        server=await CheckBoxAuditServer(AuditLatch(sink),peer_uid=os.getuid()).listen(path)
        self.audit=AuditLatch(CheckBoxAuditClient(path,peer_uid=os.getuid()))
        marker='synthetic-internal-output-7413-'
        async def send(_text,correlation):
            started=tool('item/started',status='inProgress'); completed=tool('item/completed')
            completed[1]['item']['aggregatedOutput']=marker*5000
            for event in (started,completed,answer(),turn()): self.worker.events.put_nowait(event)
            return {'turn':{'id':'turn-1'}}
        self.worker.send=send
        approval=ApprovedRequirements(42,'main','a'*40,'b'*40,'c'*40,7,(100,))
        snapshot=RequirementsSnapshot(approval,'d'*64,(RequirementsFile('policy.md','100644',b'policy'),))
        reference=RequirementsReference.from_snapshot(snapshot)
        bound=BoundRequest(b'fixture',b'','owner@example.org',reference.revision,(),reference.digest())
        @asynccontextmanager
        async def factory(_snapshot):
            session=self.session()
            try: yield session
            finally: await session.close()
        try:
            result=await GovernanceAgentReviewer(factory,self.audit,timeout=5).review(
                ReviewMaterial('request-1',bound,snapshot,()))
            self.assertTrue(json.loads(result)['decision'])
            observations=[row for kind,row in sink.rows if kind=='checkbox_observation']
            payloads=[base64.b64decode(row['raw_base64']) for row in observations]
            self.assertNotIn(marker.encode(),b''.join(payloads))
            self.assertNotIn(base64.b64encode(marker.encode()),b''.join(payloads))
            self.assertLess(sum(map(len,payloads)),32768)
            self.assertFalse(self.audit.failed)
        finally:
            server.close(); await server.wait_closed()

    async def test_invalid_final_can_retry_once_over_the_governance_only_socket(self):
        async def first(_text,correlation):
            for event in (tool('item/started',status='inProgress'),tool('item/completed'),answer('invalid'),turn()):
                self.worker.events.put_nowait(event)
            return {'turn':{'id':'turn-1'}}
        async def retry(correlation):
            self.received.append(('format retry',correlation))
            for event in (answer('{"decision":true,"explaination":"","mutating":true}',turn_id='turn-2'),turn(turn_id='turn-2')):
                self.worker.events.put_nowait(event)
            return {'turn':{'id':'turn-2'}}
        self.worker.send=first; self.worker.governance_format_retry=retry
        approval=ApprovedRequirements(42,'main','a'*40,'b'*40,'c'*40,7,(100,))
        snapshot=RequirementsSnapshot(approval,'d'*64,(RequirementsFile('policy.md','100644',b'policy'),))
        reference=RequirementsReference.from_snapshot(snapshot)
        bound=BoundRequest(b'fixture',b'','owner@example.org',reference.revision,(),reference.digest())
        @asynccontextmanager
        async def factory(_snapshot):
            session=self.session()
            try: yield session
            finally: await session.close()
        result=await GovernanceAgentReviewer(factory,self.audit,timeout=5).review(
            ReviewMaterial('request-1',bound,snapshot,()))
        self.assertEqual(result,b'{"decision":true,"explaination":"","mutating":true}')
        self.assertEqual(len(self.received),1); self.assertEqual(self.received[0][0],'format retry')
        self.assertIn('governance_review_format_retry',[kind for kind,_ in self.raw.rows])

    async def test_wrong_agent_uid_is_rejected_before_input(self):
        session=self.session(uid=os.getuid()+1)
        with self.assertRaises(ValueError): await session.start()
        self.assertTrue(session.failed.is_set())
        self.assertEqual(self.worker.events.qsize(),0)

    async def test_wrong_input_peer_receives_no_review_request(self):
        session=self.session(); await session.start(); session.worker.peer_uid=os.getuid()+1
        with self.assertRaises(Exception): await session.send('private fixture','correlation')
        self.assertEqual(self.received,[])
        with self.assertRaises(ValueError): await session.close()

    async def test_legacy_event_projection_is_refused_before_input(self):
        legacy=await WorkerEventServer(self.worker).listen(self.root/'legacy.sock')
        session=RemoteGovernanceSession(self.root/'input.sock',self.root/'legacy.sock',self.audit,
                                        agent_uid=os.getuid(),terminated=self.terminated)
        try:
            with self.assertRaises(Exception): await session.start()
            self.assertTrue(session.failed.is_set()); self.assertEqual(self.received,[])
        finally:
            legacy.close(); await legacy.wait_closed()

    async def test_unexpected_agent_termination_latches_failure(self):
        session=self.session(); await session.start(); self.terminated.set()
        await asyncio.wait_for(session.failed.wait(),3)
        with self.assertRaises(ValueError): await session.send('fixture','correlation')
        with self.assertRaises(ValueError): await session.close()

    async def test_idle_response_preserves_later_event(self):
        source=WorkerEventClient(self.root/'events.sock',self.audit,principal='fixture',peer_uid=os.getuid())
        with patch('maple.worker_events._IDLE_WAIT',.03):
            self.assertIsNone(await source.next_or_idle())
            self.worker.events.put_nowait(turn())
            envelope=await source.next_or_idle()
            self.assertEqual(envelope['event']['type'],'turn/completed')
            await source.ack(envelope['id'])

    async def test_unprojected_events_do_not_prevent_idle_response(self):
        source=WorkerEventClient(self.root/'events.sock',self.audit,principal='fixture',peer_uid=os.getuid())
        async def produce():
            while True:
                self.worker.events.put_nowait(('item/reasoning/delta',{}))
                await asyncio.sleep(.005)
        producer=asyncio.create_task(produce())
        try:
            with patch('maple.worker_events._IDLE_WAIT',.04):
                self.assertIsNone(await asyncio.wait_for(source.next_or_idle(),.3))
        finally:
            producer.cancel(); await asyncio.gather(producer,return_exceptions=True)

    async def test_acknowledgement_failure_does_not_handoff_event(self):
        session=self.session()
        async def fail(_identifier): raise OSError('fixture acknowledgement failure')
        session.source.ack=fail; await session.start()
        try: await session.send('fixture','correlation')
        except Exception: pass
        await asyncio.wait_for(session.failed.wait(),3)
        self.assertTrue(session.events.empty())
        with self.assertRaises(ValueError): await session.close()

    async def test_local_event_overflow_fails_closed(self):
        session=self.session(); session.events=asyncio.Queue(maxsize=1)
        await session.start()
        try: await session.send('fixture','correlation')
        except Exception: pass
        await asyncio.wait_for(session.failed.wait(),3)
        self.assertEqual(session.events.qsize(),1)
        with self.assertRaises(ValueError): await session.close()

    async def test_native_prompt_and_malformed_tool_are_not_hidden_before_final(self):
        for bad in (('maple/prompt',{'token':'fixture','method':'question','params':{}}),
                    ('item/commandExecution/outputDelta',{'turnId':'turn-1','delta':'missing fields'}),
                    ('item/completed',{'turnId':'turn-1','item':{'type':'commandExecution'}})):
            with self.subTest(event=bad):
                for event in (bad,answer(),turn()): self.worker.events.put_nowait(event)
                session=self.session(); await session.start()
                await asyncio.wait_for(session.failed.wait(),3)
                self.assertTrue(session.events.empty())
                self.assertIn('worker_event_response',[kind for kind,_ in self.raw.rows])
                with self.assertRaises(ValueError): await session.close()
                # Drain the retained failure and later events only to reset this fixture.
                source=WorkerEventClient(self.root/'events.sock',self.audit,principal='fixture',peer_uid=os.getuid())
                for expected in ('governance_failure','final_answer','turn/completed'):
                    envelope=await asyncio.wait_for(source.next(),3)
                    self.assertEqual(envelope['event']['type'],expected)
                    await source.ack(envelope['id'])

    async def test_governance_stream_refuses_a_previously_used_spool(self):
        spool=WorkerEventSpool(self.root/'prior-spool')
        try:
            spool.save(None,'previous-event')
            with self.assertRaises(ValueError): WorkerEventServer(self.worker,spool=spool,governance_mode=True)
        finally: spool.close()


if __name__=='__main__': unittest.main()
