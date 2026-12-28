"""First-party checks for CheckBox observations in trusted audit storage."""

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest

from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditClient, CheckBoxAuditServer, CheckBoxAuditUnavailable
from maple.checkbox_model import CheckBoxModel, CheckBoxUnavailable
from maple.checkbox_transport import CheckBoxClient, CheckBoxServer, CheckBoxTransportError
from maple.mediation import ReviewMaterial
from maple.request_binding import BoundRequest
from maple.rules_snapshot import RulesSnapshot
from maple.worker_transport import _read, _write


class Loader:
    def __init__(self,audit,rules): self.audit,self.rules=audit,rules
    async def load_current(self): return self.rules


class Gateway:
    def __init__(self): self.calls=0
    async def complete(self,raw):
        self.calls+=1
        return json.dumps({'choices':[{'finish_reason':'stop','message':{'role':'assistant',
            'content':'{"decision":true,"explaination":"fixture approval","mutating":true}'}}]}).encode()


class CheckBoxAuditTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.journal=AuditJournal(self.root/'audit'); self.inkbox_audit=AuditLatch(self.journal)
        self.path=self.root/'audit.sock'
        self.endpoint=CheckBoxAuditServer(self.inkbox_audit,peer_uid=os.getuid())
        self.server=await self.endpoint.listen(self.path)
        self.client=CheckBoxAuditClient(self.path,peer_uid=os.getuid())

    async def asyncTearDown(self):
        self.server.close(); await self.server.wait_closed(); await self.journal.close()

    async def test_raw_binary_observation_is_persisted_before_acknowledgement(self):
        raw=b'sensitive\x00bytes\xff'
        sequence=await self.client.record('fixture_event',raw)
        rows=self.journal.db.execute('SELECT sequence,kind,raw FROM observations ORDER BY sequence').fetchall()
        self.assertEqual([kind for _,kind,_ in rows],['checkbox_observation','checkbox_audit_result'])
        self.assertEqual(sequence,rows[0][0])
        captured=json.loads(rows[0][2])
        self.assertEqual((captured['uid'],captured['kind']),(os.getuid(),'fixture_event'))
        self.assertEqual(base64.b64decode(captured['raw_base64']),raw)

    async def test_maximum_escaped_reply_fits_the_real_audit_transport(self):
        from maple.slack_ingress import extract
        from maple.slack_presentation import MAX_RESPONSE_BYTES
        from maple.slack_reply_outbox import SlackReplyOutbox
        from test_slack_reply_outbox import frame
        outbox=SlackReplyOutbox(self.root/'reply',AuditLatch(self.client),principal='owner@example.org',
                                team_id='T1',bot_id='B1')
        try:
            request=extract(frame(),team_id='T1',bot_id='B1')
            job=await outbox.enqueue(request=request,worker_event_id='worker-1',event_ids=['event:one'],
                                     text='\x01'*MAX_RESPONSE_BYTES)
            self.assertEqual((await outbox.begin_next())['job_id'],job)
        finally:
            outbox.close()

    async def test_invalid_envelope_remains_available_for_reconciliation(self):
        raw=b'{"id":"invalid","kind":"fixture","raw_base64":"dGVzdA=="}'
        reader,writer=await asyncio.open_unix_connection(self.path)
        try:
            await _write(writer,raw)
            self.assertEqual(await _read(reader),b'\x00')
        finally:
            writer.close(); await writer.wait_closed()
        rows=self.journal.db.execute('SELECT kind,raw FROM observations ORDER BY sequence').fetchall()
        self.assertEqual([kind for kind,_ in rows],['checkbox_audit_invalid_request','checkbox_audit_failure'])
        self.assertEqual(base64.b64decode(json.loads(rows[0][1])['raw_base64']),raw)

    async def test_interrupted_request_retains_its_observed_prefix(self):
        _,writer=await asyncio.open_unix_connection(self.path)
        partial=struct.pack('!I',64)+b'partial observation'
        writer.write(partial); await writer.drain()
        writer.close(); await writer.wait_closed()
        async with asyncio.timeout(5):
            while not self.journal.db.execute("SELECT count(*) FROM observations WHERE kind='checkbox_audit_partial'").fetchone()[0]:
                await asyncio.sleep(.01)
        raw=self.journal.db.execute("SELECT raw FROM observations WHERE kind='checkbox_audit_partial'").fetchone()[0]
        self.assertEqual(base64.b64decode(json.loads(raw)['raw_base64']),partial)

    async def test_wrong_peers_and_invalid_observations_fail_closed(self):
        self.client.peer_uid=os.getuid()+1
        with self.assertRaises(CheckBoxAuditUnavailable): await self.client.record('fixture',b'data')
        self.client.peer_uid=os.getuid(); self.endpoint.peer_uid=os.getuid()+1
        with self.assertRaises(CheckBoxAuditUnavailable): await self.client.record('fixture',b'data')
        with self.assertRaises(ValueError): await self.client.record('Bad Kind',b'data')
        with self.assertRaises(ValueError): await self.client.record('fixture','not bytes')
        self.assertEqual(self.journal.db.execute("SELECT COUNT(*) FROM observations WHERE kind='checkbox_observation'").fetchone()[0],0)

    async def test_lost_outcome_latches_both_sides_after_possible_append(self):
        class Failure:
            async def record(inner,kind,raw):
                if kind=='checkbox_audit_result': raise OSError('fixture audit failure')
                return await self.journal.record(kind,raw)
        self.server.close(); await self.server.wait_closed(); self.path.unlink()
        failed_audit=AuditLatch(Failure())
        self.server=await CheckBoxAuditServer(failed_audit,peer_uid=os.getuid()).listen(self.path)
        client=AuditLatch(self.client)
        with self.assertRaises(CheckBoxAuditUnavailable): await client.record('fixture',b'data')
        self.assertTrue(failed_audit.failed); self.assertTrue(client.failed)
        self.assertEqual(self.journal.db.execute("SELECT COUNT(*) FROM observations WHERE kind='checkbox_observation'").fetchone()[0],1)
        with self.assertRaises(OSError): await client.record('fixture',b'again')

    async def test_partial_acknowledgement_is_exposed_as_unconfirmed(self):
        self.server.close(); await self.server.wait_closed(); self.path.unlink()
        async def interrupted(reader,writer):
            await _read(reader); writer.write(struct.pack('!I',20)+b'partial'); await writer.drain()
            writer.close(); await writer.wait_closed()
        self.server=await asyncio.start_unix_server(interrupted,path=str(self.path))
        with self.assertRaises(CheckBoxAuditUnavailable) as raised: await self.client.record('fixture',b'data')
        self.assertEqual(raised.exception.partial,struct.pack('!I',20)+b'partial')

    async def test_real_checkbox_adapter_records_its_observations_in_inkbox(self):
        remote=AuditLatch(self.client); raw=b'fixture rules'
        rules=RulesSnapshot('a'*40,'b'*40,hashlib.sha256(raw).hexdigest(),raw)
        gateway=Gateway(); reviewer=CheckBoxModel(gateway,remote,model='fixture')
        check=await CheckBoxServer(reviewer,Loader(remote,rules),remote,peer_uid=os.getuid()).listen(self.root/'check.sock')
        try:
            client=CheckBoxClient(self.root/'check.sock',self.inkbox_audit,peer_uid=os.getuid())
            bound=BoundRequest(b'request',b'agent reason','owner@example.org',rules.revision,())
            self.assertTrue(json.loads(await client.review(ReviewMaterial('fixture',bound,rules,())))['decision'])
            rows=self.journal.db.execute("SELECT raw FROM observations WHERE kind='checkbox_observation'").fetchall()
            kinds=[json.loads(row[0])['kind'] for row in rows]
            self.assertIn('checkbox_server_request',kinds)
            self.assertIn('governor_model_request',kinds)
            self.assertIn('governor_model_response',kinds)
            self.assertIn('checkbox_server_response',kinds)
            self.assertEqual(gateway.calls,1)
        finally:
            check.close(); await check.wait_closed()

    async def test_reasoning_fragments_stay_excluded_through_nested_audit_transport(self):
        marker=b'fixture-hidden-reasoning'
        class HiddenGateway:
            async def complete(inner,raw):
                return json.dumps({'choices':[{'finish_reason':'stop','message':{'role':'assistant',
                    'content':'{"decision":true,"explaination":"fixture","mutating":true}',
                    'reasoning_content':marker.decode()}}]}).encode()
        remote=AuditLatch(self.client); rules_raw=b'fixture rules'
        rules=RulesSnapshot('a'*40,'b'*40,hashlib.sha256(rules_raw).hexdigest(),rules_raw)
        bound=BoundRequest(b'request',b'reason','owner@example.org',rules.revision,())
        reviewer=CheckBoxModel(HiddenGateway(),remote,model='fixture')
        with self.assertRaises(CheckBoxUnavailable):
            await reviewer.review(ReviewMaterial('fixture',bound,rules,()))
        rows=self.journal.db.execute('SELECT kind,raw FROM observations').fetchall()
        def inspect(raw,depth=0):
            self.assertNotIn(marker,raw)
            if depth>5: return
            try: value=json.loads(raw)
            except (ValueError,UnicodeError): return
            if isinstance(value,dict):
                for key,item in value.items():
                    if key.endswith('_base64') and isinstance(item,str):
                        inspect(base64.b64decode(item,validate=True),depth+1)
        for _,raw in rows: inspect(raw)
        observations=[json.loads(raw) for kind,raw in rows if kind=='checkbox_observation']
        self.assertIn('governor_model_response_excluded',[row['kind'] for row in observations])
