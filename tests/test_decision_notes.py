"""Check agent-authored notes through the real review and audit sequence."""

import asyncio
import base64
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest

from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.checkbox_model import CheckBoxModel
from maple.checkbox_transport import CheckBoxClient, CheckBoxServer
from maple.decision_notes import DecisionNoteClient, DecisionNoteRelay, NoteInvalid, _MAX_FRAME, validate_note
from maple.mediation import EffectUncertain
from maple.model_relay import _encode, _parse, _read, _write
from test_checkbox_transport import Gateway
from test_mediation import CheckBox, Loader


def note():
    return json.dumps({'kind':'decision_note', 'action':'Inspect the report',
        'reason':'Check the relevant evidence', 'evidence':['event-1'],
        'uncertainty':'The source may be stale'}, ensure_ascii=False).encode()


def retrospective(*, status='complete', reason='It answered the request'):
    return json.dumps({'kind':'retrospective', 'summary':'Reviewed the evidence',
        'decisions':[{'action':'Prepared the report','reason':reason,'evidence':['event-1']}],
        'outcome':'Report prepared', 'uncertainties':[], 'status':status}).encode()


class DecisionNoteValidationTest(unittest.TestCase):
    def test_session_end_requires_one_bounded_user_message_id(self):
        self.assertEqual(validate_note(b'{"kind":"session_end","last_message_id":"u-0001"}')['last_message_id'],
                         'u-0001')
        for value in ('u-0000','u-123','u-00000000000000000000','Ev1','',None,1):
            with self.subTest(value=value),self.assertRaises(ValueError):
                validate_note(json.dumps({'kind':'session_end','last_message_id':value}).encode())
        with self.assertRaises(ValueError):
            validate_note(b'{"kind":"session_end","last_message_id":"u-0001","principal":"other"}')

    def test_retrospective_requires_reasons_for_complete_material_decisions(self):
        self.assertEqual(validate_note(retrospective())['status'], 'complete')
        self.assertEqual(validate_note(retrospective(status='incomplete', reason=None))['status'], 'incomplete')
        with self.assertRaises(ValueError): validate_note(retrospective(reason=None))
        with self.assertRaises(ValueError): validate_note(retrospective(reason='  '))

    def test_complete_decisions_need_evidence_but_historical_and_incomplete_notes_remain_readable(self):
        value=json.loads(retrospective())
        value['decisions'][0]['evidence']=[]
        raw=json.dumps(value).encode()
        with self.assertRaises(ValueError): validate_note(raw)
        self.assertEqual(validate_note(raw,legacy=True),value)
        value['status']='incomplete'
        self.assertEqual(validate_note(json.dumps(value).encode())['status'],'incomplete')
        value['status']='complete'
        value['decisions'].append({'action':'Another action','reason':'Another reason','evidence':['event-2']})
        with self.assertRaises(ValueError): validate_note(json.dumps(value).encode())
        value['decisions'][0]['evidence']=['a claim that may not resolve']
        self.assertEqual(validate_note(json.dumps(value).encode())['status'],'complete')
        voluntary=json.loads(note()); voluntary['evidence']=[]
        self.assertEqual(validate_note(json.dumps(voluntary).encode())['kind'],'decision_note')

    def test_retrospective_can_bind_to_one_preservation_goal(self):
        value=json.loads(retrospective()); value['goal_id']='a'*32
        self.assertEqual(validate_note(json.dumps(value).encode())['goal_id'],'a'*32)
        for invalid in ('A'*32,'short',None,1):
            value['goal_id']=invalid
            with self.subTest(goal=invalid),self.assertRaises(ValueError):
                validate_note(json.dumps(value).encode())

    def test_invalid_fields_or_duplicate_keys_are_refused(self):
        for raw in (b'', b'{}', b'{"kind":"decision_note","kind":"retrospective"}',
                    b'{"kind":"decision_note","action":"do","reason":"","evidence":[]}',
                    b'{"kind":"decision_note","action":"do","reason":"why","evidence":[],"principal":"other"}',
                    b'\xff'):
            with self.subTest(raw=raw), self.assertRaises(ValueError): validate_note(raw)


@unittest.skipUnless(hasattr(asyncio, 'start_unix_server'), 'Unix sockets required')
class DecisionNoteRelayTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.journal = AuditJournal(self.root / 'audit')
        self.audit = AuditLatch(self.journal)
        self.gate = CheckBox(); self.gate.raw = b'{"decision":true,"explaination":"","mutating":true}'
        self.relay = DecisionNoteRelay(self.audit, Loader(self.audit), self.gate,
            principal='owner@example.org', session_id='session-1', peer_uid=os.getuid())
        self.path = self.root / 'note.sock'
        self.server = await self.relay.listen(self.path)
        self.client = DecisionNoteClient(self.path, peer_uid=os.getuid())

    async def asyncTearDown(self):
        self.server.close(); await self.server.wait_closed(); await self.journal.close()

    def rows(self):
        return [(seq, kind, json.loads(raw)) for seq, kind, raw in
                self.journal.db.execute('SELECT sequence,kind,raw FROM observations ORDER BY sequence')]

    async def test_exact_note_is_reviewed_then_confirmed_in_trusted_audit(self):
        raw = note(); result = await self.client.record('a'*32, raw)
        self.assertTrue(result['decision'])
        rows = self.rows(); recorded = next((seq, row) for seq, kind, row in rows if kind == 'agent_session_note')
        self.assertEqual(result['audit_sequence'], recorded[0])
        self.assertEqual(recorded[1]['source'], 'sandbox_process')
        self.assertEqual((recorded[1]['principal'], recorded[1]['session_id']), ('owner@example.org','session-1'))
        self.assertEqual(base64.b64decode(recorded[1]['note_base64']), raw)
        material = self.gate.material[0]
        self.assertEqual(material.files[0].content, raw)
        self.assertEqual(material.bound.justification, b'')
        self.assertEqual(json.loads(material.bound.request)['session_id'], 'session-1')
        kinds = [kind for _, kind, _ in rows]
        self.assertLess(kinds.index('checkbox_decision'), kinds.index('agent_session_note'))
        self.assertLess(kinds.index('agent_session_note'), kinds.index('effect_result'))

    async def test_new_uncited_report_is_refused_before_review_and_can_be_marked_incomplete(self):
        value=json.loads(retrospective()); value['decisions'][0]['evidence']=[]
        raw=json.dumps(value).encode()
        with self.assertRaisesRegex(NoteInvalid,'requires evidence'):
            await self.client.record('a'*32,raw)
        self.assertEqual(self.gate.material,[])
        self.assertNotIn('agent_session_note',[kind for _,kind,_ in self.rows()])
        self.assertIn('agent_note_validation_refused',[kind for _,kind,_ in self.rows()])
        value['status']='incomplete'
        result=await self.client.record('b'*32,json.dumps(value).encode())
        self.assertTrue(result['decision'])
        self.assertEqual(len(self.gate.material),1)

    async def test_uncited_candidate_cannot_be_accepted_by_an_older_relay(self):
        observed=[]
        async def older_relay(reader,writer):
            try:
                value=_parse(await _read(reader)); observed.append(value)
                if set(value)=={'note_id','note_base64'}:
                    self.fail('An older relay would accept this uncited report')
                await _write(writer,_encode({'type':'error','reason':'Note recording was not confirmed'}))
            finally:
                writer.close(); await writer.wait_closed()
        path=self.root/'older-relay.sock'
        server=await asyncio.start_unix_server(older_relay,path=str(path))
        value=json.loads(retrospective()); value['decisions'][0]['evidence']=[]
        try:
            with self.assertRaises(EffectUncertain):
                await DecisionNoteClient(path,peer_uid=os.getuid()).record('d'*32,json.dumps(value).encode())
            self.assertEqual(len(observed),1)
            self.assertIs(observed[0]['retry_only'],True)
            self.assertEqual(set(observed[0]),{'note_id','note_base64','retry_only'})
        finally:
            server.close(); await server.wait_closed()

    async def test_audit_failure_during_validation_does_not_confirm_refusal(self):
        class FailingWriter:
            async def record(inner,kind,raw):
                if kind=='agent_note_validation_refused': raise OSError('fixture audit failure')
                return await self.journal.record(kind,raw)
        audit=AuditLatch(FailingWriter())
        relay=DecisionNoteRelay(audit,Loader(audit),self.gate,principal='owner@example.org',
                                session_id='session-1',peer_uid=os.getuid())
        path=self.root/'failing-validation.sock'; server=await relay.listen(path)
        value=json.loads(retrospective()); value['decisions'][0]['evidence']=[]
        try:
            with self.assertRaises(EffectUncertain):
                await DecisionNoteClient(path,peer_uid=os.getuid()).record('e'*32,json.dumps(value).encode())
            self.assertTrue(audit.failed)
            self.assertEqual(self.gate.material,[])
            self.assertNotIn('agent_session_note',[kind for _,kind,_ in self.rows()])
        finally:
            server.close(); await server.wait_closed()

    async def test_command_reports_missing_evidence_without_claiming_an_uncertain_effect(self):
        value=json.loads(retrospective()); value['decisions'][0]['evidence']=[]
        process=await asyncio.create_subprocess_exec(sys.executable,'-m','scripts.decision_note',
            '--socket',str(self.path),'--peer-uid',str(os.getuid()),'--note-id','f'*32,
            stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        output,error=await asyncio.wait_for(process.communicate(json.dumps(value).encode()),5)
        self.assertEqual(process.returncode,2)
        self.assertEqual(output,b'')
        self.assertIn(b'requires evidence',error)
        self.assertNotIn(b'not confirmed',error)
        self.assertEqual(self.gate.material,[])

    async def test_denial_records_no_accepted_note(self):
        self.gate.raw = b'{"decision":false,"explaination":"Policy denied the note","mutating":true}'
        result = await self.client.record('b'*32, note())
        self.assertFalse(result['decision']); self.assertEqual(result['reason'], 'Policy denied the note')
        self.assertNotIn('agent_session_note', [kind for _, kind, _ in self.rows()])

    async def test_rejection_without_reason_fails_closed(self):
        self.gate.raw = b'{"decision":false,"explaination":"","mutating":true}'
        result = await self.client.record('b'*32, note())
        self.assertFalse(result['decision']); self.assertIn('invalid', result['reason'])
        self.assertNotIn('agent_session_note', [kind for _, kind, _ in self.rows()])

    async def test_retrospective_uses_same_bound_path(self):
        raw = retrospective(); result = await self.client.record('c'*32, raw)
        recorded = next(row for _, kind, row in self.rows() if kind == 'agent_session_note')
        self.assertTrue(result['decision']); self.assertEqual(recorded['kind'], 'retrospective')
        self.assertEqual(base64.b64decode(recorded['note_base64']), raw)

    async def test_session_end_is_not_accepted_without_a_trusted_session_ledger(self):
        raw=b'{"kind":"session_end","last_message_id":"u-0001"}'
        with self.assertRaises(EffectUncertain): await self.client.record('f'*32,raw)
        self.assertNotIn('agent_session_note',[kind for _,kind,_ in self.rows()])

    async def test_native_session_is_reviewed_and_rechecked_before_recording(self):
        thread='abcdef00-0000-4000-8000-000000000001'
        current=[thread]
        async def session(): return current[0]
        self.relay.session_resolver=session
        self.assertTrue((await self.client.record('7'*32,note()))['decision'])
        self.assertEqual(self.gate.material[-1].native_session_id,thread)
        self.assertNotIn('native_session_id',next(row for _,kind,row in self.rows() if kind=='agent_request'))
        original=self.gate.review
        async def change(material):
            result=await original(material)
            current[0]='abcdef00-0000-4000-8000-000000000002'
            return result
        self.gate.review=change
        with self.assertRaises(EffectUncertain): await self.client.record('8'*32,note())
        self.assertEqual(sum(kind=='agent_session_note' for _,kind,_ in self.rows()),1)

    async def test_note_reaches_remote_checkbox_with_exact_evidence(self):
        gateway=Gateway(); gateway.result=b'{"decision":true,"explaination":"","mutating":true}'
        loader=Loader(self.audit)
        checkbox=CheckBoxServer(CheckBoxModel(gateway,self.audit,model='fixture'),loader,self.audit,
                                peer_uid=os.getuid())
        path=self.root/'checkbox.sock'; server=await checkbox.listen(path)
        try:
            self.relay.checkbox=CheckBoxClient(path,self.audit,peer_uid=os.getuid())
            raw=note(); self.assertTrue((await self.client.record('2'*32,raw))['decision'])
            evidence=json.loads(gateway.calls[0]['messages'][1]['content'])
            self.assertEqual(evidence['files'][0]['content'],raw.decode())
            self.assertEqual(json.loads(evidence['request'])['session_id'],'session-1')
            self.assertEqual(evidence['justification'],'')
        finally:
            server.close(); await server.wait_closed()

    async def test_forged_envelope_and_wrong_peer_never_reach_review(self):
        reader, writer = await asyncio.open_unix_connection(self.path)
        try:
            await _write(writer, _encode({'note_id':'d'*32, 'note_base64':base64.b64encode(note()).decode(),
                                         'session_id':'other'}))
            await reader.read()
        finally:
            writer.close(); await writer.wait_closed()
        self.assertEqual(self.gate.material, [])
        self.relay.peer_uid = os.getuid() + 1
        with self.assertRaises(EffectUncertain): await self.client.record('e'*32, note())
        self.assertEqual(self.gate.material, [])
        self.assertIn('agent_note_peer_refused', [kind for _, kind, _ in self.rows()])

    async def test_oversized_frame_is_refused_without_latching_audit(self):
        reader, writer = await asyncio.open_unix_connection(self.path)
        writer.write(struct.pack('!I', _MAX_FRAME + 1)); await writer.drain()
        await reader.read()
        writer.close(); await writer.wait_closed()
        self.assertFalse(self.audit.failed)
        self.assertEqual(self.gate.material, [])
        self.assertIn('agent_note_partial', [kind for _, kind, _ in self.rows()])
        self.assertTrue((await self.client.record('1'*32, note()))['decision'])

    async def test_failed_audit_never_confirms_a_note(self):
        class FailingWriter:
            async def record(inner, kind, raw):
                if kind == 'agent_session_note': raise OSError('fixture audit failure')
                return await self.journal.record(kind, raw)
        audit = AuditLatch(FailingWriter())
        relay = DecisionNoteRelay(audit, Loader(audit), self.gate, principal='owner@example.org',
                                  session_id='session-1', peer_uid=os.getuid())
        path = self.root/'failing.sock'; server = await relay.listen(path)
        try:
            with self.assertRaises(EffectUncertain):
                await DecisionNoteClient(path,peer_uid=os.getuid()).record('a'*32, note())
            self.assertTrue(audit.failed)
            self.assertNotIn('agent_session_note', [kind for _, kind, _ in self.rows()])
        finally:
            server.close(); await server.wait_closed()

    async def test_disconnected_submitter_may_leave_a_record_for_reconciliation(self):
        _, writer = await asyncio.open_unix_connection(self.path)
        await _write(writer, _encode({'note_id':'9'*32,'note_base64':base64.b64encode(note()).decode()}))
        writer.close(); await writer.wait_closed()
        async with asyncio.timeout(3):
            while not any(kind=='agent_session_note' for _,kind,_ in self.rows()):
                await asyncio.sleep(.01)
        retained=next(row for _,kind,row in self.rows() if kind=='agent_session_note')
        self.assertEqual(retained['note_id'],'9'*32)

    async def test_command_submits_stable_id_without_printing_note_content(self):
        process = await asyncio.create_subprocess_exec(sys.executable, '-m', 'scripts.decision_note',
            '--socket', str(self.path), '--peer-uid', str(os.getuid()), '--note-id', 'f'*32,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        output, error = await asyncio.wait_for(process.communicate(note()), 5)
        self.assertEqual(process.returncode, 0)
        self.assertEqual(json.loads(output)['note_id'], 'f'*32)
        self.assertNotIn(b'Check the relevant evidence', output + error)


if __name__ == '__main__': unittest.main()
