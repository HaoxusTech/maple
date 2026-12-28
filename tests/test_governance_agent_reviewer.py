"""Governance decisions require a completed, bound native review."""

import asyncio
import base64
import hashlib
from contextlib import asynccontextmanager
from dataclasses import replace
import json
import os
from pathlib import Path
import tempfile
import unittest

from maple.audit_latch import AuditLatch
from maple.checkbox_model import CheckBoxUnavailable
from maple.governance_agent_reviewer import GovernanceAgentReviewer, _readable_session_context
from maple.governance_evidence_tool import GovernanceEvidenceClient, GovernanceEvidenceServer, ReviewEvidence
from maple.governance_requirements_evidence import ApprovedRequirements
from maple.governance_requirements_reference import RequirementsReference
from maple.governance_requirements_snapshot import RequirementsFile, RequirementsSnapshot, _snapshot_manifest
from maple.live import NativeSession
from maple.mediation import CapturedFile, ReviewMaterial
from maple.model_relay import _encode, _read, _write
from maple.request_binding import BoundRequest
from maple.session_audit_history import SessionAuditSnapshot
from maple.session_review_context import SessionReviewBinder
from test_model_relay import Audit
from test_session_audit_history import event, numbered_note


class Session:
    def __init__(self,events,*,overflow=False,transient_failure=False,retry_events=None,retry_turn='turn-2'):
        self.events=asyncio.Queue(maxsize=len(events) if overflow else 0)
        self.events_to_send,self.prompt=events,None
        self.failed,self.ready=asyncio.Event(),asyncio.Event()
        self.failure=None; self.overflow=overflow; self.transient_failure=transient_failure
        self.retry_events=retry_events; self.retry_turn=retry_turn; self.retries=0
    async def start(self): pass
    async def send(self,prompt,correlation):
        self.prompt,self.correlation=prompt,correlation
        for event in self.events_to_send: self.events.put_nowait(event)
        if self.overflow: NativeSession.publish(self,'fixture/overflow',{})
        if self.transient_failure:
            self.failed.set(); await asyncio.sleep(0); self.failed.clear()
        return {'turn':{'id':'turn-1'}}

    async def governance_format_retry(self,correlation):
        self.retries+=1
        if self.retry_events is None: raise ValueError('Retry not configured')
        for event in self.retry_events: self.events.put_nowait(event)
        return {'turn':{'id':self.retry_turn}}


def turn(status='completed',turn_id='turn-1'):
    return ('turn/completed',{'turn':{'id':turn_id,'status':status}})


def answer(text='{"decision":true,"explaination":"reviewed","mutating":true}',turn_id='turn-1'):
    return ('item/completed',{'turnId':turn_id,'item':{'type':'agentMessage','phase':'final_answer','text':text}})


def tool(method,*,status='completed',exit_code=0):
    return (method,{'threadId':'thread-1','turnId':'turn-1','item':{'id':'tool-1','type':'commandExecution',
                   'command':'cat policy.md','status':status,'exitCode':exit_code,'aggregatedOutput':'fixture'}})


class GovernanceAgentReviewerTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        approval=ApprovedRequirements(42,'main','a'*40,'b'*40,'c'*40,7,(100,))
        self.snapshot=RequirementsSnapshot(approval,'d'*64,(RequirementsFile('policy.md','100644',b'policy'),))
        self.snapshot=replace(self.snapshot,manifest_sha256=_snapshot_manifest(self.snapshot))
        reference=RequirementsReference.from_snapshot(self.snapshot)
        files=(CapturedFile('/workspace/item',b'\x00secret\xff'),)
        bound=BoundRequest(b'exact request',b'exact justification','owner@example.org',reference.revision,
                           tuple(item.identity() for item in files),reference.digest())
        self.material=ReviewMaterial('request-1',bound,self.snapshot,files)
        self.store=Audit(); self.audit=AuditLatch(self.store); self.closed=False; self.session=None

    def reviewer(self,events,*,overflow=False,transient_failure=False,retry_events=None,retry_turn='turn-2',**settings):
        @asynccontextmanager
        async def factory(snapshot):
            self.assertIs(snapshot,self.snapshot)
            self.session=Session(events,overflow=overflow,transient_failure=transient_failure,
                                 retry_events=retry_events,retry_turn=retry_turn)
            try: yield self.session
            finally: self.closed=True
        return GovernanceAgentReviewer(factory,self.audit,**settings)

    async def test_completed_tool_and_valid_final_decision_are_audited(self):
        reviewer=self.reviewer([tool('item/started',status='inProgress'),tool('item/completed'),answer(),turn()])
        result=await reviewer.review(self.material)
        self.assertEqual(result,b'{"decision":true,"explaination":"reviewed","mutating":true}')
        self.assertTrue(self.closed)
        evidence=json.loads(self.session.prompt.split('Evidence JSON:\n',1)[1])
        self.assertEqual(base64.b64decode(evidence['request_base64']),b'exact request')
        self.assertEqual(base64.b64decode(evidence['files'][0]['content_base64']),b'\x00secret\xff')
        kinds=[kind for kind,_ in self.store.rows]
        self.assertEqual(kinds.count('governance_review_event'),4)
        request=next(row for kind,row in self.store.rows if kind=='governance_review_request')
        self.assertEqual((request['capture_policy'],request['content']),('metadata-v1','omitted'))
        self.assertNotIn('prompt_base64',request)
        self.assertEqual(request['sha256'],hashlib.sha256(self.session.prompt.encode()).hexdigest())
        events=[row for kind,row in self.store.rows if kind=='governance_review_event']
        self.assertTrue(all(row['content']=='omitted' and 'event_base64' not in row for row in events))
        self.assertIn('commandExecution',[row.get('tool_type') for row in events])
        self.assertNotIn('cat policy.md',repr(events))
        self.assertEqual(kinds[-1],'governance_review_decision')

    async def test_raw_review_capture_is_opt_in_and_preserves_original_observations(self):
        reviewer=self.reviewer([tool('item/started',status='inProgress'),tool('item/completed'),answer(),turn()],
                               review_audit_capture='raw-v1')
        await reviewer.review(self.material)
        request=next(row for kind,row in self.store.rows if kind=='governance_review_request')
        self.assertEqual(base64.b64decode(request['prompt_base64']),self.session.prompt.encode())
        events=[row for kind,row in self.store.rows if kind=='governance_review_event']
        self.assertTrue(all(row['content']=='raw' for row in events))
        commands=[json.loads(base64.b64decode(row['event_base64'])) for row in events]
        self.assertTrue(any(item.get('params',{}).get('item',{}).get('command')=='cat policy.md' for item in commands))

    def test_invalid_review_capture_policy_is_rejected(self):
        with self.assertRaises(ValueError): self.reviewer([],review_audit_capture='invalid')

    async def test_review_accepts_request_without_a_justification(self):
        material=replace(self.material,bound=replace(self.material.bound,justification=b''))
        reviewer=self.reviewer([tool('item/started',status='inProgress'),tool('item/completed'),
                                answer('{"decision":true,"explaination":"","mutating":true}'),turn()])
        self.assertEqual(await reviewer.review(material),b'{"decision":true,"explaination":"","mutating":true}')
        evidence=json.loads(self.session.prompt.split('Evidence JSON:\n',1)[1])
        self.assertEqual(evidence['justification_base64'],'')
        self.assertEqual(evidence['request_digest'],material.bound.digest())

    async def test_native_review_input_is_not_duplicated_as_a_governance_event(self):
        native_input=('item/completed',{'threadId':'thread-1','turnId':'turn-1','item':{
            'type':'userMessage','id':'input-1','content':[{'type':'text','text':'review input'}]}})
        reviewer=self.reviewer([native_input,answer('{"decision":false,"explaination":"fixture","mutating":false}'),turn()])
        self.assertEqual(await reviewer.review(self.material),b'{"decision":false,"explaination":"fixture","mutating":false}')
        self.assertEqual([kind for kind,_ in self.store.rows].count('governance_review_event'),2)

    async def test_approved_workspace_agents_guidance_is_in_review_input(self):
        snapshot=replace(self.snapshot,files=self.snapshot.files+(
            RequirementsFile('AGENTS.md','100644',b'Fixture review SOP: inspect the requirements.\n'),))
        snapshot=replace(snapshot,manifest_sha256=_snapshot_manifest(snapshot))
        reference=RequirementsReference.from_snapshot(snapshot)
        material=replace(self.material,rules=snapshot,bound=replace(self.material.bound,
                                                                    rules_identity=reference.digest()))
        @asynccontextmanager
        async def factory(_snapshot):
            self.session=Session([answer('{"decision":false,"explaination":"fixture","mutating":true}'),turn()])
            yield self.session
        await GovernanceAgentReviewer(factory,self.audit).review(material)
        evidence=json.loads(self.session.prompt.split('Evidence JSON:\n',1)[1])
        self.assertEqual(evidence['workspace_agents_md'],'Fixture review SOP: inspect the requirements.\n')
        self.assertIn('Follow applicable instructions',self.session.prompt)

    async def test_scoped_evidence_requires_the_complete_bound_request_for_approval(self):
        for mode in ('none','partial','unacknowledged','request_only','empty_requirements','complete'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temporary:
                path=Path(temporary)/'evidence.sock'; sessions=[]
                @asynccontextmanager
                async def factory(snapshot, *, evidence):
                    listener=GovernanceEvidenceServer(evidence,self.audit,peer_uid=os.getuid())
                    server=await listener.listen(path)
                    class EvidenceSession(Session):
                        async def send(inner,prompt,correlation):
                            client=GovernanceEvidenceClient(path,peer_uid=os.getuid())
                            if mode in ('request_only','empty_requirements','complete'):
                                self.assertEqual(await client.read_all('request',binding=self.material.bound.digest()),
                                                 self.material.bound.request)
                                if mode in ('empty_requirements','complete'):
                                    await client.requirements_page('policy.md',6 if mode=='empty_requirements' else 0,
                                                                   binding=self.material.bound.digest(),
                                                                   review_binding=evidence.review_binding)
                            elif mode=='partial':
                                await client.call({'operation':'read','key':'request','offset':0,'length':1})
                            elif mode=='unacknowledged':
                                reader,writer=await asyncio.open_unix_connection(path)
                                await _write(writer,_encode({'operation':'read','key':'request','offset':0,
                                                             'length':len(self.material.bound.request)}))
                                await _read(reader)
                                writer.close(); await writer.wait_closed()
                                await client.requirements_page('policy.md',0,binding=self.material.bound.digest(),
                                                               review_binding=evidence.review_binding)
                            return await super().send(prompt,correlation)
                    session=EvidenceSession([tool('item/started',status='inProgress'),tool('item/completed'),
                        answer('{"decision":true,"explaination":"","mutating":true}'),turn()])
                    sessions.append(session)
                    try: yield session
                    finally: server.close(); await server.wait_closed()
                factory.supports_bound_evidence=True
                reviewer=GovernanceAgentReviewer(factory,self.audit)
                if mode=='complete':
                    self.assertEqual(await reviewer.review(self.material),b'{"decision":true,"explaination":"","mutating":true}')
                else:
                    with self.assertRaises(CheckBoxUnavailable): await reviewer.review(self.material)
                    failure=[value for kind,value in self.store.rows if kind=='governance_review_failure'][-1]
                    self.assertEqual(failure['reason_code'],
                                     'requirements_not_delivered' if mode in ('request_only','empty_requirements')
                                     else 'request_not_delivered')
                prompt=sessions[0].prompt
                self.assertIn('maple-review-evidence',prompt)
                self.assertIn('window --offset 0',prompt)
                self.assertIn('requirements-list',prompt)
                self.assertIn('requirements-page --path=policy.md --offset 0',prompt)
                self.assertIn('The evidence key `request` names the operation under review',prompt)
                self.assertIn('use requirements-page only for paths returned by requirements-list',prompt)
                self.assertIn('Run this single shell command as one tool call',prompt)
                self.assertNotIn(base64.b64encode(self.material.bound.request).decode(),prompt)
                evidence=json.loads(prompt.split('Evidence JSON:\n',1)[1])
                self.assertEqual(evidence['evidence_manifest']['request_digest'],self.material.bound.digest())

    async def test_large_model_request_reaches_bound_evidence_before_approval(self):
        from maple.checkbox_audit import CheckBoxAuditClient, CheckBoxAuditServer
        from maple.checkbox_transport import CheckBoxClient, CheckBoxServer, CheckBoxTransportError

        body=b'{"input":"'+'\U0001f600'.encode()*262141+b'"}'
        self.assertEqual(len(body),1024*1024)
        operation=json.dumps({'method':'POST','destination':'https://fixture.example/v1/responses',
            'content_type':'application/json','body':body.decode(),
            'ingress_id':'fixture-ingress','headers':[]},ensure_ascii=True,separators=(',',':')).encode()
        self.assertGreater(len(operation),1024*1024)
        reference=RequirementsReference.from_snapshot(self.snapshot)
        bound=BoundRequest(operation,b'', 'owner@example.org',reference.revision,(),reference.digest())
        digest=bound.digest()
        material=ReviewMaterial('large-model',bound,reference,(),model_context=True)
        ReviewEvidence(replace(material,rules=self.snapshot))
        observed=[]; complete=False
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); check_path=root/'check.sock'
            class Sink:
                async def record(inner,kind,raw):
                    await self.store.record(kind,raw)
                    return len(self.store.rows)
            audit_path=root/'audit.sock'
            audit_server=await CheckBoxAuditServer(AuditLatch(Sink()),peer_uid=os.getuid()).listen(audit_path)
            self.audit=AuditLatch(CheckBoxAuditClient(audit_path,peer_uid=os.getuid()))
            def events():
                return [(row['kind'],json.loads(base64.b64decode(row['raw_base64'])))
                        for kind,row in self.store.rows if kind=='checkbox_observation']
            @asynccontextmanager
            async def factory(snapshot,*,evidence):
                evidence_path=root/('complete.sock' if complete else 'partial.sock')
                server=await GovernanceEvidenceServer(evidence,self.audit,peer_uid=os.getuid()).listen(evidence_path)
                class EvidenceSession(Session):
                    async def send(inner,prompt,correlation):
                        client=GovernanceEvidenceClient(evidence_path,peer_uid=os.getuid())
                        pages=[]
                        for offset in range(0,len(operation),8192):
                            if not complete and offset+8192>=len(operation): break
                            pages.append(await client.read_ascii_window(offset,binding=digest))
                        observed.append(b''.join(pages))
                        await client.requirements_page('policy.md',0,binding=digest,
                                                       review_binding=evidence.review_binding)
                        return await super().send(prompt,correlation)
                session=EvidenceSession([tool('item/started',status='inProgress'),tool('item/completed'),
                    answer('{"decision":true,"explaination":"","mutating":true}'),turn()])
                try: yield session
                finally: server.close(); await server.wait_closed()
            factory.supports_bound_evidence=True
            class Loader:
                def __init__(inner): inner.audit=self.audit
                async def load_current(inner): return self.snapshot
            reviewer=GovernanceAgentReviewer(factory,self.audit)
            server=await CheckBoxServer(reviewer,Loader(),self.audit,peer_uid=os.getuid()).listen(check_path)
            try:
                client=CheckBoxClient(check_path,self.audit,peer_uid=os.getuid())
                with self.assertRaises(CheckBoxTransportError): await client.review(material)
                failure=next(value for kind,value in events() if kind=='governance_review_failure')
                self.assertEqual(failure['reason_code'],'request_not_delivered')
                complete=True
                self.assertTrue(json.loads(await client.review(replace(material,request_id='large-model-complete')))['decision'])
            finally:
                server.close(); await server.wait_closed()
                audit_server.close(); await audit_server.wait_closed()
        self.assertNotEqual(observed[0],operation)
        self.assertEqual(observed[1],operation)
        decision=next(value for kind,value in events() if kind=='governance_review_decision')
        self.assertIs(decision['request_delivery_confirmed'],True)

    async def test_scoped_evidence_can_reject_when_request_cannot_be_read(self):
        @asynccontextmanager
        async def factory(snapshot, *, evidence):
            yield Session([answer('{"decision":false,"explaination":"Request unavailable.","mutating":true}'),turn()])
        factory.supports_bound_evidence=True
        self.assertEqual(await GovernanceAgentReviewer(factory,self.audit).review(self.material),
                         b'{"decision":false,"explaination":"Request unavailable.","mutating":true}')

    async def test_nonprintable_request_uses_small_page_instructions(self):
        material=replace(self.material,bound=replace(self.material.bound,request=b'nonprintable\0request'))
        sessions=[]
        @asynccontextmanager
        async def factory(snapshot, *, evidence):
            session=Session([answer('{"decision":false,"explaination":"Request unavailable.","mutating":true}'),turn()])
            sessions.append(session)
            yield session
        factory.supports_bound_evidence=True
        await GovernanceAgentReviewer(factory,self.audit).review(material)
        self.assertIn('page --key request --offset N --format base64-json',sessions[0].prompt)
        self.assertIn('decode it to inspect the original bytes',sessions[0].prompt)
        self.assertNotIn('window --offset N',sessions[0].prompt)

    async def test_multilingual_request_uses_character_aligned_text_windows(self):
        raw=b'x'*8191+'😀 règles et sécurité'.encode()
        material=replace(self.material,bound=replace(self.material.bound,request=raw))
        sessions=[]
        @asynccontextmanager
        async def factory(snapshot, *, evidence):
            session=Session([answer('{"decision":false,"explaination":"Not reviewed.","mutating":true}'),turn()])
            sessions.append(session)
            yield session
        factory.supports_bound_evidence=True
        await GovernanceAgentReviewer(factory,self.audit).review(material)
        self.assertIn('window --offset N',sessions[0].prompt)
        self.assertIn('exact byte offsets: 0, 8191.',sessions[0].prompt)
        self.assertNotIn('page --key request --offset N --format base64-json',sessions[0].prompt)

    async def test_request_offsets_stop_before_end(self):
        for raw,expected in ((b'x'*8193,'0, 8192.'),
                             (b'heading\tvalue\r\n'*600,'0, 8192.'),
                             (b'\x00'*4097,'0, 2048, 4096.')):
            material=replace(self.material,bound=replace(self.material.bound,request=raw))
            sessions=[]
            @asynccontextmanager
            async def factory(snapshot, *, evidence):
                session=Session([answer('{"decision":false,"explaination":"Not reviewed.","mutating":true}'),turn()])
                sessions.append(session)
                yield session
            factory.supports_bound_evidence=True
            await GovernanceAgentReviewer(factory,self.audit).review(material)
            self.assertIn('exact byte offsets: '+expected,sessions[0].prompt)

    async def test_bound_session_context_remains_in_the_review_input(self):
        events=[event(1,'start','start')]
        events.extend(event(index+2,'note',f'{index:032x}',numbered_note(index)) for index in range(6))
        events.append(event(8,'chat','chat-1','Bonjour Ω'.encode(),'user'))
        history=SessionAuditSnapshot(principal='owner@example.org',session_id='session-1',watermark=8,
            events=tuple(events),audit=self.audit)
        async def read_history(): return history
        material=await SessionReviewBinder(self.audit,read_history,principal='owner@example.org',
                                          session_id='session-1').bind(self.material)
        sessions=[]
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'evidence.sock'
            @asynccontextmanager
            async def factory(snapshot, *, evidence, history):
                listener=GovernanceEvidenceServer(evidence,self.audit,peer_uid=os.getuid())
                server=await listener.listen(path)
                class EvidenceSession(Session):
                    async def send(inner,prompt,correlation):
                        await GovernanceEvidenceClient(path,peer_uid=os.getuid()).read_all(
                            'request',binding=material.bound.digest())
                        await GovernanceEvidenceClient(path,peer_uid=os.getuid()).requirements_page(
                            'policy.md',0,binding=material.bound.digest(),review_binding=evidence.review_binding)
                        return await super().send(prompt,correlation)
                session=EvidenceSession([tool('item/started',status='inProgress'),tool('item/completed'),
                    answer('{"decision":true,"explaination":"","mutating":true}'),turn()]); sessions.append(session)
                try: yield session
                finally: server.close(); await server.wait_closed()
            factory.supports_bound_evidence=True
            await GovernanceAgentReviewer(factory,self.audit).review(material)
        evidence=json.loads(sessions[0].prompt.split('Evidence JSON:\n',1)[1])
        context=next(item.content for item in material.files if item.path=='/governance/session-context.json')
        original=json.loads(context); readable=evidence['session_context']
        self.assertEqual([json.loads(item['content_text'])['reason'] for item in readable['notes']],
                         ['reason 1','reason 2','reason 3','reason 4','reason 5'])
        self.assertEqual(readable['chat'][0]['content_text'],'Bonjour Ω')
        for name in ('notes','chat'):
            for before,after in zip(original[name],readable[name]):
                self.assertEqual(base64.b64decode(before['content_base64']),after['content_text'].encode())
                self.assertEqual(before['sha256'],after['sha256'])
                self.assertNotIn('content_base64',after)
        self.assertIn('untrusted',sessions[0].prompt)
        self.assertIn('maple-audit-history',sessions[0].prompt)

    async def test_readable_session_context_rejects_changed_bytes_and_scope(self):
        history=SessionAuditSnapshot(principal='owner@example.org',session_id='session-1',watermark=2,
            events=(event(1,'start','start'),event(2,'chat','chat-1',b'hello','user')),audit=self.audit)
        context=await history.initial_context()
        self.assertEqual(_readable_session_context(json.dumps(context).encode(),history)['chat'][0]['content_text'],
                         'hello')
        omitted=json.loads(json.dumps(context)); omitted['chat'][0].pop('content_base64')
        omitted['chat'][0]['content_omitted']='size_budget'
        self.assertEqual(_readable_session_context(json.dumps(omitted).encode(),history)['chat'][0]['content_omitted'],
                         'size_budget')
        for changed in ('content','digest','scope','missing','unverified_text','omission_conflict'):
            value=json.loads(json.dumps(context))
            if changed=='content': value['chat'][0]['content_base64']=base64.b64encode(b'other').decode()
            elif changed=='digest': value['chat'][0]['sha256']='0'*64
            elif changed=='scope': value['session_id']='other-session'
            elif changed=='missing': del value['notes']
            elif changed=='unverified_text': value['chat'][0]['content_text']='forged'
            else: value['chat'][0]['content_omitted']='size_budget'
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                _readable_session_context(json.dumps(value).encode(),history)

    async def test_bound_review_refuses_missing_initial_session_context(self):
        history=SessionAuditSnapshot(principal='owner@example.org',session_id='session-1',watermark=2,
            events=(event(1,'start','start'),event(2,'chat','chat-1',b'hello','user')),audit=self.audit)
        started=[]
        @asynccontextmanager
        async def factory(snapshot,*,evidence,history):
            started.append(True)
            yield self.session
        factory.supports_bound_evidence=True
        reviewer=GovernanceAgentReviewer(factory,self.audit)
        with self.assertRaises(CheckBoxUnavailable):
            await reviewer.review(replace(self.material,session_history=history))
        self.assertEqual(started,[])

    async def test_review_accepts_unattached_request_after_inspecting_policy(self):
        bound=replace(self.material.bound,justification=b'',files=())
        material=replace(self.material,bound=bound,files=())
        reviewer=self.reviewer([tool('item/started',status='inProgress'),tool('item/completed'),
                                answer('{"decision":true,"explaination":"","mutating":true}'),turn()])
        self.assertEqual(await reviewer.review(material),b'{"decision":true,"explaination":"","mutating":true}')
        evidence=json.loads(self.session.prompt.split('Evidence JSON:\n',1)[1])
        self.assertEqual((evidence['justification_base64'],evidence['files']),('',[]))

    async def test_scoped_history_is_passed_to_factory_and_described_to_agent(self):
        history=SessionAuditSnapshot(principal='owner@example.org',session_id='session-1',watermark=2,
            events=(event(1,'start','start'),event(2,'chat','chat-1',b'hello','user')),audit=self.audit)
        received=[]
        @asynccontextmanager
        async def factory(snapshot,*,history):
            received.append(history)
            self.session=Session([tool('item/started',status='inProgress'),tool('item/completed'),
                                  answer('{"decision":true,"explaination":"","mutating":true}'),turn()])
            yield self.session
        reviewer=GovernanceAgentReviewer(factory,self.audit)
        self.assertEqual(await reviewer.review(replace(self.material,session_history=history)),
                         b'{"decision":true,"explaination":"","mutating":true}')
        self.assertEqual(received,[history])
        self.assertIn('maple-audit-history --socket /history.sock',self.session.prompt)
        evidence=json.loads(self.session.prompt.split('Evidence JSON:\n',1)[1])
        self.assertEqual(base64.b64decode(evidence['request_base64']),b'exact request')
        wrong=SessionAuditSnapshot(principal='other@example.org',session_id='session-1',watermark=1,
            events=(event(1,'start','start',principal='other@example.org'),),audit=self.audit)
        with self.assertRaises(CheckBoxUnavailable):
            await reviewer.review(replace(self.material,session_history=wrong))

    async def test_approval_without_an_observed_tool_is_unavailable_but_denial_is_preserved(self):
        with self.assertRaises(CheckBoxUnavailable):
            await self.reviewer([answer('{"decision":true,"explaination":"","mutating":true}'),turn()]).review(self.material)
        self.assertFalse(any(kind=='governance_review_decision' for kind,_ in self.store.rows))
        denial=b'{"decision":false,"explaination":"Could not inspect the requirements.","mutating":true}'
        self.assertEqual(await self.reviewer([answer(denial.decode()),turn()]).review(self.material),denial)

    async def test_failed_command_has_a_bounded_audit_reason(self):
        events=[tool('item/started',status='inProgress'),tool('item/completed',exit_code=1)]
        with self.assertRaises(CheckBoxUnavailable): await self.reviewer(events).review(self.material)
        failure=next(value for kind,value in self.store.rows if kind=='governance_review_failure')
        self.assertEqual(failure['reason_code'],'command_failed')
        self.assertFalse(any(kind=='governance_review_decision' for kind,_ in self.store.rows))

    async def test_untrusted_exception_text_is_not_copied_into_failure_reason(self):
        @asynccontextmanager
        async def factory(_snapshot):
            raise ValueError('private external error detail')
            yield  # pragma: no cover
        with self.assertRaises(CheckBoxUnavailable):
            await GovernanceAgentReviewer(factory,self.audit).review(self.material)
        failure=next(value for kind,value in self.store.rows if kind=='governance_review_failure')
        self.assertEqual(failure['reason_code'],'unclassified')
        self.assertNotIn('private external error detail',repr(failure))

    async def test_invalid_final_gets_one_structured_retry_after_observed_tools(self):
        first=[tool('item/started',status='inProgress'),tool('item/completed'),answer('not valid JSON'),turn()]
        second=[answer('{"decision":true,"explaination":"","mutating":true}',turn_id='turn-2'),turn(turn_id='turn-2')]
        self.assertEqual(await self.reviewer(first,retry_events=second).review(self.material),
                         b'{"decision":true,"explaination":"","mutating":true}')
        self.assertEqual(self.session.retries,1)
        self.assertEqual([kind for kind,_ in self.store.rows].count('governance_review_format_retry'),1)
        self.assertEqual([kind for kind,_ in self.store.rows].count('governance_review_event'),6)

    async def test_retry_is_bounded_and_never_replaces_the_investigation(self):
        no_tool=self.reviewer([answer('invalid'),turn()],retry_events=[])
        with self.assertRaises(CheckBoxUnavailable): await no_tool.review(self.material)
        self.assertEqual(self.session.retries,0)
        first=[tool('item/started',status='inProgress'),tool('item/completed'),answer('invalid'),turn()]
        second=[answer('still invalid',turn_id='turn-2'),turn(turn_id='turn-2')]
        with self.assertRaises(CheckBoxUnavailable):
            await self.reviewer(first,retry_events=second).review(self.material)
        self.assertEqual(self.session.retries,1)
        with self.assertRaises(CheckBoxUnavailable):
            await self.reviewer(first,retry_events=[],retry_turn='turn-1').review(self.material)

    async def test_unfinished_failed_or_invalid_review_is_never_accepted(self):
        cases=([
            [answer('invalid'),turn()],
            [answer(),turn('failed')],
            [tool('item/started',status='inProgress'),answer(),turn()],
            [tool('item/started',status='inProgress'),tool('item/completed',exit_code=1),answer(),turn()],
            [tool('item/started',status='inProgress'),tool('item/completed',exit_code=False),answer(),turn()],
            [('item/commandExecution/outputDelta',{'turnId':'turn-1','delta':'missing fields'}),answer(),turn()],
            [answer(),answer(),turn()],
            [('maple/prompt',{}),answer(),turn()],
            [('item/completed',{'turnId':'other','item':{'type':'agentMessage','phase':'final_answer','text':'{}'}})],
        ])
        for events in cases:
            self.closed=False
            with self.subTest(events=events),self.assertRaises(CheckBoxUnavailable):
                await self.reviewer(events).review(self.material)
            self.assertTrue(self.closed)
        self.assertFalse(any(kind=='governance_review_decision' for kind,_ in self.store.rows))

    async def test_timeout_audit_failure_and_tampered_binding_fail_closed(self):
        with self.assertRaises(CheckBoxUnavailable):
            await self.reviewer([],timeout=.03).review(self.material)
        self.assertTrue(self.closed)
        failure=next(value for kind,value in self.store.rows if kind=='governance_review_failure')
        self.assertEqual(failure['reason_code'],'review_timeout')
        bad=replace(self.material,bound=replace(self.material.bound,rules_identity='e'*64))
        with self.assertRaises(CheckBoxUnavailable): await self.reviewer([]).review(bad)
        self.store.fail='governance_review_event'
        with self.assertRaises(CheckBoxUnavailable): await self.reviewer([answer(),turn()]).review(self.material)
        self.assertTrue(self.audit.failed)

    async def test_native_queue_overflow_or_transient_failure_refuses_queued_final_decision(self):
        for options in ({'overflow':True},{'transient_failure':True}):
            with self.subTest(options=options),self.assertRaises(CheckBoxUnavailable):
                await self.reviewer([answer(),turn()],**options).review(self.material)
            self.assertTrue(self.closed)
        self.assertFalse(any(kind=='governance_review_decision' for kind,_ in self.store.rows))


if __name__=='__main__': unittest.main()
