"""Exercise bound session context inside the authenticated CheckBox path."""

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

from maple.audit_latch import AuditLatch
from maple.checkbox_transport import CheckBoxClient, CheckBoxServer, CheckBoxTransportError
from maple.development_reviewer import DevelopmentReviewer, DevelopmentRules
from maple.mediation import CapturedFile, Mediator
from maple.session_audit_history import SessionAuditSnapshot, _event
from maple.session_review_context import SessionReviewBinder
from test_mediation import Loader
from test_session_audit_history import Audit, event, numbered_note


class Reviewer:
    def __init__(self,audit): self.audit,self.material=audit,[]
    async def review(self,material):
        self.material.append(material)
        return b'{"decision":true,"explaination":"","mutating":true}'


@unittest.skipUnless(hasattr(asyncio,'start_unix_server'),'Unix sockets required')
class CheckBoxSessionContextTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.writer=Audit(); self.audit=AuditLatch(self.writer); self.loader=Loader(self.audit)
        self.reviewer=Reviewer(self.audit)
        events=[event(1,'start','start')]
        events.extend(event(i+2,'note',f'{i:032x}',numbered_note(i)) for i in range(7))
        events.extend(event(i+9,'chat',f'chat-{i}',f'chat {i}'.encode(),'user') for i in range(26))
        self.snapshot=SessionAuditSnapshot(principal='owner@example.org',session_id='session-1',watermark=34,
                                           events=tuple(events),audit=self.audit)
        async def read(): return self.snapshot
        self.binder=SessionReviewBinder(self.audit,read,principal='owner@example.org',session_id='session-1')
        self.path=self.root/'checkbox.sock'
        self.server=await CheckBoxServer(self.reviewer,self.loader,self.audit,peer_uid=os.getuid(),
                                         context_binder=self.binder).listen(self.path)
        self.client=CheckBoxClient(self.path,self.audit,peer_uid=os.getuid())
        class Executor:
            def __init__(self): self.calls=[]
            async def execute(self,material): self.calls.append(material); return b'effect'
        self.executor=Executor()
        self.mediator=Mediator(self.audit,self.loader,self.client,self.executor)

    async def asyncTearDown(self):
        self.server.close(); await self.server.wait_closed()

    async def test_context_is_added_in_checkbox_and_bound_to_the_review(self):
        result=await self.mediator.handle(principal='owner@example.org',request=b'perform action')
        self.assertTrue(result.decision); self.assertEqual(result.output,b'effect')
        reviewed=self.reviewer.material[0]
        context=json.loads(reviewed.files[-1].content)
        self.assertEqual([item['event_id'] for item in context['notes']],[f'{i:032x}' for i in range(2,7)])
        self.assertEqual([item['event_id'] for item in context['chat']],[f'chat-{i}' for i in range(2,26)])
        self.assertIs(reviewed.session_history,self.snapshot)
        binding=next(value for kind,value in self.writer.rows if kind=='checkbox_session_context_bound')
        self.assertEqual(binding['review_digest'],reviewed.bound.digest())
        self.assertEqual(binding['original_digest'],self.executor.calls[0].bound.digest())
        self.assertNotEqual(binding['review_digest'],binding['original_digest'])
        self.assertEqual(binding['request_id'],result.request_id)
        chunks=[value for kind,value in self.writer.rows if kind=='checkbox_session_context_chunk']
        self.assertEqual({item['request_id'] for item in chunks},{result.request_id})
        self.assertEqual({item['capture_id'] for item in chunks},{binding['capture_id']})
        self.assertEqual([item['offset'] for item in chunks],sorted(item['offset'] for item in chunks))
        captured=b''.join(base64.b64decode(item['data_base64']) for item in chunks)
        self.assertEqual(captured,reviewed.files[-1].content)
        self.assertEqual(hashlib.sha256(captured).hexdigest(),binding['context_sha256'])
        self.assertEqual(binding['context_bytes'],len(captured))

    async def test_prepared_decision_is_session_scoped_and_links_exact_response(self):
        result=await self.mediator.handle(principal='owner@example.org',request=b'perform action')
        self.assertTrue(result.decision)
        activities=[(index+1,value) for index,(kind,value) in enumerate(self.writer.rows) if kind=='session_activity']
        self.assertEqual(len(activities),1); sequence,value=activities[0]
        event=_event(sequence,'session_activity',json.dumps(value).encode(),
                     principal='owner@example.org',session_id='session-1')
        self.assertIsNone(_event(sequence,'session_activity',json.dumps(value).encode(),
                                 principal='other@example.org',session_id='session-1'))
        detail=json.loads(event.content)
        self.assertEqual((detail['type'],detail['request_id'],detail['delivery']),
                         ('checkbox_prepared_decision',result.request_id,'unconfirmed'))
        self.assertEqual((detail['decision'],detail['mutating'],detail['classification_provenance']),
                         (True,True,'reviewer_output'))
        self.assertEqual((detail['reviewer_mode'],detail['mutation_classification']),('unspecified','unspecified'))
        self.assertEqual(detail['rules_revision_kind'],'snapshot_identifier')
        response=base64.b64decode(detail['response_base64'])
        response_kind,response_row=self.writer.rows[detail['response_sequence']-1]
        self.assertEqual(response_kind,'checkbox_server_response')
        self.assertEqual(base64.b64decode(response_row['raw_base64']),response)
        self.assertEqual(hashlib.sha256(response).hexdigest(),detail['response_sha256'])
        self.assertEqual(detail['context_sha256'],hashlib.sha256(self.reviewer.material[0].files[-1].content).hexdigest())
        self.assertEqual(detail['review_digest'],self.reviewer.material[0].bound.digest())
        self.assertEqual(detail['context_watermark'],self.snapshot.watermark)
        later=SessionAuditSnapshot(principal='owner@example.org',session_id='session-1',watermark=sequence,
            events=(self.snapshot.events[0],event),audit=self.audit)
        found=await later.query(categories=['governance'])
        self.assertEqual(json.loads(base64.b64decode(found['records'][0]['content_base64'])),detail)

    async def test_denial_and_large_response_remain_linked_without_claiming_effect(self):
        async def deny(material):
            return json.dumps({'decision':False,'explaination':'x'*40000,'mutating':True}).encode()
        self.reviewer.review=deny
        result=await self.mediator.handle(principal='owner@example.org',request=b'action')
        self.assertFalse(result.decision); self.assertEqual(self.executor.calls,[])
        event=next(value for kind,value in self.writer.rows if kind=='session_activity')
        detail=json.loads(base64.b64decode(event['raw_base64']))
        self.assertFalse(detail['decision']); self.assertTrue(detail['mutating'])
        self.assertEqual(detail['response_omitted'],'size_limit')
        self.assertNotIn('response_base64',detail)
        kind,record=self.writer.rows[detail['response_sequence']-1]
        self.assertEqual(kind,'checkbox_server_response')
        self.assertEqual(len(base64.b64decode(record['raw_base64'])),detail['response_bytes'])

    async def test_development_allow_all_classification_remains_unknown(self):
        self.server.close(); await self.server.wait_closed(); self.path.unlink(missing_ok=True)
        loader=DevelopmentRules(self.audit); reviewer=DevelopmentReviewer(self.audit)
        self.server=await CheckBoxServer(reviewer,loader,self.audit,peer_uid=os.getuid(),
                                         context_binder=self.binder).listen(self.path)
        mediator=Mediator(self.audit,loader,self.client,self.executor)
        result=await mediator.handle(principal='owner@example.org',request=b'action')
        self.assertTrue(result.decision)
        activity=next(value for kind,value in self.writer.rows if kind=='session_activity')
        detail=json.loads(base64.b64decode(activity['raw_base64']))
        self.assertTrue(detail['mutating'])
        self.assertEqual((detail['reviewer_mode'],detail['mutation_classification']),
                         ('development_allow_all','conservative_unknown'))
        self.assertEqual(detail['rules_revision_kind'],'development_synthetic')

    async def test_unconfirmed_session_decision_record_prevents_effect(self):
        record=self.writer.record
        async def fail(kind,raw):
            if kind=='session_activity': raise OSError('fixture audit failure')
            return await record(kind,raw)
        self.writer.record=fail
        with self.assertRaises(OSError):
            await self.mediator.handle(principal='owner@example.org',request=b'action')
        self.assertEqual(self.executor.calls,[])

    async def test_invalid_response_is_audited_but_never_projected_as_a_decision(self):
        async def invalid(material): return b'{"decision":true}'
        self.reviewer.review=invalid
        result=await self.mediator.handle(principal='owner@example.org',request=b'action')
        self.assertFalse(result.decision); self.assertEqual(self.executor.calls,[])
        self.assertTrue(any(kind=='checkbox_server_response' for kind,_ in self.writer.rows))
        self.assertFalse(any(kind=='session_activity' for kind,_ in self.writer.rows))

    async def test_next_serialized_review_can_query_prior_prepared_decision(self):
        async def read():
            events=[self.snapshot.events[0]]
            for index,(kind,value) in enumerate(self.writer.rows):
                if kind=='session_activity':
                    item=_event(index+2,kind,json.dumps(value).encode(),
                                principal='owner@example.org',session_id='session-1')
                    if item is not None: events.append(item)
            return SessionAuditSnapshot(principal='owner@example.org',session_id='session-1',
                watermark=max(item.sequence for item in events),events=tuple(events),audit=self.audit)
        self.binder.reader=read
        first,second=await asyncio.gather(
            self.mediator.handle(principal='owner@example.org',request=b'first'),
            self.mediator.handle(principal='owner@example.org',request=b'second'))
        self.assertTrue(first.decision and second.decision)
        self.assertEqual(len(self.reviewer.material),2)
        earlier,later=self.reviewer.material
        self.assertEqual((await earlier.session_history.query(categories=['governance']))['records'],[])
        rows=(await later.session_history.query(categories=['governance']))['records']
        self.assertEqual(len(rows),1)
        detail=json.loads(base64.b64decode(rows[0]['content_base64']))
        self.assertEqual(detail['request_id'],earlier.request_id)

    async def test_missing_context_fails_closed_without_effect(self):
        async def unavailable(): raise OSError('fixture history unavailable')
        self.binder.reader=unavailable
        result=await self.mediator.handle(principal='owner@example.org',request=b'perform action')
        self.assertFalse(result.decision)
        self.assertEqual(self.reviewer.material,[]); self.assertEqual(self.executor.calls,[])

    async def test_large_context_is_captured_in_ordered_bounded_chunks(self):
        events=(event(1,'start','start'),event(2,'chat','large-1',b'a'*40000,'user'),
                event(3,'chat','large-2',b'b'*40000,'assistant'))
        self.snapshot=SessionAuditSnapshot(principal='owner@example.org',session_id='session-1',watermark=3,
                                           events=events,audit=self.audit)
        result=await self.mediator.handle(principal='owner@example.org',request=b'action')
        self.assertTrue(result.decision)
        chunks=[value for kind,value in self.writer.rows if kind=='checkbox_session_context_chunk']
        self.assertGreater(len(chunks),1)
        captured=b''.join(base64.b64decode(item['data_base64']) for item in chunks)
        self.assertEqual(captured,self.reviewer.material[0].files[-1].content)
        self.assertTrue(all(len(base64.b64decode(item['data_base64']))<=48*1024 for item in chunks))

    async def test_unconfirmed_context_chunk_prevents_review_and_effect(self):
        record=self.writer.record
        async def fail(kind,raw):
            if kind=='checkbox_session_context_chunk': raise OSError('capture unavailable')
            return await record(kind,raw)
        self.writer.record=fail
        with self.assertRaises(OSError):
            await self.mediator.handle(principal='owner@example.org',request=b'action')
        self.assertEqual(self.reviewer.material,[]); self.assertEqual(self.executor.calls,[])

    async def test_repeated_review_request_has_distinct_capture_attempts(self):
        result=await self.mediator.handle(principal='owner@example.org',request=b'action')
        self.assertTrue(result.decision)
        await self.client.review(self.executor.calls[0])
        bindings=[value for kind,value in self.writer.rows if kind=='checkbox_session_context_bound']
        self.assertEqual(len(bindings),2)
        self.assertEqual({value['request_id'] for value in bindings},{result.request_id})
        self.assertNotEqual(bindings[0]['capture_id'],bindings[1]['capture_id'])
        chunks=[value for kind,value in self.writer.rows if kind=='checkbox_session_context_chunk']
        for binding in bindings:
            capture=b''.join(base64.b64decode(item['data_base64']) for item in chunks
                             if item['capture_id']==binding['capture_id'])
            self.assertEqual(hashlib.sha256(capture).hexdigest(),binding['context_sha256'])

    async def test_principal_mismatch_and_context_path_collision_fail_closed(self):
        denied=await self.mediator.handle(principal='other@example.org',request=b'action')
        self.assertFalse(denied.decision)
        denied=await self.mediator.handle(principal='owner@example.org',request=b'action',
            files=(CapturedFile('/governance/session-context.json',b'forged'),))
        self.assertFalse(denied.decision)
        self.assertEqual(self.reviewer.material,[]); self.assertEqual(self.executor.calls,[])


if __name__=='__main__': unittest.main()
