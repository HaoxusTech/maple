"""First-party checks for a separately authenticated CheckBox transport."""

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import tempfile
import unittest
from unittest.mock import patch

from maple.audit_latch import AuditLatch
from maple.checkbox_model import CheckBoxModel
from maple.checkbox_transport import CheckBoxClient, CheckBoxServer, CheckBoxTransportError, _material, _payload
from maple.mediation import CapturedFile, Mediator, ReviewMaterial
from maple.request_binding import BoundRequest
from maple.rules_snapshot import RulesSnapshot
from maple.review_scope_postgres import PostgresReviewScopeResolver
from maple.session_review_context import SharedSessionReviewBinder
from maple.worker_transport import _LIMIT, _read, _write


class Audit:
    def __init__(self): self.rows, self.fail = [], None
    async def record(self, kind, raw):
        if kind == self.fail: raise OSError('fixture audit failure')
        self.rows.append((kind, json.loads(raw)))


class Loader:
    def __init__(self, audit, rules): self.audit, self.rules = audit, rules
    async def load_current(self): return self.rules


class Gateway:
    def __init__(self): self.calls = []; self.result = b'{"decision":true,"explaination":"approved","mutating":true}'
    async def complete(self, raw):
        self.calls.append(json.loads(raw))
        return json.dumps({'choices':[{'finish_reason':'stop','message':{'role':'assistant',
                           'content':self.result.decode()}}]}).encode()


class CheckBoxTransportTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory()); self.path = Path(self.tmp)/'checkbox.sock'
        self.client_store, self.server_store = Audit(), Audit()
        self.client_audit, self.server_audit = AuditLatch(self.client_store), AuditLatch(self.server_store)
        content = b'approved rules'; self.rules = RulesSnapshot('a'*40,'b'*40,hashlib.sha256(content).hexdigest(),content)
        self.loader = Loader(self.server_audit, self.rules); self.gateway = Gateway()
        reviewer = CheckBoxModel(self.gateway, self.server_audit, model='fixture')
        self.checkbox = CheckBoxServer(reviewer, self.loader, self.server_audit, peer_uid=os.getuid())
        self.server = await self.checkbox.listen(self.path)
        self.client = CheckBoxClient(self.path, self.client_audit, peer_uid=os.getuid())
        files = (CapturedFile('/workspace/input', b'sensitive\x00bytes'),)
        bound = BoundRequest(b'raw request', b'agent reason', 'owner@example.org', self.rules.revision,
                             tuple(item.identity() for item in files))
        self.material = ReviewMaterial('review-1', bound, self.rules, files)

    async def asyncTearDown(self):
        self.server.close(); await self.server.wait_closed()

    async def test_policy_context_is_descriptive_and_never_replaces_a_fresh_read(self):
        from maple.development_reviewer import SNAPSHOT
        self.assertIsNone(self.client.last_policy)
        self.loader.rules = SNAPSHOT
        self.assertEqual(await self.client.load_current(), SNAPSHOT)
        self.assertEqual(self.client.last_policy, {'mode':'development_allow_all', 'active_rules':False})
        self.loader.rules = self.rules
        self.assertEqual(await self.client.load_current(), self.rules)
        self.assertEqual(self.client.last_policy, {'mode':'verified_snapshot', 'revision':self.rules.revision})
        self.assertNotIn('content', self.client.last_policy)

    async def test_chat_receipt_review_preserves_request_and_rejects_mismatched_evidence(self):
        binder = SharedSessionReviewBinder(self.server_audit, PostgresReviewScopeResolver(self.path, team_id="T1"),
                                           self.path, checkbox_uid=os.getuid())
        self.checkbox.context_binder = binder

        def material(data, *, files=(), model=False):
            bound = BoundRequest(json.dumps(data).encode(), b"", "owner@example.org", self.rules.revision,
                                 tuple(item.identity() for item in files))
            return ReviewMaterial("review-1", bound, self.rules, files, model_context=model)

        event = "event:receipt1"
        reply = dict(team_id="T1", event_id=event, channel="D1", thread_ts="123.45", method="POST",
                     destination="https://slack.com/api/chat.postMessage", provenance={"chat_source_event_id": event})
        await self.client.review(material(reply))
        self.assertEqual(len(self.gateway.calls), 1)
        for override in (dict(team_id="T2"), dict(event_id="event:other"), dict(channel="C1"),
                         dict(destination="https://example.org/api/chat.postMessage")):
            with self.assertRaises(ValueError):
                await binder.bind(material(reply | override))
        model = material({"chat_source_event_id": event, "body": "{}"}, model=True)
        self.assertIs(await binder.bind(model), model)
        with self.assertRaises(ValueError):
            await binder.bind(material({"chat_source_event_id": "invalid"}, model=True))
        shared = dict(method="slack_file_share", team_id="T1", channel="D1", thread_ts="123.45",
                      event_id=event, chat_source_event_id=event, sha256=hashlib.sha256(b"answer").hexdigest())
        file = material(shared, files=(CapturedFile("/slack/full-response.txt", b"answer"),))
        self.assertIs(await binder.bind(file), file)
        with self.assertRaises(ValueError):
            await binder.bind(material(shared, files=(CapturedFile("/slack/full-response.txt", b"other"),)))

    async def test_exact_bound_material_reaches_tool_free_reviewer_and_is_audited(self):
        result = await self.client.review(self.material)
        self.assertEqual(result, self.gateway.result)
        payload = self.gateway.calls[0]
        self.assertNotIn('tools', payload)
        evidence = json.loads(payload['messages'][1]['content'])
        self.assertEqual(evidence['request'], 'raw request')
        self.assertEqual(evidence['justification'], 'agent reason')
        self.assertEqual(evidence['files'][0]['content'], 'sensitive\u0000bytes')
        self.assertEqual(evidence['request_digest'], self.material.bound.digest())
        rows = dict(self.client_store.rows)
        request=rows['checkbox_transport_request']; sent=_payload(self.material)
        self.assertEqual(request['request_id'],self.material.request_id)
        self.assertEqual(request['bytes'],len(sent))
        self.assertEqual(request['sha256'],hashlib.sha256(sent).hexdigest())
        self.assertEqual(request['content'],'omitted')
        self.assertNotIn('raw_base64',request)
        response = base64.b64decode(rows['checkbox_transport_response']['raw_base64'])
        self.assertEqual(response, b'\x01' + self.gateway.result)
        received=dict(self.server_store.rows)['checkbox_server_request']
        self.assertEqual(base64.b64decode(received['raw_base64']),sent)

    async def test_receipt_acknowledgement_is_reviewed_without_session_history(self):
        contexts = []

        class Context:
            async def bind(inner, material):
                contexts.append(material)
                raise ValueError("No native session")

        self.checkbox.context_binder = Context()
        self.gateway.result = b'{"decision":false,"explaination":"fixture refusal","mutating":true}'
        operation = {"source": "slack_receipt", "method": "POST",
                     "destination": "https://slack.com/api/reactions.add",
                     "action": "add", "name": "eyes", "channel": "D1",
                     "team_id": "T1", "event_id": "event:one", "timestamp": "123.45"}

        def material(values):
            bound = BoundRequest(json.dumps(values).encode(), b"", "owner@example.org", self.rules.revision, ())
            return ReviewMaterial("review-ack", bound, self.rules, ())

        for action in ("add", "remove"):
            request = {**operation, "action":action, "destination":"https://slack.com/api/reactions." + action}
            self.assertEqual(await self.client.review(material(request)), self.gateway.result)
        self.assertEqual(await self.client.review(material({**operation,"name":"x"})), self.gateway.result)
        self.assertEqual(len(self.gateway.calls), 3)
        self.assertEqual(contexts, [])
        for change in ({"name":"white_check_mark"}, {"action":"remove"}):
            with self.assertRaises(CheckBoxTransportError):
                await self.client.review(material({**operation, **change}))
        self.assertEqual(len(contexts), 2)
        self.assertEqual(len(self.gateway.calls), 3)

    async def test_untrusted_peer_or_stale_rules_never_reach_the_model(self):
        self.client.peer_uid = os.getuid() + 1
        with self.assertRaises(CheckBoxTransportError): await self.client.review(self.material)
        self.assertEqual(self.gateway.calls, [])
        self.client.peer_uid = os.getuid(); self.checkbox.peer_uid = os.getuid() + 1
        with self.assertRaises(CheckBoxTransportError): await self.client.review(self.material)
        self.assertEqual(self.gateway.calls, [])
        self.checkbox.peer_uid = os.getuid()
        self.loader.rules = RulesSnapshot('c'*40, self.rules.blob, self.rules.sha256, self.rules.content)
        with self.assertRaises(CheckBoxTransportError): await self.client.review(self.material)
        self.assertEqual(self.gateway.calls, [])

    async def test_rules_wake_uses_the_authenticated_socket_without_supplying_approval(self):
        self.assertFalse(await self.client.notify_requirements_changed())
        wakes=[]
        self.loader.wake=lambda: wakes.append(True)
        self.assertTrue(await self.client.notify_requirements_changed())
        self.assertEqual(wakes,[True])
        self.client.peer_uid=os.getuid()+1
        with self.assertRaises(CheckBoxTransportError):
            await self.client.notify_requirements_changed()
        self.assertEqual(wakes,[True])
        self.assertEqual(self.gateway.calls,[])

    async def test_history_is_unavailable_without_a_trusted_scope_binder(self):
        query={'operation':'query','categories':['chat'],'before':None,'limit':10}
        with self.assertRaises(CheckBoxTransportError):
            await self.client.history(principal='owner@example.org',
                native_thread='00000000-0000-4000-8000-000000000001',query=query)
        self.assertEqual(self.gateway.calls,[])
        with self.assertRaises(ValueError):
            await self.client.history(principal='owner@example.org',native_thread='not-a-session',query=query)
        with self.assertRaises(ValueError):
            await self.client.history(principal='owner@example.org',
                native_thread='00000000-0000-4000-8000-000000000001',query={**query,'principal':'other@example.org'})

    async def test_trusted_native_session_round_trips_and_invalid_values_are_rejected(self):
        from dataclasses import replace
        thread='abcdef00-0000-4000-8000-000000000001'
        material=replace(self.material,native_session_id=thread)
        raw=_payload(material)
        self.assertEqual(_material(raw,self.rules).native_session_id,thread)
        self.assertEqual(_material(_payload(self.material),self.rules).native_session_id,None)
        value=json.loads(raw)
        for invalid in (None,'not-a-session',thread.upper(),3):
            value['native_session_id']=invalid
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                _material(json.dumps(value).encode(),self.rules)

    async def test_invalid_model_output_or_audit_failure_fails_closed(self):
        self.gateway.result = b'{"decision":true,"explaination":"ok","mutating":true,"extra":1}'
        with self.assertRaises(CheckBoxTransportError): await self.client.review(self.material)
        self.gateway.result = b'{"decision":true,"explaination":"ok","mutating":true}'
        self.server_store.fail = 'checkbox_server_request'
        with self.assertRaises(CheckBoxTransportError): await self.client.review(self.material)
        self.assertTrue(self.server_audit.failed)
        self.assertEqual(len(self.gateway.calls), 1)

    async def test_inconsistent_files_are_refused_before_any_transport(self):
        wrong = ReviewMaterial('review-2', self.material.bound, self.rules, (CapturedFile('/workspace/input', b'changed'),))
        with self.assertRaises(ValueError): await self.client.review(wrong)
        self.assertEqual(self.client_store.rows, [])
        self.assertEqual(self.gateway.calls, [])

    async def test_large_direct_action_is_retained_exactly(self):
        bound=BoundRequest(b'x'*786000,b'', 'owner@example.org',self.rules.revision,())
        material=ReviewMaterial('large-direct',bound,self.rules,())
        self.assertTrue(1024*1024-4096 < len(_payload(material)) <= _LIMIT)
        self.assertEqual(await self.client.review(material),self.gateway.result)
        received=next(row for kind,row in self.server_store.rows if kind=='checkbox_server_request')
        self.assertEqual(base64.b64decode(received['raw_base64']),_payload(material))
        self.assertFalse(self.server_audit.failed)
        self.assertEqual(await self.client.review(self.material),self.gateway.result)

    async def test_agent_content_cannot_select_model_capture(self):
        request=b'{"model_context":true,"action":"external change"}'
        bound=BoundRequest(request,b'', 'owner@example.org',self.rules.revision,())
        material=ReviewMaterial('action-claims-model',bound,self.rules,())
        self.assertEqual(await self.client.review(material),self.gateway.result)
        received=next(row for kind,row in self.server_store.rows if kind=='checkbox_server_request')
        self.assertEqual(base64.b64decode(received['raw_base64']),_payload(material))
        evidence=json.loads(self.gateway.calls[0]['messages'][1]['content'])
        self.assertEqual(evidence['request'],request.decode())

    async def test_partial_model_context_is_metadata_but_action_bytes_remain_available(self):
        marker=b'PRIVATE-MODEL-CONTEXT-FIXTURE-'*500
        model=ReviewMaterial('model-partial',BoundRequest(marker,b'', 'owner@example.org',
                            self.rules.revision,()),self.rules,(),model_context=True)
        action=ReviewMaterial('action-partial',BoundRequest(b'{"model_context":true,"operation":"external"}',b'',
                             'owner@example.org',self.rules.revision,()),self.rules,())
        async def interrupt(material, *, legacy=False):
            payload=_payload(material)
            if legacy:
                value=json.loads(payload); value.pop('model_context')
                value['model_context']=True
                payload=json.dumps(value,ensure_ascii=True,separators=(',',':')).encode()
            partial=payload[:-1]
            header=struct.pack('!I',len(payload))
            expected=sum(kind=='checkbox_server_request_partial' for kind,_ in self.server_store.rows)+1
            _,writer=await asyncio.open_unix_connection(self.path)
            writer.write(header+partial); await writer.drain(); writer.close(); await writer.wait_closed()
            async with asyncio.timeout(3):
                while sum(kind=='checkbox_server_request_partial' for kind,_ in self.server_store.rows)<expected:
                    await asyncio.sleep(.01)
            return header+partial,[row for kind,row in self.server_store.rows
                                   if kind=='checkbox_server_request_partial'][-1]
        model_raw,model_record=await interrupt(model)
        self.assertTrue(model_raw[4:].startswith(b'{"model_context":true,'))
        self.assertEqual(model_record,{'bytes':len(model_raw),'sha256':hashlib.sha256(model_raw).hexdigest(),
                                       'content':'omitted','reason':'model_context'})
        self.assertNotIn('raw_base64',model_record)
        action_raw,action_record=await interrupt(action)
        self.assertFalse(action_raw[4:].startswith(b'{"model_context":true,'))
        self.assertEqual(base64.b64decode(action_record['raw_base64']),action_raw)
        # An older sender puts the discriminator after the request bytes.
        # CheckBox cannot classify that incomplete frame and preserves it.
        legacy_raw,legacy_record=await interrupt(model,legacy=True)
        self.assertFalse(legacy_raw[4:].startswith(b'{"model_context":true,'))
        self.assertEqual(base64.b64decode(legacy_record['raw_base64']),legacy_raw)
        self.assertEqual(self.gateway.calls,[])
        self.assertFalse(self.server_audit.failed)
        self.assertEqual(await self.client.review(model),self.gateway.result)
        self.assertEqual(len(self.gateway.calls),1)

    async def test_partial_response_is_audited_and_not_accepted(self):
        self.server.close(); await self.server.wait_closed(); self.path.unlink()
        async def interrupted(reader, writer):
            await _read(reader)
            writer.write(struct.pack('!I', 30) + b'partial'); await writer.drain()
            writer.close(); await writer.wait_closed()
        self.server = await asyncio.start_unix_server(interrupted, path=str(self.path))
        with self.assertRaises(CheckBoxTransportError): await self.client.review(self.material)
        row = next(row for kind,row in self.client_store.rows if kind == 'checkbox_transport_response_partial')
        self.assertEqual(base64.b64decode(row['raw_base64']), struct.pack('!I', 30) + b'partial')
        self.assertIn('checkbox_transport_failure', dict(self.client_store.rows))

    async def test_mediator_executes_only_after_remote_approval(self):
        class Effect:
            def __init__(self): self.material = []
            async def execute(self, material):
                self.material.append(material)
                return b'fixture effect result'
        effect = Effect()
        mediator = Mediator(self.client_audit, Loader(self.client_audit, self.rules), self.client, effect)
        args = {'principal':'owner@example.org', 'request':b'raw request', 'justification':b'agent reason',
                'files':self.material.files}
        result = await mediator.handle(**args)
        self.assertTrue(result.decision)
        self.assertEqual(result.output, b'fixture effect result')
        self.assertEqual(effect.material[0].files, self.material.files)
        recorded=next(row for kind,row in self.client_store.rows if kind=='agent_request')
        self.assertEqual(base64.b64decode(recorded['request_base64']),args['request'])
        self.assertEqual(base64.b64decode(recorded['files'][0]['content_base64']),b'sensitive\x00bytes')
        self.gateway.result = b'{"decision":false,"explaination":"denied","mutating":true}'
        result = await mediator.handle(**args)
        self.assertFalse(result.decision)
        self.assertEqual(len(effect.material), 1)

    async def test_empty_justification_survives_remote_review_binding(self):
        self.gateway.result = b'{"decision":true,"explaination":"","mutating":true}'
        bound = BoundRequest(b'raw request', b'', 'owner@example.org', self.rules.revision,
                             tuple(item.identity() for item in self.material.files))
        material = ReviewMaterial('review-no-justification', bound, self.rules, self.material.files)
        self.assertEqual(await self.client.review(material), self.gateway.result)
        evidence = json.loads(self.gateway.calls[0]['messages'][1]['content'])
        self.assertEqual(evidence['justification'], '')
        self.assertEqual(evidence['request_digest'], bound.digest())

    async def test_concurrent_reviews_are_serialized_at_the_reviewer(self):
        entered, release = asyncio.Event(), asyncio.Event()
        original = self.gateway.complete
        active = 0; maximum = 0
        async def blocked(raw):
            nonlocal active, maximum
            active += 1; maximum = max(maximum, active); entered.set()
            try:
                await release.wait()
                return await original(raw)
            finally:
                active -= 1
        self.gateway.complete = blocked
        first = asyncio.create_task(self.client.review(self.material))
        second = None
        try:
            await asyncio.wait_for(entered.wait(), 2)
            second = asyncio.create_task(self.client.review(self.material))
            await asyncio.sleep(.1)
            self.assertEqual(maximum, 1)
            release.set()
            results = await asyncio.wait_for(asyncio.gather(first, second), 3)
            self.assertEqual(results, [self.gateway.result, self.gateway.result])
            self.assertEqual(maximum, 1)
        finally:
            release.set()
            for task in (first, second):
                if task is not None and not task.done(): task.cancel()
            await asyncio.gather(*(task for task in (first, second) if task is not None), return_exceptions=True)

    async def test_disconnected_queued_request_never_reaches_the_model(self):
        entered, release = asyncio.Event(), asyncio.Event()
        original = self.gateway.complete
        async def blocked(raw):
            entered.set(); await release.wait()
            return await original(raw)
        self.gateway.complete = blocked
        first = asyncio.create_task(self.client.review(self.material)); second = None
        try:
            await asyncio.wait_for(entered.wait(), 2)
            second = asyncio.create_task(self.client.review(self.material))
            async with asyncio.timeout(2):
                while sum(kind == 'checkbox_server_request' for kind, _ in self.server_store.rows) < 2:
                    await asyncio.sleep(.01)
            second.cancel(); await asyncio.gather(second, return_exceptions=True)
            async with asyncio.timeout(2):
                while not any(kind == 'checkbox_server_failure' for kind, _ in self.server_store.rows):
                    await asyncio.sleep(.01)
            release.set()
            self.assertEqual(await first, self.gateway.result)
            self.assertEqual(len(self.gateway.calls), 1)
            self.assertEqual(await self.client.review(self.material), self.gateway.result)
        finally:
            release.set()
            for task in (first, second):
                if task is not None and not task.done(): task.cancel()
            await asyncio.gather(*(task for task in (first, second) if task is not None), return_exceptions=True)

    async def test_review_can_outlast_the_input_read_deadline(self):
        entered, release = asyncio.Event(), asyncio.Event()
        original = self.gateway.complete
        async def delayed(raw):
            entered.set(); await release.wait()
            return await original(raw)
        self.gateway.complete=delayed
        with patch('maple.checkbox_transport._INPUT_TIMEOUT',.05):
            task=asyncio.create_task(self.client.review(self.material))
            try:
                await asyncio.wait_for(entered.wait(),2)
                await asyncio.sleep(.12)
                self.assertFalse(task.done())
                release.set()
                self.assertEqual(await asyncio.wait_for(task,2),self.gateway.result)
            finally:
                release.set()
                if not task.done(): task.cancel()
                await asyncio.gather(task,return_exceptions=True)

    async def test_disconnected_active_review_is_cancelled_before_the_next_review(self):
        entered, cancelled = asyncio.Event(), asyncio.Event()
        original=self.gateway.complete
        async def blocked(raw):
            entered.set()
            try: await asyncio.Event().wait()
            finally: cancelled.set()
        self.gateway.complete=blocked
        task=asyncio.create_task(self.client.review(self.material))
        try:
            await asyncio.wait_for(entered.wait(),2)
            task.cancel(); await asyncio.gather(task,return_exceptions=True)
            await asyncio.wait_for(cancelled.wait(),2)
            self.gateway.complete=original
            self.assertEqual(await asyncio.wait_for(self.client.review(self.material),2),self.gateway.result)
            self.assertEqual(len(self.gateway.calls),1)
        finally:
            if not task.done(): task.cancel()
            await asyncio.gather(task,return_exceptions=True)

    async def test_expired_review_cancels_work_and_does_not_approve(self):
        entered, cancelled = asyncio.Event(), asyncio.Event()
        async def blocked(raw):
            entered.set()
            try: await asyncio.Event().wait()
            finally: cancelled.set()
        self.gateway.complete=blocked
        with patch('maple.checkbox_transport._REVIEW_TIMEOUT',.1):
            with self.assertRaises(CheckBoxTransportError): await self.client.review(self.material)
        self.assertTrue(entered.is_set()); await asyncio.wait_for(cancelled.wait(),2)
        self.assertIn('checkbox_server_failure',[kind for kind,_ in self.server_store.rows])

    async def test_nonreading_peer_cannot_hold_decision_delivery_open(self):
        self.server.close(); await self.server.wait_closed(); self.path.unlink()
        completed=asyncio.Event()
        class LargeReviewer:
            async def review(self,material):
                prefix=b'{"decision":true,"explaination":"'; suffix=b'","mutating":true}'
                return prefix+b'x'*(_LIMIT-len(prefix)-len(suffix)-1)+suffix
        original=self.checkbox.reviewer; self.checkbox.reviewer=LargeReviewer()
        async def tracked(reader,writer):
            writer.get_extra_info('socket').setsockopt(socket.SOL_SOCKET,socket.SO_SNDBUF,4096)
            try: await self.checkbox.handle(reader,writer)
            finally: completed.set()
        self.server=await asyncio.start_unix_server(tracked,path=str(self.path))
        reader,writer=await asyncio.open_unix_connection(self.path)
        writer.transport.pause_reading()
        try:
            with patch('maple.checkbox_transport._DELIVERY_TIMEOUT',.15), \
                 patch('maple.worker_transport._CLOSE_TIMEOUT',.1):
                await _write(writer,_payload(self.material))
                await asyncio.sleep(.05)
                self.assertFalse(completed.is_set())
                await asyncio.wait_for(completed.wait(),3)
            self.assertTrue(any(kind=='checkbox_server_failure' and row['type']=='TimeoutError'
                                for kind,row in self.server_store.rows))
            self.checkbox.reviewer=original
            self.assertEqual(await asyncio.wait_for(self.client.review(self.material),2),self.gateway.result)
        finally:
            writer.transport.abort()
