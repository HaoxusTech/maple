"""Full-size model requests through the agent reviewer and audited evidence socket."""

import asyncio
import base64
from contextlib import asynccontextmanager
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
import uuid

from aiohttp import web

from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditClient, CheckBoxAuditServer
from maple.checkbox_transport import CheckBoxClient, CheckBoxServer
from maple.governance_agent_reviewer import GovernanceAgentReviewer
from maple.governance_evidence_tool import GovernanceEvidenceClient, GovernanceEvidenceServer
from maple.governance_requirements_evidence import ApprovedRequirements
from maple.governance_requirements_snapshot import RequirementsFile, RequirementsSnapshot, _snapshot_manifest
from maple.governed_model import GovernedModel
from maple.model_relay import ModelRelay, ModelRelayClient
from test_governance_agent_reviewer import Session, answer, turn
from test_large_model_audit import Sink


@unittest.skipUnless(hasattr(asyncio,'start_unix_server'),'Unix sockets required')
class LargeGovernanceAgentReviewTest(unittest.IsolatedAsyncioTestCase):
    async def test_full_size_model_reviews_allow_deny_and_refuse_incomplete_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); sink=Sink(); servers=[]; calls=[]; seen=[]; window_counts=[]
            async def provider(request):
                calls.append(await request.read())
                return web.json_response({'status':'completed','output':[]})
            app=web.Application(client_max_size=2*1024*1024)
            app.router.add_post('/v1/responses',provider)
            runner=web.AppRunner(app); await runner.setup()
            site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
            port=site._server.sockets[0].getsockname()[1]
            try:
                audit_path=root/'audit.sock'
                servers.append(await CheckBoxAuditServer(AuditLatch(sink),peer_uid=os.getuid()).listen(audit_path))
                audit=AuditLatch(CheckBoxAuditClient(audit_path,peer_uid=os.getuid()))
                approval=ApprovedRequirements(42,'main','a'*40,'b'*40,'c'*40,7,(100,))
                snapshot=RequirementsSnapshot(approval,'d'*64,(RequirementsFile('policy.md','100644',b'fixture policy'),))
                snapshot=replace(snapshot,manifest_sha256=_snapshot_manifest(snapshot))
                class Rules:
                    def __init__(self): self.audit=audit
                    async def load_current(self): return snapshot
                state={'allow':True,'incomplete':False}
                @asynccontextmanager
                async def factory(actual,*,evidence):
                    self.assertIs(actual,snapshot)
                    path=root/('evidence-'+uuid.uuid4().hex+'.sock')
                    server=await GovernanceEvidenceServer(evidence,audit,peer_uid=os.getuid()).listen(path)
                    class InspectingSession(Session):
                        async def send(inner,prompt,correlation):
                            client=GovernanceEvidenceClient(path,peer_uid=os.getuid())
                            options={'binding':evidence.digest,'review_binding':evidence.review_binding}
                            await client.requirements_list(0,**options)
                            policy=await client.requirements_page('policy.md',0,**options)
                            self.assertEqual(base64.b64decode(policy['data_base64']),b'fixture policy')
                            manifest=await client.call({'operation':'manifest'})
                            item=next(item for item in manifest['items'] if item['key']=='request')
                            offsets=list(range(0,item['size'],8192))
                            if state['incomplete']: offsets=offsets[:-1]
                            window_counts.append(len(offsets))
                            output=bytearray(); native_events=[]
                            for offset in offsets:
                                chunk=await client.read_ascii_window(offset,binding=evidence.digest)
                                output.extend(chunk)
                                detail={'id':'window-'+str(offset),'type':'commandExecution',
                                        'command':'maple-review-evidence window','status':'inProgress',
                                        'exitCode':None,'aggregatedOutput':''}
                                native_events.append(('item/started',{'threadId':'thread-1','turnId':'turn-1','item':detail}))
                                detail={**detail,'status':'completed','exitCode':0,
                                        'aggregatedOutput':chunk.decode('ascii')}
                                native_events.append(('item/completed',{'threadId':'thread-1','turnId':'turn-1','item':detail}))
                            if not state['incomplete']:
                                seen.append(json.loads(output)['body'].encode())
                            decision=('{"decision":true,"explaination":"","mutating":false}' if state['allow'] else
                                      '{"decision":false,"explaination":"fixture denial","mutating":false}')
                            inner.events_to_send=native_events+[answer(decision),turn()]
                            return await super().send(prompt,correlation)
                    try: yield InspectingSession([])
                    finally: server.close(); await server.wait_closed()
                factory.supports_bound_evidence=True
                reviewer=GovernanceAgentReviewer(factory,audit)
                checkbox_path=root/'checkbox.sock'
                servers.append(await CheckBoxServer(reviewer,Rules(),audit,peer_uid=os.getuid()).listen(checkbox_path))
                checkbox=CheckBoxClient(checkbox_path,audit,peer_uid=os.getuid())
                model=GovernedModel(audit,checkbox,checkbox,endpoint=f'http://127.0.0.1:{port}/v1/responses',
                                    allow_loopback_fixture=True)
                model_path=root/'model.sock'
                servers.append(await ModelRelay(model,audit,principal='fixture@example.org').listen(model_path))
                client=ModelRelayClient(model_path,peer_uid=os.getuid())
                prefix=b'{"input":"'; suffix=b'"}'
                size=1024*1024-len(prefix)-len(suffix)
                marker=b'fixture-private-model-input-marker'
                bodies=(prefix+marker+b'x'*(size-len(marker))+suffix,
                        prefix+'\U0001f600'.encode()*(size//4)+suffix)
                self.assertEqual([len(body) for body in bodies],[1024*1024,1024*1024])
                for allowed in (True,False):
                    state['allow']=allowed
                    for body in bodies:
                        before=len(calls)
                        events=[event async for event in client.stream(body)]
                        self.assertEqual(seen[-1],body)
                        if allowed:
                            failures=[json.loads(base64.b64decode(value['raw_base64'])) for kind,value in sink.rows
                                      if kind=='checkbox_observation' and value['kind']=='governance_review_failure']
                            self.assertEqual(events[-1].get('type'),'done',f'events={events[-1]} failures={failures}')
                            self.assertEqual(calls[-1],body)
                            self.assertEqual(len(calls),before+1)
                        else:
                            self.assertFalse(events[-1]['decision']); self.assertEqual(len(calls),before)
                        self.assertFalse(audit.failed)
                state.update(allow=True,incomplete=True); before=len(calls)
                events=[event async for event in client.stream(bodies[1])]
                self.assertFalse(events[-1]['decision']); self.assertEqual(len(calls),before)
                self.assertFalse(audit.failed)
                servers[1].close(); await servers[1].wait_closed(); checkbox_path.unlink()
                servers[1]=await CheckBoxServer(reviewer,Rules(),audit,peer_uid=os.getuid()).listen(checkbox_path)
                state['incomplete']=False
                events=[event async for event in client.stream(b'{}')]
                self.assertEqual(events[-1]['type'],'done'); self.assertEqual(calls[-1],b'{}')
                metadata=[(value['kind'],json.loads(base64.b64decode(value['raw_base64'])))
                          for kind,value in sink.rows if kind=='checkbox_observation']
                self.assertNotIn(marker.decode(),json.dumps(metadata))
                for kind,row in metadata:
                    if kind=='agent_request': self.assertNotIn('request_base64',row)
                    if kind=='governance_review_request': self.assertNotIn('prompt_base64',row)
                    if kind=='governance_review_event': self.assertNotIn('event_base64',row)
                raw_model=GovernedModel(audit,checkbox,checkbox,endpoint=f'http://127.0.0.1:{port}/v1/responses',
                                        allow_loopback_fixture=True,model_audit_capture='raw-v1')
                raw_path=root/'raw-model.sock'
                servers.append(await ModelRelay(raw_model,audit,principal='fixture@example.org').listen(raw_path))
                events=[event async for event in ModelRelayClient(raw_path,peer_uid=os.getuid()).stream(bodies[1])]
                self.assertEqual(events[-1]['type'],'done'); self.assertEqual(calls[-1],bodies[1])
                observations=[(value['kind'],json.loads(base64.b64decode(value['raw_base64'])))
                              for kind,value in sink.rows if kind=='checkbox_observation']
                self.assertTrue(any(kind=='governance_review_failure' and row['reason_code']=='request_not_delivered'
                                    for kind,row in observations))
                self.assertEqual(sum(kind=='governance_review_decision' for kind,_ in observations),6)
                self.assertTrue(all(row['request_delivery_confirmed'] and row['requirements_delivery_confirmed']
                                    for kind,row in observations if kind=='governance_review_decision'))
                complete=next(row for kind,row in observations if kind=='model_disclosure_complete')
                chunks=[row for kind,row in observations if kind=='model_disclosure_chunk'
                        and row['request_id']==complete['request_id']]
                operation=b''.join(base64.b64decode(row['data_base64']) for row in sorted(chunks,key=lambda row:row['offset']))
                self.assertEqual(json.loads(operation)['body'].encode(),bodies[1])
                self.assertEqual(len(chunks),complete['chunks'])
                self.assertEqual((len(operation),hashlib.sha256(operation).hexdigest()),
                                 (complete['bytes'],complete['sha256']))
                self.assertGreater(max(window_counts),300)
            finally:
                for server in servers: server.close(); await server.wait_closed()
                await runner.cleanup()
