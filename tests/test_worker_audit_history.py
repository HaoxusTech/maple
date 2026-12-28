"""Exercise the governed per-user history relay without external services."""

import asyncio
import base64
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

from maple.audit_latch import AuditLatch
from maple.governance_history_tool import GovernanceHistoryClient, HistoryDenied
from maple.github_outbox_contract import _attempt_mediation_id
from maple.worker_audit_history import WorkerAuditHistoryRelay
from test_mediation import Loader
from test_model_relay import Audit


@unittest.skipUnless(hasattr(asyncio,'start_unix_server'),'Unix sockets required')
class WorkerAuditHistoryTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        root=Path(self.enterContext(tempfile.TemporaryDirectory())); self.path=root/'history.sock'
        self.raw=Audit(); self.audit=AuditLatch(self.raw); self.loader=Loader(self.audit)
        self.thread='00000000-0000-4000-8000-000000000001'; self.current=self.thread
        self.calls=[]; self.decision=b'{"decision":true,"explaination":"","mutating":false}'
        self.review_session=None
        outer=self
        class CheckBox:
            audit=outer.audit
            async def review(self,material):
                outer.review_session=material.native_session_id
                outer.calls.append(('review',material.bound.principal,json.loads(material.bound.request)))
                return outer.decision
            async def history(self,*,principal,native_thread,query):
                outer.calls.append(('history',principal,native_thread,query))
                return {'session_id':'scope-1','native_thread':native_thread,'watermark':9,
                        'result':{'records':[{'sequence':5}]}}
        self.checkbox=CheckBox()
        async def session(): return self.current
        self.resolve=session
        self.relay=WorkerAuditHistoryRelay(self.audit,self.loader,self.checkbox,principal='alice@example.org',
                                            session_resolver=session,peer_uid=os.getuid())
        self.server=await self.relay.listen(self.path)
        self.client=GovernanceHistoryClient(self.path,peer_uid=os.getuid())
        self.query={'operation':'query','categories':['governance'],'before':None,'limit':10}

    async def asyncTearDown(self):
        self.server.close(); await self.server.wait_closed()

    async def test_query_is_reviewed_and_bound_to_host_session(self):
        result=await self.client.call(self.query)
        self.assertEqual(result,{'session_id':'scope-1','watermark':9,'history':{'records':[{'sequence':5}]}})
        self.assertEqual([item[0] for item in self.calls],['review','history'])
        self.assertEqual(self.calls[0][1],'alice@example.org')
        self.assertEqual(self.calls[0][2]['native_session_id'],self.thread)
        self.assertEqual(self.review_session,self.thread)
        self.assertEqual(self.calls[1][1:3],('alice@example.org',self.thread))
        self.assertTrue(all('native_session_id' not in value for kind,value in self.raw.rows
                            if kind in ('agent_request','effect_result')))
        self.assertIn('worker_history_sent',[kind for kind,_ in self.raw.rows])

    async def test_chat_history_shares_review_and_filters_private_audit_fields(self):
        def encode(value):
            return base64.b64encode(json.dumps(value).encode()).decode()
        event = dict(type='checkbox_prepared_decision', reviewer_mode='governance_agent',
                     rules_revision_kind='git_commit', rules_revision='a'*40, decision=False,
                     response_base64=encode({'explaination': 'Needs approval', 'internal': 'private'}))
        async def history(*, principal, native_thread, query):
            self.assertEqual((principal,native_thread), ('alice@example.org',self.current))
            self.assertEqual(query,dict(operation='query',categories=['governance'],before=None,limit=8))
            return dict(session_id='scope-1', native_thread=native_thread, watermark=9,
                        result={'records':[dict(event_id='checkbox-review:5', recorded_ns=10,
                                                content_base64=encode(event))]})
        self.checkbox.history = history
        result = await self.relay.governance_history(None)
        self.assertEqual(result['decisions'][0]['explanation'], 'Needs approval')
        self.assertNotIn('private', str(result))
        self.decision=b'{"decision":false,"explaination":"Not authorized","mutating":false}'
        self.assertEqual(await self.relay.governance_history(None), {'status':'denied'})

    async def test_denial_is_returned_without_accessing_history(self):
        self.decision=b'{"decision":false,"explaination":"Not authorized","mutating":false}'
        with self.assertRaisesRegex(HistoryDenied,'Not authorized'):
            await self.client.call(self.query)
        self.assertEqual([item[0] for item in self.calls],['review'])

    async def test_unavailable_reviewer_is_not_reported_as_denial(self):
        async def unavailable(material): raise OSError('fixture reviewer unavailable')
        self.checkbox.review=unavailable
        with self.assertRaises(OSError): await self.client.call(self.query)
        self.assertEqual(self.calls,[])

    async def test_command_reports_the_review_denial_reason(self):
        self.decision=b'{"decision":false,"explaination":"Not authorized","mutating":false}'
        environment={**os.environ,'MAPLE_HISTORY_SOCKET':str(self.path),'MAPLE_INKBOX_UID':str(os.getuid())}
        process=await asyncio.create_subprocess_exec(sys.executable,
            str(Path(__file__).resolve().parents[1]/'scripts'/'governance_history.py'),
            'query','--category','governance',env=environment,
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        output,error=await asyncio.wait_for(process.communicate(),10)
        self.assertEqual((process.returncode,output,error),(3,b'',b'Audit history denied: Not authorized\n'))

    async def test_forged_scope_and_changed_session_are_refused(self):
        with self.assertRaises(OSError): await self.client.call({**self.query,'principal':'bob@example.org'})
        self.assertEqual(self.calls,[])
        async def changed(**kwargs):
            self.current='00000000-0000-4000-8000-000000000002'
            return {'session_id':'scope-1','native_thread':self.thread,'watermark':9,'result':{'records':[]}}
        self.checkbox.history=changed
        with self.assertRaises(OSError): await self.client.call(self.query)
        self.assertNotIn('worker_history_sent',[kind for kind,_ in self.raw.rows])

    async def test_worker_cannot_call_the_inkbox_approval_recovery_operation(self):
        with self.assertRaises(OSError):
            await self.client.call({'operation':'git_approval','approval_sequence':7,
                                    'record_sequence':7,'offset':0,'length':1024})
        self.assertEqual(self.calls,[])

    async def test_audit_failure_before_send_prevents_disclosure(self):
        self.raw.fail='worker_history_send_intent'
        with self.assertRaises(OSError): await self.client.call(self.query)
        self.assertTrue(self.audit.failed)
        self.assertNotIn('worker_history_sent',[kind for kind,_ in self.raw.rows])

    def github_fixture(self):
        inner='00000000-0000-4000-8000-000000000101'
        b64=lambda value:base64.b64encode(value).decode()
        operation={'method':'POST','destination':'https://github.example/repos/owner/workspace/issues',
                   'body_base64':b64(b'{"title":"fixture"}')}
        response={'status':201,'headers':[],'body_base64':b64(b'{"number":1}')}
        payload={'method':'POST','path':'issues','body_base64':operation['body_base64'],
                 'justification_base64':'','native_session_id':self.thread}
        values={
            'agent_request':{'request_id':inner,'principal':'alice@example.org','native_session_id':self.thread,
                             'request_base64':b64(json.dumps(operation).encode()),'justification_base64':'','files':[]},
            'checkbox_decision':{'request_id':inner,'decision':True},
            'effect_result':{'request_id':inner,'raw_base64':b64(json.dumps(response).encode())}}
        records=[{'sequence':index,'event_id':'mediation:'+kind+':'+inner,
                  'content_base64':b64(json.dumps(value).encode())}
                 for index,(kind,value) in enumerate(values.items(),5)]
        link={'request_id':'outer','queue':'workspace','state':'confirmed','attempt_count':3,'payload':payload,
              'destination':operation['destination'],
              'attempts':[{'attempt':1,'result':{'decision':False,'reason':'refused'}},
                          {'attempt':3,'result':{'decision':True,'request_id':inner,'response':response}}]}
        return inner,link,records

    async def test_github_lookup_reviews_and_validates_retained_links(self):
        inner,link,records=self.github_fixture(); outer=self
        class Outbox:
            audit=outer.audit; principal='alice@example.org'
            async def audit_link(self,request_id,thread):
                outer.calls.append(('outbox',request_id,thread))
                return link if request_id=='outer' else None
        self.relay.github_outboxes=(Outbox(),)
        async def history(**kwargs):
            self.calls.append(('history',kwargs['principal'],kwargs['native_thread'],kwargs['query']))
            return {'session_id':'scope-1','native_thread':self.thread,'watermark':9,
                    'result':{'records':records if kwargs['query']['request_id']==inner else []}}
        self.checkbox.history=history
        result=await self.client.call({'operation':'github','request_id':'outer'})
        history=result['history']
        self.assertEqual([item[0] for item in self.calls],['review','outbox','history','history','history'])
        self.assertEqual(history['attempts_without_retained_result'],1)
        self.assertEqual([item['status'] for item in history['attempts']],['unverified','unverified','linked'])
        self.assertFalse(history['attempts'][0]['outbox_decision'])
        self.assertNotIn('mediation_request_id',history['attempts'][0])
        self.assertEqual(history['attempts'][2]['mediation_request_id'],inner)
        self.assertEqual(self.calls[-1][-1],{'operation':'mediation','request_id':inner})
        self.assertTrue(all('content_base64' not in item for item in history['attempts'][2]['records']))
        self.assertEqual((await self.client.call({'operation':'github','request_id':'missing'}))
                         ['history']['status'],'not_found')
        self.decision=b'{"decision":false,"explaination":"Not authorized","mutating":false}'
        self.calls=[]
        with self.assertRaises(HistoryDenied): await self.client.call({'operation':'github','request_id':'outer'})
        self.assertEqual([item[0] for item in self.calls],['review'])

    async def test_github_lookup_refuses_mismatch_ambiguity_and_changed_session(self):
        inner,link,records=self.github_fixture(); outer=self
        class Outbox:
            audit=outer.audit; principal='alice@example.org'
            async def audit_link(self,request_id,thread): return link
        self.relay.github_outboxes=(Outbox(),)
        async def history(**kwargs):
            return {'session_id':'scope-1','native_thread':self.thread,'watermark':9,
                    'result':{'records':records if kwargs['query']['request_id']==inner else []}}
        self.checkbox.history=history
        request={'operation':'github','request_id':'outer'}
        link['destination']='https://github.example/repos/owner/other/issues'
        with self.assertRaises(OSError): await self.client.call(request)
        link['destination']='https://github.example/repos/owner/workspace/issues'
        self.relay.github_outboxes=(Outbox(),Outbox())
        with self.assertRaises(OSError): await self.client.call(request)
        self.relay.github_outboxes=(Outbox(),)
        async def changed(**kwargs):
            self.current='00000000-0000-4000-8000-000000000002'
            return await history(**kwargs)
        self.checkbox.history=changed
        with self.assertRaises(OSError): await self.client.call(request)
        self.assertNotIn('worker_history_sent',[kind for kind,_ in self.raw.rows])

    async def test_github_lookup_does_not_infer_missing_content(self):
        inner,link,records=self.github_fixture(); outer=self
        records[0].pop('content_base64')
        class Outbox:
            audit=outer.audit; principal='alice@example.org'
            async def audit_link(self,request_id,thread): return link
        self.relay.github_outboxes=(Outbox(),)
        async def history(**kwargs):
            return {'session_id':'scope-1','native_thread':self.thread,'watermark':9,
                    'result':{'records':records if kwargs['query']['request_id']==inner else []}}
        self.checkbox.history=history
        result=await self.client.call({'operation':'github','request_id':'outer'})
        self.assertEqual(result['history']['attempts'][2]['status'],'unverified')

    def test_recoverable_attempt_ids_are_distinct_per_scope_and_retry(self):
        values=['alice@example.org','workspace',self.thread,'outer',1]
        original=_attempt_mediation_id(*values)
        self.assertEqual(original,_attempt_mediation_id(*values))
        alternatives=['bob@example.org','rules','00000000-0000-4000-8000-000000000002','other',2]
        for index,replacement in enumerate(alternatives):
            changed=values.copy(); changed[index]=replacement
            self.assertNotEqual(original,_attempt_mediation_id(*changed))
        for index,replacement in ((0,''),(1,''),(2,'bad'),(3,'bad id'),(4,0),(4,True)):
            changed=values.copy(); changed[index]=replacement
            with self.assertRaises(ValueError): _attempt_mediation_id(*changed)


if __name__=='__main__': unittest.main()
