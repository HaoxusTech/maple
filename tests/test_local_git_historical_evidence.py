"""Previously recorded local Git approvals remain independently verifiable."""

import base64
import copy
import json
import hashlib
import uuid

from maple.local_git_question import matches_review_question, review_question
from maple.local_git_repository import TrustedGitRepository
from maple.local_git_review import HumanGitApproval
from maple.local_requirements_evidence import ScopedApprovalLookup, verify_local_git_effect, verify_local_requirements
from maple.local_requirements_identity import TrustedRulesBootstrap
from maple.request_binding import BoundRequest
from test_local_git_review import LocalGitReviewTest, git


class HistoricApprovalEvidenceTest(LocalGitReviewTest):
    async def test_historic_approval_and_tampering_are_verified_without_slack_intermediary(self):
        principal='reviewer@example.org'
        interaction='interaction:fixture-1'
        session=str(uuid.uuid4())
        request_id=str(uuid.uuid4())
        question,files=review_question(self.review,proposal_ref=self.ref,base=self.base,candidate=self.head)
        event={'repository':'maple-governance','proposal_ref':self.ref,'base':self.base,'candidate':self.head,
               'principal':principal,'interaction_id':interaction,'native_session_id':session}
        request=json.dumps({'operation':'local_git_human_approval',**event},sort_keys=True,separators=(',',':')).encode()
        encode=lambda value:base64.b64encode(value).decode('ascii')
        await self.audit.record('slack_question_submission_resolved',json.dumps({
            'principal':principal,'interaction_id':interaction,'native_thread':session,
            'questions':[question],'answers':{'answers':{'maple_local_git_review':{'answers':['APPROVE']}}}}).encode())
        await self.audit.record('agent_request',json.dumps({'request_id':request_id,'principal':principal,
            'request_base64':encode(request),'justification_base64':encode(b''),
            'files':[{'path':item.path,'content_base64':encode(item.content)} for item in files],
            'native_session_id':session}).encode())
        digest=BoundRequest(request,b'',principal,self.base,tuple(item.identity() for item in files)).digest()
        await self.audit.record('checkbox_decision',json.dumps({'request_id':request_id,'digest':digest,
            'principal':principal,'rules_revision':self.base,'requirements_identity':None,
            'decision':True,'explaination':'','mutating':True,'native_session_id':session}).encode())
        self.resolver.approval=HumanGitApproval(principal,interaction,'maple-governance',self.ref,self.base,
                                                self.head,request_id,session,1,2,3)
        await self.approve()
        tree=git('--git-dir',self.repo,'rev-parse',self.base+'^{tree}')
        bootstrap=TrustedRulesBootstrap('maple-governance',self.base,tree,'a'*64)
        rows=copy.deepcopy(self.sink.rows)
        class Lookup:
            async def read(_,sequences):
                result={}
                for sequence in sequences:
                    if 1<=sequence<=len(rows) and rows[sequence-1] is not None:
                        kind,value=rows[sequence-1]
                        envelope={'id':f'{sequence:032x}','uid':12345,'kind':kind,
                                  'raw_base64':encode(json.dumps(value).encode())}
                        result[sequence]=(sequence,'checkbox_observation',json.dumps(envelope).encode())
                return result
        repo=TrustedGitRepository(self.repo)
        verified=await verify_local_requirements(repo,Lookup(),bootstrap=bootstrap,inkbox_uid=12345)
        self.assertEqual(verified.revision,self.head)
        proof=await verify_local_git_effect(repo,Lookup(),expected=event,inkbox_uid=12345)
        self.assertEqual(proof['candidate'],self.head)
        class ChangingLookup(Lookup):
            changed=False
            async def read(inner,sequences):
                found=await super().read(sequences)
                if not inner.changed:
                    inner.changed=True
                    git('--git-dir',self.repo,'update-ref','refs/heads/main',self.base,self.head)
                return found
        with self.assertRaises(ValueError):
            await verify_local_git_effect(repo,ChangingLookup(),expected=event,inkbox_uid=12345)
        git('--git-dir',self.repo,'update-ref','refs/heads/main',self.head,self.base)
        rows[0][1]['answers']['answers']['maple_local_git_review']['answers']=['REJECT']
        with self.assertRaises(ValueError):
            await verify_local_requirements(repo,Lookup(),bootstrap=bootstrap,inkbox_uid=12345)
        rows[0]=None
        with self.assertRaises(ValueError):
            await verify_local_git_effect(repo,Lookup(),expected=event,inkbox_uid=12345)

    def test_review_question_accepts_only_exact_content_and_safe_native_flags(self):
        expected={'id':'review','header':'Review','question':'exact diff','options':[{'label':'APPROVE'}]}
        for flags in ({}, {'isOther':True,'isSecret':False}, {'isOther':False,'multiSelect':False}):
            with self.subTest(flags=flags): self.assertTrue(matches_review_question({**expected,**flags},expected))
        for change in ({'isOther':'true'}, {'isOther':1}, {'isSecret':True}, {'multiSelect':True},
                       {'unexpected':False}, {'question':'different diff'}, {'options':[]}):
            with self.subTest(change=change): self.assertFalse(matches_review_question({**expected,**change},expected))

    async def test_scoped_approval_lookup_checks_each_chunk_and_session(self):
        from maple.session_audit_history import MAX_GIT_APPROVAL_READ_BYTES
        raw = b'fixture-audit-' * 10000
        digest = hashlib.sha256(raw).hexdigest()
        thread = '00000000-0000-4000-8000-000000000001'
        class Client:
            calls = 0
            changed = False
            short = False
            corrupt = False
            async def history(self, *, principal, native_thread, query):
                self.calls += 1
                offset = query['offset']
                chunk = raw[offset:offset + query['length']]
                if self.short: chunk = chunk[:1]
                if self.corrupt and offset == 0: chunk = b'x' + chunk[1:]
                return {'session_id':'other-session' if self.changed and self.calls > 1 else 'fixture-session',
                        'native_thread':native_thread,'watermark':7,
                        'result':{'sequence':query['record_sequence'],'bytes':len(raw),'sha256':digest,
                                  'offset':offset,'data_base64':base64.b64encode(chunk).decode()}}
        client = Client()
        lookup = ScopedApprovalLookup(client,principal='owner@example.org',native_session_id=thread)
        result = await lookup.read((7,))
        self.assertGreater(len(raw),MAX_GIT_APPROVAL_READ_BYTES)
        self.assertEqual((result[7][2],client.calls),(raw,2))
        self.assertEqual((await lookup.read((7,)))[7][2],raw)
        self.assertEqual(client.calls,2)
        client.calls, client.changed = 0, True
        lookup = ScopedApprovalLookup(client,principal='owner@example.org',native_session_id=thread)
        with self.assertRaises(ValueError): await lookup.read((7,))
        client.calls, client.changed, client.short = 0, False, True
        lookup = ScopedApprovalLookup(client,principal='owner@example.org',native_session_id=thread)
        with self.assertRaises(ValueError): await lookup.read((7,))
        self.assertEqual(client.calls,1)
        client.calls, client.short, client.corrupt = 0, False, True
        lookup = ScopedApprovalLookup(client,principal='owner@example.org',native_session_id=thread)
        with self.assertRaises(ValueError): await lookup.read((7,))
