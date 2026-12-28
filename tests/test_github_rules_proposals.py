"""Rules proposals cannot write or merge the protected policy branch."""

import json
import unittest
from unittest.mock import AsyncMock, patch

from maple.audit_latch import AuditLatch
from maple.github_repository import GitHubRepository, REPOSITORY_ROOT
from maple.github_rules_proposals import GitHubRulesProposals
from maple.gh_pr_queries import (PULL_REQUEST_REVIEW_ADD, PULL_REQUEST_CREATE, REPOSITORY_INFO,
                                 PULL_REQUEST_FOR_BRANCH)


class Sink:
    def __init__(self): self.events=[]
    async def record(self,kind,raw): self.events.append((kind,raw))


class ProposalTest(unittest.IsolatedAsyncioTestCase):
    async def test_protected_updates_and_merge_are_refused_before_github(self):
        sink=Sink(); audit=AuditLatch(sink)
        class Rules:
            def __init__(self): self.audit=audit
            async def load_current(self): pass
        class CheckBox:
            def __init__(self): self.audit=audit
            async def review(self,material): pass
        repository=GitHubRulesProposals(audit,Rules(),CheckBox(),owner='owner',repository='rules',token='fixture')
        creation={'repositoryId':'R_fixture','headRefName':'feature','baseRefName':'main',
                  'title':'Proposal','body':'Details','draft':False,'maintainerCanModify':True}
        requests=[('DELETE',REPOSITORY_ROOT,{}),('PATCH',REPOSITORY_ROOT,{}),
                  ('POST','git/refs',{'ref':'refs/heads/main','sha':'a'*40}),
                  ('PATCH','git/refs/heads/main',{'sha':'a'*40}),
                  ('PUT','pulls/1/merge',{'merge_method':'merge'}),
                  ('POST','pulls/1/merge-async',{'merge_method':'merge'}),
                  ('DELETE','git/refs/heads/main',{}),
                  ('PUT','contents/rules.md',{'content':'payload'}),
                  ('POST','pulls',{'base':'main','head':'main'}),
                  ('PATCH','git/refs/heads/proposal',{'sha':'a'*40,'force':True}),
                  ('POST','graphql',{'query':PULL_REQUEST_REVIEW_ADD,
                                     'variables':{'input':{'pullRequestId':'PR_fixture','event':'APPROVE'}}}),
                  ('POST','graphql',{'query':PULL_REQUEST_CREATE,'variables':{'input':{}}}),
                  ('POST','graphql',{'query':PULL_REQUEST_CREATE,
                    'variables':{'input':dict(creation,baseRefName='other')}}),
                  ('POST','graphql',{'query':PULL_REQUEST_CREATE,
                    'variables':{'input':dict(creation,headRefName='main')}}),
                  ('POST','graphql',{'query':REPOSITORY_INFO,
                    'variables':{'owner':'other','name':'rules'}}),
                  ('POST','graphql',{'query':'mutation { mergePullRequest(input:{}) { clientMutationId } }',
                                     'variables':{}})]
        with patch.object(GitHubRepository,'request',new=AsyncMock()) as effect:
            for method,path,value in requests:
                result=await repository.request(principal='user@example.com',method=method,path=path,
                    body=json.dumps(value).encode(),justification=b'propose rules')
                self.assertFalse(result['decision'],path)
            effect.assert_not_awaited()
        self.assertEqual(sum(kind=='rules_proposal_refused' for kind,_ in sink.events),len(requests))
        session='00000000-0000-4000-8000-000000000001'
        denied=await repository.request(principal='user@example.com',method='PUT',path='pulls/1/merge',
                                        body=b'{}',native_session_id=session)
        self.assertFalse(denied['decision'])
        kind,raw=sink.events[-1]
        self.assertEqual(kind,'rules_proposal_refused')
        self.assertEqual(json.loads(raw)['native_session_id'],session)

    async def test_feature_branch_and_pr_use_normal_governed_adapter(self):
        audit=AuditLatch(Sink())
        class Rules:
            def __init__(self): self.audit=audit
            async def load_current(self): pass
        class CheckBox:
            def __init__(self): self.audit=audit
            async def review(self,material): pass
        repository=GitHubRulesProposals(audit,Rules(),CheckBox(),owner='owner',repository='rules',token='fixture')
        creation={'repositoryId':'R_fixture','headRefName':'maple/proposal','baseRefName':'main',
                  'title':'Proposed rules','body':'Details','draft':False,'maintainerCanModify':True}
        requests=[('POST','git/refs',{'ref':'refs/heads/maple/proposal','sha':'a'*40}),
                  ('PATCH','git/refs/heads/maple/proposal',{'sha':'b'*40,'force':False}),
                  ('POST','pulls',{'base':'main','head':'maple/proposal','title':'Proposed rules'}),
                  ('POST','graphql',{'query':REPOSITORY_INFO,'variables':{'owner':'owner','name':'rules'}}),
                  ('POST','graphql',{'query':PULL_REQUEST_FOR_BRANCH,'variables':{
                      'owner':'owner','repo':'rules','headRefName':'maple/proposal','states':['OPEN']}}),
                  ('POST','graphql',{'query':PULL_REQUEST_CREATE,'variables':{'input':creation}}),
                  ('GET','branches/main',{}),('GET',REPOSITORY_ROOT,{})]
        with patch.object(GitHubRepository,'request',new=AsyncMock(return_value={'decision':True})) as effect:
            for method,path,value in requests:
                result=await repository.request(principal='user@example.com',method=method,path=path,
                    body=json.dumps(value).encode(),justification=b'propose rules')
                self.assertTrue(result['decision'])
            self.assertEqual(effect.await_count,len(requests))


if __name__ == '__main__': unittest.main()
