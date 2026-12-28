"""Exercise actual gh PR creation against the bounded local relay bridge."""

import base64
import json
from pathlib import Path
import shutil
import unittest

from maple.gh_api import GhApiRunner, GhPrCreateSpec
from maple.gh_pr_queries import REPOSITORY_LOOKUPS, PULL_REQUEST_FOR_BRANCH, PULL_REQUEST_CREATE
from maple.github_relay import GitHubRelayUncertain


@unittest.skipUnless(shutil.which('gh') and Path('/usr/bin/openssl').exists(), 'gh and openssl required')
class GhPrCreateRunnerTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.calls=[]; self.uncertain=False; self.deny_branch=False
        self.repo={'data':{'repository':{'id':'R_fixture','name':'workspace','owner':{'login':'owner'},
            'hasIssuesEnabled':True,'description':'','hasWikiEnabled':True,'viewerPermission':'WRITE',
            'defaultBranchRef':{'name':'main'},'parent':None,'mergeCommitAllowed':True,
            'rebaseMergeAllowed':True,'squashMergeAllowed':True}}}
        self.branch={'data':{'repository':{'pullRequests':{'nodes':[]},'defaultBranchRef':{'name':'main'}}}}
        self.created={'data':{'createPullRequest':{'pullRequest':{
            'id':'PR_fixture','url':'https://github.com/owner/workspace/pull/7'}}}}
        self.runner=object.__new__(GhApiRunner); self.runner.binary=Path(shutil.which('gh')); self.runner.relay=self
        self.spec=GhPrCreateSpec('owner','workspace','command-1','feature','main','Fixture','Details',
                                 publication_id='a'*32)

    async def request(self,**values):
        self.calls.append(values)
        if self.deny_branch and len(self.calls) == 2:
            return {"decision": False, "reason": "Branch lookup refused"}
        if values['method']=='GET':
            return {'decision':True,'response':{'status':200,'headers':[],
                    'body_base64':base64.b64encode(b'{}').decode()}}
        query=json.loads(values['body'])['query']
        if query==PULL_REQUEST_CREATE and self.uncertain: raise GitHubRelayUncertain(values['request_id'])
        value=self.repo if query in REPOSITORY_LOOKUPS else {
            PULL_REQUEST_FOR_BRANCH:self.branch, PULL_REQUEST_CREATE:self.created}[query]
        return {'decision':True,'response':{'status':200,'headers':[['Content-Type','application/json']],
                'body_base64':base64.b64encode(json.dumps(value).encode()).decode()}}

    async def test_real_cli_sends_bound_lookups_then_creation(self):
        result=await self.runner.run(self.spec)
        self.assertEqual(result['exit_code'],0); self.assertFalse(result['unconfirmed']); self.assertEqual(len(self.calls),5)
        repo,branch,head_ref,base_ref,create=self.calls
        self.assertEqual(create['provenance'],{'repo_lookup':repo['request_id'],'branch_lookup':branch['request_id'],
            'base':'a'*32+':base-commit','tree':'a'*32+':tree','commit':'a'*32+':commit',
            'ref':head_ref['request_id'],'base_ref':base_ref['request_id']})
        self.assertTrue(all(call['command_binding']==self.spec.binding() for call in self.calls))
        self.assertEqual(json.loads(create['body'])['variables']['input'],{
            'repositoryId':'R_fixture','headRefName':'feature','baseRefName':'main','title':'Fixture',
            'body':'Details','draft':False,'maintainerCanModify':True})

    async def test_wrong_repository_or_invalid_branch_response_never_creates(self):
        self.repo['data']['repository']['owner']['login']='other'
        result=await self.runner.run(self.spec)
        self.assertNotEqual(result['exit_code'],0); self.assertEqual(len(self.calls),1)
        self.calls=[]; self.repo['data']['repository']['owner']['login']='owner'; self.branch={'data':{}}
        result=await self.runner.run(self.spec)
        self.assertNotEqual(result['exit_code'],0); self.assertEqual(len(self.calls),2)

    async def test_denied_branch_lookup_stops_before_refs_and_mutation(self):
        self.deny_branch = True
        result = await self.runner.run(self.spec)
        self.assertNotEqual(result["exit_code"], 0)
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(json.loads(self.calls[-1]["body"])["query"], PULL_REQUEST_FOR_BRANCH)

    async def test_draft_and_maintainer_options_reach_the_actual_cli(self):
        spec=GhPrCreateSpec('owner','workspace','options','feature','main','Fixture','Details',True,False,'a'*32)
        result=await self.runner.run(spec)
        self.assertEqual(result['exit_code'],0)
        value=json.loads(self.calls[-1]['body'])['variables']['input']
        self.assertIs(value['draft'],True); self.assertIs(value['maintainerCanModify'],False)

    async def test_ambiguous_creation_is_not_reported_as_success(self):
        self.created={'data':{}}
        result=await self.runner.run(self.spec)
        self.assertNotEqual(result['exit_code'],0); self.assertTrue(result['unconfirmed'])
        self.calls=[]
        self.created={'data':{'createPullRequest':{'pullRequest':{
            'id':'PR_fixture','url':'https://github.com/other/workspace/pull/7'}}}}
        result=await self.runner.run(self.spec)
        self.assertNotEqual(result['exit_code'],0); self.assertTrue(result['unconfirmed'])
        self.calls=[]; self.uncertain=True
        result=await self.runner.run(self.spec)
        self.assertNotEqual(result['exit_code'],0); self.assertTrue(result['unconfirmed'])


if __name__=='__main__': unittest.main()
