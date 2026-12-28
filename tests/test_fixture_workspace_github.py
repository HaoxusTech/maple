"""Check the disposable GitHub peer used by the Slack publication fixture."""

import subprocess
from pathlib import Path
import tempfile
import unittest

from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from scripts.fixture_workspace_github import FixtureWorkspaceGitHub
from maple.gh_pr_queries import REPOSITORY_INFO, PULL_REQUEST_FOR_BRANCH, PULL_REQUEST_CREATE


class FixtureWorkspaceGitHubTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source=self.root/'source'; self.source.mkdir()
        def git(*args):
            return subprocess.check_output(['/usr/bin/git','-C',str(self.source),*args],stderr=subprocess.PIPE).decode().strip()
        git('init','-qb','main'); (self.source/'fixture_app.py').write_text('before\n')
        (self.source/'keep.txt').write_text('unchanged\n'); git('add','--all')
        git('-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','base')
        self.peer=FixtureWorkspaceGitHub(self.source,self.root)
        app=web.Application(); app.router.add_route('*','/repos/owner/workspace/{path:.*}',self.peer.handle)
        app.router.add_post('/graphql',self.peer.graphql)
        self.client=TestClient(TestServer(app)); await self.client.start_server()
        self.headers={'Authorization':'Bearer fixture-github'}

    async def asyncTearDown(self): await self.client.close()

    async def request(self,method,path,**kwargs):
        async with self.client.request(method,'/repos/owner/workspace/'+path,headers=self.headers,**kwargs) as response:
            return response.status,await response.json()

    async def test_builds_real_tree_and_rejects_wrong_parent(self):
        status,base=await self.request('GET','git/ref/heads/main')
        self.assertEqual(status,200); commit=base['object']['sha']
        status,value=await self.request('GET','git/commits/'+commit)
        self.assertEqual(status,200); tree=value['tree']['sha']
        status,value=await self.request('POST','git/trees',json={'base_tree':tree,'tree':[
            {'path':'fixture_app.py','mode':'100644','type':'blob','content':'after\n'}]})
        self.assertEqual(status,201); new_tree=value['sha']
        status,_=await self.request('POST','git/commits',json={'tree':new_tree,'parents':['0'*40]})
        self.assertEqual(status,409)
        status,value=await self.request('POST','git/commits',json={'tree':new_tree,'parents':[commit]})
        self.assertEqual(status,201); new_commit=value['sha']
        self.assertEqual(self.peer.git_bytes('show',new_commit+':fixture_app.py'),b'after\n')
        self.assertEqual(self.peer.git('show',new_commit+':keep.txt'),'unchanged')
        self.assertEqual(self.peer.git('diff','--name-only',commit,new_commit),'fixture_app.py')
        status,_=await self.request('POST','git/refs',json={'ref':'refs/heads/fixture','sha':new_commit})
        self.assertEqual(status,201)
        status,pr=await self.request('POST','pulls',json={'head':'fixture','base':'main',
            'title':'Fixture','body':''})
        self.assertEqual(status,201); self.assertEqual(pr['head']['sha'],new_commit)

    async def test_rejects_wrong_credentials_without_git_effect(self):
        async with self.client.get('/repos/owner/workspace/git/ref/heads/main') as response:
            self.assertEqual(response.status,401)
        self.assertFalse(self.peer.bare.exists())

    async def test_native_graphql_pr_requires_the_staged_branch(self):
        self.peer.branch='maple/fixture'; self.peer.commit='a'*40
        async def query(document,variables):
            async with self.client.post('/graphql',headers=self.headers,
                    json={'query':document,'variables':variables}) as response:
                return response.status,await response.json()
        status,value=await query(REPOSITORY_INFO,{'owner':'owner','name':'workspace'})
        self.assertEqual(status,200); self.assertEqual(value['data']['repository']['id'],'R_fixture')
        status,_=await query(PULL_REQUEST_FOR_BRANCH,{'headRefName':'maple/fixture'})
        self.assertEqual(status,200)
        status,value=await query(PULL_REQUEST_CREATE,{'input':{'repositoryId':'R_fixture',
            'headRefName':'maple/fixture','baseRefName':'main','title':'Fixture'}})
        self.assertEqual(status,200)
        self.assertEqual(value['data']['createPullRequest']['pullRequest']['url'],self.peer.pr['html_url'])
        self.assertEqual(self.peer.pr['head']['sha'],'a'*40)
        status,_=await query(PULL_REQUEST_CREATE,{'input':{'repositoryId':'R_fixture',
            'headRefName':'maple/fixture','baseRefName':'main','title':'Fixture'}})
        self.assertEqual(status,409)
