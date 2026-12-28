"""Loopback-only GitHub peer for the synthetic Slack publication journey.

The peer uses a disposable real Git object database and accepts only the small
publisher API surface exercised by the fixture. It is not a GitHub emulator or
evidence about live GitHub behavior.
"""

import json
from pathlib import Path
import shutil
import subprocess

from aiohttp import web
from maple.gh_pr_queries import REPOSITORY_LOOKUPS, PULL_REQUEST_FOR_BRANCH, PULL_REQUEST_CREATE


class FixtureWorkspaceGitHub:
    def __init__(self,source,directory):
        self.source=Path(source); self.directory=Path(directory)
        self.bare=self.directory/'fixture.git'; self.index=self.directory/'fixture-index'
        self.base=self.base_tree=self.tree=self.commit=self.branch=None
        self.pr=None; self.calls=[]

    def git(self,*args,input=None,index=False):
        return self.git_bytes(*args,input=input,index=index).decode().strip()

    def git_bytes(self,*args,input=None,index=False):
        env={'PATH':'/usr/bin:/bin','HOME':str(self.directory),'GIT_CONFIG_NOSYSTEM':'1',
             'GIT_CONFIG_GLOBAL':'/dev/null','GIT_TERMINAL_PROMPT':'0','LANG':'C.UTF-8'}
        if index: env['GIT_INDEX_FILE']=str(self.index)
        return subprocess.check_output(['/usr/bin/git','--git-dir='+str(self.bare),*args],input=input,
                                       env=env,stderr=subprocess.PIPE)

    def prepare(self):
        if self.base is not None: return
        subprocess.run(['/usr/bin/git','init','--bare',str(self.bare)],check=True,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        shutil.copytree(self.source/'.git/objects',self.bare/'objects',dirs_exist_ok=True)
        self.base=(self.source/'.git/refs/heads/main').read_text().strip()
        self.base_tree=self.git('rev-parse',self.base+'^{tree}')

    async def graphql(self,request):
        if request.headers.get('Authorization')!='Bearer fixture-github':
            return web.json_response({'message':'Unauthorized fixture request'},status=401)
        data=await request.json(); query=data.get('query'); variables=data.get('variables',{})
        self.calls.append((request.method,'graphql'))
        if query in REPOSITORY_LOOKUPS:
            if variables!={'owner':'owner','name':'workspace'}: raise ValueError('Unexpected repository lookup')
            return web.json_response({'data':{'repository':{'id':'R_fixture','name':'workspace',
                'owner':{'login':'owner'},'hasIssuesEnabled':True,'description':'','hasWikiEnabled':True,
                'viewerPermission':'WRITE','defaultBranchRef':{'name':'main'},'parent':None,
                'mergeCommitAllowed':True,'rebaseMergeAllowed':True,'squashMergeAllowed':True}}})
        if query==PULL_REQUEST_FOR_BRANCH:
            if variables.get('headRefName')!=self.branch: raise ValueError('Unexpected branch lookup')
            return web.json_response({'data':{'repository':{'pullRequests':{'nodes':[]},
                                                              'defaultBranchRef':{'name':'main'}}}})
        if query==PULL_REQUEST_CREATE:
            value=variables.get('input',{})
            if (value.get('repositoryId')!='R_fixture' or value.get('headRefName')!=self.branch
                    or value.get('baseRefName')!='main' or self.commit is None):
                raise ValueError('Unexpected fixture PR creation')
            if self.pr is not None:
                return web.json_response({'errors':[{'message':'Fixture PR already exists'}]},status=409)
            self.pr={'html_url':'https://github.com/owner/workspace/pull/7',
                     'title':value.get('title'),'head':{'ref':self.branch,'sha':self.commit},
                     'base':{'ref':'main'}}
            return web.json_response({'data':{'createPullRequest':{'pullRequest':{
                'id':'PR_fixture','url':self.pr['html_url']}}}})
        return web.json_response({'errors':[{'message':'Unexpected synthetic GraphQL'}]},status=400)

    async def handle(self,request):
        if request.headers.get('Authorization')!='Bearer fixture-github':
            return web.json_response({'message':'Unauthorized fixture request'},status=401)
        path=request.path.removeprefix('/repos/owner/workspace/')
        body=await request.read(); self.calls.append((request.method,path))
        if request.method=='GET' and path=='git/ref/heads/main':
            self.prepare()
            return web.json_response({'ref':'refs/heads/main','url':
                'https://api.github.com/repos/owner/workspace/git/refs/heads/main',
                'object':{'type':'commit','sha':self.base}})
        if request.method=='GET' and path=='git/commits/'+str(self.base):
            return web.json_response({'sha':self.base,'tree':{'sha':self.base_tree}})
        if request.method=='POST' and path=='git/trees':
            data=json.loads(body)
            if data['base_tree']!=self.base_tree: return web.json_response({'message':'base mismatch'},status=409)
            self.git('read-tree',self.base,index=True)
            for item in data['tree']:
                if item.get('sha','other') is None:
                    self.git('update-index','--force-remove','--',item['path'],index=True)
                elif 'content' in item:
                    oid=self.git('hash-object','-w','--stdin',input=item['content'].encode())
                    self.git('update-index','--add','--cacheinfo',item['mode'],oid,item['path'],index=True)
                else: raise ValueError('Unexpected synthetic tree entry')
            self.tree=self.git('write-tree',index=True)
            return web.json_response({'sha':self.tree},status=201)
        if request.method=='POST' and path=='git/commits':
            data=json.loads(body)
            if data['tree']!=self.tree or data['parents']!=[self.base]:
                return web.json_response({'message':'commit mismatch'},status=409)
            env={'PATH':'/usr/bin:/bin','HOME':str(self.directory),'GIT_CONFIG_NOSYSTEM':'1',
                 'GIT_CONFIG_GLOBAL':'/dev/null','GIT_AUTHOR_NAME':'Fixture','GIT_AUTHOR_EMAIL':'fixture@example.org',
                 'GIT_COMMITTER_NAME':'Fixture','GIT_COMMITTER_EMAIL':'fixture@example.org'}
            self.commit=subprocess.check_output(['/usr/bin/git','--git-dir='+str(self.bare),'commit-tree',self.tree,
                '-p',self.base,'-m','Synthetic fixture'],env=env,stderr=subprocess.PIPE).decode().strip()
            return web.json_response({'sha':self.commit,'tree':{'sha':self.tree},'parents':[{'sha':self.base}]},status=201)
        if request.method=='POST' and path=='git/refs':
            data=json.loads(body)
            if data['sha']!=self.commit or not data['ref'].startswith('refs/heads/'):
                return web.json_response({'message':'ref mismatch'},status=409)
            self.branch=data['ref'].removeprefix('refs/heads/')
            return web.json_response({'ref':data['ref'],'object':{'sha':self.commit}},status=201)
        if request.method=='GET' and self.branch and path=='git/ref/heads/'+self.branch:
            return web.json_response({'ref':'refs/heads/'+self.branch,'url':
                'https://api.github.com/repos/owner/workspace/git/refs/heads/'+self.branch,
                'object':{'type':'commit','sha':self.commit}})
        if request.method=='POST' and path=='pulls':
            data=json.loads(body)
            if data['head']!=self.branch or data['base']!='main':
                return web.json_response({'message':'pull mismatch'},status=409)
            self.pr={'html_url':'https://github.com/owner/workspace/pull/7','title':data['title'],
                     'body':data['body'],'head':{'ref':self.branch,'sha':self.commit,
                     'repo':{'full_name':'owner/workspace'}},'base':{'ref':'main',
                     'repo':{'full_name':'owner/workspace'}}}
            return web.json_response(self.pr,status=201)
        return web.json_response({'message':'Unexpected synthetic endpoint'},status=404)
