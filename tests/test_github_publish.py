"""Exercise publication with real Git, durable relay and a loopback GitHub peer."""

import asyncio
import base64
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from aiohttp import web

from maple.audit_latch import AuditLatch
from maple.checkbox_model import CheckBoxModel
from maple.github_outbox import GitHubOutbox
from maple.github_outbox_supervision import GitHubOutboxSupervisor
from maple.github_publish import PublishError, PublishPlan, _snapshot_file, expected_tree, new_plan, snapshot
from maple.workspace_main_publish import _materialize
from maple.github_relay import GitHubRelay, GitHubRelayClient
from maple.github_repository import GitHubRepository
from maple.github_rules_proposals import GitHubRulesProposals
from maple.gh_api import GhApiRunner, GhPrCreateSpec
from maple.gh_pr_queries import REPOSITORY_LOOKUPS, PULL_REQUEST_FOR_BRANCH, PULL_REQUEST_CREATE
from maple.model_relay import _encode, _parse, _read, _write
from test_mediation import CheckBox, Loader
from test_model_relay import Audit


def git(root,*args):
    return subprocess.check_output(['/usr/bin/git','-C',str(root),*args],stderr=subprocess.DEVNULL).decode().strip()


@unittest.skipUnless(hasattr(asyncio,'start_unix_server'),'Unix sockets required')
class GitHubPublishTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.work=self.root/'work'; self.work.mkdir(); self.socket=self.root/'github.sock'
        git(self.work,'init','-b','main')
        (self.work/'old.txt').write_text('before\n'); (self.work/'remove.txt').write_text('delete\n')
        (self.work/'src').mkdir(); (self.work/'src'/'one.py').write_text('before\n')
        (self.work/'src'/'remove.py').write_text('remove\n')
        git(self.work,'add','--all')
        git(self.work,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-m','base')
        self.base=git(self.work,'rev-parse','HEAD'); self.base_tree=git(self.work,'rev-parse','HEAD^{tree}')
        (self.work/'old.txt').write_text('after \u03a9\n'); (self.work/'remove.txt').unlink()
        (self.work/'src'/'one.py').write_text('updated\n'); (self.work/'src'/'remove.py').unlink()
        (self.work/'src'/'deep').mkdir(); (self.work/'src'/'deep'/'new.py').write_text('nested\n')
        (self.work/'new name.txt').write_text('new file\n')
        (self.work/'run.sh').write_text('#!/bin/sh\necho ok\n'); (self.work/'run.sh').chmod(0o755)
        os.symlink('old.txt',self.work/'link')
        self.raw=Audit(); self.audit=AuditLatch(self.raw); self.gate=CheckBox(); self.calls=[]
        self.tree=None; self.commit='b'*40; self.ref_sha=self.commit; self.branch=None; self.pull=None
        self.skill_ref=None; self.move_skill_after_tree=None
        self.lose_branch=False; self.lose_pull=False; self.wait_commit=False; self.bad_tree=False; self.wrong_repo=False
        self.accept_arbitrary_base=False
        self.alter_pull_title=False
        self.commit_started=asyncio.Event(); self.release_commit=asyncio.Event()
        async def endpoint(request):
            body=await request.read()
            self.calls.append((request.method,request.path_qs,body))
            if request.method=='GET' and request.path=='/repos/owner/skills/git/ref/heads/main':
                return web.json_response({'ref':'refs/heads/main',
                    'url':self.repo.origin+'/repos/owner/skills/git/refs/heads/main',
                    'object':{'type':'commit','sha':self.skill_ref}})
            if request.path=='/graphql':
                query=json.loads(body)['query']
                if query in REPOSITORY_LOOKUPS:
                    return web.json_response({'data':{'repository':{'id':'R_fixture','name':'workspace',
                        'owner':{'login':'owner'},'hasIssuesEnabled':True,'description':'','hasWikiEnabled':True,
                        'viewerPermission':'WRITE','defaultBranchRef':{'name':'main'},'parent':None,
                        'mergeCommitAllowed':True,'rebaseMergeAllowed':True,'squashMergeAllowed':True}}})
                if query==PULL_REQUEST_FOR_BRANCH:
                    return web.json_response({'data':{'repository':{'pullRequests':{'nodes':[]},
                                                                      'defaultBranchRef':{'name':'main'}}}})
                if query==PULL_REQUEST_CREATE:
                    self.pull={'id':'PR_fixture','url':'https://github.com/owner/workspace/pull/7'}
                    return web.json_response({'data':{'createPullRequest':{'pullRequest':self.pull}}})
            path=request.path.removeprefix('/repos/owner/workspace/')
            if request.method=='GET' and path=='git/ref/heads/main':
                return web.json_response({'ref':'refs/heads/main','url':
                    'https://api.github.com/repos/owner/'+('other' if self.wrong_repo else 'workspace')+'/git/refs/heads/main',
                    'object':{'type':'commit','sha':self.base}})
            if request.method=='GET' and path=='git/commits/'+self.base:
                return web.json_response({'sha':self.base,'tree':{'sha':self.base_tree}})
            if request.method=='GET' and path.startswith('git/trees/'):
                sha=path.removeprefix('git/trees/')
                raw=subprocess.check_output(['/usr/bin/git','-C',str(self.work),'ls-tree','-z',sha])
                entries=[]
                for item in raw.split(b'\0'):
                    if not item: continue
                    meta,name=item.split(b'\t',1); mode,kind,oid=meta.decode().split(' ')
                    entries.append({'path':name.decode(),'mode':mode,'type':kind,'sha':oid})
                return web.json_response({'sha':sha,'tree':entries,'truncated':False})
            if request.method=='GET' and path.startswith('git/blobs/'):
                sha=path.removeprefix('git/blobs/')
                raw=subprocess.check_output(['/usr/bin/git','-C',str(self.work),'cat-file','blob',sha])
                return web.json_response({'sha':sha,'encoding':'base64','content':base64.b64encode(raw).decode()})
            if request.method=='POST' and path=='git/trees':
                value=json.loads(body)
                if not self.accept_arbitrary_base: self.assertEqual(value['base_tree'],self.base_tree)
                env=dict(os.environ,GIT_INDEX_FILE=str(self.root/'fixture-index'))
                def run(*args,input=None):
                    return subprocess.check_output(['/usr/bin/git','-C',str(self.work),*args],input=input,
                                                   env=env,stderr=subprocess.DEVNULL).decode().strip()
                run('read-tree',self.base)
                for item in value['tree']:
                    if item.get('sha','not-deleted') is None: run('update-index','--force-remove','--',item['path'])
                for item in value['tree']:
                    if item.get('type')=='commit':
                        run('update-index','--add','--cacheinfo',item['mode'],item['sha'],item['path'])
                    elif 'content' in item:
                        oid=run('hash-object','-w','--stdin',input=item['content'].encode())
                        run('update-index','--add','--cacheinfo',item['mode'],oid,item['path'])
                self.tree=run('write-tree')
                if self.move_skill_after_tree is not None: self.skill_ref=self.move_skill_after_tree
                return web.json_response({'sha':'f'*40 if self.bad_tree else self.tree},status=201)
            if request.method=='POST' and path=='git/commits':
                value=json.loads(body); self.assertEqual((value['tree'],value['parents']),(self.tree,[self.base]))
                self.commit_started.set()
                if self.wait_commit: await self.release_commit.wait()
                return web.json_response({'sha':self.commit,'tree':{'sha':self.tree},
                                          'parents':[{'sha':self.base}]},status=201)
            if request.method=='POST' and path=='git/refs':
                value=json.loads(body)
                if self.branch is not None: return web.json_response({'message':'already exists'},status=422)
                self.branch=value['ref'].removeprefix('refs/heads/')
                if self.lose_branch:
                    self.lose_branch=False; request.transport.abort(); return web.Response()
                return web.json_response({'ref':value['ref'],'object':{'sha':value['sha']}},status=201)
            if request.method=='GET' and path=='git/ref/heads/'+str(self.branch):
                return web.json_response({'ref':'refs/heads/'+self.branch,'url':
                    'https://api.github.com/repos/owner/workspace/git/refs/heads/'+self.branch,
                    'object':{'type':'commit','sha':self.ref_sha}})
            if request.method=='POST' and path=='pulls':
                value=json.loads(body)
                if self.pull is not None: return web.json_response({'message':'already exists'},status=422)
                self.assertEqual((value['head'],value['base']),(self.branch,'main'))
                self.pull={'html_url':'https://github.com/owner/workspace/pull/7',
                    'title':'unexpected title' if self.alter_pull_title else value['title'],'body':value['body'],
                    'head':{'ref':self.branch,'sha':self.commit,'repo':{'full_name':'owner/workspace'}},
                    'base':{'ref':'main','repo':{'full_name':'owner/workspace'}}}
                if self.lose_pull:
                    self.lose_pull=False; request.transport.abort(); return web.Response()
                return web.json_response(self.pull,status=201)
            if request.method=='GET' and path=='pulls': return web.json_response([self.pull] if self.pull else [])
            return web.json_response({'message':'unexpected fixture path'},status=404)
        app=web.Application(); app.router.add_route('*','/{path:.*}',endpoint)
        self.runner=web.AppRunner(app); await self.runner.setup()
        site=web.TCPSite(self.runner,'127.0.0.1',0); await site.start()
        port=site._server.sockets[0].getsockname()[1]
        self.repo=GitHubRepository(self.audit,Loader(self.audit),self.gate,owner='owner',repository='workspace',
            token='fixture-secret',origin=f'http://127.0.0.1:{port}',allow_loopback_fixture=True)
        self.outbox=GitHubOutbox(self.root/'outbox',self.repo,self.audit,principal='owner@example.org',
                                 retry_delay=0,ack_timeout=1)
        self.supervisor=asyncio.create_task(GitHubOutboxSupervisor(self.outbox,self.audit,idle_delay=.01).run())
        self.server=await GitHubRelay(self.repo,self.audit,principal='owner@example.org',outbox=self.outbox).listen(self.socket)

    async def asyncTearDown(self):
        self.release_commit.set(); self.server.close(); await self.server.wait_closed()
        self.supervisor.cancel(); await asyncio.gather(self.supervisor,return_exceptions=True)
        self.outbox.close(); await self.runner.cleanup()

    async def start_command(self, *, resume=False, with_justification=True, branch_only=False, selected=None,
                            configured_route=False):
        args=[sys.executable,'-m','scripts.github_publish','--state-directory',str(self.root/'plans'),'--run-id','a'*32]
        if not configured_route: args+=['--socket',str(self.socket)]
        if resume: args+=['--resume']
        else: args+=['--workspace',str(self.work),'--owner','owner','--repository','workspace',
                     '--title','Fix fixture','--body','Review this change']
        if not resume: args+=['--all'] if selected is None else ['--path',selected]
        if not resume and with_justification: args+=['--justification','Publish the requested code']
        if branch_only: args+=['--branch-only']
        env=dict(os.environ)
        if configured_route: env['MAPLE_SKILL_ROUTES']=json.dumps({'owner/workspace':str(self.socket)})
        return await asyncio.create_subprocess_exec(*args,env=env,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)

    async def command(self, *, resume=False, branch_only=False, selected=None):
        process=await self.start_command(resume=resume,branch_only=branch_only,selected=selected)
        output,error=await asyncio.wait_for(process.communicate(),15)
        return process.returncode,output,error

    def advance_remote_without_moving_head(self):
        env=dict(os.environ,GIT_INDEX_FILE=str(self.root/'upstream-index'))
        def run(*args,input=None):
            return subprocess.check_output(['/usr/bin/git','-C',str(self.work),*args],input=input,
                                           env=env,stderr=subprocess.DEVNULL).decode().strip()
        run('read-tree',self.base)
        changed=run('hash-object','-w','--stdin',input=b'upstream edit\n')
        added=run('hash-object','-w','--stdin',input=b'upstream new file\n')
        run('update-index','--add','--cacheinfo','100644',changed,'old.txt')
        run('update-index','--add','--cacheinfo','100644',added,'upstream.txt')
        tree=run('write-tree')
        commit=run('-c','user.name=Fixture','-c','user.email=fixture@example.org',
                   'commit-tree',tree,'-p',self.base,'-m','upstream')
        self.base,self.base_tree=commit,tree

    async def configure_skill_gitlink(self,*,module_url='https://github.com/owner/skills.git'):
        path='.agents/shared-skills'; source=self.root/'skills'; source.mkdir()
        git(source,'init','-b','main'); (source/'SKILL.md').write_text('old skill\n')
        git(source,'add','SKILL.md')
        git(source,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-m','old skill')
        old=git(source,'rev-parse','HEAD')
        (source/'SKILL.md').write_text('approved skill\n'); git(source,'add','SKILL.md')
        git(source,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-m','approved skill')
        self.skill_ref=git(source,'rev-parse','HEAD')
        (self.work/'.gitmodules').write_text('[submodule "skills"]\n\tpath = '+path+
            '\n\turl = '+module_url+'\n')
        git(self.work,'add','.gitmodules')
        git(self.work,'update-index','--add','--cacheinfo','160000',old,path)
        git(self.work,'-c','user.name=Fixture','-c','user.email=fixture@example.org',
            'commit','-m','configure skills')
        self.base=git(self.work,'rev-parse','HEAD'); self.base_tree=git(self.work,'rev-parse','HEAD^{tree}')
        git(self.work,'update-index','--add','--cacheinfo','160000',self.skill_ref,path)
        self.server.close(); await self.server.wait_closed()
        self.supervisor.cancel(); await asyncio.gather(self.supervisor,return_exceptions=True)
        self.outbox.close(); self.socket.unlink()
        loader=Loader(self.audit)
        skills=GitHubRulesProposals(self.audit,loader,self.gate,owner='owner',repository='skills',
            token='fixture-secret',protected_branch='main',origin=self.repo.origin,allow_loopback_fixture=True)
        self.repo=GitHubRepository(self.audit,loader,self.gate,owner='owner',repository='workspace',
            token='fixture-secret',origin=self.repo.origin,allow_loopback_fixture=True,approved_skills=(skills,))
        self.outbox=GitHubOutbox(self.root/'skills-outbox',self.repo,self.audit,principal='owner@example.org',
                                 retry_delay=0,ack_timeout=1)
        self.supervisor=asyncio.create_task(GitHubOutboxSupervisor(self.outbox,self.audit,idle_delay=.01).run())
        self.server=await GitHubRelay(self.repo,self.audit,principal='owner@example.org',outbox=self.outbox).listen(self.socket)
        return path,old

    async def test_approved_skill_gitlink_is_reviewed_and_published_with_linked_evidence(self):
        path,old=await self.configure_skill_gitlink()
        code,output,error=await self.command(selected=path)
        self.assertEqual((code,output),(0,b'https://github.com/owner/workspace/pull/7\n'),error.decode())
        tree=next(json.loads(body) for method,request,body in self.calls
                  if method=='POST' and request.endswith('/git/trees'))
        self.assertEqual(tree['tree'],[{'path':path,'mode':'160000','type':'commit','sha':self.skill_ref}])
        self.assertEqual(git(self.work,'ls-tree',self.tree,'--',path),
                         f'160000 commit {self.skill_ref}\t{path}')
        for suffix in ('/git/trees','/git/commits','/git/refs','/pulls'):
            reviewed=next(item for item in self.gate.material
                          if json.loads(item.bound.request)['destination'].endswith(suffix))
            evidence={item.path:item.content for item in reviewed.files}
            binding=json.loads(evidence['/github/gitlinks/0/binding'])
            self.assertEqual((binding['path'],binding['repository'],binding['previous'],binding['revision']),
                             (path,'skills',old,self.skill_ref))
            self.assertIn(b'https://github.com/owner/skills.git',evidence['/github/gitlinks/gitmodules'])

    async def test_unapproved_skill_gitlink_never_reaches_github_tree_write(self):
        path,old=await self.configure_skill_gitlink(); self.skill_ref=old
        code,output,error=await self.command(selected=path)
        self.assertEqual((code,output),(2,b''))
        self.assertIn(b'not the configured repository main',error)
        self.assertFalse(any(method=='POST' and request.endswith('/git/trees') for method,request,_ in self.calls))

    @unittest.skipUnless(shutil.which('gh') and Path('/usr/bin/openssl').exists(),'gh and openssl required')
    async def test_approved_skill_gitlink_evidence_reaches_native_gh_pr_creation(self):
        path,_=await self.configure_skill_gitlink()
        code,output,error=await self.command(branch_only=True,selected=path)
        self.assertEqual(code,0,error.decode()); self.assertIn(b'Verified branch:',output)
        runner=object.__new__(GhApiRunner); runner.binary=Path(shutil.which('gh'))
        runner.relay=GitHubRelayClient(self.socket)
        spec=GhPrCreateSpec('owner','workspace','skill-pr',self.branch,'main',
                            'Fix fixture','Review this change',publication_id='a'*32)
        result=await runner.run(spec)
        self.assertEqual(result['exit_code'],0,base64.b64decode(result['stderr_base64']).decode())
        evidence={item.path:item.content for item in self.gate.material[-1].files}
        self.assertEqual(json.loads(evidence['/github/gitlinks/0/binding'])['revision'],self.skill_ref)

    async def test_unconfigured_skill_repository_never_reaches_github_tree_write(self):
        path,_=await self.configure_skill_gitlink(module_url='https://github.com/owner/other.git')
        code,output,error=await self.command(selected=path)
        self.assertEqual((code,output),(2,b'')); self.assertIn(b'not a configured skill repository',error)
        self.assertFalse(any(method=='POST' and request.endswith('/git/trees') for method,request,_ in self.calls))

    async def test_skill_gitlink_and_gitmodules_change_cannot_be_published_together(self):
        await self.configure_skill_gitlink()
        (self.work/'.gitmodules').write_text('[submodule "skills"]\n\tpath = .agents/shared-skills\n'
                                           '\turl = https://github.com/owner/other.git\n')
        code,output,error=await self.command()
        self.assertEqual((code,output),(2,b'')); self.assertIn(b'Invalid encoded review content',error)
        self.assertFalse(any(method=='POST' and request.endswith('/git/trees') for method,request,_ in self.calls))

    async def test_denied_skill_main_lookup_prevents_workspace_write(self):
        path,_=await self.configure_skill_gitlink(); original=self.gate.review
        async def deny(material):
            if '/repos/owner/skills/git/ref/heads/main' in json.loads(material.bound.request)['destination']:
                self.gate.material.append(material)
                return b'{"decision":false,"explaination":"fixture denial","mutating":false}'
            return await original(material)
        self.gate.review=deny
        code,output,error=await self.command(selected=path)
        self.assertEqual((code,output),(2,b'')); self.assertIn(b'fixture denial',error)
        self.assertFalse(any(method=='POST' and request.endswith('/git/trees') for method,request,_ in self.calls))

    async def test_skill_main_move_before_commit_prevents_publication(self):
        path,old=await self.configure_skill_gitlink(); self.move_skill_after_tree=old
        code,output,error=await self.command(selected=path)
        self.assertEqual((code,output),(2,b'')); self.assertIn(b'not the configured repository main',error)
        self.assertTrue(any(method=='POST' and request.endswith('/git/trees') for method,request,_ in self.calls))
        self.assertFalse(any(method=='POST' and request.endswith('/git/commits') for method,request,_ in self.calls))
        self.assertIsNone(self.branch); self.assertIsNone(self.pull)

    async def test_publish_snapshots_all_changes_and_reviews_inline_file_bytes(self):
        code,output,error=await self.command()
        self.assertEqual((code,output),(0,b'https://github.com/owner/workspace/pull/7\n'),error.decode())
        self.assertNotIn('fixture-secret',error.decode())
        tree_body=next(json.loads(body) for method,path,body in self.calls if method=='POST' and path.endswith('/git/trees'))
        entries={item['path']:item for item in tree_body['tree']}
        self.assertEqual(entries['old.txt']['content'],'after \u03a9\n')
        self.assertEqual(entries['new name.txt']['content'],'new file\n')
        self.assertIsNone(entries['remove.txt']['sha'])
        self.assertEqual(entries['src/deep/new.py']['content'],'nested\n')
        self.assertIsNone(entries['src/remove.py']['sha'])
        self.assertEqual((entries['run.sh']['mode'],entries['link']['mode']),('100755','120000'))
        material=next(item for item in self.gate.material if json.loads(item.bound.request)['destination'].endswith('/git/trees'))
        self.assertEqual(material.bound.justification,b'Publish the requested code')
        self.assertIn('after \u03a9\n'.encode(),[item.content for item in material.files])
        for suffix in ('/git/commits','/git/refs','/pulls'):
            reviewed=next(item for item in self.gate.material if json.loads(item.bound.request)['destination'].endswith(suffix))
            operation=json.loads(reviewed.bound.request)
            self.assertIn('review_provenance',operation)
            self.assertIn('after \u03a9\n'.encode(),[item.content for item in reviewed.files])
            self.assertIn(b'Publish the requested code',[item.content for item in reviewed.files])
            self.assertTrue(all(item.identity() in reviewed.bound.files for item in reviewed.files))
        final=next(item for item in self.gate.material if json.loads(item.bound.request)['destination'].endswith('/pulls'))
        self.assertTrue(json.loads(final.bound.request)['review_provenance']['ref']['point_in_time'])
        self.assertEqual(len(self.gate.material),len(self.calls))
        count=len(self.calls); code,output,error=await self.command(resume=True)
        self.assertEqual((code,output),(0,b'https://github.com/owner/workspace/pull/7\n'),error.decode())
        self.assertEqual(len(self.calls),count)

    async def test_publish_without_justification_preserves_review_provenance(self):
        self.gate.raw=b'{"decision":true,"explaination":"","mutating":true}'
        process=await self.start_command(with_justification=False)
        output,error=await asyncio.wait_for(process.communicate(),15)
        self.assertEqual((process.returncode,output),(0,b'https://github.com/owner/workspace/pull/7\n'),error.decode())
        self.assertTrue(self.gate.material)
        self.assertTrue(all(item.bound.justification==b'' for item in self.gate.material))
        final=next(item for item in self.gate.material if json.loads(item.bound.request)['destination'].endswith('/pulls'))
        self.assertIn('review_provenance',json.loads(final.bound.request))

    async def test_configured_skill_route_is_selected_for_publish_and_resume(self):
        process=await self.start_command(branch_only=True,configured_route=True)
        output,error=await asyncio.wait_for(process.communicate(),15)
        self.assertEqual((process.returncode,output),(0,('Verified branch: maple/'+('a'*32)+'\n').encode()),error.decode())
        count=len(self.calls)
        process=await self.start_command(resume=True,configured_route=True)
        output,error=await asyncio.wait_for(process.communicate(),15)
        self.assertEqual((process.returncode,output),(0,('Verified branch: maple/'+('a'*32)+'\n').encode()),error.decode())
        self.assertTrue(all(call[0]=='GET' for call in self.calls[count:]))

    async def test_branch_only_survives_interruption_and_resume_without_opening_pr(self):
        self.wait_commit=True; process=await self.start_command(branch_only=True)
        try:
            await asyncio.wait_for(self.commit_started.wait(),5)
            process.kill(); await process.wait()
            self.release_commit.set()
            code,output,error=await self.command(resume=True)
            self.assertEqual((code,output),(0,('Verified branch: maple/'+('a'*32)+'\n').encode()),error.decode())
            self.assertIsNone(self.pull)
            self.assertFalse(any(method=='POST' and path.endswith('/pulls') for method,path,_ in self.calls))
            self.assertEqual(self.branch,'maple/'+('a'*32))
            plan=PublishPlan(self.root/'plans','a'*32)
            try:
                saved=plan.load(); self.assertIs(saved['branch_only'],True)
                self.assertEqual(saved['commit_sha'],self.ref_sha)
                self.assertNotIn('pull_url',saved)
            finally: plan.close()
            count=len(self.calls)
            code,output,error=await self.command(resume=True)
            self.assertEqual((code,output),(0,('Verified branch: maple/'+('a'*32)+'\n').encode()),error.decode())
            self.assertTrue(all(method=='GET' for method,_,_ in self.calls[count:]))
            self.ref_sha='c'*40
            code,_,error=await self.command(resume=True)
            self.assertEqual(code,2); self.assertIn(b'expected commit',error)
            self.assertIsNone(self.pull)
        finally:
            self.release_commit.set()
            if process.returncode is None: process.kill(); await process.wait()

    async def test_resume_cannot_change_normal_plan_to_branch_only(self):
        code,_,error=await self.command(); self.assertEqual(code,0,error.decode())
        count=len(self.calls)
        code,_,error=await self.command(resume=True,branch_only=True)
        self.assertEqual(code,2); self.assertIn(b'not branch-only',error)
        self.assertEqual(len(self.calls),count)

    async def test_branch_name_as_file_selection_gives_actionable_error_before_write(self):
        process=await self.start_command(branch_only=True,selected='feature/example')
        _,error=await asyncio.wait_for(process.communicate(),15)
        self.assertEqual(process.returncode,2)
        self.assertIn(b'--path',error); self.assertIn(b'changed files or directories',error)
        self.assertIn(b'not a branch name',error)
        self.assertTrue(all(method=='GET' for method,_,_ in self.calls))
        self.assertIsNone(self.branch); self.assertIsNone(self.pull)

    @unittest.skipUnless(shutil.which('gh') and Path('/usr/bin/openssl').exists(),'gh and openssl required')
    async def test_staged_text_is_bound_to_actual_native_gh_creation(self):
        code,_,error=await self.command(branch_only=True); self.assertEqual(code,0,error.decode())
        runner=object.__new__(GhApiRunner); runner.binary=Path(shutil.which('gh'))
        runner.relay=GitHubRelayClient(self.socket)
        def spec(identity):
            return GhPrCreateSpec('owner','workspace',identity,'maple/'+('a'*32),'main',
                                  'Fix fixture','Review this change',publication_id='a'*32)
        self.ref_sha='c'*40
        refused=await runner.run(spec('wrong-head'))
        self.assertNotEqual(refused['exit_code'],0); self.assertIsNone(self.pull)
        self.ref_sha=self.commit
        original_base=self.base; self.base='e'*40
        refused=await runner.run(spec('wrong-base'))
        self.assertNotEqual(refused['exit_code'],0); self.assertIsNone(self.pull)
        self.base=original_base
        missing=GhPrCreateSpec('owner','workspace','missing-source','maple/'+('a'*32),'main',
                               'Fix fixture','Review this change',publication_id='b'*32)
        refused=await runner.run(missing)
        self.assertNotEqual(refused['exit_code'],0); self.assertIsNone(self.pull)
        created=await runner.run(spec('verified'))
        self.assertEqual(created['exit_code'],0,base64.b64decode(created['stderr_base64']).decode())
        self.assertEqual(self.pull['url'],'https://github.com/owner/workspace/pull/7')
        evidence={item.path:item.content for item in self.gate.material[-1].files}
        self.assertIn('after \u03a9\n'.encode(),evidence.values())
        operation=json.loads(self.gate.material[-1].bound.request)
        self.assertEqual(operation['review_provenance']['publication']['ref']['sha'],self.commit)
        self.assertEqual(operation['review_provenance']['base_ref']['sha'],self.base)

    @unittest.skipUnless(shutil.which('gh') and Path('/usr/bin/openssl').exists(),'gh and openssl required')
    async def test_protected_publisher_branch_is_used_by_native_gh(self):
        self.server.close(); await self.server.wait_closed()
        self.supervisor.cancel(); await asyncio.gather(self.supervisor,return_exceptions=True)
        self.outbox.close(); self.socket.unlink()
        (self.work/'skill.md').write_text('Reusable fixture skill.\n')
        self.repo=GitHubRulesProposals(self.audit,Loader(self.audit),self.gate,owner='owner',
            repository='workspace',token='fixture-secret',protected_branch='main',
            origin=self.repo.origin,allow_loopback_fixture=True)
        self.outbox=GitHubOutbox(self.root/'protected-outbox',self.repo,self.audit,principal='owner@example.org',
                                 retry_delay=0,ack_timeout=1)
        self.supervisor=asyncio.create_task(GitHubOutboxSupervisor(self.outbox,self.audit,idle_delay=.01).run())
        self.server=await GitHubRelay(self.repo,self.audit,principal='owner@example.org',outbox=self.outbox).listen(self.socket)
        code,output,error=await self.command(branch_only=True,selected='skill.md')
        self.assertEqual(code,0,error.decode())
        self.assertIn(b'Verified branch:',output); self.assertIsNone(self.pull)
        runner=object.__new__(GhApiRunner); runner.binary=Path(shutil.which('gh'))
        runner.relay=GitHubRelayClient(self.socket)
        spec=GhPrCreateSpec('owner','workspace','protected-pr',self.branch,'main',
                            'Fix fixture','Review this change',publication_id='a'*32)
        result=await runner.run(spec)
        self.assertEqual(result['exit_code'],0,base64.b64decode(result['stderr_base64']).decode())
        self.assertEqual(self.pull['url'],'https://github.com/owner/workspace/pull/7')
        evidence={item.path:item.content for item in self.gate.material[-1].files}
        self.assertIn(b'Reusable fixture skill.\n',evidence.values())
        operation=json.loads(self.gate.material[-1].bound.request)
        self.assertEqual(operation['review_provenance']['publication']['ref']['sha'],self.commit)
        self.assertEqual(operation['review_provenance']['base_ref']['sha'],self.base)

    async def test_governed_rules_proposal_publishes_feature_pr_but_cannot_update_main(self):
        # Exercise the production publisher, retained outbox and restricted
        # repository together, rather than mocking the parent adapter.
        self.server.close(); await self.server.wait_closed()
        self.supervisor.cancel(); await asyncio.gather(self.supervisor,return_exceptions=True)
        self.outbox.close(); self.socket.unlink()
        (self.work/'rules.md').write_text('Reviewed proposed fixture rules.\n')
        self.repo=GitHubRulesProposals(self.audit,Loader(self.audit),self.gate,owner='owner',
            repository='workspace',token='fixture-secret',protected_branch='main',
            origin=self.repo.origin,allow_loopback_fixture=True)
        self.outbox=GitHubOutbox(self.root/'rules-outbox',self.repo,self.audit,principal='owner@example.org',
                                 retry_delay=0,ack_timeout=1)
        self.supervisor=asyncio.create_task(GitHubOutboxSupervisor(self.outbox,self.audit,idle_delay=.01).run())
        self.server=await GitHubRelay(self.repo,self.audit,principal='owner@example.org',outbox=self.outbox).listen(self.socket)
        code,output,error=await self.command()
        self.assertEqual((code,output),(0,b'https://github.com/owner/workspace/pull/7\n'),error.decode())
        tree=next(json.loads(body) for method,path,body in self.calls if method=='POST' and path.endswith('/git/trees'))
        self.assertEqual(next(item['content'] for item in tree['tree'] if item['path']=='rules.md'),
                         'Reviewed proposed fixture rules.\n')
        self.assertTrue(self.branch.startswith('maple/'))
        calls=len(self.calls); client=GitHubRelayClient(self.socket)
        for number,(method,path,body) in enumerate((
                ('PATCH','git/refs/heads/main',{'sha':self.commit,'force':False}),
                ('PUT','pulls/7/merge',{}),('POST','pulls/7/merge-async',{}))):
            result=await client.request(request_id='refused-rules-'+str(number),method=method,path=path,
                body=json.dumps(body).encode(),justification=b'fixture reason')
            self.assertFalse(result['decision'])
        self.assertEqual(len(self.calls),calls)

    async def test_cli_links_sources_for_rules_pr_without_local_rules_repo(self):
        self.server.close(); await self.server.wait_closed()
        self.supervisor.cancel(); await asyncio.gather(self.supervisor,return_exceptions=True)
        self.outbox.close(); self.socket.unlink()
        self.repo=GitHubRulesProposals(self.audit,Loader(self.audit),self.gate,owner='owner',
            repository='workspace',token='fixture-secret',protected_branch='main',
            origin=self.repo.origin,allow_loopback_fixture=True)
        self.outbox=GitHubOutbox(self.root/'direct-rules-outbox',self.repo,self.audit,principal='owner@example.org',
                                 retry_delay=0,ack_timeout=1)
        self.supervisor=asyncio.create_task(GitHubOutboxSupervisor(self.outbox,self.audit,idle_delay=.01).run())
        self.server=await GitHubRelay(self.repo,self.audit,principal='owner@example.org',outbox=self.outbox).listen(self.socket)
        agent_workspace=self.root/'shared-workspace'; agent_workspace.mkdir()
        candidate=agent_workspace/'rules.md'; candidate.write_text('Proposed rules from the shared workspace.\n')
        async def call(method,path,request_id,body=None,sources=(),expected=0):
            args=[sys.executable,'-m','scripts.github_api','--socket',str(self.socket),'--method',method,
                  '--path',path,'--request-id',request_id,'--justification','Propose revised rules']
            for label,source in sources: args+=['--source',label+'='+source]
            if body is not None: args+=['--body-stdin']
            env=dict(os.environ,PYTHONPATH=os.getcwd())
            process=await asyncio.create_subprocess_exec(*args,cwd=agent_workspace,env=env,stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
            output,error=await asyncio.wait_for(process.communicate(None if body is None else json.dumps(body).encode()),15)
            self.assertEqual(process.returncode,expected,error.decode())
            return json.loads(output) if output else None
        branch='maple/direct-proposal'; text=candidate.read_text()
        ref=await call('GET','git/ref/heads/main','direct:main')
        base=ref['object']['sha']
        commit=await call('GET','git/commits/'+base,'direct:base')
        tree=await call('POST','git/trees','direct:tree',{'base_tree':commit['tree']['sha'],
            'tree':[{'path':'rules.md','mode':'100644','type':'blob','content':text}]})
        body={'message':'Propose rules','tree':tree['sha'],'parents':[base]}
        await call('POST','git/commits','direct:missing',body,expected=3)
        created=await call('POST','git/commits','direct:commit',body,
                           [('base','direct:base'),('tree','direct:tree')])
        await call('POST','git/refs','direct:branch',{'ref':'refs/heads/'+branch,'sha':created['sha']},
                   [('base','direct:base'),('tree','direct:tree'),('commit','direct:commit')])
        await call('GET','git/ref/heads/'+branch,'direct:ref')
        result=await call('POST','pulls','direct:pull',{'title':'Propose rules','body':'Review the change',
            'head':branch,'base':'main'},[('base','direct:base'),('tree','direct:tree'),
                                        ('commit','direct:commit'),('ref','direct:ref')])
        self.assertEqual(result['html_url'],'https://github.com/owner/workspace/pull/7')
        review=next(item for item in self.gate.material if json.loads(item.bound.request)['destination'].endswith('/pulls'))
        self.assertIn(text.encode(),[item.content for item in review.files])
        self.assertFalse(any(method in ('PUT','PATCH') and '/main' in path for method,path,_ in self.calls))

    async def test_forged_or_unavailable_tree_provenance_never_reaches_review_or_github(self):
        code,_,error=await self.command(); self.assertEqual(code,0,error.decode())
        client=GitHubRelayClient(self.socket); calls=len(self.calls); reviews=len(self.gate.material)
        body=json.dumps({'message':'forged','tree':'f'*40,'parents':[self.base]}).encode()
        for number,source in enumerate(('a'*32+':tree','missing-source')):
            result=await client.request(request_id='forged-'+str(number),method='POST',path='git/commits',body=body,
                justification=b'agent reason',provenance={'base':'a'*32+':base-commit','tree':source})
            self.assertIs(result['decision'],False); self.assertIn('provenance',result['reason'])
        body=json.dumps({'message':'wrong parent','tree':self.tree,'parents':['f'*40]}).encode()
        result=await client.request(request_id='forged-parent',method='POST',path='git/commits',body=body,
            justification=b'agent reason',provenance={'base':'a'*32+':base-commit','tree':'a'*32+':tree'})
        self.assertFalse(result['decision'])
        self.assertEqual((len(self.calls),len(self.gate.material)),(calls,reviews))

    async def test_linked_file_evidence_reaches_the_checkbox_model(self):
        seen=[]
        class Gateway:
            async def complete(self,raw):
                request=json.loads(raw); seen.append(request)
                decision=json.dumps({'decision':True,'explaination':'fixture approval','mutating':True})
                return json.dumps({'choices':[{'finish_reason':'stop','message':{
                    'role':'assistant','content':decision}}]}).encode()
        reviewer=CheckBoxModel(Gateway(),self.audit,model='fixture-model')
        self.repo.checkbox=self.outbox.checkbox=reviewer
        code,_,error=await self.command(); self.assertEqual(code,0,error.decode())
        linked=[]
        for request in seen:
            self.assertNotIn('tools',request)
            evidence=json.loads(request['messages'][1]['content'])
            operation=json.loads(evidence['request'])
            if 'review_provenance' in operation:
                linked.append(operation['destination'])
                files={item['path']:item['content'] for item in evidence['files']}
                self.assertIn('after \u03a9\n',files.values())
                self.assertEqual(files['/github/provenance/tree-justification'],'Publish the requested code')
        self.assertEqual(len(linked),3)

    async def test_changed_commit_or_branch_cannot_reuse_publication_evidence(self):
        code,_,error=await self.command(); self.assertEqual(code,0,error.decode())
        client=GitHubRelayClient(self.socket); calls=len(self.calls); reviews=len(self.gate.material)
        sources={'base':'a'*32+':base-commit','tree':'a'*32+':tree','commit':'a'*32+':commit'}
        body=json.dumps({'ref':'refs/heads/other','sha':'f'*40}).encode()
        branch=await client.request(request_id='wrong-ref',method='POST',path='git/refs',body=body,
                                    justification=b'agent reason',provenance=sources)
        self.assertFalse(branch['decision'])
        body=json.dumps({'title':'other','body':'','head':'other','base':'main'}).encode()
        pull=await client.request(request_id='wrong-pull',method='POST',path='pulls',body=body,
            justification=b'agent reason',provenance=sources|{'ref':'a'*32+':branch-check-0'})
        self.assertFalse(pull['decision']); self.assertEqual((len(self.calls),len(self.gate.material)),(calls,reviews))

    async def test_opaque_tree_reference_is_refused_before_publication(self):
        client=GitHubRelayClient(self.socket)
        base=await client.request(request_id='opaque-base',method='GET',path='git/commits/'+self.base,body=b'',
                                  justification=b'agent reason')
        self.assertTrue(base['decision'])
        body=json.dumps({'base_tree':self.base_tree,'tree':[{'path':'opaque','mode':'100644','type':'blob',
                                                             'sha':'f'*40}]}).encode()
        calls=len(self.calls); reviews=len(self.gate.material)
        tree=await client.request(request_id='opaque-tree',method='POST',path='git/trees',body=body,
                                  justification=b'agent reason')
        self.assertFalse(tree['decision'])
        self.assertEqual((len(self.calls),len(self.gate.material)),(calls,reviews))
        body=json.dumps({'message':'opaque','tree':'f'*40,'parents':[self.base]}).encode()
        result=await client.request(request_id='opaque-commit',method='POST',path='git/commits',body=body,
                                    justification=b'agent reason',provenance={'base':'opaque-base','tree':'opaque-tree'})
        self.assertIs(result['decision'],False); self.assertEqual((len(self.calls),len(self.gate.material)),(calls,reviews))

    async def test_denied_tree_cannot_be_used_as_review_evidence(self):
        client=GitHubRelayClient(self.socket)
        base=await client.request(request_id='denied-base',method='GET',path='git/commits/'+self.base,body=b'',
                                  justification=b'agent reason')
        self.assertTrue(base['decision']); self.gate.raw=b'{"decision":false,"explaination":"fixture denial","mutating":true}'
        body=json.dumps({'base_tree':self.base_tree,'tree':[{'path':'file','mode':'100644','type':'blob',
                                                             'content':'private fixture'}]}).encode()
        tree=await client.request(request_id='denied-tree',method='POST',path='git/trees',body=body,
                                  justification=b'agent reason')
        self.assertFalse(tree['decision']); self.gate.raw=b'{"decision":true,"explaination":"allowed","mutating":true}'
        reviews=len(self.gate.material); calls=len(self.calls)
        body=json.dumps({'message':'attempt','tree':'f'*40,'parents':[self.base]}).encode()
        result=await client.request(request_id='after-denial',method='POST',path='git/commits',body=body,
                                    justification=b'agent reason',provenance={'base':'denied-base','tree':'denied-tree'})
        self.assertFalse(result['decision']); self.assertEqual(len(self.calls),calls); self.assertEqual(len(self.gate.material),reviews)

    async def test_unacknowledged_tree_cannot_be_used_as_review_evidence(self):
        client=GitHubRelayClient(self.socket); self.outbox.ack_timeout=30
        base=await client.request(request_id='pending-base',method='GET',path='git/commits/'+self.base,body=b'',
                                  justification=b'agent reason')
        self.assertTrue(base['decision'])
        body=json.dumps({'base_tree':self.base_tree,'tree':[{'path':'old.txt','mode':'100644','type':'blob',
                                                            'content':'changed'}]}).encode()
        reader,writer=await asyncio.open_unix_connection(self.socket)
        try:
            await _write(writer,_encode({'request_id':'pending-tree','method':'POST','path':'git/trees',
                'body_base64':base64.b64encode(body).decode(),'justification_base64':base64.b64encode(b'agent reason').decode()}))
            reply=_parse(await asyncio.wait_for(_read(reader),4)); self.assertTrue(reply['result']['decision'])
            calls=len(self.calls); reviews=len(self.gate.material)
            body=json.dumps({'message':'attempt','tree':self.tree,'parents':[self.base]}).encode()
            result=await client.request(request_id='after-pending',method='POST',path='git/commits',body=body,
                justification=b'agent reason',provenance={'base':'pending-base','tree':'pending-tree'})
            self.assertFalse(result['decision']); self.assertEqual((len(self.calls),len(self.gate.material)),(calls,reviews))
        finally:
            writer.close(); await writer.wait_closed()

    async def test_tree_based_on_a_different_parent_is_not_accepted_as_evidence(self):
        client=GitHubRelayClient(self.socket); self.accept_arbitrary_base=True
        base=await client.request(request_id='base-proof',method='GET',path='git/commits/'+self.base,body=b'',
                                  justification=b'agent reason')
        self.assertTrue(base['decision'])
        body=json.dumps({'base_tree':'c'*40,'tree':[{'path':'old.txt','mode':'100644','type':'blob',
                                                     'content':'changed'}]}).encode()
        tree=await client.request(request_id='wrong-base-tree',method='POST',path='git/trees',body=body,
                                  justification=b'agent reason')
        self.assertTrue(tree['decision']); calls=len(self.calls); reviews=len(self.gate.material)
        body=json.dumps({'message':'attempt','tree':self.tree,'parents':[self.base]}).encode()
        result=await client.request(request_id='wrong-base-commit',method='POST',path='git/commits',body=body,
            justification=b'agent reason',provenance={'base':'base-proof','tree':'wrong-base-tree'})
        self.assertFalse(result['decision']); self.assertEqual((len(self.calls),len(self.gate.material)),(calls,reviews))

    async def test_another_principal_cannot_reuse_this_outboxs_tree_evidence(self):
        code,_,error=await self.command(); self.assertEqual(code,0,error.decode())
        other=GitHubOutbox(self.root/'other-outbox',self.repo,self.audit,principal='other@example.org',retry_delay=0)
        try:
            await other.enqueue(request_id='other-base',method='GET',path='git/commits/'+self.base,body=b'',
                                justification=b'agent reason')
            base=await other.attempt_one(); await other.acknowledge('other-base',base['attempt'])
            calls=len(self.calls); reviews=len(self.gate.material)
            body=json.dumps({'message':'attempt','tree':self.tree,'parents':[self.base]}).encode()
            await other.enqueue(request_id='other-commit',method='POST',path='git/commits',body=body,
                                justification=b'agent reason',provenance={'base':'other-base','tree':'a'*32+':tree'})
            result=await other.attempt_one()
            self.assertFalse(result['result']['decision'])
            self.assertEqual((len(self.calls),len(self.gate.material)),(calls,reviews))
        finally: other.close()

    async def test_linked_evidence_survives_outbox_restart(self):
        code,_,error=await self.command(); self.assertEqual(code,0,error.decode())
        self.server.close(); await self.server.wait_closed(); self.supervisor.cancel()
        await asyncio.gather(self.supervisor,return_exceptions=True); self.outbox.close(); self.socket.unlink()
        self.outbox=GitHubOutbox(self.root/'outbox',self.repo,self.audit,principal='owner@example.org',
                                 retry_delay=0,ack_timeout=1)
        self.supervisor=asyncio.create_task(GitHubOutboxSupervisor(self.outbox,self.audit,idle_delay=.01).run())
        self.server=await GitHubRelay(self.repo,self.audit,principal='owner@example.org',outbox=self.outbox).listen(self.socket)
        body=json.dumps({'message':'after restart','tree':self.tree,'parents':[self.base]}).encode()
        result=await GitHubRelayClient(self.socket).request(request_id='after-restart',method='POST',path='git/commits',
            body=body,justification=b'agent reason',provenance={'base':'a'*32+':base-commit','tree':'a'*32+':tree'})
        self.assertTrue(result['decision'])
        reviewed=self.gate.material[-1]
        self.assertIn('after \u03a9\n'.encode(),[item.content for item in reviewed.files])

    async def test_legacy_plan_without_provenance_cannot_publish_opaque_commit(self):
        run_id='a'*32; plan=PublishPlan(self.root/'plans',run_id)
        try:
            value=new_plan(run_id=run_id,workspace=str(self.work),owner='owner',repository='workspace',base='main',
                branch='maple/'+run_id,title='Fix fixture',body='Review this change',
                justification='Publish the requested code',paths=[],all_changes=True)
            value.pop('provenance_version'); plan.save(value)
        finally: plan.close()
        code,output,error=await self.command(resume=True)
        self.assertNotEqual(code,0)
        self.assertIn(b'linked reviewed text evidence',error)
        self.assertFalse(any(method=='POST' and path.endswith('/git/commits') for method,path,_ in self.calls))

    async def test_lost_branch_and_pull_responses_are_reconciled(self):
        self.lose_branch=self.lose_pull=True
        code,output,error=await self.command()
        self.assertEqual((code,output),(0,b'https://github.com/owner/workspace/pull/7\n'),error.decode())
        self.assertGreaterEqual(sum(method=='POST' and path.endswith('/git/refs') for method,path,_ in self.calls),2)
        self.assertGreaterEqual(sum(method=='POST' and path.endswith('/pulls') for method,path,_ in self.calls),2)
        self.assertTrue(any(method=='GET' and '/pulls?' in path for method,path,_ in self.calls))

    async def test_resume_uses_saved_snapshot_after_interruption(self):
        self.wait_commit=True; process=await self.start_command()
        try:
            await asyncio.wait_for(self.commit_started.wait(),5)
            process.kill(); await process.wait()
            (self.work/'old.txt').write_text('changed after snapshot\n')
            self.release_commit.set()
            code,output,error=await self.command(resume=True)
            self.assertEqual((code,output),(0,b'https://github.com/owner/workspace/pull/7\n'),error.decode())
            tree_body=next(json.loads(body) for method,path,body in self.calls if path.endswith('/git/trees'))
            self.assertEqual(next(item['content'] for item in tree_body['tree'] if item['path']=='old.txt'),'after \u03a9\n')
        finally:
            self.release_commit.set()
            if process.returncode is None: process.kill(); await process.wait()

    async def test_denied_base_read_does_not_contact_github(self):
        self.gate.raw=b'{"decision":false,"explaination":"fixture denial","mutating":true}'
        code,_,error=await self.command()
        self.assertEqual(code,2); self.assertIn(b'denied',error); self.assertEqual(self.calls,[])

    async def test_denied_commit_stops_before_branch_creation(self):
        original=self.gate.review
        async def review(material):
            operation=json.loads(material.bound.request)
            if operation['method']=='POST' and operation['destination'].endswith('/git/commits'):
                self.gate.material.append(material)
                return b'{"decision":false,"explaination":"commit not approved","mutating":true}'
            return await original(material)
        self.gate.review=review
        code,_,error=await self.command()
        self.assertEqual(code,2); self.assertIn(b'commit not approved',error)
        self.assertFalse(any(method=='POST' and path.endswith('/git/commits') for method,path,_ in self.calls))
        self.assertIsNone(self.branch); self.assertIsNone(self.pull)

    async def test_resume_rechecks_branch_before_retrying_pull_request(self):
        original=self.gate.review
        async def review(material):
            operation=json.loads(material.bound.request)
            if operation['method']=='POST' and operation['destination'].endswith('/pulls'):
                self.gate.material.append(material)
                return b'{"decision":false,"explaination":"pull not approved","mutating":true}'
            return await original(material)
        self.gate.review=review
        code,_,error=await self.command()
        self.assertEqual(code,2); self.assertIn(b'pull not approved',error)
        self.assertIsNotNone(self.branch); self.assertIsNone(self.pull)
        self.ref_sha='c'*40; self.gate.review=original
        code,_,error=await self.command(resume=True)
        self.assertEqual(code,2); self.assertIn(b'branch does not point',error)
        self.assertEqual(sum(method=='GET' and '/git/ref/heads/maple/' in path for method,path,_ in self.calls),2)
        self.assertFalse(any(method=='POST' and path.endswith('/pulls') for method,path,_ in self.calls))

    async def test_unborn_repository_is_refused_before_publication(self):
        empty=self.root/'empty'; empty.mkdir(); git(empty,'init','-b','main')
        (empty/'README.md').write_text('draft\n')
        with self.assertRaisesRegex(PublishError,'no verifiable commit'):
            new_plan(run_id='b'*32,workspace=str(empty),owner='owner',repository='workspace',
                     base='main',branch='maple/test',title='Test',body='',paths=['README.md'],all_changes=False)
        self.assertEqual((empty/'README.md').read_text(),'draft\n')
        self.assertEqual(self.calls,[])

    async def test_missing_remote_base_reports_refresh_without_writes(self):
        before=git(self.work,'status','--porcelain=v1')
        self.base='e'*40
        code,_,error=await self.command(selected='src')
        self.assertEqual(code,2)
        self.assertIn(b'remote base commit cannot be verified locally',error)
        self.assertIn(b'InkBox workspace object refresh',error)
        self.assertTrue(self.calls)
        self.assertTrue(all(method=='GET' for method,_,_ in self.calls))
        self.assertEqual(git(self.work,'status','--porcelain=v1'),before)
        self.assertIsNone(self.branch); self.assertIsNone(self.pull)

    async def test_stale_worktree_cannot_revert_upstream_files(self):
        self.advance_remote_without_moving_head()
        code,_,error=await self.command()
        self.assertEqual(code,2); self.assertIn(b'overlap changes on the remote base',error)
        self.assertTrue(all(method=='GET' for method,_,_ in self.calls))
        self.assertIsNone(self.branch); self.assertIsNone(self.pull)

    async def test_overlapping_change_can_be_reconciled_in_detached_worktree(self):
        original=self.work; self.advance_remote_without_moving_head()
        draft='upstream edit\nlocal improvement\n'
        (original/'old.txt').write_text(draft)
        head=git(original,'rev-parse','HEAD'); status=git(original,'status','--porcelain=v1')
        with self.assertRaisesRegex(PublishError,'overlap changes on the remote base'):
            snapshot(original,self.base,['old.txt'])
        detached=self.root/'reconciled'
        git(original,'worktree','add','--detach',str(detached),self.base)
        try:
            (detached/'old.txt').write_text(draft); self.work=detached
            code,output,error=await self.command(selected='old.txt')
            self.assertEqual((code,output),(0,b'https://github.com/owner/workspace/pull/7\n'),error.decode())
            published=subprocess.check_output(['/usr/bin/git','-C',str(original),'show',self.tree+':old.txt'])
            self.assertEqual(published,draft.encode())
            self.assertEqual(git(original,'rev-parse','HEAD'),head)
            self.assertEqual(git(original,'status','--porcelain=v1'),status)
            self.assertEqual((original/'old.txt').read_text(),draft)
        finally:
            self.work=original
            git(original,'worktree','remove','--force',str(detached))

    async def test_diverged_worktree_cannot_overwrite_conflicting_remote_changes(self):
        git(self.work,'add','old.txt')
        git(self.work,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-m','local')
        self.advance_remote_without_moving_head()
        code,_,error=await self.command()
        self.assertEqual(code,2); self.assertIn(b'overlap changes on the remote base',error)
        self.assertTrue(all(method=='GET' for method,_,_ in self.calls))

    async def test_resume_refetches_remote_base_instead_of_replaying_cached_result(self):
        self.advance_remote_without_moving_head()
        code,_,error=await self.command()
        self.assertEqual(code,2); self.assertIn(b'overlap changes on the remote base',error)
        self.advance_remote_without_moving_head()
        code,_,error=await self.command(resume=True)
        self.assertEqual(code,2); self.assertIn(b'remote base moved',error)
        reads=[path for method,path,_ in self.calls if method=='GET' and path.endswith('/git/ref/heads/main')]
        self.assertEqual(len(reads),2)
        self.assertTrue(all(method=='GET' for method,_,_ in self.calls))

    async def test_stale_worktree_publishes_only_nonoverlapping_paths(self):
        head=git(self.work,'rev-parse','HEAD'); status=git(self.work,'status','--porcelain=v1')
        self.advance_remote_without_moving_head()
        code,output,error=await self.command(selected='src')
        self.assertEqual((code,output),(0,b'https://github.com/owner/workspace/pull/7\n'),error.decode())
        tree=next(json.loads(body) for method,path,body in self.calls if method=='POST' and path.endswith('/git/trees'))
        self.assertEqual({entry['path'] for entry in tree['tree']},
                         {'src/one.py','src/remove.py','src/deep/new.py'})
        self.assertEqual(git(self.work,'show',self.tree+':old.txt'),'upstream edit')
        self.assertEqual(git(self.work,'show',self.tree+':upstream.txt'),'upstream new file')
        self.assertEqual(git(self.work,'rev-parse','HEAD'),head)
        self.assertEqual(git(self.work,'status','--porcelain=v1'),status)

    async def test_diverged_worktree_publishes_nonoverlapping_selected_paths(self):
        git(self.work,'add','old.txt')
        git(self.work,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-m','local')
        head=git(self.work,'rev-parse','HEAD')
        self.advance_remote_without_moving_head()
        code,output,error=await self.command(selected='src')
        self.assertEqual((code,output),(0,b'https://github.com/owner/workspace/pull/7\n'),error.decode())
        self.assertEqual(git(self.work,'show',self.tree+':old.txt'),'upstream edit')
        self.assertEqual(git(self.work,'rev-parse','HEAD'),head)

    async def test_stale_untracked_file_cannot_replace_upstream_directory(self):
        (self.work/'newdir').write_text('local file\n')
        env=dict(os.environ,GIT_INDEX_FILE=str(self.root/'upstream-directory-index'))
        def run(*args,input=None):
            return subprocess.check_output(['/usr/bin/git','-C',str(self.work),*args],input=input,
                                           env=env,stderr=subprocess.DEVNULL).decode().strip()
        run('read-tree',self.base)
        blob=run('hash-object','-w','--stdin',input=b'upstream child\n')
        run('update-index','--add','--cacheinfo','100644',blob,'newdir/child.txt')
        tree=run('write-tree')
        self.base=run('-c','user.name=Fixture','-c','user.email=fixture@example.org',
                      'commit-tree',tree,'-p',self.base,'-m','upstream')
        self.base_tree=tree
        code,_,error=await self.command(selected='newdir')
        self.assertEqual(code,2); self.assertIn(b'overlap changes on the remote base',error)
        self.assertTrue(all(method=='GET' for method,_,_ in self.calls))

    async def test_local_commits_ahead_of_remote_base_are_included(self):
        git(self.work,'add','old.txt')
        git(self.work,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-m','local')
        code,output,error=await self.command()
        self.assertEqual((code,output),(0,b'https://github.com/owner/workspace/pull/7\n'),error.decode())
        tree=next(json.loads(body) for method,path,body in self.calls if method=='POST' and path.endswith('/git/trees'))
        self.assertEqual(next(item['content'] for item in tree['tree'] if item['path']=='old.txt'),'after \u03a9\n')

    async def test_wrong_repository_and_wrong_tree_do_not_create_a_branch(self):
        self.wrong_repo=True
        code,_,error=await self.command()
        self.assertEqual(code,2); self.assertIn(b'does not match --owner and --repository',error)
        self.assertIn(b'start a new publication',error)
        self.assertTrue(all(method=='GET' for method,_,_ in self.calls))
        self.assertIsNone(self.branch)

    async def test_wrong_returned_tree_does_not_create_a_commit(self):
        self.bad_tree=True
        code,_,error=await self.command()
        self.assertEqual(code,2); self.assertIn(b'captured tree',error)
        self.assertFalse(any(path.endswith('/git/commits') and method=='POST' for method,path,_ in self.calls))
        self.assertIsNone(self.branch)

    async def test_mismatched_pull_request_is_not_reported_as_success(self):
        self.alter_pull_title=True
        code,output,error=await self.command()
        self.assertEqual((code,output),(2,b'')); self.assertIn(b'did not confirm',error)
        self.assertIsNotNone(self.pull)

    async def test_filemode_setting_does_not_silently_change_executable_bits(self):
        git(self.work,'config','core.filemode','false')
        (self.work/'old.txt').chmod(0o755)
        entries={item['path']:item for item in snapshot(self.work,self.base,[],all_changes=True)}
        self.assertEqual(entries['old.txt']['mode'],'100644')
        self.assertEqual(entries['run.sh']['mode'],'100644')

    async def test_workspace_seed_keeps_untracked_artifacts_out_of_publication(self):
        seed=Path(__file__).resolve().parents[1]/'templates'/'deployment-workspace'/'.gitignore'
        shutil.copyfile(seed,self.work/'.gitignore')
        artifact=self.work/'.maple'/'artifacts'/'nested'/'report.pdf'
        artifact.parent.mkdir(parents=True)
        artifact.write_bytes(b'printable artifact contents\n')
        note=self.work/'.maple'/'notes.md'; note.write_text('Reusable text\n')
        entries={item['path'] for item in snapshot(self.work,self.base,[],all_changes=True)}
        self.assertIn('.maple/notes.md',entries)
        self.assertNotIn('.maple/artifacts/nested/report.pdf',entries)
        with self.assertRaises(PublishError):
            snapshot(self.work,self.base,['.maple/artifacts/nested/report.pdf'])
        git(self.work,'add','--all')
        self.assertNotIn('.maple/artifacts/nested/report.pdf',git(self.work,'ls-files').splitlines())
        self.assertEqual(artifact.read_bytes(),b'printable artifact contents\n')

    async def test_git_pathspec_characters_are_treated_as_literal_filenames(self):
        path=self.work/'[x].sh'; path.write_text('original\n'); path.chmod(0o755)
        git(self.work,'add','--',':(literal)[x].sh')
        git(self.work,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-m','local executable')
        git(self.work,'config','core.filemode','false')
        path.write_text('changed\n'); path.chmod(0o644)
        entry=snapshot(self.work,self.base,['[x].sh'])[0]
        self.assertEqual((entry['path'],entry['mode'],entry['content']),('[x].sh','100755','changed\n'))

    async def test_nested_git_reference_is_refused(self):
        git(self.work,'update-index','--add','--cacheinfo','160000',self.base,'nested')
        with self.assertRaises(PublishError): snapshot(self.work,self.base,['nested'])

    async def test_existing_gitlink_is_captured_but_unverified_publication_is_refused(self):
        path='.agents/shared-skills'
        git(self.work,'update-index','--add','--cacheinfo','160000',self.base,path)
        git(self.work,'-c','user.name=Fixture','-c','user.email=fixture@example.org',
            'commit','-m','existing skills pointer')
        self.base=git(self.work,'rev-parse','HEAD'); self.base_tree=git(self.work,'rev-parse','HEAD^{tree}')
        git(self.work,'update-index','--add','--cacheinfo','160000',self.base,path)
        entries=snapshot(self.work,self.base,[path])
        self.assertEqual(entries,[{'path':path,'mode':'160000','type':'commit','sha':self.base}])
        expected=expected_tree(self.work,self.base,entries,self.base_tree)
        self.assertEqual(expected,git(self.work,'write-tree'))
        state=self.root/'integration'; state.mkdir()
        plan={'workspace':str(self.work),'base_sha':self.base,'files':entries,'expected_tree':expected,
              'commit_date':'2026-11-17T00:00:00Z','title':'Update skills'}
        commit=_materialize(plan,state)
        self.assertEqual(git(self.work,'rev-parse',commit+'^{tree}'),expected)
        code,output,error=await self.command(selected=path)
        self.assertEqual((code,output),(2,b''))
        self.assertIn(b'requires linked reviewed text evidence',error)
        self.assertFalse(any(method=='POST' and request.endswith('/git/trees')
                             for method,request,_ in self.calls))

    async def test_publish_unrelated_text_preserves_existing_submodule_pins(self):
        pinned=self.base
        for path in ('governance-requirements','.agents/shared-skills'):
            destination=self.work/path
            destination.parent.mkdir(parents=True,exist_ok=True)
            subprocess.run(['/usr/bin/git','clone','--no-hardlinks','--quiet',str(self.work),str(destination)],
                           check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            git(self.work,'update-index','--add','--cacheinfo','160000',pinned,path)
        git(self.work,'-c','user.name=Fixture','-c','user.email=fixture@example.org',
            'commit','-m','workspace submodules')
        self.base=git(self.work,'rev-parse','HEAD')
        self.base_tree=git(self.work,'rev-parse','HEAD^{tree}')

        code,output,error=await self.command()
        self.assertEqual((code,output),(0,b'https://github.com/owner/workspace/pull/7\n'),error.decode())
        payload=next(json.loads(body) for method,path,body in self.calls
                     if method=='POST' and path.endswith('/git/trees'))
        entries={entry['path']:entry for entry in payload['tree']}
        self.assertEqual(entries['old.txt']['content'],'after \u03a9\n')
        for path in ('governance-requirements','.agents/shared-skills'):
            self.assertNotIn(path,entries)
            self.assertEqual(git(self.work,'ls-tree',self.tree,'--',path),
                             f'160000 commit {pinned}\t{path}')
        (self.work/'governance-requirements'/'old.txt').write_text('unpublished rule change\n')
        with self.assertRaisesRegex(PublishError,'Nested Git repositories'):
            snapshot(self.work,self.base,[],all_changes=True)

    async def test_unmerged_file_is_refused(self):
        oid=git(self.work,'rev-parse','HEAD:old.txt')
        git(self.work,'update-index','--force-remove','old.txt')
        records=''.join(f'100644 {oid} {stage}\told.txt\n' for stage in (1,2,3)).encode()
        subprocess.run(['/usr/bin/git','-C',str(self.work),'update-index','--index-info'],input=records,
                       check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        with self.assertRaises(PublishError): snapshot(self.work,self.base,['old.txt'])

    async def test_plan_storage_refuses_a_bare_repository_even_with_overridden_git_environment(self):
        bare=self.root/'bare'; bare.mkdir(); git(bare,'init','--bare')
        with patch.dict(os.environ,{'GIT_DIR':str(self.root/'missing')}):
            with self.assertRaises(PublishError): PublishPlan(bare/'state','c'*32)

    async def test_selection_and_binary_or_symlink_parent_are_not_silently_published(self):
        self.assertEqual([item['path'] for item in snapshot(self.work,self.base,['old.txt'])],['old.txt'])
        (self.work/'binary').write_bytes(b'\xff\x00')
        with self.assertRaises(PublishError): snapshot(self.work,self.base,['binary'])
        outside=self.root/'outside'; outside.mkdir(); (outside/'secret').write_text('private')
        os.symlink(outside,self.work/'escape')
        with self.assertRaises(PublishError): snapshot(self.work,self.base,['escape/secret'])

    async def test_utf8_control_binary_is_refused_but_normal_text_is_preserved(self):
        for content in (b'\x01\x02\x03',b'text\x7fdata',b'text\xc2\x85data'):
            (self.work/'artifact').write_bytes(content)
            with self.subTest(content=content),self.assertRaisesRegex(PublishError,'binary'):
                snapshot(self.work,self.base,['artifact'])
        text='heading\tΩ\r\nline\vpage\f'
        (self.work/'artifact').write_bytes(text.encode('utf-8'))
        self.assertEqual(snapshot(self.work,self.base,['artifact'])[0]['content'],text)

    async def test_path_replacement_during_read_is_not_published(self):
        replacement=self.work/'replacement'; replacement.write_text('different content')
        original=os.read; changed=False
        def replace_after_read(fd,size):
            nonlocal changed
            data=original(fd,size)
            if data and not changed:
                changed=True; os.replace(replacement,self.work/'old.txt')
            return data
        with patch('maple.github_publish.os.read',side_effect=replace_after_read):
            with self.assertRaises(PublishError): _snapshot_file(self.work,'old.txt',tracked=True)


if __name__=='__main__': unittest.main()
