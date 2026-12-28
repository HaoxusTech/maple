"""Publish selected text from real worktrees through the governed relay."""

import asyncio
import base64
from datetime import datetime
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import urlsplit

from aiohttp import web

from maple.audit_latch import AuditLatch
from maple.github_outbox import GitHubOutbox
from maple.github_publish import PublishPlan
from maple.workspace_worktrees import _new_session_base
from maple.github_outbox_supervision import GitHubOutboxSupervisor
from maple.github_relay import GitHubRelay, GitHubRelayClient
from maple.github_repository import GitHubRepository
from maple.github_rules_proposals import GitHubRulesProposals
from test_mediation import CheckBox, Loader
from test_model_relay import Audit


def git(root,*args,data=None,env=None):
    return subprocess.check_output(['/usr/bin/git','-C',str(root),*args],input=data,
        env=env,stderr=subprocess.PIPE).decode().strip()


class WorkspaceMainPublishTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.main=self.root/'main'; self.main.mkdir(); self.work=self.root/'session'
        git(self.main,'init','-qb','main')
        (self.main/'app.py').write_text('before\n'); (self.main/'remove.txt').write_text('old\n')
        git(self.main,'add','--all')
        git(self.main,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','base')
        self.base=git(self.main,'rev-parse','HEAD'); self.remote=self.base
        git(self.main,'worktree','add','-qb','session',str(self.work))
        (self.work/'app.py').write_text('after Ω\n'); (self.work/'remove.txt').unlink()
        (self.work/'new.txt').write_text('new\n'); (self.work/'image.png').write_bytes(b'\x89PNG\0fixture')
        self.calls=[]; self.lose_update=False; self.move_before_update=False; self.skill_ref=None
        async def endpoint(request):
            body=await request.read(); path=request.path.removeprefix('/repos/owner/workspace/')
            self.calls.append((request.method,path,body))
            def run(*args,data=None,extra=None):
                env=dict(os.environ,**(extra or {}))
                return git(self.main,*args,data=data,env=env)
            if request.method=='GET' and request.path=='/repos/owner/skills/git/ref/heads/main':
                return web.json_response({'ref':'refs/heads/main',
                    'url':self.origin+'/repos/owner/skills/git/refs/heads/main',
                    'object':{'type':'commit','sha':self.skill_ref}})
            if request.method=='GET' and path=='git/ref/heads/main':
                return web.json_response({'ref':'refs/heads/main','url':
                    'https://api.github.com/repos/owner/workspace/git/refs/heads/main',
                    'object':{'type':'commit','sha':self.remote}})
            if request.method=='GET' and path.startswith('git/commits/'):
                sha=path.rsplit('/',1)[1]
                return web.json_response({'sha':sha,'tree':{'sha':run('rev-parse',sha+'^{tree}')}})
            if request.method=='GET' and path.startswith('git/trees/'):
                sha=path.removeprefix('git/trees/')
                raw=subprocess.check_output(['/usr/bin/git','-C',str(self.main),'ls-tree','-z',sha])
                entries=[]
                for item in raw.split(b'\0'):
                    if not item: continue
                    meta,name=item.split(b'\t',1); mode,kind,oid=meta.decode().split(' ')
                    entries.append({'path':name.decode(),'mode':mode,'type':kind,'sha':oid})
                return web.json_response({'sha':sha,'tree':entries,'truncated':False})
            if request.method=='GET' and path.startswith('git/blobs/'):
                sha=path.removeprefix('git/blobs/')
                raw=subprocess.check_output(['/usr/bin/git','-C',str(self.main),'cat-file','blob',sha])
                return web.json_response({'sha':sha,'encoding':'base64','content':base64.b64encode(raw).decode()})
            if request.method=='POST' and path=='git/trees':
                value=json.loads(body); index=str(self.root/'remote-index'); extra={'GIT_INDEX_FILE':index}
                run('read-tree',self.remote,extra=extra)
                for entry in value['tree']:
                    if entry.get('sha','exists') is None: run('update-index','--force-remove','--',entry['path'],extra=extra)
                    elif entry.get('type')=='commit':
                        run('update-index','--add','--cacheinfo',entry['mode'],entry['sha'],entry['path'],extra=extra)
                    else:
                        oid=run('hash-object','-w','--stdin',data=entry['content'].encode())
                        run('update-index','--add','--cacheinfo',entry['mode'],oid,entry['path'],extra=extra)
                return web.json_response({'sha':run('write-tree',extra=extra)},status=201)
            if request.method=='POST' and path=='git/commits':
                value=json.loads(body); author=value['author']; committer=value['committer']
                def identity(person):
                    stamp=int(datetime.fromisoformat(person['date'].replace('Z','+00:00')).timestamp())
                    return f"{person['name']} <{person['email']}> {stamp} +0000"
                raw=(f"tree {value['tree']}\nparent {value['parents'][0]}\nauthor {identity(author)}\n"
                     f"committer {identity(committer)}\n\n{value['message']}").encode()
                sha=run('hash-object','-t','commit','-w','--stdin',data=raw)
                return web.json_response({'sha':sha,'tree':{'sha':value['tree']},
                    'parents':[{'sha':value['parents'][0]}]},status=201)
            if request.method=='PATCH' and path=='git/refs/heads/main':
                value=json.loads(body)
                if self.move_before_update:
                    extra={'GIT_AUTHOR_NAME':'Other','GIT_AUTHOR_EMAIL':'other@example.org',
                           'GIT_COMMITTER_NAME':'Other','GIT_COMMITTER_EMAIL':'other@example.org'}
                    tree=run('rev-parse',self.remote+'^{tree}')
                    self.remote=run('commit-tree',tree,'-p',self.remote,'-m','Concurrent work',extra=extra)
                    return web.json_response({'message':'concurrent update'},status=422)
                self.assertIs(value['force'],False)
                self.remote=value['sha']
                if self.lose_update:
                    self.lose_update=False; request.transport.abort(); return web.Response()
                return web.json_response({'ref':'refs/heads/main','url':
                    'https://api.github.com/repos/owner/workspace/git/refs/heads/main',
                    'object':{'type':'commit','sha':self.remote}})
            return web.Response(status=404)
        app=web.Application(); app.router.add_route('*','/{path:.*}',endpoint)
        self.http=web.AppRunner(app); await self.http.setup(); site=web.TCPSite(self.http,'127.0.0.1',0); await site.start()
        port=site._server.sockets[0].getsockname()[1]
        self.origin=f'http://127.0.0.1:{port}'
        self.raw=Audit(); self.audit=AuditLatch(self.raw); self.gate=CheckBox()
        repo=GitHubRepository(self.audit,Loader(self.audit),self.gate,owner='owner',repository='workspace',
            token='fixture',origin=self.origin,allow_loopback_fixture=True)
        self.outbox=GitHubOutbox(self.root/'outbox',repo,self.audit,principal='owner@example.org',retry_delay=0,ack_timeout=.1)
        self.supervisor=asyncio.create_task(GitHubOutboxSupervisor(self.outbox,self.audit,idle_delay=.01).run())
        self.socket=self.root/'github.sock'
        self.server=await GitHubRelay(repo,self.audit,principal='owner@example.org',outbox=self.outbox).listen(self.socket)

    async def asyncTearDown(self):
        self.server.close(); await self.server.wait_closed(); self.supervisor.cancel()
        await asyncio.gather(self.supervisor,return_exceptions=True); self.outbox.close(); await self.http.cleanup()

    async def command(self,*,all_changes=False,resume=False,workspace=None,legacy_main=True,selected=None):
        args=[sys.executable,'-m','scripts.workspace_main_publish','--socket',str(self.socket),
              '--state-directory',str(self.root/'plans'),'--run-id','a'*32]
        if resume: args+=['--resume']
        else:
            args+=['--workspace',str(workspace or self.work),'--owner','owner',
                   '--repository','workspace','--title','Preserve useful work',
                   '--justification','Persist selected text after the session']
            if legacy_main: args+=['--main-worktree',str(self.main)]
            args+=['--all'] if all_changes else (['--path',selected] if selected else
                                                 ['--path','app.py','--path','remove.txt','--path','new.txt'])
        process=await asyncio.create_subprocess_exec(*args,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        try:
            out,err=await asyncio.wait_for(process.communicate(),20)
        finally:
            if process.returncode is None:
                try: process.kill()
                except ProcessLookupError: pass
                await process.wait()
        return process.returncode,out.decode().strip(),err.decode()

    async def test_publish_from_dirty_main_without_a_second_checkout(self):
        (self.main/'app.py').write_text('after Ω\n')
        (self.main/'remove.txt').unlink()
        (self.main/'new.txt').write_text('new\n')
        (self.main/'image.png').write_bytes(b'\x89PNG\0unfinished')
        before=git(self.main,'status','--porcelain=v1','--untracked-files=all')
        code,revision,error=await self.command(workspace=self.main,legacy_main=False)
        self.assertEqual(code,0,error); self.assertEqual(revision,self.remote)
        self.assertEqual(git(self.main,'rev-parse','HEAD'),self.base)
        self.assertEqual(git(self.main,'status','--porcelain=v1','--untracked-files=all'),before)
        self.assertEqual(git(self.main,'rev-parse','refs/maple/workspace-main'),revision)
        self.assertEqual((self.main/'image.png').read_bytes(),b'\x89PNG\0unfinished')

    async def test_selected_text_reaches_remote_and_shared_ref_binary_stays_in_worktree(self):
        code,revision,error=await self.command()
        self.assertEqual(code,0,error); self.assertEqual(revision,self.remote)
        self.assertEqual(git(self.main,'rev-parse','HEAD'),self.base)
        self.assertEqual(git(self.main,'rev-parse','refs/maple/workspace-main'),revision)
        self.assertEqual(git(self.main,'show',revision+':app.py'),'after Ω')
        self.assertEqual(git(self.main,'show',revision+':new.txt'),'new')
        self.assertNotIn('remove.txt',git(self.main,'ls-tree','-r','--name-only',revision).splitlines())
        self.assertTrue((self.work/'image.png').exists())
        self.assertNotIn('image.png',git(self.main,'ls-tree','-r','--name-only',revision).splitlines())
        peer_base=_new_session_base(self.main/'.git',self.base)
        self.assertEqual(peer_base,revision)
        peer=self.root/'peer'; git(self.main,'worktree','add','-qb','peer',str(peer),peer_base)
        self.assertEqual((peer/'app.py').read_text(),'after Ω\n')
        self.assertEqual(git(self.work,'rev-parse','HEAD'),self.base)
        review=next(item for item in self.gate.material if json.loads(item.bound.request)['method']=='PATCH')
        self.assertTrue(any(item.content==b'after \xce\xa9\n' for item in review.files))
        self.assertEqual(json.loads(review.bound.request)['review_provenance']['ref']['sha'],self.base)

    async def exercise_approved_skill_gitlink_without_moving_active_worktrees(self, *, dirty):
        path='.agents/shared-skills'; source=self.root/'skills'; source.mkdir()
        git(source,'init','-qb','main'); (source/'SKILL.md').write_text('old skill\n')
        git(source,'add','SKILL.md')
        git(source,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','old skill')
        old=git(source,'rev-parse','HEAD')
        (source/'SKILL.md').write_text('approved skill\n'); git(source,'add','SKILL.md')
        git(source,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','new skill')
        self.skill_ref=git(source,'rev-parse','HEAD')
        (self.main/'.gitmodules').write_text('[submodule "skills"]\n\tpath = '+path+
            '\n\turl = https://github.com/owner/skills.git\n')
        git(self.main,'add','.gitmodules')
        git(self.main,'update-index','--add','--cacheinfo','160000',old,path)
        git(self.main,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','skills pointer')
        self.base=git(self.main,'rev-parse','HEAD'); self.remote=self.base
        git(self.work,'merge','-q','--ff-only',self.base)
        git(self.work,'-c','protocol.file.allow=always','-c','submodule.skills.url='+str(source),
            'submodule','update','--init','--',path)
        self.assertEqual(git(self.work/path,'rev-parse','HEAD'),old)
        git(self.work,'update-index','--add','--cacheinfo','160000',self.skill_ref,path)
        local=self.work/path/'SKILL.md'
        if dirty: local.write_text('unpublished local work\n')
        else:
            self.assertEqual(git(self.work/path,'status','--porcelain=v1'),'')
            git(self.work,'config','submodule.skills.ignore','all')
        self.server.close(); await self.server.wait_closed(); self.supervisor.cancel()
        await asyncio.gather(self.supervisor,return_exceptions=True); self.outbox.close(); self.socket.unlink()
        loader=Loader(self.audit)
        skills=GitHubRulesProposals(self.audit,loader,self.gate,owner='owner',repository='skills',
            token='fixture',protected_branch='main',origin=self.origin,allow_loopback_fixture=True)
        repo=GitHubRepository(self.audit,loader,self.gate,owner='owner',repository='workspace',
            token='fixture',origin=self.origin,allow_loopback_fixture=True,approved_skills=(skills,))
        self.outbox=GitHubOutbox(self.root/'skills-outbox',repo,self.audit,principal='owner@example.org',
                                 retry_delay=0,ack_timeout=.1)
        self.supervisor=asyncio.create_task(GitHubOutboxSupervisor(self.outbox,self.audit,idle_delay=.01).run())
        self.server=await GitHubRelay(repo,self.audit,principal='owner@example.org',outbox=self.outbox).listen(self.socket)
        before=git(self.work,'status','--porcelain=v1','--untracked-files=all')
        code,revision,error=await self.command(selected=path)
        self.assertEqual(code,0,error); self.assertEqual(revision,self.remote)
        self.assertEqual(git(self.main,'ls-tree',revision,'--',path),
                         f'160000 commit {self.skill_ref}\t{path}')
        self.assertEqual(git(self.main,'rev-parse','HEAD'),self.base)
        self.assertEqual(git(self.work,'status','--porcelain=v1','--untracked-files=all'),before)
        self.assertEqual(local.read_text(),'unpublished local work\n' if dirty else 'old skill\n')
        patch=next(item for item in self.gate.material if json.loads(item.bound.request)['method']=='PATCH')
        binding=next(item.content for item in patch.files if item.path=='/github/gitlinks/0/binding')
        self.assertEqual(json.loads(binding)['revision'],self.skill_ref)

    async def test_approved_skill_gitlink_preserves_dirty_checkout(self):
        await self.exercise_approved_skill_gitlink_without_moving_active_worktrees(dirty=True)

    async def test_approved_skill_gitlink_preserves_clean_checkout_at_old_revision(self):
        await self.exercise_approved_skill_gitlink_without_moving_active_worktrees(dirty=False)

    async def test_forged_main_update_cannot_use_prior_review_evidence(self):
        code,revision,error=await self.command()
        self.assertEqual(code,0,error)
        client=GitHubRelayClient(str(self.socket)); run='a'*32
        sources={'base':run+':base-commit','tree':run+':tree',
                 'commit':run+':commit','ref':run+':base-probe-0'}
        patch_count=sum(method=='PATCH' for method,_,_ in self.calls)
        for number,body in enumerate(({'sha':revision,'force':True},
                                      {'sha':self.base,'force':False})):
            result=await client.request(method='PATCH',path='git/refs/heads/main',
                body=json.dumps(body).encode(),justification=b'fixture',request_id='forged-'+str(number),
                provenance=sources)
            self.assertFalse(result['decision']); self.assertIn('provenance',result['reason'])
        self.assertEqual(sum(method=='PATCH' for method,_,_ in self.calls),patch_count)

    async def test_binary_selection_stops_before_main_or_remote_writes(self):
        code,_,error=await self.command(all_changes=True)
        self.assertNotEqual(code,0); self.assertIn('binary',error)
        self.assertEqual(git(self.main,'rev-parse','HEAD'),self.base); self.assertEqual(self.remote,self.base)
        self.assertFalse(any(method in ('POST','PATCH') for method,_,_ in self.calls))

    async def test_utf8_control_binary_stays_on_workspace_before_main_or_remote_writes(self):
        artifact=self.work/'image.png'; artifact.write_bytes(b'\x01\x02\x03')
        code,_,error=await self.command(all_changes=True)
        self.assertNotEqual(code,0); self.assertIn('binary',error)
        self.assertEqual(artifact.read_bytes(),b'\x01\x02\x03')
        self.assertEqual(git(self.main,'rev-parse','HEAD'),self.base); self.assertEqual(self.remote,self.base)
        self.assertFalse(any(method in ('POST','PATCH') for method,_,_ in self.calls))

    async def test_printable_pdf_stays_on_pvc_before_publication_effects(self):
        from publication_fixtures import printable_pdf
        artifact=self.work/'report'; content=b'printable preamble\n'+printable_pdf(); artifact.write_bytes(content)
        result=subprocess.run(['/usr/bin/pdfinfo',str(artifact)],capture_output=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stderr); self.assertIn(b'Pages:',result.stdout)
        code,_,error=await self.command(selected='report')
        self.assertNotEqual(code,0); self.assertIn('binary',error)
        self.assertEqual(artifact.read_bytes(),content)
        self.assertFalse(any(method in ('POST','PATCH') for method,_,_ in self.calls))

    async def test_source_mentioning_pdf_markers_can_be_published(self):
        source=(Path(__file__).resolve().parents[1]/'maple'/'publication_text.py').read_text()
        (self.work/'policy.py').write_text(source)
        code,revision,error=await self.command(selected='policy.py')
        self.assertEqual(code,0,error); self.assertEqual(revision,self.remote)
        self.assertEqual(git(self.main,'show',revision+':policy.py'),source.rstrip())

    async def test_recovery_retries_an_unconfirmed_remote_update(self):
        self.lose_update=True
        code,revision,error=await self.command()
        self.assertEqual(code,0,error); self.assertEqual(revision,self.remote)
        self.assertGreaterEqual(sum(method=='PATCH' for method,_,_ in self.calls),2)
        self.assertEqual(git(self.main,'rev-parse','HEAD'),self.base)
        self.assertEqual(git(self.main,'rev-parse','refs/maple/workspace-main'),revision)

    async def test_governor_denial_requires_a_fresh_review_on_resume(self):
        original=self.gate.review
        deny=True
        async def review(material):
            nonlocal deny
            if json.loads(material.bound.request)['method']=='PATCH' and deny:
                deny=False
                self.gate.material.append(material)
                return b'{"decision":false,"explaination":"fixture denial","mutating":true}'
            return await original(material)
        self.gate.review=review
        code,_,error=await self.command()
        self.assertNotEqual(code,0); self.assertIn('denied',error)
        self.assertEqual(self.remote,self.base)
        self.assertFalse(any(method=='PATCH' for method,_,_ in self.calls))
        code,revision,error=await self.command(resume=True)
        self.assertEqual(code,0,error); self.assertEqual(self.remote,revision)
        self.assertEqual(sum(json.loads(item.bound.request)['method']=='PATCH' for item in self.gate.material),2)

    async def test_resume_legacy_plan_with_main_already_advanced(self):
        original=self.gate.review
        async def deny_update(material):
            if json.loads(material.bound.request)['method']=='PATCH':
                return b'{"decision":false,"explaination":"fixture denial","mutating":true}'
            return await original(material)
        self.gate.review=deny_update
        code,_,error=await self.command()
        self.assertNotEqual(code,0); self.assertIn('denied',error)
        plan=PublishPlan(str(self.root/'plans'),'a'*32)
        try:
            saved=plan.load(); saved['main_worktree']=str(self.main); plan.save(saved)
        finally: plan.close()
        git(self.main,'merge','--ff-only',saved['commit_sha'])
        (self.main/'draft.txt').write_text('unfinished\n')
        self.gate.review=original
        code,revision,error=await self.command(resume=True)
        self.assertEqual(code,0,error); self.assertEqual(revision,self.remote)
        self.assertEqual(git(self.main,'rev-parse','HEAD'),revision)
        self.assertEqual((self.main/'draft.txt').read_text(),'unfinished\n')
        self.assertEqual(git(self.main,'rev-parse','refs/maple/workspace-main'),revision)

    async def test_denied_remote_tree_does_not_move_local_main(self):
        original=self.gate.review
        async def review(material):
            request=json.loads(material.bound.request)
            if (request['method']=='POST'
                    and urlsplit(request['destination']).path=='/repos/owner/workspace/git/trees'):
                return b'{"decision":false,"explaination":"fixture denial","mutating":true}'
            return await original(material)
        self.gate.review=review
        code,_,error=await self.command()
        self.assertNotEqual(code,0); self.assertIn('denied',error)
        self.assertEqual(self.remote,self.base)
        self.assertEqual(git(self.main,'rev-parse','HEAD'),self.base)
        self.assertFalse(any(method in ('POST','PATCH') for method,_,_ in self.calls))

    async def test_ignored_collision_is_not_overwritten_or_blocking(self):
        git(self.work,'add','-N','new.txt')
        (self.main/'.git'/'info'/'exclude').write_text('new.txt\n')
        (self.main/'new.txt').write_bytes(b'\x89PNG\0unfinished')
        code,revision,error=await self.command()
        self.assertEqual(code,0,error)
        self.assertEqual((self.main/'new.txt').read_bytes(),b'\x89PNG\0unfinished')
        self.assertEqual(git(self.main,'rev-parse','HEAD'),self.base)
        self.assertEqual(self.remote,revision)
        self.assertEqual(git(self.main,'rev-parse','refs/maple/workspace-main'),revision)

    async def test_retention_conflict_can_resume_without_repeating_remote_update(self):
        extra={'GIT_AUTHOR_NAME':'Other','GIT_AUTHOR_EMAIL':'other@example.org',
               'GIT_COMMITTER_NAME':'Other','GIT_COMMITTER_EMAIL':'other@example.org'}
        tree=git(self.main,'rev-parse',self.base+'^{tree}')
        other=git(self.main,'commit-tree',tree,'-p',self.base,'-m','Other revision',env=dict(os.environ,**extra))
        git(self.main,'update-ref','refs/maple/workspace-main',other)
        code,_,error=await self.command()
        self.assertNotEqual(code,0); self.assertIn('Remote main was updated',error)
        self.assertNotEqual(self.remote,self.base)
        self.assertEqual(git(self.main,'rev-parse','refs/maple/workspace-main'),other)
        self.assertEqual(git(self.main,'rev-parse','HEAD'),self.base)
        patches=sum(method=='PATCH' for method,_,_ in self.calls)
        git(self.main,'update-ref','refs/maple/workspace-main',self.base)
        code,revision,error=await self.command(resume=True)
        self.assertEqual(code,0,error); self.assertEqual(revision,self.remote)
        self.assertEqual(git(self.main,'rev-parse','refs/maple/workspace-main'),revision)
        self.assertEqual(sum(method=='PATCH' for method,_,_ in self.calls),patches)

    async def test_remote_conflict_keeps_local_and_session_work(self):
        self.move_before_update=True
        code,_,error=await self.command()
        self.assertNotEqual(code,0); self.assertIn('not confirmed',error)
        self.assertNotEqual(self.remote,self.base)
        self.assertEqual(git(self.main,'rev-parse','HEAD'),self.base)
        self.assertTrue((self.work/'image.png').exists()); self.assertEqual((self.work/'app.py').read_text(),'after Ω\n')


if __name__=='__main__': unittest.main()
