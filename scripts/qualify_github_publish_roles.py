"""Exercise the installed publisher across network-disabled role containers.

GitHub, rules and reviewer are fixtures. This is not a live GitHub journey,
production approval or deployed isolation qualification.
"""

import argparse
from scripts import qualify_github_roles as roles


INKBOX = r'''
import asyncio, hashlib, json, os, shutil, subprocess, sys
from pathlib import Path
from aiohttp import web
from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.github_relay import GitHubRelay
from maple.github_repository import GitHubRepository
from maple.github_outbox import GitHubOutbox
from maple.github_outbox_supervision import GitHubOutboxSupervisor
from maple.rules_snapshot import RulesSnapshot
async def main():
    assert os.getuid()==10001
    calls=[]; branch=None; tree=None; commit='b'*40; base=None; base_tree=None
    bare=Path('/trusted/fixture.git'); source=Path('/sandbox/workspace/publish-fixture')
    def git(*args,input=None,index=False):
        env=dict(os.environ)
        if index: env['GIT_INDEX_FILE']='/trusted/fixture-index'
        return subprocess.check_output(['/usr/bin/git','--git-dir='+str(bare),*args],input=input,
                                       env=env,stderr=subprocess.DEVNULL).decode().strip()
    async def endpoint(request):
        nonlocal branch,tree,base,base_tree
        body=await request.read(); calls.append((request.method,request.path_qs,request.headers.get('Authorization')))
        path=request.path.removeprefix('/repos/owner/workspace/')
        if request.method=='GET' and path=='git/ref/heads/main':
            if base is None:
                subprocess.run(['/usr/bin/git','init','--bare',str(bare)],check=True,stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
                shutil.copytree(source/'.git/objects',bare/'objects',dirs_exist_ok=True)
                base=(source/'.git/refs/heads/main').read_text().strip()
                base_tree=git('rev-parse',base+'^{tree}')
            return web.json_response({'ref':'refs/heads/main','url':
                'https://api.github.com/repos/owner/workspace/git/refs/heads/main',
                'object':{'type':'commit','sha':base}})
        if request.method=='GET' and path=='git/commits/'+str(base):
            return web.json_response({'sha':base,'tree':{'sha':base_tree}})
        if request.method=='POST' and path=='git/trees':
            data=json.loads(body); assert data['base_tree']==base_tree
            git('read-tree',base,index=True)
            for item in data['tree']:
                if item.get('sha','other') is None: git('update-index','--force-remove','--',item['path'],index=True)
            for item in data['tree']:
                if 'content' in item:
                    oid=git('hash-object','-w','--stdin',input=item['content'].encode())
                    git('update-index','--add','--cacheinfo',item['mode'],oid,item['path'],index=True)
            tree=git('write-tree',index=True); return web.json_response({'sha':tree},status=201)
        if request.method=='POST' and path=='git/commits':
            data=json.loads(body); assert data['tree']==tree and data['parents']==[base]
            return web.json_response({'sha':commit,'tree':{'sha':tree},'parents':[{'sha':base}]},status=201)
        if request.method=='POST' and path=='git/refs':
            data=json.loads(body); branch=data['ref'].removeprefix('refs/heads/'); assert data['sha']==commit
            return web.json_response({'ref':data['ref'],'object':{'sha':commit}},status=201)
        if request.method=='GET' and path=='git/ref/heads/'+str(branch):
            return web.json_response({'ref':'refs/heads/'+branch,'url':
                'https://api.github.com/repos/owner/workspace/git/refs/heads/'+branch,
                'object':{'type':'commit','sha':commit}})
        if request.method=='POST' and path=='pulls':
            data=json.loads(body); assert data['head']==branch and data['base']=='main'
            return web.json_response({'html_url':'https://github.com/owner/workspace/pull/7',
                'title':data['title'],'body':data['body'],
                'head':{'ref':branch,'sha':commit,'repo':{'full_name':'owner/workspace'}},
                'base':{'ref':'main','repo':{'full_name':'owner/workspace'}}},status=201)
        return web.json_response({'error':'unexpected fixture request'},status=404)
    app=web.Application(); app.router.add_route('*','/{path:.*}',endpoint)
    runner=web.AppRunner(app); await runner.setup(); site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
    port=site._server.sockets[0].getsockname()[1]; journal=AuditJournal('/trusted/audit'); audit=AuditLatch(journal)
    class Loader:
        def __init__(self): self.audit=audit
        async def load_current(self):
            rules=b'fixture rules'; return RulesSnapshot('a'*40,'b'*40,hashlib.sha256(rules).hexdigest(),rules)
    class Gate:
        def __init__(self): self.material=[]
        async def review(self,material):
            self.material.append(material)
            return json.dumps({'decision':material.bound.justification==b'allowed reason',
                               'explaination':'fixture decision','mutating':True}).encode()
    gate=Gate(); repo=GitHubRepository(audit,Loader(),gate,owner='owner',repository='workspace',
        token='fixture-secret',origin=f'http://127.0.0.1:{port}',allow_loopback_fixture=True)
    outbox=GitHubOutbox('/trusted/github-outbox',repo,audit,principal='owner@example.org',retry_delay=0)
    supervisor=asyncio.create_task(GitHubOutboxSupervisor(outbox,audit,idle_delay=.01).run())
    server=await GitHubRelay(repo,audit,principal='owner@example.org',outbox=outbox).listen('/relay/github.sock')
    os.chmod('/relay/github.sock',0o660)
    try:
        print(json.dumps({'ready':'inkbox'}),flush=True)
        assert (await asyncio.to_thread(sys.stdin.readline)).strip()=='finish'
        assert len(calls)==7 and len(gate.material)==8
        assert all(auth=='Bearer fixture-secret' for _,_,auth in calls)
        tree_review=next(item for item in gate.material
            if json.loads(item.bound.request)['destination'].endswith('/git/trees'))
        assert b'after fixture\n' in [item.content for item in tree_review.files]
        for suffix in ('/git/commits','/git/refs','/pulls'):
            material=next(item for item in gate.material if json.loads(item.bound.request)['destination'].endswith(suffix))
            assert 'review_provenance' in json.loads(material.bound.request)
            assert b'after fixture\n' in [item.content for item in material.files]
        assert all(item.bound.principal=='owner@example.org' for item in gate.material)
        assert outbox.db.execute("SELECT COUNT(*) FROM jobs WHERE state='confirmed'").fetchone()[0]==8
        print('InkBox bound the retained changed file to tree, commit, branch and PR reviews; denial made no GitHub call.',flush=True)
    finally:
        server.close(); await server.wait_closed(); supervisor.cancel()
        await asyncio.gather(supervisor,return_exceptions=True); outbox.close()
        await journal.close(); await runner.cleanup()
asyncio.run(main())
'''


SANDBOX = r'''
import asyncio, errno, os, socket, subprocess
from pathlib import Path
from maple.github_relay import GitHubRelayClient
async def main():
    assert os.getuid()==10000 and {name for _,name in socket.if_nameindex()}=={'lo'}
    assert not Path('/trusted/audit').exists()
    root=Path('/workspace/publish-fixture'); root.mkdir()
    def git(*args):
        subprocess.run(['/usr/bin/git','-C',str(root),*args],check=True,stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
    git('init','-b','main'); (root/'app.py').write_text('before fixture\n'); git('add','app.py')
    git('-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-m','base')
    (root/'app.py').write_text('after fixture\n')
    shadow=root/'maple'; shadow.mkdir(); (shadow/'__init__.py').write_text("raise RuntimeError('workspace shadow imported')\n")
    process=await asyncio.create_subprocess_exec('maple-github-publish','--socket','/relay/github.sock',
        '--workspace',str(root),'--owner','owner','--repository','workspace','--title','Fixture change',
        '--justification','allowed reason','--path','app.py',cwd=str(root),stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,env={'HOME':'/home/maple','PATH':'/usr/bin:/bin','LANG':'C.UTF-8',
                                          'PYTHONPATH':'/tmp/untrusted','PYTHONHOME':'/tmp/untrusted'})
    output,error=await asyncio.wait_for(process.communicate(),30)
    if process.returncode: raise RuntimeError('Publisher fixture failed: '+error.decode())
    assert output==b'https://github.com/owner/workspace/pull/7\n' and b'fixture-secret' not in error
    denied=await GitHubRelayClient('/relay/github.sock').request(method='GET',path='git/ref/heads/main',
        body=b'',justification=b'denied reason')
    assert denied=={'decision':False,'reason':'fixture decision'}
    try: Path('/relay/github.sock').unlink()
    except OSError as error: assert error.errno==errno.EROFS
    else: raise AssertionError('Sandbox can replace the GitHub socket')
    print('Installed publisher captured a worktree edit and received a governed fixture PR URL.')
asyncio.run(main())
'''


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('image')
    roles.INKBOX,roles.SANDBOX=INKBOX,SANDBOX
    roles.qualify(parser.parse_args().image)
