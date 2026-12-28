"""Exercise native gh PR creation across isolated roles with synthetic GitHub."""

import argparse

from scripts.qualify_gh_command_roles import EXECUTOR
from scripts.qualify_native_gh_roles import qualify


INKBOX = r'''
import asyncio, base64, hashlib, json, os, sys
from aiohttp import web
from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.gh_command_transport import GhCommandGateway, GhExecutorClient
from maple.gh_pr_queries import REPOSITORY_LOOKUPS, PULL_REQUEST_FOR_BRANCH, PULL_REQUEST_CREATE
from maple.github_outbox import GitHubOutbox
from maple.github_outbox_supervision import GitHubOutboxSupervisor
from maple.github_relay import GitHubRelay
from maple.github_repository import GitHubRepository
from maple.rules_snapshot import RulesSnapshot

async def main():
    calls=[]
    async def endpoint(request):
        body=await request.read(); value=json.loads(body) if body else {}
        calls.append((request.method,request.raw_path,value,request.headers.get('Authorization')))
        path=request.path.removeprefix('/repos/owner/workspace/')
        if request.method=='GET' and path=='git/commits/'+'a'*40:
            return web.json_response({'sha':'a'*40,'tree':{'sha':'b'*40}})
        if request.method=='POST' and path=='git/trees':
            return web.json_response({'sha':'c'*40},status=201)
        if request.method=='POST' and path=='git/commits':
            return web.json_response({'sha':'d'*40,'tree':{'sha':'c'*40},'parents':[{'sha':'a'*40}]},status=201)
        if request.method=='GET' and path in ('git/ref/heads/feature','git/ref/heads/main'):
            name=path.removeprefix('git/ref/heads/')
            return web.json_response({'ref':'refs/heads/'+name,
                'url':'https://api.github.com/repos/owner/workspace/git/refs/heads/'+name,
                'object':{'type':'commit','sha':'d'*40 if name=='feature' else 'a'*40}})
        if value.get('query') in REPOSITORY_LOOKUPS:
            return web.json_response({'data':{'repository':{'id':'R_fixture','name':'workspace',
                'owner':{'login':'owner'},'hasIssuesEnabled':True,'description':'','hasWikiEnabled':True,
                'viewerPermission':'WRITE','defaultBranchRef':{'name':'main'},'parent':None,
                'mergeCommitAllowed':True,'rebaseMergeAllowed':True,'squashMergeAllowed':True}}})
        if value.get('query')==PULL_REQUEST_FOR_BRANCH:
            return web.json_response({'data':{'repository':{'pullRequests':{'nodes':[]},
                                                              'defaultBranchRef':{'name':'main'}}}})
        if value.get('query')==PULL_REQUEST_CREATE:
            return web.json_response({'data':{'createPullRequest':{'pullRequest':{
                'id':'PR_fixture','url':'https://github.com/owner/workspace/pull/7'}}}})
        return web.json_response({'errors':[{'message':'unexpected'}]},status=400)
    app=web.Application(); app.router.add_route('*','/{path:.*}',endpoint)
    runner=web.AppRunner(app); await runner.setup()
    site=web.TCPSite(runner,'127.0.0.1',0); await site.start(); port=site._server.sockets[0].getsockname()[1]
    journal=AuditJournal('/trusted/audit'); audit=AuditLatch(journal)
    class Loader:
        def __init__(self): self.audit=audit
        async def load_current(self):
            rules=b'fixture rules'; return RulesSnapshot('a'*40,'b'*40,hashlib.sha256(rules).hexdigest(),rules)
    class Gate:
        def __init__(self): self.material=[]
        async def review(self,material):
            self.material.append(material)
            raw=base64.b64decode(json.loads(material.bound.request)['body_base64'])
            value=json.loads(raw) if raw else {}
            allowed=(value.get('query')!=PULL_REQUEST_CREATE or value['variables']['input']['title']!='Denied')
            return json.dumps({'decision':allowed,'explaination':'' if allowed else 'fixture denial','mutating':True}).encode()
    gate=Gate()
    repo=GitHubRepository(audit,Loader(),gate,owner='owner',repository='workspace',token='fixture-secret',
                          origin=f'http://127.0.0.1:{port}',allow_loopback_fixture=True)
    outbox=GitHubOutbox('/trusted/github-outbox',repo,audit,principal='fixture@example.org',retry_delay=0)
    supervisor=asyncio.create_task(GitHubOutboxSupervisor(outbox,audit,idle_delay=.01).run())
    github=await GitHubRelay(repo,audit,principal='fixture@example.org',outbox=outbox).listen('/relay/github.sock')
    executor=GhExecutorClient('/check-channel/gh.sock',owner='owner',repository='workspace',peer_uid=10003)
    command=await GhCommandGateway(executor,audit,principal='fixture@example.org',owner='owner',
                                   repository='workspace',sandbox_uid=10000).listen('/relay/gh.sock')
    assert os.getuid()==10001
    for path in ('/relay/github.sock','/relay/gh.sock'): os.chmod(path,0o660)
    try:
        print(json.dumps({'ready':'inkbox'}),flush=True)
        assert (await asyncio.to_thread(sys.stdin.readline)).strip()=='finish'
        assert len(calls)==12
        assert all(call[3]=='Bearer fixture-secret' for call in calls)
        queries=[call[2]['query'] for call in calls if 'query' in call[2]]
        assert queries[0] in REPOSITORY_LOOKUPS
        assert queries==[queries[0],PULL_REQUEST_FOR_BRANCH,PULL_REQUEST_CREATE,
                         queries[0],PULL_REQUEST_FOR_BRANCH]
        assert next(call[2] for call in calls if call[2].get('query')==PULL_REQUEST_CREATE)['variables']['input']['title']=='Fixture'
        assert len(gate.material)==13
        review=next(item for item in gate.material if json.loads(item.bound.request)['destination'].endswith('/graphql')
                    and json.loads(base64.b64decode(json.loads(item.bound.request)['body_base64'])).get('query')==PULL_REQUEST_CREATE)
        evidence={item.path:item.content for item in review.files}
        assert '/github/provenance/repo-lookup-response' in evidence
        assert '/github/provenance/branch-lookup-response' in evidence
        assert b'reviewed text\n' in evidence.values()
        assert outbox.db.execute("SELECT COUNT(*) FROM jobs WHERE state='confirmed'").fetchone()[0]==13
        print('InkBox reviewed both lookups and creation, bound retained evidence, and refused the denied mutation.',flush=True)
    finally:
        for server in (command,github): server.close(); await server.wait_closed()
        supervisor.cancel(); await asyncio.gather(supervisor,return_exceptions=True)
        outbox.close(); await journal.close(); await runner.cleanup()
asyncio.run(main())
'''


SANDBOX = r'''
import asyncio, json, os, socket
from pathlib import Path
from maple.github_relay import GitHubRelayClient

async def main():
    assert os.getuid()==10000 and {name for _,name in socket.if_nameindex()}=={'lo'}
    assert not Path('/trusted/audit').exists()
    client=GitHubRelayClient('/relay/github.sock',peer_uid=10001); prefix='a'*32
    async def stage(stage,method,path,value=None,provenance=None):
        result=await client.request(request_id=prefix+':'+stage,method=method,path=path,
            body=b'' if value is None else json.dumps(value).encode(),provenance=provenance)
        assert result['decision'],result
    await stage('base-commit','GET','git/commits/'+'a'*40)
    await stage('tree','POST','git/trees',{'base_tree':'b'*40,'tree':[
        {'path':'fixture.txt','mode':'100644','type':'blob','content':'reviewed text\n'}]})
    await stage('commit','POST','git/commits',{'message':'Fixture','tree':'c'*40,'parents':['a'*40]},
                {'base':prefix+':base-commit','tree':prefix+':tree'})
    async def call(argv,request_id):
        env={**os.environ,'MAPLE_GH_SOCKET':'/relay/gh.sock','MAPLE_INKBOX_UID':'10001',
             'MAPLE_GH_REQUEST_ID':request_id,'MAPLE_GH_PUBLICATION_ID':prefix}
        process=await asyncio.create_subprocess_exec('/usr/bin/gh',*argv,stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,env=env)
        stdout,stderr=await asyncio.wait_for(process.communicate(),60)
        return process.returncode,stdout,stderr
    create=['pr','create','--repo','owner/workspace','--head','feature','--base','main',
            '--title','Fixture','--body','Details']
    code,stdout,error=await call(create,'fixture-create')
    assert code==0 and b'https://github.com/owner/workspace/pull/7' in stdout,repr(error)
    replay,replayed,_=await call(create,'fixture-create')
    assert replay==0 and replayed==stdout
    changed=create[:]; changed[changed.index('Fixture')]='Changed'
    conflict,_,error=await call(changed,'fixture-create')
    assert conflict!=0 and b'conflicts' in error
    denied=create[:]; denied[denied.index('Fixture')]='Denied'
    code,_,error=await call(denied,'fixture-denied')
    assert code!=0 and b'fixture denial' in error,repr(error)
    refused=create[:]; refused[refused.index('owner/workspace')]='other/workspace'
    code,_,error=await call(refused,'fixture-other')
    assert code!=0 and b'repository' in error
    print('Sandbox invoked actual gh pr create, confirmed replay and observed denial and command conflict.',flush=True)
asyncio.run(main())
'''


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image'); parser.add_argument('gh_binary')
    args=parser.parse_args()
    qualify(args.image,args.gh_binary,inkbox_code=INKBOX,executor_code=EXECUTOR,sandbox_code=SANDBOX)
