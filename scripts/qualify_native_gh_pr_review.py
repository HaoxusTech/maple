"""Exercise native gh PR review across isolated roles with synthetic GitHub."""

import argparse

from scripts.qualify_gh_command_roles import EXECUTOR
from scripts.qualify_native_gh_roles import qualify


INKBOX = r'''
import asyncio, base64, hashlib, json, os, sys
from aiohttp import web
from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.gh_command_transport import GhCommandGateway, GhExecutorClient
from maple.gh_pr_queries import PULL_REQUEST_BY_NUMBER, PULL_REQUEST_REVIEW_ADD
from maple.github_outbox import GitHubOutbox
from maple.github_outbox_supervision import GitHubOutboxSupervisor
from maple.github_relay import GitHubRelay
from maple.github_repository import GitHubRepository
from maple.rules_snapshot import RulesSnapshot

async def main():
    calls=[]
    async def endpoint(request):
        body=await request.read(); value=json.loads(body)
        calls.append((request.method,request.raw_path,value,request.headers.get('Authorization')))
        if value['query']==PULL_REQUEST_BY_NUMBER:
            return web.json_response({'data':{'repository':{'pullRequest':{'id':'PR_fixture','number':7}}}})
        if value['query']==PULL_REQUEST_REVIEW_ADD:
            return web.json_response({'data':{'addPullRequestReview':{'clientMutationId':None}}})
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
            operation=json.loads(material.bound.request)
            value=json.loads(base64.b64decode(operation['body_base64']))
            allowed=(value['query']!=PULL_REQUEST_REVIEW_ADD
                     or value['variables']['input']['event']=='COMMENT')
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
        assert len(calls)==3 and all(call[0:2]==('POST','/graphql') for call in calls)
        assert all(call[3]=='Bearer fixture-secret' for call in calls)
        assert [call[2]['query'] for call in calls]==[PULL_REQUEST_BY_NUMBER,PULL_REQUEST_REVIEW_ADD,PULL_REQUEST_BY_NUMBER]
        assert calls[1][2]['variables']['input']=={'pullRequestId':'PR_fixture','event':'COMMENT','body':'Fixture review'}
        assert len(gate.material)==4
        evidence={item.path:item.content for item in gate.material[1].files}
        assert '/github/provenance/pr-lookup-request' in evidence and '/github/provenance/pr-lookup-response' in evidence
        assert outbox.db.execute("SELECT COUNT(*) FROM jobs WHERE state='confirmed'").fetchone()[0]==4
        kinds=[row[0] for row in journal.db.execute('SELECT kind FROM observations ORDER BY sequence')]
        assert {'gh_command_ingress','github_review_provenance_resolved','checkbox_decision','github_http_response'}<=set(kinds)
        print('InkBox reviewed the lookup and review, bound retained evidence, and refused the denied mutation.',flush=True)
    finally:
        for server in (command,github): server.close(); await server.wait_closed()
        supervisor.cancel(); await asyncio.gather(supervisor,return_exceptions=True)
        outbox.close(); await journal.close(); await runner.cleanup()
asyncio.run(main())
'''


SANDBOX = r'''
import asyncio, json, os, socket
from pathlib import Path

async def main():
    assert os.getuid()==10000 and {name for _,name in socket.if_nameindex()}=={'lo'}
    assert not Path('/trusted/audit').exists()
    async def call(argv,request_id):
        env={**os.environ,'MAPLE_GH_SOCKET':'/relay/gh.sock','MAPLE_INKBOX_UID':'10001',
             'MAPLE_GH_REQUEST_ID':request_id}
        process=await asyncio.create_subprocess_exec('/usr/bin/gh',*argv,stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,env=env)
        stdout,stderr=await asyncio.wait_for(process.communicate(),60)
        return process.returncode,stdout,stderr
    review=['pr','review','7','--repo','owner/workspace','--comment','--body','Fixture review']
    code,stdout,_=await call(review,'fixture-review')
    assert code==0
    replay,replayed,_=await call(review,'fixture-review')
    assert replay==0 and replayed==stdout
    changed=review[:-1]+['Different review']
    conflict,_,error=await call(changed,'fixture-review')
    assert conflict!=0 and b'conflicts' in error
    denied,_,error=await call(['pr','review','7','--approve'],'fixture-denied')
    assert denied!=0 and b'fixture denial' in error,repr(error)
    refused,_,error=await call(['pr','review','7','--repo','other/workspace','--approve'],'fixture-other')
    assert refused!=0 and b'repository' in error
    print('Sandbox invoked actual gh pr review, confirmed replay and observed denial and command conflict.',flush=True)
asyncio.run(main())
'''


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image'); parser.add_argument('gh_binary')
    args=parser.parse_args()
    qualify(args.image,args.gh_binary,inkbox_code=INKBOX,executor_code=EXECUTOR,sandbox_code=SANDBOX)
