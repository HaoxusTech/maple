"""Exercise audited Sandbox-to-InkBox gh commands with a real isolated CLI.

Slack, GitHub, policy and credentials are synthetic. This does not provision a
deployment or qualify live GitHub and `gh pr`.
"""

import argparse

from scripts.qualify_native_gh_roles import qualify


INKBOX = r'''
import asyncio, base64, hashlib, json, os, sys
from aiohttp import web
from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.gh_command_transport import GhCommandGateway, GhExecutorClient
from maple.github_outbox import GitHubOutbox
from maple.github_outbox_supervision import GitHubOutboxSupervisor
from maple.github_relay import GitHubRelay
from maple.github_repository import GitHubRepository
from maple.rules_snapshot import RulesSnapshot

async def main():
    calls=[]
    async def endpoint(request):
        body=await request.read()
        calls.append((request.method,request.raw_path,body,request.headers.get('Authorization')))
        if request.raw_path=='/repos/owner/workspace/issues':
            title=json.loads(body)['title']
            malformed={'Missing issue':None,
                       'Nonnumeric issue':'https://github.com/owner/workspace/issues/not-a-number',
                       'Zero issue':'https://github.com/owner/workspace/issues/0',
                       'Suffix issue':'https://github.com/owner/workspace/issues/8?extra=1'}
            if title in malformed:
                value={'number':9}
                if malformed[title] is not None: value['html_url']=malformed[title]
                return web.json_response(value,status=201)
            return web.json_response({'number':8,'html_url':'https://github.com/owner/workspace/issues/8'},status=201)
        return web.json_response({'number':7,'html_url':'https://example.org/pull/7'},status=201)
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
            self.material.append(material); assert material.bound.justification==b''
            request=json.loads(material.bound.request)
            allowed=(request['destination'].endswith('/pulls') or
                     request['destination'].endswith('/issues') and
                     json.loads(base64.b64decode(request['body_base64']))['title']!='Denied issue')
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
        assert len(calls)==6
        method,path,body,authorization=calls[0]
        assert (method,path,authorization)==('POST','/repos/owner/workspace/pulls','Bearer fixture-secret')
        assert json.loads(body)=={'title':'Fixture PR','head':'feature','base':'main'}
        method,path,body,authorization=calls[1]
        assert (method,path,authorization)==('POST','/repos/owner/workspace/issues','Bearer fixture-secret')
        assert json.loads(body)=={'title':'Fixture issue','body':'Synthetic details'}
        assert [json.loads(call[2])['title'] for call in calls[2:]]==[
            'Missing issue','Nonnumeric issue','Zero issue','Suffix issue']
        assert len(gate.material)==8 and all(item.bound.principal=='fixture@example.org' for item in gate.material)
        assert outbox.db.execute("SELECT COUNT(*) FROM jobs WHERE state='confirmed'").fetchone()[0]==8
        kinds=[row[0] for row in journal.db.execute('SELECT kind FROM observations ORDER BY sequence')]
        assert {'gh_command_ingress','gh_command_executor_event','gh_command_refused',
                'gh_command_peer_refused','github_relay_request','checkbox_decision','github_http_response'} <= set(kinds)
        assert kinds.index('gh_command_ingress')<kinds.index('github_relay_request')<kinds.index('github_http_request')
        print('InkBox audited command input and output, enforced peer identity and reviewed both GitHub requests.',flush=True)
    finally:
        for server in (command,github): server.close(); await server.wait_closed()
        supervisor.cancel(); await asyncio.gather(supervisor,return_exceptions=True)
        outbox.close(); await journal.close(); await runner.cleanup()
asyncio.run(main())
'''


EXECUTOR = r'''
import asyncio, json, os, signal, socket, sys
from pathlib import Path
from maple.gh_command_transport import GhCommandClient, GhCommandUncertain

async def main():
    assert os.getuid()==10003 and {name for _,name in socket.if_nameindex()}=={'lo'}
    assert not Path('/trusted/audit').exists()
    path=Path('/check-channel/gh.sock')
    async def start():
        process=await asyncio.create_subprocess_exec(sys.executable,'-m','scripts.run_gh_executor_service',
            '--binary','/opt/gh','--binary-sha256',sys.argv[1],'--relay-socket','/relay/github.sock',
            '--command-socket',str(path),'--state-directory','/tmp/gh-state','--inkbox-uid','10001',
            '--socket-gid','10011','--owner','owner','--repository','workspace',
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        try:
            async with asyncio.timeout(15):
                while not path.is_socket():
                    if process.returncode is not None:
                        _,error=await process.communicate()
                        raise RuntimeError('gh executor service failed: '+error.decode().strip())
                    await asyncio.sleep(.02)
        except BaseException:
            if process.returncode is None:
                process.kill(); await process.wait()
            raise
        return process
    async def stop(process):
        process.send_signal(signal.SIGTERM)
        _,error=await asyncio.wait_for(process.communicate(),10)
        if process.returncode: raise RuntimeError('gh executor shutdown failed: '+error.decode().strip())
        assert not path.exists()
    service=await start()
    try:
        client=GhCommandClient('/relay/gh.sock',peer_uid=10001)
        try: [event async for event in client.stream(['api','repos/owner/workspace/pulls'],b'','wrong-peer')]
        except GhCommandUncertain: pass
        else: raise AssertionError('Executor impersonated the Sandbox peer')
        await stop(service)
        service=await start()
        print(json.dumps({'ready':'executor'}),flush=True)
        assert (await asyncio.to_thread(sys.stdin.readline)).strip()=='finish'
        print('Network-disabled gh executor restarted and accepted only the trusted InkBox command peer.',flush=True)
    finally:
        if service.returncode is None: await stop(service)
asyncio.run(main())
'''


SANDBOX = r'''
import asyncio, json, os, socket
from pathlib import Path

async def main():
    assert os.getuid()==10000 and {name for _,name in socket.if_nameindex()}=={'lo'}
    assert not Path('/check-channel').exists() and not Path('/trusted/audit').exists()
    async def call(argv,body,request_id):
        env={**os.environ,'MAPLE_GH_SOCKET':'/relay/gh.sock','MAPLE_INKBOX_UID':'10001',
             'MAPLE_GH_REQUEST_ID':request_id}
        process=await asyncio.create_subprocess_exec('/usr/bin/gh',*argv,stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,env=env)
        stdout,stderr=await asyncio.wait_for(process.communicate(body),60)
        return process.returncode,stdout,stderr
    create=['api','repos/owner/workspace/pulls','-f','title=Fixture PR','-f','head=feature','-f','base=main']
    allowed,stdout,_=await call(create,b'','fixture-create')
    assert allowed==0 and json.loads(stdout)['number']==7
    replay,replayed,_=await call(create,b'','fixture-create')
    assert replay==0 and replayed==stdout
    changed=['api','repos/owner/workspace/pulls','-f','title=Changed','-f','head=feature','-f','base=main']
    conflict,_,error=await call(changed,b'','fixture-create')
    assert conflict!=0 and b'conflicts' in error
    issue=['issue','create','--repo','owner/workspace','--title','Fixture issue','--body','Synthetic details']
    created,stdout,_=await call(issue,b'','fixture-issue')
    assert created==0 and stdout.strip()==b'https://github.com/owner/workspace/issues/8'
    replay,replayed,_=await call(issue,b'','fixture-issue')
    assert replay==0 and replayed==stdout
    changed_issue=['issue','create','--repo','owner/workspace','--title','Changed','--body','Synthetic details']
    conflict,_,error=await call(changed_issue,b'','fixture-issue')
    assert conflict!=0 and b'conflicts' in error
    denied_issue=['issue','create','--repo','owner/workspace','--title','Denied issue','--body','Synthetic details']
    denied,_,error=await call(denied_issue,b'','fixture-denied-issue')
    assert denied!=0 and b'fixture denial' in error
    for index,title in enumerate(('Missing issue','Nonnumeric issue','Zero issue','Suffix issue')):
        malformed=['issue','create','--repo','owner/workspace','--title',title,'--body','Synthetic details']
        failed,stdout,error=await call(malformed,b'',f'fixture-malformed-{index}')
        assert failed!=0 and not stdout and b'HTTP 201' in error and b'may have taken effect' in error
    review=['api','repos/owner/workspace/pulls/7/reviews','--method','POST','--input','-']
    denied,_,error=await call(review,b'{"event":"APPROVE"}','fixture-review')
    assert denied!=0 and b'fixture denial' in error
    refused,_,error=await call(['api','repos/other/workspace/pulls'],b'','fixture-other')
    assert refused!=0 and b'repository' in error
    print('Sandbox gh commands used the real isolated gh api for approved, replayed and denied fixture requests.',flush=True)
asyncio.run(main())
'''


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image'); parser.add_argument('gh_binary')
    args=parser.parse_args()
    qualify(args.image,args.gh_binary,inkbox_code=INKBOX,executor_code=EXECUTOR,sandbox_code=SANDBOX)
