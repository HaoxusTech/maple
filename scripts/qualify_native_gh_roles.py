"""Qualify actual gh api through a separate governed local executor.

Linux Docker host only. The GitHub peer, credentials, rules and decisions are
synthetic. This does not expose the executor to the worker or qualify live
GitHub, `gh pr` commands, deployment isolation or production binary provenance.
"""

import argparse
import hashlib
import json
from pathlib import Path
import select
import subprocess
import uuid

from maple.sandbox import BoundaryVolumes, boundary_sandbox_command, inkbox_command
from scripts.qualify_role_journey import cleanup
from scripts.verify_trusted_containers import INITIALIZE, run


INKBOX = r'''
import asyncio, hashlib, json, os, sys
from aiohttp import web
from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.github_outbox import GitHubOutbox
from maple.github_outbox_supervision import GitHubOutboxSupervisor
from maple.github_relay import GitHubRelay
from maple.github_repository import GitHubRepository
from maple.rules_snapshot import RulesSnapshot

async def main():
    calls=[]
    async def endpoint(request):
        calls.append((request.method,request.raw_path,await request.read(),request.headers.get('Authorization')))
        if request.method=='GET' and request.raw_path=='/repos/owner/workspace':
            return web.json_response({'default_branch':'main','private':False})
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
            self.material.append(material)
            assert material.bound.justification==b''
            destination=json.loads(material.bound.request)['destination']
            allowed=destination.endswith('/pulls') or destination.endswith('/repos/owner/workspace')
            return json.dumps({'decision':allowed,'explaination':'' if allowed else 'fixture denial','mutating':True}).encode()
    gate=Gate()
    repo=GitHubRepository(audit,Loader(),gate,owner='owner',repository='workspace',token='fixture-secret',
                          origin=f'http://127.0.0.1:{port}',allow_loopback_fixture=True)
    outbox=GitHubOutbox('/trusted/github-outbox',repo,audit,principal='fixture@example.org',retry_delay=0)
    supervisor=asyncio.create_task(GitHubOutboxSupervisor(outbox,audit,idle_delay=.01).run())
    server=await GitHubRelay(repo,audit,principal='fixture@example.org',outbox=outbox).listen('/relay/github.sock')
    assert os.getuid()==10001; os.chmod('/relay/github.sock',0o660)
    try:
        print(json.dumps({'ready':'inkbox'}),flush=True)
        assert (await asyncio.to_thread(sys.stdin.readline)).strip()=='finish'
        assert len(calls)==2
        method,path,body,authorization=calls[0]
        assert (method,path,authorization)==('POST','/repos/owner/workspace/pulls','Bearer fixture-secret')
        assert json.loads(body)=={'title':'Fixture PR','head':'feature','base':'main'}
        assert calls[1]==('GET','/repos/owner/workspace',b'','Bearer fixture-secret')
        assert len(gate.material)==3 and all(item.bound.principal=='fixture@example.org' for item in gate.material)
        assert outbox.db.execute("SELECT COUNT(*) FROM jobs WHERE state='confirmed'").fetchone()[0]==3
        kinds=[row[0] for row in journal.db.execute('SELECT kind FROM observations ORDER BY sequence')]
        assert 'github_relay_request' in kinds and 'checkbox_decision' in kinds and 'github_http_response' in kinds
        print('InkBox reviewed native gh requests; only the permitted PR and metadata requests reached the fixture.',flush=True)
    finally:
        server.close(); await server.wait_closed(); supervisor.cancel()
        await asyncio.gather(supervisor,return_exceptions=True); outbox.close()
        await journal.close(); await runner.cleanup()
asyncio.run(main())
'''


EXECUTOR = r'''
import asyncio, base64, json, os, socket, sys
from pathlib import Path
from maple.gh_api import GhApiRunner, GhApiSpec

async def main():
    assert os.getuid()==10003 and {name for _,name in socket.if_nameindex()}=={'lo'}
    assert not Path('/trusted/audit').exists()
    try: visible=Path('/workspace/.fixture-seed').exists()
    except PermissionError: visible=False
    assert not visible
    runner=GhApiRunner(binary='/opt/gh',binary_sha256=sys.argv[1],relay_socket='/relay/github.sock',relay_uid=10001)
    create=GhApiSpec.parse(['api','repos/owner/workspace/pulls','-f','title=Fixture PR',
                            '-f','head=feature','-f','base=main'],b'',owner='owner',repository='workspace',
                           request_id='fixture-create')
    allowed=await runner.run(create)
    assert allowed['exit_code']==0 and allowed['request_submitted'] and allowed['outcome_observed']
    assert not allowed['unconfirmed'] and json.loads(base64.b64decode(allowed['stdout_base64']))['number']==7
    replay=await runner.run(create)
    assert replay['exit_code']==0 and replay['stdout_base64']==allowed['stdout_base64']
    conflict=GhApiSpec.parse(['api','repos/owner/workspace/pulls','-f','title=Changed',
                              '-f','head=feature','-f','base=main'],b'',owner='owner',repository='workspace',
                             request_id='fixture-create')
    refused=await runner.run(conflict)
    assert refused['exit_code']!=0 and b'conflicts' in base64.b64decode(refused['stderr_base64'])
    review=GhApiSpec.parse(['api','repos/owner/workspace/pulls/7/reviews','--method','POST','--input','-'],
                           b'{"event":"APPROVE"}',owner='owner',repository='workspace',request_id='fixture-review')
    denied=await runner.run(review)
    assert denied['exit_code']!=0 and denied['request_submitted'] and denied['outcome_observed']
    assert not denied['unconfirmed'] and b'fixture denial' in base64.b64decode(denied['stderr_base64'])
    metadata=GhApiSpec.parse(['api','repos/owner/workspace','--jq',
                              '{branch:.default_branch,private:.private}'],b'',owner='owner',
                             repository='workspace',request_id='fixture-metadata')
    result=await runner.run(metadata)
    assert result['exit_code']==0 and result['request_submitted'] and result['outcome_observed']
    assert json.loads(base64.b64decode(result['stdout_base64']))=={'branch':'main','private':False}
    environment=GhApiSpec.parse(['api','repos/owner/workspace','--jq','$ENV.GH_ENTERPRISE_TOKEN'],b'',
        owner='owner',repository='workspace',request_id='fixture-metadata')
    result=await runner.run(environment)
    assert result['exit_code']==0 and base64.b64decode(result['stdout_base64']).strip()==b'maple-local-placeholder'
    print('Real gh api exercised a fixture PR, safe replay, governed denial and filtered repository metadata.',flush=True)
asyncio.run(main())
'''


def qualify(image, binary, *, inkbox_code=INKBOX, executor_code=EXECUTOR, sandbox_code=None):
    binary=Path(binary).resolve(strict=True)
    with binary.open('rb') as source: digest=hashlib.file_digest(source,'sha256').hexdigest()
    suffix=uuid.uuid4().hex
    labels=['workspace','home','tmp','inkbox','rules','checkbox','relay','channel','gateway','worker']
    names=[f'maple-gh-api-{label}-{suffix}' for label in labels]; volumes=BoundaryVolumes(*names)
    inkbox_name,init_name,executor_name,sandbox_name=(f'maple-gh-api-{role}-{suffix}'
                                                       for role in ('inkbox','init','executor','sandbox'))
    source=Path(__file__).resolve().parents[1]
    mounts=['--label',f'maple.test.owner={suffix}','--mount',
            f'type=bind,source={source},target=/opt/maple,readonly','--env','PYTHONPATH=/opt/maple']
    created=[]; process=executor_process=None
    try:
        for volume in names:
            if subprocess.run(['docker','volume','inspect',volume],capture_output=True).returncode==0:
                raise RuntimeError('Fixture volume name already exists')
            assert run(['docker','volume','create','--label',f'maple.test.owner={suffix}',volume])==volume
            created.append(volume)
            info=json.loads(run(['docker','volume','inspect',volume]))[0]
            if (info.get('Labels') or {}).get('maple.test.owner')!=suffix:
                raise RuntimeError('Fixture volume ownership could not be verified')
        init=[]
        for name,label in zip(names,labels): init+=['--mount',f'type=volume,source={name},target=/vol/{label}']
        extra="\nos.chown(Path('/vol/channel'),10002,10011); os.chmod(Path('/vol/channel'),0o2770)" if sandbox_code else ''
        run(['docker','run','--rm','--name',init_name,'--label',f'maple.test.owner={suffix}',
             '--network','none','--user','0:0',*init,image,'python3','-c',INITIALIZE+extra])
        inkbox=inkbox_command(image,volumes,['python3','-c',inkbox_code]); inkbox[inkbox.index('--network')+1]='none'
        if inkbox.count('--rm')!=1: raise RuntimeError('Unexpected InkBox cleanup configuration')
        inkbox.remove('--rm')
        index=inkbox.index(image)
        command=[*inkbox[:index],*(['--group-add','10011','--group-add','10012'] if sandbox_code else []),*mounts,*inkbox[index:]]
        process=subprocess.Popen([*command[:2],'-i','--name',inkbox_name,*command[2:]],stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        ready,_,_=select.select([process.stdout],[],[],40); line=process.stdout.readline() if ready else ''
        try: started=bool(line) and json.loads(line).get('ready')=='inkbox'
        except (ValueError,AttributeError): started=False
        if not started: raise RuntimeError('InkBox fixture did not start')
        executor=['docker','run','--name',executor_name,'--network','none','--read-only',
            '--cap-drop','ALL','--security-opt','no-new-privileges','--user','10003:10003','--group-add','10010',
            '--tmpfs','/tmp:rw,nosuid,nodev,noexec,uid=10003,gid=10003,mode=0700',
            '--mount',f'type=volume,source={volumes.relay},target=/relay,readonly,volume-nocopy',
            '--mount',f'type=bind,source={binary},target=/opt/gh,readonly',
            *(['--group-add','10011','--group-add','10012','--mount',
               f'type=volume,source={volumes.checkbox_channel},target=/check-channel,volume-nocopy'] if sandbox_code else []),
            *mounts,image,'python3','-c',executor_code,digest]
        if sandbox_code:
            executor_process=subprocess.Popen([*executor[:2],'-i',*executor[2:]],stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            ready,_,_=select.select([executor_process.stdout],[],[],40)
            line=executor_process.stdout.readline() if ready else ''
            try: started=bool(line) and json.loads(line).get('ready')=='executor'
            except (ValueError,AttributeError): started=False
            if not started: raise RuntimeError('gh executor fixture did not start')
            sandbox=boundary_sandbox_command(image,volumes,['python3','-c',sandbox_code])
            if sandbox.count('--rm')!=1: raise RuntimeError('Unexpected Sandbox cleanup configuration')
            sandbox.remove('--rm'); index=sandbox.index(image)
            sandbox=[*sandbox[:2],'--name',sandbox_name,*sandbox[2:index],*mounts,*sandbox[index:]]
            print(run(sandbox))
            output,error=executor_process.communicate('finish\n',timeout=40)
            if executor_process.returncode: raise RuntimeError('Executor fixture failed: '+error.strip())
            print(output.strip())
        else:
            print(run(executor))
        output,error=process.communicate('finish\n',timeout=40)
        if process.returncode: raise RuntimeError('InkBox fixture failed: '+error.strip())
        print(output.strip()); print('Synthetic fixture only; this is not live GitHub or deployed governance.')
    finally:
        try: cleanup((sandbox_name,executor_name,inkbox_name,init_name),created,suffix)
        finally:
            for child in (executor_process,process):
                if child is not None and child.poll() is None:
                    try: child.wait(timeout=15)
                    except subprocess.TimeoutExpired: child.kill(); child.wait(timeout=15)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image'); parser.add_argument('gh_binary')
    args=parser.parse_args(); qualify(args.image,args.gh_binary)
