"""Exercise the GitHub relay across network-disabled local role containers.

Policy, review, GitHub and credentials are fixtures; this is not live GitHub
qualification, native Git compatibility or deployed boundary evidence.
"""

import argparse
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
from maple.github_relay import GitHubRelay
from maple.github_repository import GitHubRepository
from maple.github_outbox import GitHubOutbox
from maple.github_outbox_supervision import GitHubOutboxSupervisor
from maple.rules_snapshot import RulesSnapshot
async def main():
    calls=[]
    async def endpoint(request):
        calls.append((request.method,request.raw_path,await request.read(),request.headers.get('Authorization')))
        return web.json_response({'sha':'fixture'})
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
    gate=Gate()
    repo=GitHubRepository(audit,Loader(),gate,owner='owner',repository='workspace',token='fixture-secret',
                          origin=f'http://127.0.0.1:{port}',allow_loopback_fixture=True)
    outbox=GitHubOutbox('/trusted/github-outbox',repo,audit,principal='owner@example.org',retry_delay=0)
    supervisor=asyncio.create_task(GitHubOutboxSupervisor(outbox,audit,idle_delay=.01).run())
    server=await GitHubRelay(repo,audit,principal='owner@example.org',outbox=outbox).listen('/relay/github.sock')
    assert os.getuid()==10001; os.chmod('/relay/github.sock',0o660)
    try:
        print(json.dumps({'ready':'inkbox'}),flush=True)
        assert (await asyncio.to_thread(sys.stdin.readline)).strip()=='finish'
        assert calls==[('PUT','/repos/owner/workspace/contents/a',b'{}','Bearer fixture-secret')]
        assert len(gate.material)==2 and all(item.bound.principal=='owner@example.org' for item in gate.material)
        assert outbox.db.execute("SELECT COUNT(*) FROM jobs WHERE state='confirmed'").fetchone()[0]==2
        kinds=[row[0] for row in journal.db.execute('SELECT kind FROM observations ORDER BY sequence')]
        assert 'github_relay_request' in kinds and 'github_http_response' in kinds and 'effect_result' in kinds
        print('InkBox reviewed both requests; only the allowed request reached the GitHub fixture.',flush=True)
    finally:
        server.close(); await server.wait_closed(); supervisor.cancel()
        await asyncio.gather(supervisor,return_exceptions=True); outbox.close()
        await journal.close(); await runner.cleanup()
asyncio.run(main())
'''

SANDBOX = r'''
import asyncio, errno, json, socket
from pathlib import Path
from maple.github_relay import GitHubRelayClient
async def main():
    assert {name for _,name in socket.if_nameindex()}=={'lo'}
    assert not Path('/trusted/audit').exists()
    shadow=Path('/workspace/maple'); shadow.mkdir()
    (shadow/'__init__.py').write_text("raise RuntimeError('untrusted workspace package was imported')\n")
    client=GitHubRelayClient('/relay/github.sock')
    process=await asyncio.create_subprocess_exec('maple-github',
        '--socket','/relay/github.sock','--method','PUT','--path','contents/a',
        '--justification','allowed reason','--body-stdin',stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,cwd='/workspace',
        env={'HOME':'/home/maple','PATH':'/usr/bin:/bin','LANG':'C.UTF-8',
             'PYTHONPATH':'/tmp/untrusted','PYTHONHOME':'/tmp/untrusted'})
    output,error=await asyncio.wait_for(process.communicate(b'{}'),10)
    assert process.returncode==0 and json.loads(output)=={'sha':'fixture'} and b'HTTP 200' in error
    denied=await client.request(method='PUT',path='contents/a',body=b'{}',justification=b'denied reason')
    assert denied=={'decision':False,'reason':'fixture decision'}
    try: Path('/relay/github.sock').unlink()
    except OSError as error: assert error.errno==errno.EROFS
    else: raise AssertionError('Sandbox can replace the InkBox GitHub socket')
    print('Sandbox command received the approved response and the relay client received a denial.')
asyncio.run(main())
'''


def qualify(image):
    suffix=uuid.uuid4().hex
    labels=['workspace','home','tmp','inkbox','rules','checkbox','relay','channel','gateway','worker']
    names=[f'maple-github-role-{label}-{suffix}' for label in labels]; volumes=BoundaryVolumes(*names)
    inkbox_name,init_name=f'maple-github-inkbox-{suffix}',f'maple-github-init-{suffix}'
    source=Path(__file__).resolve().parents[1]
    mounts=['--label',f'maple.test.owner={suffix}','--mount',
            f'type=bind,source={source},target=/opt/maple,readonly','--env','PYTHONPATH=/opt/maple']
    created=[]; process=None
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
        run(['docker','run','--rm','--name',init_name,'--label',f'maple.test.owner={suffix}',
             '--network','none','--user','0:0',*init,image,'python3','-c',INITIALIZE])
        def add_mounts(command):
            index=command.index(image); return [*command[:index],*mounts,*command[index:]]
        inkbox=inkbox_command(image,volumes,['python3','-c',INKBOX]); inkbox[inkbox.index('--network')+1]='none'
        command=add_mounts(inkbox)
        process=subprocess.Popen([*command[:2],'-i','--name',inkbox_name,*command[2:]],stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        ready,_,_=select.select([process.stdout],[],[],40); line=process.stdout.readline() if ready else ''
        try: started=bool(line) and json.loads(line).get('ready')=='inkbox'
        except (ValueError,AttributeError): started=False
        if not started: raise RuntimeError('InkBox fixture did not start')
        print(run(add_mounts(boundary_sandbox_command(image,volumes,['python3','-c',SANDBOX]))))
        output,error=process.communicate('finish\n',timeout=40)
        if process.returncode: raise RuntimeError('InkBox fixture failed: '+error.strip())
        print(output.strip()); print('Fixture only: no live GitHub or deployed governance was tested.')
    finally:
        try: cleanup((inkbox_name,init_name),created,suffix)
        finally:
            if process is not None and process.poll() is None:
                try: process.wait(timeout=15)
                except subprocess.TimeoutExpired: process.kill(); process.wait(timeout=15)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('image')
    qualify(parser.parse_args().image)
