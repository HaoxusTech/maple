"""Kill and restart local InkBox while a GitHub result is unacknowledged.

The peer, credentials and policy are synthetic. This uses production queue,
relay, socket ownership and audit components, not the complete InkBox entry
point. It is not live GitHub or deployed isolation evidence.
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
import asyncio, hashlib, json, os, stat, sys
from pathlib import Path
from aiohttp import web
from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.checkbox_service import _lease, _marker, _remove_socket, _save_marker
from maple.github_outbox import GitHubOutbox
from maple.github_outbox_supervision import GitHubOutboxSupervisor
from maple.github_relay import GitHubRelay
from maple.github_repository import GitHubRepository
from maple.rules_snapshot import RulesSnapshot
async def main():
    async def endpoint(request):
        await request.read()
        descriptor=os.open('/trusted/fixture-effects',os.O_WRONLY|os.O_CREAT|os.O_APPEND|os.O_CLOEXEC,0o600)
        try: os.write(descriptor,b'effect\n'); os.fsync(descriptor)
        finally: os.close(descriptor)
        return web.json_response({'sha':'fixture'})
    app=web.Application(); app.router.add_route('*','/{path:.*}',endpoint)
    runner=web.AppRunner(app); await runner.setup()
    site=web.TCPSite(runner,'127.0.0.1',int(os.environ['FIXTURE_PORT'])); await site.start()
    port=site._server.sockets[0].getsockname()[1]; journal=AuditJournal('/trusted/audit'); audit=AuditLatch(journal)
    class Loader:
        def __init__(self): self.audit=audit
        async def load_current(self):
            rules=b'fixture rules'; return RulesSnapshot('a'*40,'b'*40,hashlib.sha256(rules).hexdigest(),rules)
    class Gate:
        async def review(self,material):
            assert material.bound.principal=='owner@example.org' and material.bound.justification==b'agent reason'
            return b'{"decision":true,"explaination":"fixture approval","mutating":true}'
    repo=GitHubRepository(audit,Loader(),Gate(),owner='owner',repository='workspace',token='fixture-secret',
                          origin=f'http://127.0.0.1:{port}',allow_loopback_fixture=True)
    # Keep the fixture origin stable in the persisted binding across restarts.
    # The host passes the previously selected port to each container.
    assert port==int(os.environ['FIXTURE_PORT'])
    outbox=GitHubOutbox('/trusted/github-outbox',repo,audit,principal='owner@example.org',retry_delay=0,ack_timeout=30)
    lease,directory=_lease('/trusted/socket-state'); parent=os.open('/relay',os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    path=Path('/relay/github.sock'); previous=_marker(directory,path)
    _remove_socket(parent,path.name,expected=previous)
    server=await GitHubRelay(repo,audit,principal='owner@example.org',outbox=outbox).listen(path)
    assert os.getuid()==10001; os.chmod(path,0o660)
    info=os.stat(path.name,dir_fd=parent,follow_symlinks=False)
    assert stat.S_ISSOCK(info.st_mode) and info.st_uid==os.getuid()
    identity=(info.st_dev,info.st_ino); _save_marker(directory,path,identity)
    supervisor=asyncio.create_task(GitHubOutboxSupervisor(outbox,audit,idle_delay=.01).run())
    try:
        print(json.dumps({'ready':'inkbox'}),flush=True)
        assert (await asyncio.to_thread(sys.stdin.readline)).strip()=='finish'
        effects=Path('/trusted/fixture-effects').read_bytes().splitlines()
        assert len(effects)>=2 and all(item==b'effect' for item in effects)
        assert outbox.db.execute("SELECT state FROM jobs WHERE request_id='recovery-1'").fetchone()==('confirmed',)
        kinds=[row[0] for row in journal.db.execute('SELECT kind FROM observations ORDER BY sequence')]
        assert kinds.count('checkbox_decision')>=2 and kinds.count('github_outbox_attempt')>=2
        print('Restarted InkBox retried the unacknowledged request with fresh review and retained both effects.',flush=True)
    finally:
        server.close(); await server.wait_closed(); supervisor.cancel()
        await asyncio.gather(supervisor,return_exceptions=True)
        _remove_socket(parent,path.name,expected=identity); os.close(parent); os.close(lease)
        outbox.close(); await journal.close(); await runner.cleanup()
asyncio.run(main())
'''


FIRST = r'''
import asyncio
from maple.model_relay import _encode, _parse, _read, _write
async def main():
    reader,writer=await asyncio.open_unix_connection('/relay/github.sock')
    try:
        await _write(writer,_encode({'request_id':'recovery-1','method':'PUT','path':'contents/a',
                                    'body_base64':'e30=','justification_base64':'YWdlbnQgcmVhc29u'}))
        result=_parse(await asyncio.wait_for(_read(reader),30))
        assert result['type']=='result' and result['attempt']==1 and result['result']['decision'] is True
    finally:
        writer.close(); await writer.wait_closed()
    print('Sandbox received the first fixture result without acknowledging it.')
asyncio.run(main())
'''


SECOND = r'''
import asyncio
from maple.github_relay import GitHubRelayClient
async def main():
    result=await GitHubRelayClient('/relay/github.sock').request(request_id='recovery-1',
        method='PUT',path='contents/a',body=b'{}',justification=b'agent reason')
    assert result['decision'] is True
    print('Sandbox received and acknowledged the retried result.')
asyncio.run(main())
'''


def qualify(image):
    suffix=uuid.uuid4().hex
    labels=['workspace','home','tmp','inkbox','rules','checkbox','relay','channel','gateway','worker']
    names=[f'maple-gh-recovery-{label}-{suffix}' for label in labels]; volumes=BoundaryVolumes(*names)
    first_name,second_name,init_name=(f'maple-gh-recovery-{name}-{suffix}' for name in ('first','second','init'))
    source=Path(__file__).resolve().parents[1]
    mounts=['--label',f'maple.test.owner={suffix}','--mount',
            f'type=bind,source={source},target=/opt/maple,readonly','--env','PYTHONPATH=/opt/maple',
            '--env','FIXTURE_PORT=43890']
    created=[]; processes=[]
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
        def launch(name):
            command=inkbox_command(image,volumes,['python3','-c',INKBOX]); command[command.index('--network')+1]='none'
            command=add_mounts(command)
            process=subprocess.Popen([*command[:2],'-i','--name',name,*command[2:]],stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            processes.append(process)
            ready,_,_=select.select([process.stdout],[],[],40); line=process.stdout.readline() if ready else ''
            try: started=bool(line) and json.loads(line).get('ready')=='inkbox'
            except (ValueError,AttributeError): started=False
            if not started: raise RuntimeError('InkBox fixture did not start')
            return process
        first=launch(first_name)
        print(run(add_mounts(boundary_sandbox_command(image,volumes,['python3','-c',FIRST]))))
        info=json.loads(run(['docker','inspect',first_name]))[0]
        if (info.get('Config',{}).get('Labels') or {}).get('maple.test.owner')!=suffix:
            raise RuntimeError('Fixture container ownership could not be verified')
        run(['docker','kill',first_name]); first.communicate(timeout=20)
        second=launch(second_name)
        print(run(add_mounts(boundary_sandbox_command(image,volumes,['python3','-c',SECOND]))))
        output,error=second.communicate('finish\n',timeout=40)
        if second.returncode: raise RuntimeError('Restarted InkBox fixture failed: '+error.strip())
        print(output.strip()); print('Fixture only: no live GitHub or deployed recovery was tested.')
    finally:
        try: cleanup((first_name,second_name,init_name),created,suffix)
        finally:
            for process in processes:
                if process.poll() is None:
                    try: process.wait(timeout=15)
                    except subprocess.TimeoutExpired: process.kill(); process.wait(timeout=15)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('image')
    qualify(parser.parse_args().image)
