"""Exercise governed model relay across local Sandbox and InkBox containers.

The model, rules and governor are fixtures. This does not qualify deployed
authentication, hosted providers, permanent audit or Codex's model protocol.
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
from maple.audit_latch import AuditLatch
from maple.audit_journal import AuditJournal
from maple.governed_model import GovernedModel
from maple.model_relay import ModelRelay
from maple.rules_snapshot import RulesSnapshot
async def main():
    calls=[]
    async def endpoint(request):
        calls.append(await request.read())
        return web.Response(body=b'fixture response',content_type='text/event-stream')
    app=web.Application(); app.router.add_post('/v1/responses',endpoint)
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
            return json.dumps({'decision':material.bound.justification==b'allowed justification',
                               'explaination':'fixture decision','mutating':True}).encode()
    gate=Gate()
    model=GovernedModel(audit,Loader(),gate,endpoint=f'http://127.0.0.1:{port}/v1/responses',
                        token='fixture-secret',allow_loopback_fixture=True)
    relay=ModelRelay(model,audit,principal='owner@example.org'); server=await relay.listen('/relay/model.sock')
    assert os.getuid()==10001; os.chmod('/relay/model.sock',0o660)
    try:
        print(json.dumps({'ready':'inkbox'}),flush=True)
        assert (await asyncio.to_thread(sys.stdin.readline)).strip()=='finish'
        assert calls==[b'{"input":"fixture"}'] and len(gate.material)==2
        assert all(item.bound.principal=='owner@example.org' for item in gate.material)
        kinds=[row[0] for row in journal.db.execute('SELECT kind FROM observations ORDER BY sequence')]
        assert 'model_relay_request' in kinds and 'model_http_response_chunk' in kinds and 'effect_result' in kinds
        print('InkBox reviewed both requests and only the approved request reached the model fixture.',flush=True)
    finally:
        server.close(); await server.wait_closed(); await journal.close(); await runner.cleanup()
asyncio.run(main())
'''

SANDBOX = r'''
import asyncio, errno, socket
from pathlib import Path
from maple.model_relay import ModelRelayClient
async def main():
    assert {name for _,name in socket.if_nameindex()}=={'lo'}
    assert not Path('/trusted/audit').exists()
    client=ModelRelayClient('/relay/model.sock')
    allowed=[item async for item in client.stream(b'{"input":"fixture"}',b'allowed justification')]
    assert allowed[0]['type']=='start' and allowed[-1]['type']=='done'
    assert b''.join(item['data'] for item in allowed if item['type']=='chunk')==b'fixture response'
    denied=[item async for item in client.stream(b'{"input":"fixture"}',b'denied justification')]
    assert denied==[{'decision':False,'reason':'fixture decision'}]
    try: Path('/relay/model.sock').unlink()
    except OSError as error: assert error.errno==errno.EROFS
    else: raise AssertionError('Sandbox can replace the InkBox model socket')
    print('Sandbox received the approved stream and denial over the read-only relay mount.')
asyncio.run(main())
'''


def qualify(image):
    suffix=uuid.uuid4().hex
    labels=['workspace','home','tmp','inkbox','rules','checkbox','relay','channel','gateway','worker']
    names=[f'maple-model-role-{label}-{suffix}' for label in labels]; volumes=BoundaryVolumes(*names)
    inkbox_name, init_name=f'maple-model-inkbox-{suffix}',f'maple-model-init-{suffix}'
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
        print(output.strip()); print('Fixture only: no hosted model or deployed governance was tested.')
    finally:
        try: cleanup((inkbox_name,init_name),created,suffix)
        finally:
            if process is not None and process.poll() is None:
                try: process.wait(timeout=15)
                except subprocess.TimeoutExpired: process.kill(); process.wait(timeout=15)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('image')
    qualify(parser.parse_args().image)
