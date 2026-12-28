"""Exercise scripted coding through distinct Sandbox, InkBox and CheckBox roles.

All model responses, rules and justifications are synthetic. This is not a
live model, Slack or GitHub journey, or proof of complete audit or isolation.
"""

import argparse
import json
from pathlib import Path
import select
import subprocess
import uuid

from maple.sandbox import BoundaryVolumes, boundary_sandbox_command, checkbox_command, inkbox_command
from scripts.qualify_local_checkbox_model import CHECKBOX
from scripts.qualify_role_journey import cleanup
from scripts.verify_trusted_containers import INITIALIZE, run


INKBOX = r'''
import asyncio, hashlib, json, os, sys
from aiohttp import web
from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditServer
from maple.checkbox_transport import CheckBoxClient
from maple.governed_model import GovernedModel
from maple.governor_gateway import GovernorGateway
from maple.model_relay import ModelRelay
from maple.rules_snapshot import RulesSnapshot
from scripts.qualify_native_events import command_events, response_events
RULES=b'Approve the fixture model request only when its separate justification is fixture justification supplied by test.'
async def main():
    assert os.getuid()==10001
    counts={'review':0,'worker':0,'original_seen':False}
    async def review(request):
        body=await request.json(); counts['review']+=1
        evidence=json.loads(body['messages'][1]['content'])
        decision=evidence['justification']=='fixture justification supplied by test'
        output=json.dumps({'decision':decision,'explaination':'fixture decision','mutating':True})
        return web.json_response({'choices':[{'finish_reason':'stop','message':{'role':'assistant',
            'content':output}}]})
    async def worker(request):
        body=await request.json(); counts['worker']+=1
        if any(part.get('type')=='input_text' and part.get('text')=='Fix the addition bug and run the fixture tests.'
               for item in body.get('input',[]) if isinstance(item,dict) and item.get('role')=='user'
               for part in item.get('content',[]) if isinstance(part,dict)):
            counts['original_seen']=True
        response=web.StreamResponse(headers={'Content-Type':'text/event-stream'}); await response.prepare(request)
        events=command_events(coding=True) if counts['worker']==1 else response_events(with_progress=True)
        for event in events: await response.write(('data: '+json.dumps(event)+'\n\n').encode())
        await response.write_eof(); return response
    app=web.Application(); app.router.add_post('/v1/chat/completions',review); app.router.add_post('/v1/responses',worker)
    runner=web.AppRunner(app); await runner.setup(); site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
    port=site._server.sockets[0].getsockname()[1]
    journal=AuditJournal('/trusted/audit'); audit=AuditLatch(journal)
    class Loader:
        def __init__(self): self.audit=audit
        async def load_current(self):
            return RulesSnapshot('a'*40,'b'*40,hashlib.sha256(RULES).hexdigest(),RULES)
    gateway=GovernorGateway(audit,model='local-qwen',peer_uid=10002,
        endpoint=f'http://127.0.0.1:{port}/v1/chat/completions',allow_loopback_fixture=True)
    gateway_server=await gateway.listen('/governor-gateway/model.sock')
    audit_server=await CheckBoxAuditServer(audit,peer_uid=10002).listen('/governor-gateway/audit.sock')
    checkbox=CheckBoxClient('/check-channel/check.sock',audit,peer_uid=10002)
    model=GovernedModel(audit,Loader(),checkbox,endpoint=f'http://127.0.0.1:{port}/v1/responses',
                        allow_loopback_fixture=True)
    relay=await ModelRelay(model,audit,principal='fixture@example.org').listen('/relay/model.sock')
    os.chmod('/relay/model.sock',0o660)
    try:
        print(json.dumps({'ready':'inkbox'}),flush=True)
        assert (await asyncio.to_thread(sys.stdin.readline)).strip()=='finish'
        kinds=[row[0] for row in journal.db.execute('SELECT kind FROM observations ORDER BY sequence')]
        assert counts['worker']>=2 and counts['review']>=counts['worker']+1 and counts['original_seen']
        assert 'checkbox_decision' in kinds and 'model_http_response_chunk' in kinds
        decisions=[json.loads(row[0])['decision'] for row in journal.db.execute(
            "SELECT raw FROM observations WHERE kind='checkbox_decision'")]
        assert True in decisions and False in decisions
        print('InkBox and separate CheckBox reviewed synthetic model calls.',flush=True)
    finally:
        relay.close(); await relay.wait_closed(); audit_server.close(); await audit_server.wait_closed()
        gateway_server.close(); await gateway_server.wait_closed(); await journal.close(); await runner.cleanup()
asyncio.run(main())
'''


SANDBOX = r'''
import asyncio, json, os, socket
from pathlib import Path
from maple.live import NativeSession
from maple.model_http import ModelHTTP
from maple.model_relay import ModelRelayClient
async def main():
    assert os.getuid()==10000 and {name for _,name in socket.if_nameindex()}=={'lo'}
    assert not Path('/trusted/audit').exists()
    denied=[event async for event in ModelRelayClient('/relay/model.sock').stream(
        b'{"model":"local-qwen","input":"fixture"}',b'unapproved reason')]
    assert len(denied)==1 and denied[0].get('decision') is False
    bridge,site=await ModelHTTP(ModelRelayClient('/relay/model.sock')).listen()
    port=site._server.sockets[0].getsockname()[1]
    root=Path('/home/maple'); home=root/'codex-home'; home.mkdir(mode=0o700); work=Path('/workspace')
    (work/'fixture_app.py').write_text('def add(a, b):\n    return a - b\n')
    (work/'fixture_test.py').write_text('import unittest\nfrom fixture_app import add\n'
        'class AdditionTest(unittest.TestCase):\n'
        '    def test_positive(self): self.assertEqual(add(2, 3), 5)\n'
        '    def test_negative(self): self.assertEqual(add(-4, 3), -1)\n')
    (home/'config.toml').write_text('model_provider = "maple"\nmodel = "local-qwen"\n'
        '[model_providers.maple]\nname = "Maple"\n'+f'base_url = "http://127.0.0.1:{port}/v1"\n'
        'wire_api = "responses"\nrequires_openai_auth = false\n'
        '[model_providers.maple.http_headers]\n"X-Maple-Justification" = "fixture justification supplied by test"\n'
        +f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n')
    env={'HOME':str(root),'PATH':'/opt/codex/bin:/usr/bin:/bin','LANG':'C.UTF-8'}
    session=NativeSession('/opt/codex/bin/codex',work,root/'state',home,environment=env)
    try:
        await session.start(); assert session.yolo_confirmed()
        await session.send('Fix the addition bug and run the fixture tests.','fixture-correlation')
        command=None
        async with asyncio.timeout(90):
            while True:
                method,params=await session.events.get(); item=params.get('item',{})
                if method=='item/completed' and item.get('type')=='commandExecution': command=item
                if method=='item/completed' and item.get('type')=='agentMessage' and item.get('phase')=='final_answer': break
                if method=='maple/error': raise RuntimeError('Native session reported a fixture failure')
        assert command and command.get('exitCode')==0 and 'Ran 2 tests' in command.get('aggregatedOutput','')
        assert 'OK' in command.get('aggregatedOutput','')
        assert (work/'fixture_app.py').read_text()=='def add(a, b):\n    return a + b\n'
        print('Network-disabled Codex repaired the fixture and passed two tests.',flush=True)
    finally:
        await session.close(); await bridge.cleanup()
asyncio.run(main())
'''


def qualify(image, codex):
    suffix=uuid.uuid4().hex
    labels=('workspace','home','tmp','inkbox','rules','checkbox','relay','channel','gateway','worker')
    names=[f'maple-coding-role-{label}-{suffix}' for label in labels]
    volumes=BoundaryVolumes(*names)
    inkbox_name, checkbox_name, sandbox_name, init_name=(f'maple-coding-{role}-{suffix}'
                                                          for role in ('inkbox','checkbox','sandbox','init'))
    source=Path(__file__).resolve().parents[1]
    mounts=['--label',f'maple.test.owner={suffix}','--mount',f'type=bind,source={source},target=/opt/maple,readonly',
            '--mount',f'type=bind,source={codex},target=/opt/codex,readonly','--env','PYTHONPATH=/opt/maple']
    created=[]; children=[]
    def add_mounts(command):
        index=command.index(image); return [*command[:index],*mounts,*command[index:]]
    def start(name, command, role):
        command=add_mounts(command); command.remove('--rm')
        process=subprocess.Popen([*command[:2],'-i','--name',name,*command[2:]],stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        children.append(process)
        ready,_,_=select.select([process.stdout],[],[],40); line=process.stdout.readline() if ready else ''
        try: valid=bool(line) and json.loads(line).get('ready')==role
        except (ValueError,AttributeError): valid=False
        if not valid: raise RuntimeError(f'{role} fixture did not start')
        return process
    try:
        for name in names:
            if subprocess.run(['docker','volume','inspect',name],capture_output=True).returncode==0:
                raise RuntimeError('Fixture volume name already exists')
            if run(['docker','volume','create','--label',f'maple.test.owner={suffix}',name])!=name:
                raise RuntimeError('Unexpected fixture volume')
            created.append(name)
            info=json.loads(run(['docker','volume','inspect',name]))[0]
            if (info.get('Labels') or {}).get('maple.test.owner')!=suffix:
                raise RuntimeError('Fixture volume ownership could not be verified')
        init=[]
        for name,label in zip(names,labels): init+=['--mount',f'type=volume,source={name},target=/vol/{label}']
        run(['docker','run','--rm','--name',init_name,'--label',f'maple.test.owner={suffix}',
             '--network','none','--user','0:0',*init,image,'python3','-c',INITIALIZE])
        inkbox=inkbox_command(image,volumes,['python3','-c',INKBOX]); inkbox[inkbox.index('--network')+1]='none'
        inkbox_process=start(inkbox_name,inkbox,'inkbox')
        checkbox_code=CHECKBOX.replace('a tool-free local model decision','a tool-free synthetic model decision')
        checkbox_process=start(checkbox_name,checkbox_command(image,volumes,['python3','-c',checkbox_code]),'checkbox')
        command=add_mounts(boundary_sandbox_command(image,volumes,['python3','-c',SANDBOX]))
        command.remove('--rm')
        try:
            result=subprocess.run([*command[:2],'--name',sandbox_name,*command[2:]],check=True,
                                  capture_output=True,text=True,timeout=150)
        except subprocess.CalledProcessError as error:
            raise RuntimeError('Sandbox fixture failed: '+error.stderr.strip()) from None
        print(result.stdout.strip())
        for process in (checkbox_process,inkbox_process):
            output,error=process.communicate('finish\n',timeout=40)
            if process.returncode: raise RuntimeError('Role fixture failed: '+error.strip())
            print(output.strip())
        print('Synthetic policy, justification and model; no live service or complete audit was tested.')
    finally:
        try: cleanup((sandbox_name,checkbox_name,inkbox_name,init_name),created,suffix)
        finally:
            for process in children:
                if process.poll() is None:
                    try: process.wait(timeout=15)
                    except subprocess.TimeoutExpired: process.kill(); process.wait(timeout=15)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('image'); parser.add_argument('codex')
    args=parser.parse_args(); qualify(args.image,Path(args.codex).resolve(strict=True))
