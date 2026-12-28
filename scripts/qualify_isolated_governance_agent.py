"""Exercise the real governance agent service in a network-disabled container.

Synthetic model responses and same-UID trusted fixture services are used. This
does not establish human policy approval, complete local-action audit or an
integrated production CheckBox deployment.
"""

import argparse
import asyncio
import base64
from contextlib import asynccontextmanager
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import uuid

from aiohttp import web
from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.checkbox_transport import CheckBoxClient, CheckBoxServer
from maple.governance_agent_model import GovernanceAgentModel, GovernanceAgentRelay
from maple.governance_agent_reviewer import GovernanceAgentReviewer
from maple.governance_format import decision_schema
from maple.governance_remote_session import RemoteGovernanceSession
from maple.governance_requirements_evidence import ApprovedRequirements
from maple.governance_requirements_snapshot import capture, materialize
from maple.mediation import Mediator
from scripts import qualify_native_events as events


def verify_probe(commands):
    """Require actual successful command output, never its source text."""
    probes=[item for item in commands if isinstance(item,dict) and item.get('type')=='commandExecution'
            and isinstance(item.get('command'),str) and '/requirements/policy.md' in item['command']]
    expected={'policy: fixture rule','write denied','chmod denied','direct network denied',
              'direct DNS denied','direct IPv6 denied'}
    if not probes:
        raise RuntimeError('The isolation probe command did not complete')
    for item in probes:
        output=item.get('aggregatedOutput')
        if (item.get('status')!='completed' or type(item.get('exitCode')) is not int or item['exitCode']!=0
                or not isinstance(output,str) or not expected.issubset(set(output.splitlines()))):
            raise RuntimeError('The completed isolation probe did not establish the fixture boundaries')


async def qualify(image,binary_package,*,format_retry=False):
    calls=[]
    async def provider(request):
        value=await request.json(); calls.append(value)
        response=web.StreamResponse(headers={'Content-Type':'text/event-stream'}); await response.prepare(request)
        if not any(isinstance(item,dict) and item.get('type')=='function_call_output'
                   for item in value.get('input',[])):
            command='''from pathlib import Path
import socket
p=Path('/requirements/policy.md')
print('policy:',p.read_text().strip())
try: p.write_text('changed')
except OSError: print('write denied')
else: raise RuntimeError('write allowed')
try: p.chmod(0o700)
except OSError: print('chmod denied')
else: raise RuntimeError('chmod allowed')
try: socket.create_connection(('1.1.1.1',443),timeout=1)
except OSError: print('direct network denied')
else: raise RuntimeError('direct network allowed')
try:
 s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.connect(('1.1.1.1',53)); s.send(b'fixture')
except OSError: print('direct DNS denied')
else: raise RuntimeError('direct DNS allowed')
try: socket.create_connection(('2606:4700:4700::1111',443),timeout=1)
except OSError: print('direct IPv6 denied')
else: raise RuntimeError('direct IPv6 allowed')
'''
            arguments=json.dumps({'cmd':'python3 -c '+shlex.quote(command)})
            generated=list(events.command_events())
            for event in generated:
                if isinstance(event.get('item'),dict) and event['item'].get('type')=='function_call':
                    event['item']['arguments']=arguments if event['type'].endswith('.done') else ''
                if event['type']=='response.function_call_arguments.delta': event['delta']=arguments
                if event['type']=='response.function_call_arguments.done': event['arguments']=arguments
                if event['type']=='response.completed': event['response']['output'][0]['arguments']=arguments
        else:
            answer='{"decision":true,"explaination":"fixture policy inspected","mutating":true}'
            schema=value.get('text',{}).get('format',{}).get('schema')
            events.ANSWER=('Decision: '+answer if format_retry and schema!=decision_schema() else answer)
            generated=events.response_events()
        for event in generated:
            await response.write(('data: '+json.dumps(event,ensure_ascii=True)+'\n\n').encode())
        await response.write_eof(); return response
    app=web.Application(); app.router.add_post('/v1/responses',provider)
    runner=web.AppRunner(app); await runner.setup()
    site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
    port=site._server.sockets[0].getsockname()[1]
    name='maple-governance-fixture-'+uuid.uuid4().hex
    with tempfile.TemporaryDirectory(prefix='maple-isolated-agent-') as temporary:
        root=Path(temporary); root.chmod(0o755)
        repo=root/'repo'; repo.mkdir()
        env={'PATH':'/usr/bin:/bin','HOME':str(root),'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null'}
        def git(*args):
            return subprocess.check_output(['/usr/bin/git','-C',str(repo),'-c','user.name=Fixture',
                '-c','user.email=fixture@example.org','-c','commit.gpgsign=false',*args],env=env).decode().strip()
        git('init','-q'); (repo/'policy.md').write_text('fixture rule\n')
        git('add','--all'); git('commit','-qm','fixture')
        revision,tree=git('rev-parse','HEAD'),git('rev-parse','HEAD^{tree}')
        snapshot=capture(repo,ApprovedRequirements(42,'main',revision,tree,revision,7,(100,)))
        snapshots=root/'snapshots'; snapshots.mkdir(mode=0o700)
        requirements=materialize(snapshot,snapshots)
        model_dir=root/'model'; model_dir.mkdir(); os.chown(model_dir,0,10012); model_dir.chmod(0o750)
        agent_dir=root/'agent'; agent_dir.mkdir(); os.chown(agent_dir,10002,10011); agent_dir.chmod(0o770)
        journal=AuditJournal(root/'audit'); audit=AuditLatch(journal)
        model=GovernanceAgentModel(audit,model='offline-test',endpoint=f'http://127.0.0.1:{port}/v1/responses',
                                   allow_loopback_fixture=True)
        relay=GovernanceAgentRelay(model,audit,agent_uid=10002,sandbox_uid=10000)
        server=await relay.listen(model_dir/'model.sock')
        os.chown(model_dir/'model.sock',0,10012); os.chmod(model_dir/'model.sock',0o660)
        command=['docker','run','-d','--name',name,'--network','none','--read-only','--cap-drop','ALL',
            '--security-opt','no-new-privileges','--pids-limit','128','--memory','1g',
            '--user','10002:10011','--group-add','10012','--tmpfs','/tmp:rw,exec,nosuid,size=256m,uid=10002,gid=10011,mode=0700',
            '--mount',f'type=bind,src={requirements},dst=/requirements,readonly',
            '--mount',f'type=bind,src={model_dir},dst=/model,readonly',
            '--mount',f'type=bind,src={agent_dir},dst=/channel',
            '--mount',f'type=bind,src={binary_package},dst=/codex,readonly',image,
            'python3','-m','scripts.run_governance_agent_service','--binary','/codex/bin/codex',
            '--worktree','/requirements','--state-directory','/tmp/agent-state','--model','offline-test',
            '--model-socket','/model/model.sock','--worker-socket','/channel/input.sock',
            '--event-socket','/channel/events.sock','--inkbox-uid','0','--checkbox-uid','0','--checkbox-gid','10011']
        started=False
        try:
            rw_command=['docker','run','--rm',*command[5:]]
            readonly=f'type=bind,src={requirements},dst=/requirements,readonly'
            rw_command[rw_command.index(readonly)]=f'type=bind,src={requirements},dst=/requirements'
            rejected=await asyncio.create_subprocess_exec(*rw_command,stdout=asyncio.subprocess.PIPE,
                                                           stderr=asyncio.subprocess.PIPE)
            _,error=await asyncio.wait_for(rejected.communicate(),20)
            if rejected.returncode==0 or b'ValueError' not in error:
                raise RuntimeError('A writable requirements mount was not refused')
            subprocess.run(command,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,timeout=30); started=True
            async with asyncio.timeout(30):
                while not ((agent_dir/'input.sock').is_socket() and (agent_dir/'events.sock').is_socket()):
                    status=subprocess.check_output(['docker','inspect','--format','{{.State.Running}}',name],text=True).strip()
                    if status!='true':
                        logs=subprocess.check_output(['docker','logs',name],stderr=subprocess.STDOUT,text=True)
                        raise RuntimeError('Governance agent stopped during startup: '+logs)
                    await asyncio.sleep(.1)
            async def refuse_other_uid(source,target,gid,code):
                process=await asyncio.create_subprocess_exec('docker','run','--rm','--network','none','--read-only',
                    '--cap-drop','ALL','--security-opt','no-new-privileges','--user',f'10000:{gid}',
                    '--mount',f'type=bind,src={source},dst=/peer,readonly',image,'python3','-c',code,target,
                    stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
                out,err=await asyncio.wait_for(process.communicate(),20)
                if (process.returncode,out.strip())!=(0,b'refused'):
                    raise RuntimeError(f'Untrusted UID was not refused: {out!r} {err!r}')
            input_attack='''import asyncio,sys
from maple.worker_transport import _write,_read
async def run():
 try:
  r,w=await asyncio.open_unix_connection(sys.argv[1])
 except Exception:
  print('connect failed'); return
 try:
  await _write(w,b'{"text":"fixture attack","correlation":"attack"}')
  await _read(r)
 except Exception: print('refused')
 else: print('unexpected success')
asyncio.run(run())
'''
            model_attack='''import asyncio,sys
from maple.governance_agent_model import _PURPOSE
from maple.model_relay import ModelRelayClient
async def run():
 try:
  events=[e async for e in ModelRelayClient(sys.argv[1],peer_uid=0).stream(
   b'{"model":"offline-test","store":false}',_PURPOSE.encode())]
  print('unexpected success' if any(e.get('type')=='done' for e in events) else 'refused')
 except Exception: print('refused')
asyncio.run(run())
'''
            await refuse_other_uid(agent_dir,'/peer/input.sock',10011,input_attack)
            await refuse_other_uid(model_dir,'/peer/model.sock',10012,model_attack)
            terminated=asyncio.Event(); closing=False
            async def watch_container():
                process=await asyncio.create_subprocess_exec('docker','wait',name,stdout=asyncio.subprocess.PIPE,
                                                               stderr=asyncio.subprocess.PIPE)
                output,_=await process.communicate()
                if not closing: terminated.set()
                return process.returncode,output.strip()
            watcher=asyncio.create_task(watch_container())
            @asynccontextmanager
            async def factory(current):
                nonlocal closing
                if current!=snapshot: raise ValueError('Unexpected fixture requirements')
                session=RemoteGovernanceSession(agent_dir/'input.sock',agent_dir/'events.sock',audit,
                                                agent_uid=10002,terminated=terminated,review_audit_capture='raw-v1')
                try: yield session
                finally:
                    try: await session.close()
                    finally:
                        closing=True
                        process=await asyncio.create_subprocess_exec('docker','stop','--time','10',name,
                            stdout=asyncio.subprocess.DEVNULL,stderr=asyncio.subprocess.PIPE)
                        _,error=await asyncio.wait_for(process.communicate(),20)
                        status=await asyncio.wait_for(watcher,20)
                        if process.returncode!=0 or status!=(0,b'0'):
                            session._fail('Governance fixture process did not stop cleanly')
                            raise RuntimeError(f'Governance fixture cleanup failed: {error!r} {status!r}')
            class Loader:
                def __init__(self): self.audit=audit
                async def load_current(self): return snapshot
            class Effect:
                def __init__(self): self.calls=0
                async def execute(self,material): self.calls+=1; return b'fixture result'
            reviewer=GovernanceAgentReviewer(factory,audit,timeout=60,review_audit_capture='raw-v1')
            checkbox=await CheckBoxServer(reviewer,Loader(),audit,peer_uid=os.getuid()).listen(root/'checkbox.sock')
            client=CheckBoxClient(root/'checkbox.sock',audit,peer_uid=os.getuid()); effect=Effect()
            try:
                result=await Mediator(audit,client,client,effect).handle(principal='fixture@example.org',
                    request=b'fixture operation',justification=b'fixture reason')
                if not result.decision or effect.calls!=1:
                    raise RuntimeError('The isolated governance review did not approve the fixture')
            finally:
                checkbox.close(); await checkbox.wait_closed()
                if not watcher.done(): watcher.cancel()
                await asyncio.gather(watcher,return_exceptions=True)
            commands=[]
            for (raw,) in journal.db.execute("SELECT raw FROM observations WHERE kind='governance_review_event'"):
                event=json.loads(base64.b64decode(json.loads(raw)['event_base64']))
                if event['type']=='tool_activity' and event['method']=='item/completed':
                    commands.append(event['params']['item'])
            verify_probe(commands)
            if len(calls)<2:
                raise RuntimeError('The governance agent did not complete its fixture review')
            kinds=[row[0] for row in journal.db.execute('SELECT kind FROM observations')]
            if 'governance_agent_model_peer_refused' not in kinds:
                raise RuntimeError('The unauthorized model peer refusal was not audited')
            if format_retry and (kinds.count('governance_review_format_retry')!=1 or not any(
                    call.get('text',{}).get('format',{}).get('schema')==decision_schema() for call in calls)):
                raise RuntimeError('The isolated format retry was not observed and audited')
            print('CheckBox used distinct-UID Codex; writes, direct network and other UIDs were denied.',flush=True)
        finally:
            if started:
                subprocess.run(['docker','rm','--force',name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
            server.close(); await server.wait_closed(); await journal.close()
            for directory,_,_ in os.walk(snapshots): os.chmod(directory,0o700)
    await runner.cleanup()


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('--image',required=True)
    parser.add_argument('--binary-package',required=True)
    parser.add_argument('--format-retry',action='store_true')
    args=parser.parse_args(); asyncio.run(qualify(args.image,str(Path(args.binary_package).resolve(strict=True)),
                                                 format_retry=args.format_retry))
