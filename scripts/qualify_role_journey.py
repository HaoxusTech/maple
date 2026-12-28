"""Exercise fixture Slack intake and a real Codex TUI across Docker roles.

Linux Docker host only. The Slack, identity and model peers are loopback
fixtures; this does not establish a real Slack journey or deployed governance.
"""

import argparse
import json
from pathlib import Path
import select
import subprocess
import uuid

from maple.sandbox import BoundaryVolumes, boundary_sandbox_command, inkbox_command
from scripts.verify_trusted_containers import INITIALIZE, run


WORKER = r'''
import asyncio, base64, json, os, sys
from pathlib import Path
from aiohttp import web
from maple.agent import ControlRefused
from maple.live import NativeSession
from maple.worker_events import WorkerEventServer
from maple.worker_transport import WorkerServer
from scripts.qualify_native_events import response_events

async def main():
    requests, finish = asyncio.Queue(), asyncio.Event()
    original='Original fixture Ω\nsecond line'; steer='Steer fixture Ω during work'
    def texts(req):
        return [part.get('text') for item in req['input'] if item.get('role')=='user'
                for part in item.get('content',[]) if part.get('type')=='input_text']
    async def model(request):
        body=await request.json(); await requests.put(body)
        if original in texts(body): Path('/worker/first-seen').touch()
        await finish.wait()
        response = web.StreamResponse(headers={'Content-Type':'text/event-stream'}); await response.prepare(request)
        for event in response_events():
            await response.write(('data: '+json.dumps(event,ensure_ascii=True)+'\n\n').encode())
        await response.write_eof(); return response
    app=web.Application(); app.router.add_post('/v1/responses', model)
    runner=web.AppRunner(app); await runner.setup(); site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
    port=site._server.sockets[0].getsockname()[1]
    root=Path('/home/maple'); home=root/'codex-home'; home.mkdir(mode=0o700)
    work=Path('/workspace')
    (home/'config.toml').write_text('model_provider = "maple"\nmodel = "offline-test"\n'
        '[model_providers.maple]\nname = "Maple"\n'+f'base_url = "http://127.0.0.1:{port}/v1"\n'
        'wire_api = "responses"\nrequires_openai_auth = false\n'+f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n')
    env={'HOME':str(root),'PATH':'/opt/codex/bin:/usr/bin:/bin','LANG':'C.UTF-8'}
    session=NativeSession('/opt/codex/bin/codex',work,root/'state',home,environment=env)
    server=event_server=None
    try:
        await session.start(); server=await WorkerServer(session).listen('/worker/worker.sock')
        event_server=await WorkerEventServer(session).listen('/worker/events.sock')
        assert os.getuid()==10000
        os.chmod('/worker/worker.sock',0o660); os.chmod('/worker/events.sock',0o660)
        print(json.dumps({'ready':'worker'}),flush=True)
        assert (await asyncio.to_thread(sys.stdin.readline)).strip()=='finish'
        finish.set()
        async with asyncio.timeout(20):
            while True:
                first=await requests.get()
                if original in texts(first): break
        # Codex can issue an unrelated title-generation request before its
        # next turn; identify the actual steering request by its content.
        async with asyncio.timeout(20):
            while True:
                following=await requests.get()
                if original in texts(following) and steer in texts(following): break
        await session.wait_screen(lambda shown: all(value in shown for value in ('Original fixture Ω','second line',steer)))
        async with asyncio.timeout(20):
            while session.busy: await asyncio.sleep(.05)
        assert (await asyncio.to_thread(sys.stdin.readline)).strip()=='close'
        previous=session.thread; await session.close()
        session=NativeSession('/opt/codex/bin/codex',work,root/'state',home,environment=env)
        await session.start(); assert session.thread==previous and session.yolo_confirmed()
        try:
            await session.clear()
        except ControlRefused as error:
            assert 'Use the native terminal to clear' in str(error)
            assert session.thread==previous and session.yolo_confirmed()
        else:
            raise RuntimeError('Unsafe remote clear was accepted')
        print('Real Codex received unchanged input and steering, resumed with YOLO, and refused unguarded clear.',flush=True)
    finally:
        finish.set()
        if event_server is not None: event_server.close(); await event_server.wait_closed()
        if server is not None: server.close(); await server.wait_closed()
        await session.close(); await runner.cleanup()
asyncio.run(main())
'''

INKBOX = r'''
import asyncio, hashlib, json, sys
from pathlib import Path
from aiohttp import web
from importlib.metadata import version
from slack_sdk.socket_mode.aiohttp import SocketModeClient
from slack_sdk.web.async_client import AsyncWebClient
from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.slack_receipts import SlackReceipts
from maple.slack_service import SlackService
from maple.rules_snapshot import RulesSnapshot
from maple.worker_event_collector import WorkerEventCollector
from maple.worker_event_inbox import WorkerEventInbox
from maple.worker_events import WorkerEventClient

def frame(event, text):
    return json.dumps({'type':'events_api','envelope_id':'E'+event,'payload':{'team_id':'T1','event_id':event,
        'event':{'type':'message','channel_type':'im','user':'U1','channel':'D1','ts':'123.45','text':text}}})
async def main():
    assert version('slack-sdk')=='3.45.0'
    outgoing, acknowledgements, results, posted=asyncio.Queue(), asyncio.Queue(), asyncio.Queue(), asyncio.Queue()
    async def identity(request):
        assert request.headers.get('Authorization')=='Bearer xoxb-fixture' and (await request.post()).get('user')=='U1'
        return web.json_response({'ok':True,'user':{'id':'U1','team_id':'T1','is_email_confirmed':True,
                                                    'profile':{'email':'fixture@example.org'}}})
    async def socket_peer(request):
        socket=web.WebSocketResponse(); await socket.prepare(request)
        try:
            while True:
                message=await outgoing.get()
                if message is None: break
                await socket.send_str(message); await acknowledgements.put(await socket.receive_json())
        finally: await socket.close()
        return socket
    async def reply(request):
        assert request.headers.get('Authorization')=='Bearer xoxb-fixture'
        body=await request.json(); await posted.put(body)
        return web.json_response({'ok':True,'channel':body['channel'],'ts':'123.46',
                                  'message':{'thread_ts':body['thread_ts'],'text':body['text']}})
    app=web.Application(); app.router.add_post('/api/users.info',identity); app.router.add_get('/socket',socket_peer)
    app.router.add_post('/api/chat.postMessage',reply)
    runner=web.AppRunner(app); await runner.setup(); site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
    port=site._server.sockets[0].getsockname()[1]
    journal=AuditJournal('/trusted/audit'); receipts=SlackReceipts('/trusted/receipts')
    class Audit:
        async def record(self, kind, raw):
            await journal.record(kind,raw)
            if kind=='worker_submission_result': await results.put(json.loads(raw)['event_id'])
    audit=AuditLatch(Audit()); inbox=WorkerEventInbox('/trusted/events',audit,principal='fixture@example.org')
    collector=WorkerEventCollector(inbox,WorkerEventClient('/worker/events.sock',audit,principal='fixture@example.org'),audit)
    web_client=AsyncWebClient(token='fixture'); web_client.proxy=None
    client=SocketModeClient(app_token='fixture',web_client=web_client,auto_reconnect_enabled=False); client.proxy=None
    client.wss_uri=f'http://127.0.0.1:{port}/socket'
    service=SlackService(client,receipts,audit,bot_token='xoxb-fixture',team_id='T1',bot_id='B1',
        principal='fixture@example.org',worker_socket='/worker/worker.sock',
        identity_endpoint=f'http://127.0.0.1:{port}/api/users.info',allow_loopback_fixture=True,
        event_collector=collector)
    task=asyncio.create_task(service.run())
    try:
        await asyncio.wait_for(service.coordinator.supervisor.connected.wait(),10)
        for event, text in [('one','Original fixture Ω\nsecond line'),('two','Steer fixture Ω during work')]:
            await outgoing.put(frame(event,text))
            assert await asyncio.wait_for(acknowledgements.get(),10)=={'envelope_id':'E'+event}
            assert await asyncio.wait_for(results.get(),20)=='event:'+event
            if event=='one':
                async with asyncio.timeout(20):
                    while not Path('/worker/first-seen').exists(): await asyncio.sleep(.05)
        assert not receipts.pending()
        bindings=receipts.db.execute('SELECT event_id,turn_id FROM turn_bindings ORDER BY sequence').fetchall()
        assert len(bindings)==2 and [row[0] for row in bindings]==['event:one','event:two']
        assert bindings[0][1] and bindings[0][1]==bindings[1][1]
        def retained(): return [json.loads(row[0]) for row in inbox.db.execute('SELECT payload FROM events')]
        async with asyncio.timeout(20):
            while not any(row['event']['type']=='turn/started' and row['event']['turn_id']==bindings[0][1]
                          for row in retained()): await asyncio.sleep(.05)
        print(json.dumps({'ready':'inputs'}),flush=True)
        async with asyncio.timeout(30):
            while not any(row['event']['type']=='final_answer' and row['event']['turn_id']==bindings[0][1]
                          and row['event']['text']=='Fixture answer Ω' for row in retained()): await asyncio.sleep(.05)
        print('Slack SDK, composed service, identity fixture and separate worker transport delivered both inputs.',flush=True)
        print('Trusted event collector retained the native final answer across separate network-disabled roles.',flush=True)
    finally:
        await outgoing.put(None); task.cancel(); outcome=(await asyncio.gather(task,return_exceptions=True))[0]
        inbox.close(); receipts.close(); await journal.close(); await runner.cleanup()
        if not isinstance(outcome,asyncio.CancelledError): raise RuntimeError('Slack fixture stopped unexpectedly') from outcome
asyncio.run(main())
'''


def cleanup(containers, volumes, suffix):
    """Try every owned resource, never deleting a resource with the wrong label."""
    failures = []
    for name in containers:
        try:
            info = subprocess.run(['docker','inspect','--format','{{index .Config.Labels "maple.test.owner"}}',name],
                                  capture_output=True,text=True,timeout=15)
            if info.returncode:
                if 'no such object' not in info.stderr.lower() and 'no such container' not in info.stderr.lower():
                    failures.append(f'{name}: inspection failed')
                continue
            if info.stdout.strip() != suffix:
                failures.append(f'{name}: ownership could not be verified'); continue
            removed = subprocess.run(['docker','rm','-f',name],capture_output=True,text=True,timeout=15)
            if removed.returncode: failures.append(f'{name}: removal failed')
        except (OSError, subprocess.TimeoutExpired):
            failures.append(f'{name}: cleanup failed')
    for volume in reversed(volumes):
        try:
            info = subprocess.run(['docker','volume','inspect',volume],capture_output=True,text=True,timeout=15)
            if info.returncode:
                failures.append(f'{volume}: inspection failed'); continue
            if (json.loads(info.stdout)[0].get('Labels') or {}).get('maple.test.owner') != suffix:
                failures.append(f'{volume}: ownership could not be verified'); continue
            removed = subprocess.run(['docker','volume','rm',volume],capture_output=True,text=True,timeout=15)
            if removed.returncode: failures.append(f'{volume}: removal failed')
        except (OSError, ValueError, KeyError, IndexError, subprocess.TimeoutExpired):
            failures.append(f'{volume}: cleanup failed')
    if failures: raise RuntimeError('Fixture cleanup incomplete: ' + '; '.join(failures))


def qualify_timeout_cleanup(image):
    """Reproduce a timed-out Docker client and remove its still-running container."""
    suffix = uuid.uuid4().hex
    name, volume = f'maple-timeout-{suffix}', f'maple-timeout-volume-{suffix}'
    if subprocess.run(['docker','volume','inspect',volume],capture_output=True).returncode == 0:
        raise RuntimeError('Test volume name already exists')
    assert run(['docker','volume','create','--label',f'maple.test.owner={suffix}',volume]) == volume
    try:
        info=json.loads(run(['docker','volume','inspect',volume]))[0]
        if (info.get('Labels') or {}).get('maple.test.owner') != suffix:
            raise RuntimeError('Test volume ownership could not be verified')
        try:
            subprocess.run(['docker','run','--rm','--name',name,'--label',f'maple.test.owner={suffix}',
                            '--network','none','--mount',f'type=volume,source={volume},target=/fixture',
                            image,'python3','-c','import time; time.sleep(30)'],
                           capture_output=True,text=True,timeout=2,check=True)
            raise RuntimeError('Timeout fixture unexpectedly completed')
        except subprocess.TimeoutExpired:
            pass
        info = run(['docker','inspect','--format','{{index .Config.Labels "maple.test.owner"}}',name])
        if info != suffix: raise RuntimeError('Timed-out fixture did not start with the expected owner')
    finally:
        cleanup((name,), (volume,), suffix)
    if (subprocess.run(['docker','inspect',name],capture_output=True).returncode == 0 or
            subprocess.run(['docker','volume','inspect',volume],capture_output=True).returncode == 0):
        raise RuntimeError('Timed-out fixture resources remain')
    print('Timed-out fixture container and its owned volume were removed.')


def qualify(image, codex, sdk):
    suffix = uuid.uuid4().hex
    labels = ['workspace', 'home', 'tmp', 'inkbox', 'rules', 'checkbox', 'relay', 'channel', 'gateway', 'worker']
    names = [f'maple-role-journey-{name}-{suffix}' for name in labels]
    volumes = BoundaryVolumes(*names)
    source = Path(__file__).resolve().parents[1]
    mounts = ['--label', f'maple.test.owner={suffix}',
              '--mount', f'type=bind,source={source},target=/opt/maple,readonly',
              '--mount', f'type=bind,source={codex},target=/opt/codex,readonly',
              '--mount', f'type=bind,source={sdk},target=/opt/slack-sdk,readonly',
              '--env', 'PYTHONPATH=/opt/slack-sdk:/opt/maple']
    created, worker, inkbox = [], None, None
    name, inkbox_name, init_name = (f'maple-role-{role}-{suffix}' for role in ('worker','inkbox','init'))
    try:
        for volume in names:
            if subprocess.run(['docker','volume','inspect',volume],capture_output=True).returncode == 0:
                raise RuntimeError('Test volume name already exists')
            assert run(['docker','volume','create','--label',f'maple.test.owner={suffix}',volume]) == volume
            created.append(volume)
            info=json.loads(run(['docker','volume','inspect',volume]))[0]
            if (info.get('Labels') or {}).get('maple.test.owner') != suffix:
                raise RuntimeError('Test volume ownership could not be verified')
        init = []
        for volume, label in zip(names, labels):
            init += ['--mount', f'type=volume,source={volume},target=/vol/{label}']
        run(['docker','run','--rm','--name',init_name,'--label',f'maple.test.owner={suffix}',
             '--network','none','--user','0:0',*init,image,'python3','-c',INITIALIZE])
        def add_mounts(command):
            index=command.index(image)
            return [*command[:index],*mounts,*command[index:]]
        command=add_mounts(boundary_sandbox_command(image,volumes,['python3','-c',WORKER]))
        worker=subprocess.Popen([*command[:2],'-i','--name',name,*command[2:]],stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        ready, _, _ = select.select([worker.stdout], [], [], 40)
        line = worker.stdout.readline() if ready else ''
        try: started = bool(line) and json.loads(line).get('ready') == 'worker'
        except (ValueError, AttributeError): started = False
        if not started: raise RuntimeError('Worker fixture did not start')
        inkbox=inkbox_command(image,volumes,['python3','-c',INKBOX])
        inkbox[inkbox.index('--network')+1]='none'
        command=add_mounts(inkbox)
        inkbox=subprocess.Popen([*command[:2],'-i','--name',inkbox_name,*command[2:]],stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        ready, _, _ = select.select([inkbox.stdout], [], [], 40)
        line = inkbox.stdout.readline() if ready else ''
        try: inputs_ready = bool(line) and json.loads(line).get('ready') == 'inputs'
        except (ValueError, AttributeError): inputs_ready = False
        if not inputs_ready: raise RuntimeError('InkBox fixture did not retain both inputs')
        worker.stdin.write('finish\n'); worker.stdin.flush()
        inkbox_output, inkbox_error=inkbox.communicate(timeout=60)
        if inkbox.returncode: raise RuntimeError('InkBox fixture failed: '+inkbox_error.strip())
        print(inkbox_output.strip())
        output, error=worker.communicate('close\n',timeout=60)
        if worker.returncode: raise RuntimeError('Worker fixture failed: '+error.strip())
        print(output.strip())
        print('Fixture only: no real Slack chat, hosted model or deployed governance was tested.')
    finally:
        try:
            cleanup((inkbox_name,name,init_name),created,suffix)
        finally:
            for process in (inkbox,worker):
                if process is not None and process.poll() is None:
                    try: process.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        process.kill(); process.wait(timeout=15)


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image'); parser.add_argument('codex'); parser.add_argument('sdk')
    args=parser.parse_args()
    qualify(args.image,Path(args.codex).resolve(strict=True),Path(args.sdk).resolve(strict=True))
