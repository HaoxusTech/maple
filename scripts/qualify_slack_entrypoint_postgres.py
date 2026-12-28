"""Qualify the actual InkBox CLI with synthetic Slack and PostgreSQL peers.

Requires the prerequisites of qualify_supervised_slack_postgres. The Slack SDK
uses a loopback fixture for apps.connections.open and the WebSocket. Policy,
identity, credentials and external effects are synthetic, not live Slack.
"""

import argparse
import asyncio

from scripts.qualify_supervised_slack_postgres import run


INKBOX = r'''
import asyncio, json, sys
from pathlib import Path
import asyncpg
from aiohttp import web

WRAPPER = """
import sys
import slack_sdk.socket_mode.aiohttp as socket_api
from scripts.run_inkbox_service import main
port=sys.argv[1]
original=socket_api.SocketModeClient
class FixtureSocket(original):
    def __init__(self,**kwargs):
        super().__init__(**kwargs)
        self.web_client.base_url=f'http://127.0.0.1:{port}/api/'
        self.auto_reconnect_enabled=False
socket_api.SocketModeClient=FixtureSocket
sys.argv=['run_inkbox_service',*sys.argv[2:]]
raise SystemExit(main())
"""

async def main():
    outgoing, acknowledgements, posted = (asyncio.Queue() for _ in range(3))
    connected=asyncio.Event(); opened=asyncio.Event()
    original='Fixture Slack request: reply with the single word MAPLE_READY.'
    async def identity(request):
        assert request.headers.get('Authorization')=='Bearer xoxb-fixture'
        assert (await request.post()).get('user')=='U1'
        return web.json_response({'ok':True,'user':{'id':'U1','team_id':'T1','is_email_confirmed':True,
                                  'profile':{'email':'fixture@example.org'}}})
    async def open_socket(request):
        assert request.headers.get('Authorization')=='Bearer xapp-fixture'
        opened.set()
        return web.json_response({'ok':True,'url':f'ws://127.0.0.1:{port}/socket'})
    async def socket_peer(request):
        ws=web.WebSocketResponse(); await ws.prepare(request); connected.set()
        await ws.send_json({'type':'hello'})
        try:
            while True:
                message=await outgoing.get()
                if message is None: break
                await ws.send_str(message); await acknowledgements.put(await ws.receive_json())
        finally: await ws.close()
        return ws
    async def reply(request):
        assert request.headers.get('Authorization')=='Bearer xoxb-fixture'
        body=await request.json(); await posted.put(body)
        return web.json_response({'ok':True,'channel':body['channel'],'ts':'123.46',
                                  'message':{'thread_ts':body['thread_ts'],'text':body['text']}})
    app=web.Application(); app.router.add_post('/api/users.info',identity)
    app.router.add_post('/api/apps.connections.open',open_socket)
    app.router.add_get('/socket',socket_peer); app.router.add_post('/api/chat.postMessage',reply)
    runner=web.AppRunner(app); await runner.setup()
    site=web.TCPSite(runner,'127.0.0.1',0); await site.start(); port=site._server.sockets[0].getsockname()[1]
    secrets=Path('/trusted/entrypoint-secrets'); secrets.mkdir(mode=0o700)
    for name,value in (('app','xapp-fixture'),('bot','xoxb-fixture'),('rules','fixture-rules'),
                       ('model','sk-fixture-master'),('webhook','f'*32)):
        path=secrets/name; path.write_text(value); path.chmod(0o600)
    pg='/trusted/fixture-postgres'; service=None; task=None
    args={
        'app-token-file':str(secrets/'app'),'bot-token-file':str(secrets/'bot'),
        'rules-token-file':str(secrets/'rules'),'model-token-file':str(secrets/'model'),
        'principal':'fixture@example.org','postgres-audit-socket':'/check-channel/pg-inkbox.sock',
        'receipt-postgres-secret-file':pg,'inbox-postgres-secret-file':pg,'reply-postgres-secret-file':pg,
        'rules-origin':'http://127.0.0.1:1','rules-owner':'fixture','rules-repository':'rules',
        'rules-branch':'main','rules-repository-id':'1','human-reviewer-id':'1',
        'github-rules-socket':'/governor-gateway/rules.sock',
        'rules-webhook-secret-file':str(secrets/'webhook'),'rules-webhook-port':'0',
        'checkbox-uid':'10002','checkbox-gid':'10011','checkbox-socket':'/check-channel/check.sock',
        'responses-endpoint':f'http://127.0.0.1:{sys.argv[1]}/v1/responses',
        'team-id':'T1','bot-id':'B1','worker-socket':'/worker/worker.sock',
        'event-socket':'/worker/events.sock','composer-socket':'/worker/chat.sock',
        'identity-endpoint':f'http://127.0.0.1:{port}/api/users.info',
        'reply-endpoint':f'http://127.0.0.1:{port}/api/chat.postMessage',
        'socket-state-directory':'/trusted/socket-state',
        'model-socket':'/relay/model.sock','health-socket':'/relay/health.sock',
        'health-state-directory':'/trusted/health-state','sandbox-uid':'10000','sandbox-gid':'10010'}
    argv=[item for key,value in args.items() for item in ('--'+key,value)]
    try:
        service=await asyncio.create_subprocess_exec(sys.executable,'-c',WRAPPER,str(port),*argv,
            '--allow-loopback-fixture',stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        async def journey():
            async with asyncio.timeout(90):
                while not connected.is_set() or not all(Path('/worker',name).is_socket()
                                                         for name in ('worker.sock','events.sock','chat.sock')):
                    if service.returncode is not None:
                        _,error=await service.communicate()
                        raise RuntimeError('InkBox entry point stopped: '+error.decode().strip())
                    await asyncio.sleep(.05)
            assert opened.is_set()
            frame={'type':'events_api','envelope_id':'Eone','payload':{'team_id':'T1','event_id':'one',
                'event':{'type':'message','channel_type':'im','user':'U1','channel':'D1','ts':'123.45','text':original}}}
            await outgoing.put(json.dumps(frame))
            assert await asyncio.wait_for(acknowledgements.get(),20)=={'envelope_id':'Eone'}
            body=await asyncio.wait_for(posted.get(),180)
            assert body['thread_ts']=='123.45' and 'MAPLE_READY' in body['text'].upper()
            connection=await asyncpg.connect(Path(pg).read_text().strip())
            try:
                async with asyncio.timeout(20):
                    while await connection.fetchval('SELECT state FROM maple_slack_replies.replies')!='delivered':
                        await asyncio.sleep(.05)
            finally: await connection.close()
            Path('/relay/fixture-success').write_text('ok')
            async with asyncio.timeout(20):
                while not Path('/worker/stop-inkbox').exists(): await asyncio.sleep(.02)
            service.terminate()
            _,error=await asyncio.wait_for(service.communicate(),20)
            if service.returncode: raise RuntimeError('InkBox entry point failed: '+error.decode().strip())
            print('InkBox CLI obtained a fixture Socket Mode URL and delivered the synthetic Slack reply.',flush=True)
        task=asyncio.create_task(journey())
        def report_failure(done):
            if not done.cancelled() and done.exception() is not None:
                Path('/relay/fixture-failure').write_text(type(done.exception()).__name__)
        task.add_done_callback(report_failure)
        print(json.dumps({'ready':'inkbox'}),flush=True)
        assert (await asyncio.to_thread(sys.stdin.readline)).strip()=='finish'
        await task
    except BaseException:
        Path('/relay/fixture-failure').write_text('failed')
        raise
    finally:
        if task is not None and not task.done(): task.cancel(); await asyncio.gather(task,return_exceptions=True)
        if service is not None and service.returncode is None:
            service.terminate()
            try: await asyncio.wait_for(service.communicate(),20)
            except TimeoutError: service.kill(); await service.communicate()
        await outgoing.put(None); await runner.cleanup()
asyncio.run(main())
'''


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image'); parser.add_argument('codex')
    parser.add_argument('--persona-volume'); parser.add_argument('--persona-revision')
    parser.add_argument('--first-review-delay',type=float,default=0,
                        help='delay the first synthetic model review by up to 120 seconds')
    parser.add_argument('--backend'); parser.add_argument('--backend-digest')
    parser.add_argument('--native-no-truncate',action='store_true')
    args=parser.parse_args()
    if (args.backend is None)!=(args.backend_digest is None):
        parser.error('--backend and --backend-digest are required together')
    options={'backend':args.backend,'backend_digest':args.backend_digest} if args.backend is not None else {}
    asyncio.run(run(args.image,args.codex,persona_volume=args.persona_volume,
                    persona_revision=args.persona_revision,inkbox_code=INKBOX,
                    first_review_delay=args.first_review_delay,native_no_truncate=args.native_no_truncate,**options))
