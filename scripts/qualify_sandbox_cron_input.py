"""Qualify a real cron tick reaching the actual native session in a disposable container.

Run only in a dedicated container with an empty root crontab, no network, a
local model fixture, the pinned Codex package at /codex, and
MAPLE_CRON_SESSION_FIXTURE=1. This is not a production or live Slack test.
"""
import asyncio
import json
import os
from pathlib import Path
import subprocess
import tempfile

from aiohttp import web

from maple.live import NativeSession
from maple.session_event import parse_event
from maple.worker_events import _project, is_native_user_observation
from maple.worker_transport import WorkerServer


async def main():
    if os.environ.get('MAPLE_CRON_SESSION_FIXTURE') != '1' or os.getuid() != 0:
        raise RuntimeError('A dedicated root cron fixture container is required')
    existing=subprocess.run(['/usr/bin/crontab','-l'],capture_output=True,text=True)
    if existing.returncode != 1 or existing.stdout.strip():
        raise RuntimeError('The fixture container must have an empty root crontab')
    requests=asyncio.Queue(); finish=asyncio.Event()

    async def model(request):
        await requests.put(await request.json())
        await finish.wait()
        response=web.StreamResponse(headers={'Content-Type':'text/event-stream'})
        await response.prepare(request)
        value={'type':'response.completed','response':{'id':'fixture-response','object':'response',
            'status':'completed','model':'offline-test','output':[],
            'usage':{'input_tokens':1,'output_tokens':1,'total_tokens':2}}}
        await response.write(('data: '+json.dumps(value)+'\n\n').encode())
        await response.write_eof()
        return response

    app=web.Application(); app.router.add_post('/v1/responses',model)
    runner=web.AppRunner(app); await runner.setup()
    site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
    port=site._server.sockets[0].getsockname()[1]
    try:
        with tempfile.TemporaryDirectory(prefix='maple-cron-input-') as tmp:
            root=Path(tmp); home=root/'native'; home.mkdir(mode=0o700)
            work=root/'workspace'; work.mkdir()
            (home/'config.toml').write_text(
                'model_provider = "maple"\nmodel = "offline-test"\n'
                '[model_providers.maple]\nname = "Maple"\n'
                +f'base_url = "http://127.0.0.1:{port}/v1"\n'
                +'wire_api = "responses"\nrequires_openai_auth = false\n'
                +f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n',encoding='utf-8')
            session=NativeSession('/codex/bin/codex',work,root/'state',home,
                environment={'HOME':str(root),'PATH':'/codex/bin:/usr/bin:/bin','LANG':'C.UTF-8'})
            await session.start(); server=None; cron=None
            try:
                worker=WorkerServer(session); socket=root/'worker.sock'
                server=await asyncio.start_unix_server(
                    lambda r,w:worker.handle(r,w,sandbox_sender=True),path=str(socket))
                job=root/'job.sh'
                job.write_text('#!/bin/sh\n'
                    +f'test ! -e {root}/fired || exit 0\n'
                    +f'touch {root}/fired\n'
                    +f'printf "%s\\n" "MSFT fixture quote: 426 USD" | '
                    +f'/usr/bin/maple-event --socket {socket} --origin u-0001 --level INFO '
                    +'--context "Scheduled market check; compare against the user threshold" '
                    +f'> {root}/result 2> {root}/error\n'
                    +f'printf "%s" "$?" > {root}/status\n',encoding='utf-8')
                job.chmod(0o700)
                subprocess.run(['/usr/bin/crontab','-'],input=f'* * * * * {job}\n',text=True,check=True)
                cron=subprocess.Popen(['/usr/sbin/cron','-f'],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
                print('Waiting up to 90 seconds for a real isolated cron tick.',flush=True)
                request=await asyncio.wait_for(requests.get(),90)
                texts=[part.get('text') for item in request['input'] if item.get('role')=='user'
                       for part in item.get('content',[]) if part.get('type')=='input_text']
                value=next((parse_event(text) for text in texts if parse_event(text) is not None),None)
                if not value or value['output'].strip()!='MSFT fixture quote: 426 USD' or value['level']!='INFO':
                    raise RuntimeError('The native model did not receive the cron output')
                observed=None
                async with asyncio.timeout(20):
                    while observed is None:
                        method,params=await session.events.get(); candidate=_project(method,params)
                        if candidate is not None and is_native_user_observation(candidate):
                            items=candidate['params']['item']['content']
                            if any(isinstance(item,dict) and parse_event(item.get('text'))==value for item in items):
                                observed=candidate
                if observed['params']['threadId']!=session.thread:
                    raise RuntimeError('The cron input reached a different native session')
                async with asyncio.timeout(10):
                    while not (root/'status').exists(): await asyncio.sleep(.1)
                if (root/'status').read_text()!='0' or json.loads((root/'result').read_text())['state']!='accepted':
                    raise RuntimeError('The cron event command did not confirm acceptance')
                print('PASS: real cron invoked the installed helper and reached the existing native session.',flush=True)
                print('PASS: the local model and native observation received the exact context, source and level.',flush=True)
                print('LIMIT: the quote and model are fixtures; this did not test real Slack or A–E.',flush=True)
            finally:
                finish.set()
                subprocess.run(['/usr/bin/crontab','-r'],capture_output=True,check=False)
                if cron is not None:
                    cron.terminate()
                    try: cron.wait(timeout=5)
                    except subprocess.TimeoutExpired: cron.kill(); cron.wait()
                if server is not None: server.close(); await server.wait_closed()
                await session.close()
    finally:
        finish.set(); await runner.cleanup()


if __name__=='__main__': asyncio.run(main())
