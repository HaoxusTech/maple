"""Qualify inactive-session scheduling with real Codex and synthetic dependencies."""

import argparse
import asyncio
import json
from pathlib import Path
import tempfile
from unittest.mock import patch

from aiohttp import web

from maple.audit_journal import AuditJournal
from maple.live import NativeSession
from maple.session_preservation_supervisor import SessionPreservationSupervisor
from maple.slack_delivery import SlackDelivery
from maple.slack_receipts import SlackReceipts
from maple.worker_transport import WorkerClient, WorkerServer


def frame(text, event='Ev1'):
    return json.dumps({'type':'events_api','envelope_id':'E'+event,'payload':{'team_id':'T1','event_id':event,
        'event':{'type':'message','channel_type':'im','user':'U1','channel':'D1','ts':'123.45','text':text}}}).encode()


async def qualify(binary, evidence_dir=None):
    requests=asyncio.Queue()
    release_goal=asyncio.Event()
    async def model(request):
        body=await request.json(); await requests.put(body)
        if 'Maple session preservation' in json.dumps(body): await release_goal.wait()
        response=web.StreamResponse(headers={'Content-Type':'text/event-stream'})
        await response.prepare(request)
        event={'type':'response.completed','response':{'id':'fixture-response','object':'response',
            'status':'completed','model':'offline-test','output':[],
            'usage':{'input_tokens':1,'output_tokens':1,'total_tokens':2}}}
        await response.write(('data: '+json.dumps(event)+'\n\n').encode()); await response.write_eof()
        return response
    app=web.Application(); app.router.add_post('/v1/responses',model)
    runner=web.AppRunner(app); await runner.setup()
    site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
    port=site._server.sockets[0].getsockname()[1]
    with tempfile.TemporaryDirectory(prefix='maple-preserve-') as temporary:
        root=Path(temporary); home=root/'home'; work=root/'work'; home.mkdir(mode=0o700); work.mkdir()
        (home/'config.toml').write_text('model_provider = "maple"\nmodel = "offline-test"\n'
            '[model_providers.maple]\nname = "Maple"\n'+f'base_url = "http://127.0.0.1:{port}/v1"\n'
            'wire_api = "responses"\nrequires_openai_auth = false\n'
            +f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n')
        fake_now=[1_000_000_000_000]
        with patch('maple.slack_receipts.time.monotonic_ns',side_effect=lambda:fake_now[0]):
            receipts=SlackReceipts(root/'receipts'); audit=AuditJournal(root/'audit')
            session=NativeSession(binary,work,root/'state',home,environment={
                'HOME':str(root),'PATH':str(Path(binary).parent)+':/usr/bin:/bin','LANG':'C.UTF-8'})
            server=None
            try:
                await session.start(); server=await WorkerServer(session).listen(root/'worker.sock')
                client=WorkerClient(root/'worker.sock',audit)
                async def verify(_): return 'fixture@example.org'
                delivery=SlackDelivery(receipts,audit,verify,client,team_id='T1',bot_id='B1',
                                       principal='fixture@example.org')
                supervisor=SessionPreservationSupervisor(receipts,client,audit)
                original='Fixture request: preserve useful work when this conversation is finished.'
                receipts.ingest(frame(original),team_id='T1',bot_id='B1')
                if not await delivery.deliver_next(): raise RuntimeError('Fixture user input was not delivered')
                first=await asyncio.wait_for(requests.get(),20)
                if not any(original in str(item) for item in first.get('input',[])):
                    raise RuntimeError('Original input did not reach the native worker')
                async with asyncio.timeout(30):
                    while True:
                        method,params=await session.events.get()
                        if method=='turn/completed': break
                        if method=='maple/error': raise RuntimeError('Native worker failed')
                # Allow the TUI to settle before advancing only the injected
                # monotonic clock; user work is never fast-forwarded.
                await asyncio.sleep(.5)
                draft='MAPLE_UNSENT_DRAFT_7824'
                await session.terminal_write(session.terminal.generation,draft.encode())
                async with asyncio.timeout(10):
                    while draft not in session.text(): await asyncio.sleep(.05)
                if evidence_dir is not None:
                    (evidence_dir/'before-goal.txt').write_text(session.text(),encoding='utf-8')
                fake_now[0]+=6*60*60*1_000_000_000
                if await supervisor.tick(): raise RuntimeError('Six hours exactly must not trigger preservation')
                fake_now[0]+=1
                if not await supervisor.tick(): raise RuntimeError('Idle preservation was not scheduled')
                async with asyncio.timeout(20):
                    while True:
                        second=await requests.get()
                        if 'Maple session preservation' in json.dumps(second): break
                if draft in json.dumps(second): raise RuntimeError('Native goal consumed the unsent draft')
                if draft not in session.text(): raise RuntimeError('Native goal changed the visible draft')
                if evidence_dir is not None:
                    (evidence_dir/'during-goal.txt').write_text(session.text(),encoding='utf-8')
                await session.terminal_write(session.terminal.generation,b'\r')
                new_input='Fixture user returns while preservation is running.'
                receipts.ingest(frame(new_input,'Ev2'),team_id='T1',bot_id='B1')
                if not await delivery.deliver_next(): raise RuntimeError('New user input was not accepted')
                release_goal.set()
                async with asyncio.timeout(20):
                    while True:
                        followup=await requests.get()
                        if new_input in json.dumps(followup): break
                async with asyncio.timeout(20):
                    while True:
                        incoming=await requests.get()
                        if draft in json.dumps(incoming): break
                if evidence_dir is not None:
                    (evidence_dir/'after-enter.txt').write_text(session.text(),encoding='utf-8')
                if await supervisor.tick(): raise RuntimeError('The same inactivity scheduled twice')
                print('A native unsent draft remained visible during the goal and was sent only after Enter.',flush=True)
                print('Real Codex received original input, started one preservation goal, and received new steering.',flush=True)
            finally:
                release_goal.set()
                if server is not None: server.close(); await server.wait_closed()
                await session.close(); receipts.close(); await audit.close()
    await runner.cleanup()


def main():
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('--binary',required=True)
    parser.add_argument('--evidence-dir',type=Path)
    args=parser.parse_args()
    asyncio.run(qualify(str(Path(args.binary).resolve(strict=True)),args.evidence_dir))


if __name__=='__main__': main()
