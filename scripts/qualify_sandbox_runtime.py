"""Exercise the supervised Sandbox with real Codex and local fixtures.

The rules, decision, model and static justification are synthetic. This is not
agent-authored justification, a live Slack journey or deployed isolation.
"""

import argparse
import asyncio
import hashlib
import json
import os
from pathlib import Path
import socket
import sqlite3
import tempfile

from aiohttp import web

from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.event_collector_service import serve as collect
from maple.governed_model import GovernedModel
from maple.live import NativeSession
from maple.model_relay import ModelRelay
from maple.rules_snapshot import RulesSnapshot
from maple.sandbox_runtime import serve
from maple.worker_events import WorkerEventClient
from maple.worker_transport import WorkerClient
from scripts.qualify_native_events import ANSWER, response_events


async def qualify(binary, *, with_collector_watch=False):
    calls=asyncio.Queue()
    async def provider(request):
        await calls.put(await request.json())
        response=web.StreamResponse(headers={'Content-Type':'text/event-stream'}); await response.prepare(request)
        for event in response_events(): await response.write(('data: '+json.dumps(event)+'\n\n').encode())
        await response.write_eof(); return response
    app=web.Application(); app.router.add_post('/v1/responses',provider)
    runner=web.AppRunner(app); await runner.setup()
    site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
    provider_port=site._server.sockets[0].getsockname()[1]
    binary=Path(binary).resolve(strict=True)
    try:
        with tempfile.TemporaryDirectory(prefix='maple-sandbox-runtime-',dir=Path.home()) as temporary:
            root=Path(temporary); home=root/'home'; work=root/'work'; home.mkdir(mode=0o700); work.mkdir()
            journal=AuditJournal(root/'audit'); audit=AuditLatch(journal)
            class Loader:
                def __init__(self): self.audit=audit
                async def load_current(self):
                    rules=b'fixture rules'; return RulesSnapshot('a'*40,'b'*40,hashlib.sha256(rules).hexdigest(),rules)
            class Gate:
                def __init__(self): self.material=[]
                async def review(self,material):
                    self.material.append(material)
                    assert material.bound.justification==b'fixture reason supplied by test'
                    return b'{"decision":true,"explaination":"fixture decision","mutating":true}'
            gate=Gate()
            model=GovernedModel(audit,Loader(),gate,endpoint=f'http://127.0.0.1:{provider_port}/v1/responses',
                                allow_loopback_fixture=True)
            path=root/'model.sock'; relay=await ModelRelay(model,audit,principal='fixture@example.org').listen(path)
            reservation=socket.socket(); reservation.bind(('127.0.0.1',0))
            port=reservation.getsockname()[1]; reservation.close()
            (home/'config.toml').write_text('model_provider = "maple"\nmodel = "offline-test"\n'
                '[model_providers.maple]\nname = "Maple"\n'+f'base_url = "http://127.0.0.1:{port}/v1"\n'
                'wire_api = "responses"\nrequires_openai_auth = false\n'
                '[model_providers.maple.http_headers]\n"X-Maple-Justification" = "fixture reason supplied by test"\n'
                +f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n')
            environment={'HOME':str(root),'PATH':f'{binary.parent}:/usr/bin:/bin','LANG':'C.UTF-8'}
            session=NativeSession(binary,work,root/'state',home,environment=environment)
            stop=asyncio.Event(); ready=asyncio.Event()
            collector=None; collector_stop=asyncio.Event(); collector_ready=asyncio.Event(); health=root/'health.sock'
            if with_collector_watch:
                collector=asyncio.create_task(collect(event_socket=root/'events.sock',audit_directory=root/'event-audit',
                    inbox_directory=root/'event-inbox',allow_loopback_fixture=True,
                    principal='fixture@example.org',stop=collector_stop,
                    ready=collector_ready,retry_delay=.05,health_socket=health,health_state_directory=root/'health-state',
                    sandbox_uid=os.getuid(),sandbox_gid=os.getgid(),health_interval=1.0))
                async with asyncio.timeout(10):
                    while not collector_ready.is_set():
                        if collector.done(): await collector
                        await asyncio.sleep(.05)
            watch_args=({'audit_health_socket':health,'collector_uid':os.getuid(),'inkbox_uid':os.getuid()} if with_collector_watch
                        else {'allow_unmonitored_fixture':True})
            service=asyncio.create_task(serve(session,worker_socket=root/'worker.sock',event_socket=root/'events.sock',
                socket_state_directory=root/'socket-state',model_socket=path,model_port=port,stop=stop,ready=ready,
                **watch_args))
            try:
                async with asyncio.timeout(40):
                    while not ready.is_set():
                        if service.done(): await service
                        await asyncio.sleep(.05)
                original='Original Sandbox fixture Ω\nsecond line'
                await WorkerClient(root/'worker.sock',audit).send(original,'fixture-correlation')
                async with asyncio.timeout(30):
                    while True:
                        payload=await calls.get()
                        texts=[part.get('text') for item in payload['input'] if item.get('role')=='user'
                               for part in item.get('content',[]) if part.get('type')=='input_text']
                        if original in texts: break
                if with_collector_watch:
                    async with asyncio.timeout(30):
                        while True:
                            if collector.done(): await collector
                            with sqlite3.connect(root/'event-inbox'/'worker-events.sqlite3') as db:
                                events=[json.loads(row[0]) for row in db.execute('SELECT payload FROM events')]
                            final=[item for item in events if item['event']['type']=='final_answer']
                            if final:
                                assert final[0]['event']['text']==ANSWER; break
                            await asyncio.sleep(.05)
                else:
                    events=WorkerEventClient(root/'events.sock',audit,principal='fixture@example.org')
                    async with asyncio.timeout(30):
                        while True:
                            event=await events.next(); await events.ack(event['id'])
                            if event['event']['type']=='final_answer':
                                assert event['event']['text']==ANSWER; break
                assert gate.material and session.yolo_confirmed()
                kinds=[row[0] for row in journal.db.execute('SELECT kind FROM observations ORDER BY sequence')]
                assert kinds.index('checkbox_decision')<kinds.index('model_http_request')
                async with asyncio.timeout(20):
                    while session.busy: await asyncio.sleep(.05)
                stop.set(); await asyncio.wait_for(service,20)
                assert not (root/'worker.sock').exists() and not (root/'events.sock').exists()
                print('Real Codex worker and bridge ran together through the governed fixture model relay.')
                print('The original input and final event were observed; fixture justification was test-supplied.')
                if with_collector_watch: print('Trusted collector probe and heartbeats gated the worker fixture.')
            finally:
                stop.set()
                if not service.done(): service.cancel(); await asyncio.gather(service,return_exceptions=True)
                collector_stop.set()
                if collector is not None: await asyncio.wait_for(collector,10)
                relay.close(); await relay.wait_closed(); await journal.close()
    finally: await runner.cleanup()


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('binary')
    parser.add_argument('--with-collector-watch',action='store_true')
    args=parser.parse_args()
    asyncio.run(qualify(args.binary,with_collector_watch=args.with_collector_watch))
