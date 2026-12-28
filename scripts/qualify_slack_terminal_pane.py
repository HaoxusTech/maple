"""Exercise the pane protocol with the real pinned Codex and a fixture model.

This does not use Slack or establish HTTPS, identity or deployment readiness.
"""

import argparse
import asyncio
import json
import os
from pathlib import Path
import tempfile

from aiohttp import ClientSession, WSMsgType, web

from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.live import NativeSession
from maple.local_terminal_connection import LocalTerminalConnection
from maple.terminal_grants import TerminalGrants
from maple.terminal_web import SlackTerminalPane
from maple.worker_transport import WorkerClient, WorkerServer
from scripts.qualify_codex_session import user_texts
from scripts.qualify_native_events import response_events


async def qualify(binary):
    requests=asyncio.Queue()
    async def model(request):
        await requests.put(await request.json())
        response=web.StreamResponse(headers={'Content-Type':'text/event-stream'})
        await response.prepare(request)
        for event in response_events():
            await response.write(('data: '+json.dumps(event,ensure_ascii=True)+'\n\n').encode())
        await response.write_eof()
        return response

    app=web.Application(); app.router.add_post('/v1/responses',model)
    runner=web.AppRunner(app); await runner.setup()
    site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
    port=site._server.sockets[0].getsockname()[1]
    binary=Path(binary).resolve(strict=True)
    try:
        with tempfile.TemporaryDirectory(prefix='maple-pane-',dir=Path.home()) as temporary:
            root=Path(temporary); home=root/'home'; work=root/'work'
            home.mkdir(mode=0o700); work.mkdir()
            (home/'config.toml').write_text('model_provider = "maple"\nmodel = "offline-test"\n'
                '[model_providers.maple]\nname = "Maple"\n'
                f'base_url = "http://127.0.0.1:{port}/v1"\nwire_api = "responses"\n'
                'requires_openai_auth = false\n'
                f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n')
            env={'HOME':str(root),'PATH':f'{binary.parent}:/usr/bin:/bin','LANG':'C.UTF-8'}
            session=NativeSession(binary,work,root/'state',home,environment=env)
            journal=AuditJournal(root/'audit'); audit=AuditLatch(journal)
            server=pane_runner=None
            try:
                await session.start()
                server=await WorkerServer(session,terminal_control=True).listen(root/'worker.sock')
                worker=WorkerClient(root/'worker.sock',audit,peer_uid=os.getuid())
                terminal=LocalTerminalConnection(worker,audit,principal='fixture@example.org',peer_uid=os.getuid())
                grants=TerminalGrants(audit)
                pane=SlackTerminalPane(terminal,grants,session_id='fixture',public_origin='https://example.org')
                pane_app=web.Application(); pane.routes(pane_app)
                pane_runner=web.AppRunner(pane_app); await pane_runner.setup()
                pane_site=web.TCPSite(pane_runner,'127.0.0.1',0); await pane_site.start()
                pane_port=pane_site._server.sockets[0].getsockname()[1]
                token=await grants.issue(principal='fixture@example.org',team_id='T1',user_id='U1',session_id='fixture')
                original='Native pane fixture input'
                async with ClientSession() as client:
                    async with client.ws_connect(f'http://127.0.0.1:{pane_port}/terminal-ws/fixture') as ws:
                        await ws.send_json({'grant':token,'columns':80,'rows':24})
                        async with asyncio.timeout(20):
                            while True:
                                message=await ws.receive()
                                if message.type==WSMsgType.TEXT and json.loads(message.data)=={'type':'ready'}: break
                                if message.type not in (WSMsgType.BINARY,WSMsgType.TEXT):
                                    raise RuntimeError('Pane closed before native terminal was ready')
                        await ws.send_bytes(b'\x1b[200~'+original.encode()+b'\x1b[201~\r')
                        async with asyncio.timeout(20):
                            while original not in user_texts(await requests.get()): pass
                        output=bytearray()
                        async with asyncio.timeout(20):
                            while b'Fixture answer' not in output:
                                message=await ws.receive()
                                if message.type==WSMsgType.BINARY: output.extend(message.data)
                                elif message.type not in (WSMsgType.TEXT,):
                                    raise RuntimeError('Pane closed before native answer')
                    async with client.ws_connect(f'http://127.0.0.1:{pane_port}/terminal-ws/fixture') as replay:
                        await replay.send_json({'grant':token,'columns':80,'rows':24})
                        if (await replay.receive()).type not in (WSMsgType.CLOSE,WSMsgType.CLOSED):
                            raise RuntimeError('Used grant unexpectedly attached again')
                print('Pinned Codex received native WebSocket keys, streamed its answer, and refused grant replay.')
                print('Fixture only: Slack identity, HTTPS and actual Slack pane remain untested.')
            finally:
                if pane_runner is not None: await pane_runner.cleanup()
                if server is not None: server.close(); await server.wait_closed()
                await session.close(); await journal.close()
    finally:
        await runner.cleanup()


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('binary')
    asyncio.run(qualify(parser.parse_args().binary))
