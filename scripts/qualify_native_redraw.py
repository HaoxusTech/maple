"""Probe whether resizing can reconstruct a pinned native terminal after history expires.

Run only in a fresh network namespace containing loopback. This investigates
screen reconstruction; it is not the audited user-facing terminal bridge.
"""

import argparse
import asyncio
import base64
import json
import os
from pathlib import Path
import tempfile

from aiohttp import web
import pyte

from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.live import NativeSession
from maple.worker_transport import WorkerClient, WorkerServer


async def qualify(binary):
    interfaces={line.split(':',1)[0].strip() for line in Path('/proc/net/dev').read_text().splitlines()[2:] if ':' in line}
    if os.stat('/proc/self/ns/net').st_ino==os.stat('/proc/1/ns/net').st_ino or interfaces!={'lo'}:
        raise ValueError('A fresh network namespace containing only loopback is required')
    binary=Path(binary).resolve(strict=True)
    app=web.Application()
    app.router.add_post('/v1/responses',lambda request:web.json_response({'error':'unexpected model request'},status=500))
    runner=web.AppRunner(app); await runner.setup()
    site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
    port=site._server.sockets[0].getsockname()[1]
    try:
        with tempfile.TemporaryDirectory(prefix='maple-redraw-',dir=Path.home()) as temporary:
            root=Path(temporary); home=root/'home'; work=root/'work'
            home.mkdir(mode=0o700); work.mkdir()
            (home/'config.toml').write_text('model_provider = "maple"\nmodel = "offline-test"\n'
                '[model_providers.maple]\nname = "Maple"\n'+f'base_url = "http://127.0.0.1:{port}/v1"\n'
                'wire_api = "responses"\nrequires_openai_auth = false\n'
                +f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n')
            session=NativeSession(binary,work,root/'state',home,
                environment={'HOME':str(root),'PATH':f'{binary.parent}:/usr/bin:/bin','LANG':'C.UTF-8'})
            journal=AuditJournal(root/'audit'); audit=AuditLatch(journal); server=lease=None
            try:
                await session.start()
                server=await WorkerServer(session,terminal_control=True).listen(root/'worker.sock')
                client=WorkerClient(root/'worker.sock',audit,peer_uid=os.getuid())
                await session.wait_screen(lambda text:'offline-test' in text,timeout=15)
                initial=await client.terminal_status('redraw-initial')
                async with asyncio.timeout(10):
                    while session.offset<initial['end']: await asyncio.sleep(.05)
                startup=bytearray(); initial_offset=0
                while initial_offset<initial['end']:
                    chunk=await client.terminal_read(initial['generation'],initial_offset,'redraw-startup')
                    startup.extend(base64.b64decode(chunk['data'],validate=True)); initial_offset=chunk['next']
                with session.terminal.output_lock: session.terminal.history_limit=2048
                draft='native redraw keeps this draft'
                await client.terminal_write(initial['generation'],draft.encode(),'redraw-draft')
                await session.wait_screen(lambda text:draft in text,timeout=15)
                state=await client.terminal_status('redraw-expired')
                if state['start']<=0: raise RuntimeError('Fixture terminal history did not expire')
                with session.terminal.output_lock: session.terminal.history_limit=8*1024*1024
                lease=await client.terminal_attach(state['generation'],'redraw-lease')
                offset=state['end']; screen=pyte.Screen(80,24); stream=pyte.ByteStream(screen); output=bytearray()
                await lease.resize(80,24)
                matched=False
                try:
                    async with asyncio.timeout(10):
                        while True:
                            chunk=await client.terminal_read(state['generation'],offset,'redraw-output',wait=.25)
                            raw=base64.b64decode(chunk['data'],validate=True); offset=chunk['next']
                            output.extend(raw); stream.feed(raw)
                            async with session.screen_lock:
                                expected=list(session.screen.display)
                                cursor=(session.screen.cursor.x,session.screen.cursor.y)
                                modes=set(session.screen.mode)
                                styles_match=all(screen.buffer[y][x]==session.screen.buffer[y][x]
                                                 for y in range(24) for x in range(80))
                            if list(screen.display)==expected and draft in '\n'.join(screen.display):
                                matched=True; break
                except TimeoutError:
                    print('Fresh redraw text:',repr([line.rstrip() for line in screen.display if line.strip()]))
                    print('Native observed text:',repr([line.rstrip() for line in expected if line.strip()]))
                print('Expired history start offset:',state['start'])
                print('Redraw byte count:',len(output))
                print('Visible text matched:',matched)
                print('Cursor matched:',(screen.cursor.x,screen.cursor.y)==cursor)
                print('Visible cell attributes matched:',styles_match)
                print('Terminal modes matched:',set(screen.mode)==modes)
                print('Fresh redraw modes:',sorted(screen.mode),'native observed modes:',sorted(modes))
                print('Startup enabled bracketed paste:',b'\x1b[?2004h' in startup)
                print('Redraw enables bracketed paste:',b'\x1b[?2004h' in output)
                print('Startup enabled focus reporting:',b'\x1b[?1004h' in startup)
                print('Redraw enables focus reporting:',b'\x1b[?1004h' in output)
                if matched:
                    await lease.write(b'\x1b[D' + b'X')
                    edited=draft[:-1]+'X'+draft[-1]
                    async with asyncio.timeout(10):
                        while edited not in '\n'.join(screen.display):
                            chunk=await client.terminal_read(state['generation'],offset,'redraw-edited',wait=.25)
                            raw=base64.b64decode(chunk['data'],validate=True); offset=chunk['next']; stream.feed(raw)
                    await session.wait_screen(lambda text:edited in text,timeout=10)
                    print('Arrow-key draft edit reached the same native session:',True)
                print('Fixture only: no live terminal, Slack identity, full terminal semantics or recovery was tested.')
                if not matched: raise RuntimeError('Resize did not reconstruct the visible native screen')
            finally:
                if lease is not None: await lease.close()
                if server is not None: server.close(); await server.wait_closed()
                await session.close(); await journal.close()
    finally:
        await runner.cleanup()


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('binary')
    asyncio.run(qualify(parser.parse_args().binary))
