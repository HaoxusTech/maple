"""Probe a disposable native terminal draft while trusted chat starts a turn."""

import argparse
import asyncio
import base64
import json
import fcntl
import os
from pathlib import Path
import pty
import struct
import tempfile
import termios

from aiohttp import web
import pyte

from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.agent import ControlRefused, InputDeferred
from maple.live import NativeSession
from maple.local_terminal_connection import LocalTerminalConnection, connect
from maple.local_terminal_service import serve as serve_local_terminal
from maple.slack_delivery import SlackDelivery
from maple.slack_receipts import SlackReceipts
from maple.terminal_bridge import TerminalHistoryUnavailable, run_terminal_bridge
from maple.worker_transport import WorkerClient, WorkerServer
from scripts.qualify_codex_session import user_texts
from scripts.qualify_native_events import response_events


async def qualify(binary, *, trusted_input=False, resize_only=False, complete_response=False, lease_only=False,
                  bridge_only=False,local_bridge_only=False,reconnect_screen=False,retain_history=False):
    if resize_only and not trusted_input: raise ValueError('Resize qualification requires trusted input')
    if lease_only and (not trusted_input or resize_only): raise ValueError('Lease qualification requires trusted input')
    if bridge_only and (not trusted_input or resize_only or lease_only): raise ValueError('Invalid bridge qualification')
    if local_bridge_only and (not trusted_input or resize_only or lease_only or bridge_only):
        raise ValueError('Invalid local bridge qualification')
    if reconnect_screen and (not trusted_input or resize_only or lease_only or bridge_only or local_bridge_only):
        raise ValueError('Invalid reconnect-screen qualification')
    if retain_history and not reconnect_screen: raise ValueError('Retained history needs reconnect-screen')
    requests=asyncio.Queue(); finish=asyncio.Event()

    async def fixture(request):
        await requests.put(await request.json())
        await finish.wait()
        response=web.StreamResponse(headers={'Content-Type':'text/event-stream'})
        await response.prepare(request)
        if complete_response:
            for event in response_events():
                await response.write(('data: '+json.dumps(event,ensure_ascii=True)+'\n\n').encode())
        else:
            event={'type':'response.completed','response':{'id':'fixture-response','object':'response',
                'status':'completed','model':'offline-test','output':[],
                'usage':{'input_tokens':1,'output_tokens':1,'total_tokens':2}}}
            await response.write(('data: '+json.dumps(event)+'\n\n').encode())
        await response.write_eof()
        return response

    app=web.Application(); app.router.add_post('/v1/responses',fixture)
    runner=web.AppRunner(app); await runner.setup()
    site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
    port=site._server.sockets[0].getsockname()[1]
    binary=Path(binary).resolve(strict=True)
    try:
        with tempfile.TemporaryDirectory(prefix='maple-terminal-',dir=Path.home()) as temporary:
            root=Path(temporary); home=root/'home'; work=root/'work'
            home.mkdir(mode=0o700); work.mkdir()
            (home/'config.toml').write_text('model_provider = "maple"\nmodel = "offline-test"\n'
                '[model_providers.maple]\nname = "Maple"\n'
                f'base_url = "http://127.0.0.1:{port}/v1"\nwire_api = "responses"\n'
                'requires_openai_auth = false\n'
                f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n')
            env={'HOME':str(root),'PATH':f'{binary.parent}:/usr/bin:/bin','LANG':'C.UTF-8'}
            session=NativeSession(binary,work,root/'state',home,environment=env)
            journal=AuditJournal(root/'audit'); audit=AuditLatch(journal); server=None
            draft='terminal draft stays intact'; chat='separate trusted chat input'
            try:
                await session.start()
                server=await WorkerServer(session,terminal_control=trusted_input).listen(root/'worker.sock')
                client=WorkerClient(root/'worker.sock',audit,peer_uid=os.getuid())
                if reconnect_screen:
                    await session.wait_screen(lambda text:'offline-test' in text,timeout=15)
                    initial=await client.terminal_status('reconnect-initial')
                    async with asyncio.timeout(10):
                        while session.offset<initial['end']: await asyncio.sleep(.05)
                    if not retain_history:
                        with session.terminal.output_lock:
                            session.terminal.history_limit=2048
                    draft='reconnect screen fixture'
                    await client.terminal_write(initial['generation'],draft.encode(),'reconnect-draft')
                    await session.wait_screen(lambda text:draft in text,timeout=15)
                    state=await client.terminal_status('reconnect-expired')
                    if (state['start']>0)==retain_history:
                        raise RuntimeError('The fixture history state did not match its requested mode')
                    master,slave=pty.openpty(); os.set_blocking(master,False)
                    fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack('HHHH',state['rows'],state['columns'],0,0))
                    screen=pyte.Screen(state['columns'],state['rows']); stream=pyte.ByteStream(screen)
                    def collect_reconnect():
                        try: stream.feed(os.read(master,65536))
                        except BlockingIOError: pass
                    loop=asyncio.get_running_loop(); loop.add_reader(master,collect_reconnect)
                    bridge=asyncio.create_task(run_terminal_bridge(client,slave,slave,'reconnect-bridge'))
                    try:
                        if not retain_history:
                            try:
                                await asyncio.wait_for(bridge,10)
                            except TerminalHistoryUnavailable:
                                print('Expired native history was refused before terminal input.')
                                print('Fixture only: expired screens are not yet restorable.')
                                return
                            raise RuntimeError('Expired history unexpectedly allowed terminal attachment')
                        try:
                            async with asyncio.timeout(10):
                                while True:
                                    if bridge.done(): await bridge
                                    async with session.screen_lock:
                                        expected=list(session.screen.display)
                                    if list(screen.display)==expected: break
                                    await asyncio.sleep(.05)
                        except TimeoutError:
                            print('Native screen:',repr([line.rstrip() for line in expected if line.strip()]))
                            print('Reconnected screen:',repr([line.rstrip() for line in screen.display if line.strip()]))
                            raise RuntimeError('Reconnected terminal did not reconstruct the native screen') from None
                        print('Fresh terminal reconstructed the pinned native screen.')
                        print('Fixture only: no authenticated Slack identity or deployed terminal was tested.')
                    finally:
                        bridge.cancel(); await asyncio.gather(bridge,return_exceptions=True)
                        loop.remove_reader(master); os.close(master); os.close(slave)
                    return
                if bridge_only or local_bridge_only:
                    master,slave=pty.openpty()
                    os.set_blocking(master,False)
                    fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack('HHHH',24,80,0,0))
                    output=bytearray()
                    def collect():
                        try: output.extend(os.read(master,65536))
                        except BlockingIOError: pass
                    loop=asyncio.get_running_loop(); loop.add_reader(master,collect)
                    service=stop=bridge=receipts=None
                    try:
                        if local_bridge_only:
                            endpoint=str(root/'terminal.sock')
                            stop=asyncio.Event(); ready=asyncio.Event()
                            receipts=SlackReceipts(root/'pause-receipts')
                            delivery=SlackDelivery(receipts,audit,lambda request:None,client,
                                team_id='T1',bot_id='B1',principal='owner@example.org')
                            gateway=LocalTerminalConnection(client,audit,principal='owner@example.org',peer_uid=os.getuid(),
                                                            delivery=delivery)
                            service=asyncio.create_task(serve_local_terminal(gateway,path=endpoint,
                                state_directory=root/'terminal-state',socket_gid=os.getgid(),stop=stop,ready=ready))
                            async with asyncio.timeout(10):
                                while not ready.is_set():
                                    if service.done(): await service
                                    await asyncio.sleep(.05)
                            await delivery.pause()
                            try:
                                await connect(endpoint,peer_uid=os.getuid(),input_fd=slave,output_fd=slave)
                            except RuntimeError as error:
                                if 'Terminal access is paused' not in str(error): raise
                            else:
                                raise RuntimeError('Paused fixture admitted a terminal')
                            await delivery.resume()
                            bridge=asyncio.create_task(connect(endpoint,peer_uid=os.getuid(),input_fd=slave,output_fd=slave))
                        else:
                            bridge=asyncio.create_task(run_terminal_bridge(client,slave,slave,'fixture-bridge'))
                        async with asyncio.timeout(20):
                            while not journal.db.execute("SELECT 1 FROM observations WHERE kind='terminal_frame_response'").fetchone():
                                if bridge.done(): await bridge
                                await asyncio.sleep(.05)
                        await session.wait_screen(lambda text:'offline-test' in text,timeout=15)
                        os.write(master,b'\x1b[200~'+draft.encode()+b'\x1b[201~\r')
                        async with asyncio.timeout(20):
                            while draft not in user_texts(await requests.get()): pass
                        if not output: raise RuntimeError('The terminal received no native output')
                        print('The raw terminal bridge delivered native keys to pinned Codex and streamed its output.')
                        if local_bridge_only: print('The same owner refused terminal admission while paused, then allowed it after resume.')
                        print('OS-UID fixture only: no verified Slack identity or deployed terminal was tested.'
                              if local_bridge_only else
                              'Fixture only: no authenticated attachment or deployed terminal was tested.')
                        return
                    finally:
                        if bridge is not None:
                            bridge.cancel()
                            await asyncio.gather(bridge,return_exceptions=True)
                        try:
                            if service is not None:
                                stop.set(); await service
                        finally:
                            if receipts is not None: receipts.close()
                            loop.remove_reader(master); os.close(master); os.close(slave)
                if trusted_input:
                    initial=await client.terminal_status('fixture-status')
                    generation=initial['generation']
                    if lease_only:
                        lease=await client.terminal_attach(generation,'fixture-lease')
                        try:
                            draft_bytes=b'\x1b[200~'+draft.encode()+b'\x1b[201~'
                            await lease.write(draft_bytes)
                            await session.wait_screen(lambda text:draft in text,timeout=15)
                            await asyncio.wait_for(client.send(chat,'lease-chat'),10)
                            async with asyncio.timeout(20):
                                while True:
                                    texts=user_texts(await requests.get())
                                    if chat in texts:
                                        if draft in texts: raise RuntimeError('Unsubmitted draft entered chat')
                                        break
                            await session.wait_screen(lambda text:draft in text,timeout=15)
                            followup='follow-up trusted chat while working'
                            await asyncio.wait_for(client.send(followup,'lease-followup'),10)
                            await session.wait_screen(lambda text:draft in text,timeout=15)
                            await lease.write(b'\r')
                            finish.set()
                            seen=set()
                            async with asyncio.timeout(20):
                                while not {draft,followup}.issubset(seen):
                                    seen.update(user_texts(await requests.get()))
                        finally:
                            await lease.close()
                        records=[json.loads(base64.b64decode(json.loads(raw)['raw_base64']))
                                 for (raw,) in journal.db.execute("SELECT raw FROM observations "
                                     "WHERE kind='terminal_frame_request'")]
                        if (not records or base64.b64decode(records[0].get('data_base64',''))!=draft_bytes
                                or records[-1].get('operation')!='detach'):
                            raise RuntimeError('Trusted audit did not retain terminal input and detach')
                        print('Chat and an active-turn follow-up reached the native session while the terminal remained attached.')
                        print('The terminal draft stayed separate and was delivered after native submission.')
                        print('Fixture only: no authenticated attachment or deployed terminal was tested.')
                        return
                    await client.terminal_resize(generation,80,24,'fixture-resize')
                    status=await client.terminal_status('fixture-resized-status')
                    if (status['columns'],status['rows'])!=(80,24) or (session.screen.columns,session.screen.lines)!=(80,24):
                        raise RuntimeError('Native PTY and session renderer did not agree on the resized dimensions')
                    if resize_only:
                        async with asyncio.timeout(10):
                            while session.offset<=initial['end']: await asyncio.sleep(.05)
                        await session.wait_screen(lambda text:'offline-test' in text,timeout=10)
                        recorded=[json.loads(base64.b64decode(json.loads(raw)['raw_base64']))
                                  for (raw,) in journal.db.execute("SELECT raw FROM observations "
                                      "WHERE kind='worker_transport_request'")]
                        if not any(item.get('operation')=='terminal_resize' and item.get('columns')==80
                                   and item.get('rows')==24 for item in recorded):
                            raise RuntimeError('Trusted audit did not retain the terminal resize')
                        print('The resized native PTY repainted and its session renderer reached 80 by 24.')
                        print('Fixture only: no authenticated attachment or deployed terminal was tested.')
                        return
                    draft_bytes=b'\x1b[200~'+draft.encode()+b'\x1b[201~'
                    await client.terminal_write(generation,draft_bytes,'fixture-draft')
                else:
                    await asyncio.to_thread(session.terminal.paste,draft)
                await session.wait_screen(lambda text:draft in text,timeout=15)
                await client.send(chat,'fixture-chat')
                async with asyncio.timeout(20):
                    while True:
                        texts=user_texts(await requests.get())
                        if chat in texts:
                            if draft in texts: raise RuntimeError('An unsubmitted terminal draft entered the chat turn')
                            break
                await session.wait_screen(lambda text:draft in text,timeout=15)
                if not session.busy: raise RuntimeError('The trusted chat turn was no longer active')
                if trusted_input: await client.terminal_write(generation,b'\r','fixture-enter')
                else: await asyncio.to_thread(session.terminal.key,'enter')
                finish.set()
                observed=[]
                try:
                    async with asyncio.timeout(20):
                        while True:
                            model_request=await requests.get()
                            texts=user_texts(model_request); observed.append(texts)
                            if draft in texts:
                                matching=[item for item in model_request['input'] if item.get('role')=='user'
                                    and any(part.get('text')==draft for part in item.get('content',[]))]
                                async with asyncio.timeout(5):
                                    while True:
                                        method,params=await session.events.get()
                                        item=params.get('item') if isinstance(params,dict) else None
                                        if (method=='item/completed' and isinstance(item,dict)
                                                and item.get('type')=='userMessage'
                                                and any(part.get('text')==draft for part in item.get('content',[]))):
                                            break
                                print('Fixture model message ID:',repr(matching[0].get('id')))
                                print('Native message and client IDs:',repr((item.get('id'),item.get('clientId'))))
                                break
                except TimeoutError:
                    print('Fixture model inputs after submitting:',repr(observed))
                    print('Native screen after submitting:',repr(session.text()))
                    print('Native active-turn marker:',repr(session.active))
                    events=[]
                    while not session.events.empty():
                        method,params=session.events.get_nowait()
                        if method in ('turn/started','turn/completed') or (
                                method in ('item/started','item/completed')
                                and isinstance(params,dict) and isinstance(params.get('item'),dict)
                                and params['item'].get('type')=='userMessage'):
                            events.append((method,params))
                    print('Native turn and user-message events:',repr(events))
                    raise
                print('Enter was sent while the chat turn was active; the native draft reached the model unchanged.')
                if trusted_input:
                    recorded=[json.loads(base64.b64decode(json.loads(raw)['raw_base64']))
                              for (raw,) in journal.db.execute("SELECT raw FROM observations "
                                  "WHERE kind='worker_transport_request'")]
                    frames={item['correlation']:base64.b64decode(item['data_base64']) for item in recorded
                            if item.get('operation')=='terminal_write'}
                    if frames!={'fixture-draft':draft_bytes,'fixture-enter':b'\r'}:
                        raise RuntimeError('Trusted audit did not retain the exact terminal input frames')
                    if not any(item.get('operation')=='terminal_resize' and item.get('columns')==80
                               and item.get('rows')==24 for item in recorded):
                        raise RuntimeError('Trusted audit did not retain the terminal resize')
                    print('The local trusted worker client recorded the terminal resize and both input frames.')
                print('This was a local model fixture, not an authorized interactive terminal or live Slack test.')
            finally:
                finish.set()
                if server is not None: server.close(); await server.wait_closed()
                await session.close(); await journal.close()
    finally:
        await runner.cleanup()


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary')
    parser.add_argument('--trusted-input',action='store_true')
    parser.add_argument('--resize-only',action='store_true')
    parser.add_argument('--complete-response',action='store_true')
    parser.add_argument('--lease-only',action='store_true')
    parser.add_argument('--bridge-only',action='store_true')
    parser.add_argument('--local-bridge-only',action='store_true')
    parser.add_argument('--reconnect-screen',action='store_true')
    parser.add_argument('--retain-history',action='store_true')
    args=parser.parse_args()
    if args.resize_only and not args.trusted_input: parser.error('--resize-only requires --trusted-input')
    if args.lease_only and (not args.trusted_input or args.resize_only):
        parser.error('--lease-only requires --trusted-input without --resize-only')
    if args.bridge_only and (not args.trusted_input or args.resize_only or args.lease_only):
        parser.error('--bridge-only requires --trusted-input without the other modes')
    if args.local_bridge_only and (not args.trusted_input or args.resize_only or args.lease_only or args.bridge_only):
        parser.error('--local-bridge-only requires --trusted-input without the other modes')
    if args.reconnect_screen and (not args.trusted_input or args.resize_only or args.lease_only
                                  or args.bridge_only or args.local_bridge_only):
        parser.error('--reconnect-screen requires --trusted-input without the other modes')
    if args.retain_history and not args.reconnect_screen:
        parser.error('--retain-history requires --reconnect-screen')
    asyncio.run(qualify(args.binary,trusted_input=args.trusted_input,resize_only=args.resize_only,
                        complete_response=args.complete_response,lease_only=args.lease_only,bridge_only=args.bridge_only,
                        local_bridge_only=args.local_bridge_only,reconnect_screen=args.reconnect_screen,
                        retain_history=args.retain_history))
