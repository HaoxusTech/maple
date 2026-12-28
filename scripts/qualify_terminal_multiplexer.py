"""Explore tmux reattachment to the pinned Codex TUI with local fixture peers.

This wraps the real Terminal constructor only in the disposable fixture. It
does not qualify Maple's audited terminal bridge, process ownership or a live
Slack identity. Run in the network-disabled qualification container.
"""

import argparse
import asyncio
import fcntl
import json
import os
from pathlib import Path
import pty
import struct
import subprocess
import tempfile
import termios

from aiohttp import web
import pyte

import maple.live as live
from scripts.qualify_codex_session import user_texts
from scripts.qualify_native_events import ANSWER, response_events


async def qualify(binary, *, placement_fd=None, on_active=None, on_reattached=None, probe_focus=False):
    binary=Path(binary).resolve(strict=True)
    if type(probe_focus) is not bool: raise ValueError('Fixture focus setting must be boolean')
    if on_reattached is not None and not callable(on_reattached):
        raise ValueError('Fixture reattachment callback must be callable')
    if (placement_fd is None)!=(on_active is None) or (placement_fd is not None and
            (type(placement_fd) is not int or placement_fd<3 or not callable(on_active))):
        raise ValueError('A fixture placement descriptor and active callback are required together')
    requests=asyncio.Queue(); finish=asyncio.Event()

    async def provider(request):
        await requests.put(await request.json())
        await finish.wait()
        response=web.StreamResponse(headers={'Content-Type':'text/event-stream'})
        await response.prepare(request)
        for event in response_events():
            await response.write(('data: '+json.dumps(event)+'\n\n').encode())
        await response.write_eof()
        return response

    app=web.Application(); app.router.add_post('/v1/responses',provider)
    runner=web.AppRunner(app); await runner.setup()
    site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
    port=site._server.sockets[0].getsockname()[1]
    try:
        with tempfile.TemporaryDirectory(prefix='maple-tmux-',dir=Path.home()) as temporary:
            root=Path(temporary); home=root/'home'; work=root/'work'
            home.mkdir(mode=0o700); work.mkdir()
            (home/'config.toml').write_text('model_provider = "maple"\nmodel = "offline-test"\n'
                '[model_providers.maple]\nname = "Maple"\n'+f'base_url = "http://127.0.0.1:{port}/v1"\n'
                'wire_api = "responses"\nrequires_openai_auth = false\n'
                +f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n')
            config=root/'tmux.conf'; config.write_text('set -g status off\nset -g window-size latest\n'+
                ('set -g focus-events on\nset -as terminal-features ",xterm-256color:focus"\n' if probe_focus else ''))
            socket=str(root/'tmux.sock'); original=live.Terminal
            def use_tmux(command,*args,**kwargs):
                if 'app-server' not in command:
                    command=['/usr/bin/tmux','-f',str(config),'-S',socket,'new-session','-s','fixture',*command]
                return original(command,*args,**kwargs)
            live.Terminal=use_tmux
            env={'HOME':str(root),'PATH':f'{binary.parent}:/usr/bin:/bin','LANG':'C.UTF-8'}
            session=live.NativeSession(binary,work,root/'state',home,environment=env,placement_fd=placement_fd)
            loop=asyncio.get_running_loop(); process=None; master=slave=None; watching=False

            async def close_view():
                nonlocal process,master,slave,watching
                if watching:
                    loop.remove_reader(master); watching=False
                if master is not None: os.close(master); master=None
                if slave is not None: os.close(slave); slave=None
                if process is not None:
                    try: await asyncio.wait_for(asyncio.to_thread(process.wait),5)
                    except TimeoutError:
                        process.kill(); await asyncio.to_thread(process.wait)
                    process=None

            async def attach(columns,rows):
                nonlocal process,master,slave,watching
                master,slave=pty.openpty(); os.set_blocking(master,False)
                fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack('HHHH',rows,columns,0,0))
                def child_setup():
                    os.setsid(); fcntl.ioctl(slave,termios.TIOCSCTTY,0)
                command=['/usr/bin/tmux']+(['-T','focus'] if probe_focus else [])+['-S',socket,'attach-session','-t','fixture']
                process=subprocess.Popen(command,
                    stdin=slave,stdout=slave,stderr=slave,preexec_fn=child_setup,env={**env,'TERM':'xterm-256color'})
                screen=pyte.Screen(columns,rows); stream=pyte.ByteStream(screen); output=bytearray()
                def collect():
                    try:
                        raw=os.read(master,65536); output.extend(raw); stream.feed(raw)
                    except (BlockingIOError,OSError): pass
                loop.add_reader(master,collect); watching=True
                return screen,output

            try:
                await session.start()
                initial=session.terminal.status()
                async with asyncio.timeout(10):
                    while session.offset<initial['end']: await asyncio.sleep(.05)
                with session.terminal.output_lock: session.terminal.history_limit=2048
                draft='multiplexer retained draft'
                await asyncio.to_thread(session.terminal.paste,draft)
                await session.wait_screen(lambda text:draft in text,timeout=15)
                if session.terminal.status()['start']<=0: raise RuntimeError('Fixture history did not expire')
                with session.terminal.output_lock: session.terminal.history_limit=8*1024*1024

                first,_=await attach(120,40)
                async with asyncio.timeout(15):
                    while draft not in '\n'.join(first.display):
                        if process.poll() is not None: raise RuntimeError('First tmux client stopped')
                        await asyncio.sleep(.05)
                await close_view()
                screen,output=await attach(80,24)
                async with asyncio.timeout(15):
                    while True:
                        if process.poll() is not None: raise RuntimeError('Second tmux client stopped')
                        pane=subprocess.check_output(['/usr/bin/tmux','-S',socket,'capture-pane','-p',
                                                      '-t','fixture:0.0'],env=env).decode()
                        expected=[line.rstrip() for line in pane.splitlines()]
                        actual=[line.rstrip() for line in screen.display]
                        if len(expected)==24 and expected==actual and draft in '\n'.join(actual): break
                        await asyncio.sleep(.05)
                if session.failed.is_set(): raise RuntimeError('Native capture failed during attachment')
                await asyncio.sleep(.5)  # Allow startup terminal-mode negotiation to arrive.
                print('Multiplexer redraw enables bracketed paste:',b'\x1b[?2004h' in output)
                print('Multiplexer redraw enables focus reporting:',b'\x1b[?1004h' in output)
                print('Multiplexer client modes:',sorted(screen.mode))
                if on_reattached is not None: await on_reattached(session,screen,master)
                os.write(master,b'\x1b[D' + b'X')
                edited=draft[:-1]+'X'+draft[-1]
                async with asyncio.timeout(10):
                    while edited not in '\n'.join(screen.display):
                        if process.poll() is not None: raise RuntimeError('Second tmux client stopped')
                        await asyncio.sleep(.05)
                os.write(master,b'\r')
                async with asyncio.timeout(20):
                    while edited not in user_texts(await requests.get()): pass
                if session.failed.is_set(): raise RuntimeError('Native capture failed during input')
                if on_active is not None:
                    async with asyncio.timeout(5):
                        while not session.busy: await asyncio.sleep(.05)
                    followup='unsent follow-up fixture'
                    paste=b'\x1b[200~'+followup.encode()+b'\x1b[201~'
                    if os.write(master,paste)!=len(paste): raise RuntimeError('Fixture terminal paste was incomplete')
                    async with asyncio.timeout(10):
                        while followup not in '\n'.join(screen.display):
                            if process.poll() is not None: raise RuntimeError('Second tmux client stopped')
                            await asyncio.sleep(.05)
                    pane_pid=int(subprocess.check_output(['/usr/bin/tmux','-S',socket,'display-message','-p',
                                                          '-t','fixture','#{pane_pid}'],timeout=5).decode())
                    server_pid=int(subprocess.check_output(['/usr/bin/tmux','-S',socket,'display-message','-p',
                                                            '-t','fixture','#{pid}'],timeout=5).decode())
                    await on_active(pane_pid,server_pid,socket,followup)
                else:
                    finish.set()
                    async with asyncio.timeout(20):
                        while True:
                            method,params=await session.events.get()
                            item=params.get('item') if isinstance(params,dict) else None
                            if (method=='item/completed' and isinstance(item,dict) and item.get('type')=='agentMessage'
                                    and item.get('phase')=='final_answer' and item.get('text')==ANSWER): break
                    print('The native observer also received the fixture final answer.')
                print('A resized tmux reattachment matched the visible pane and edited and sent the native draft.')
                print('Exploratory fixture only: no Maple audit bridge, lifecycle, deployment or Slack identity was tested.')
            finally:
                finish.set()
                try:
                    try:
                        await close_view()
                    finally:
                        await session.close()
                    remaining=subprocess.run(['/usr/bin/tmux','-S',socket,'has-session','-t','fixture'],
                                             stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=5)
                    print('Multiplexer session remains after Maple session cleanup:',remaining.returncode==0)
                    if remaining.returncode==0:
                        pane_pid=int(subprocess.check_output(['/usr/bin/tmux','-S',socket,'display-message','-p',
                                                              '-t','fixture','#{pane_pid}'],timeout=5).decode())
                        subprocess.run(['/usr/bin/tmux','-S',socket,'kill-server'],check=True,timeout=5)
                        async with asyncio.timeout(5):
                            while True:
                                try: state=Path(f'/proc/{pane_pid}/stat').read_text().rsplit(') ',1)[1][0]
                                except FileNotFoundError: break
                                if state=='Z': break
                                await asyncio.sleep(.05)
                        print('Explicit multiplexer shutdown stopped the fixture pane.')
                finally:
                    live.Terminal=original
                    subprocess.run(['/usr/bin/tmux','-S',socket,'kill-server'],
                                   stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    finally:
        await runner.cleanup()


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary')
    parser.add_argument('--probe-focus',action='store_true',help='assert xterm focus support in this fixture')
    args=parser.parse_args()
    asyncio.run(qualify(args.binary,probe_focus=args.probe_focus))
