"""Check native conversation continuity across a killed disposable container.

The model endpoint is a loopback fixture and the persistent directory is a
temporary bind mount. This does not exercise a live Slack message or a PVC.
"""

import argparse
import asyncio
import json
import os
from pathlib import Path
import re
import select
import shutil
import subprocess
import tempfile
import time
import uuid

FIRST = 'Remember the fixture phrase: amber orchard.'
SECOND = 'What fixture phrase did I ask you to remember?'


async def worker(phase, *, model_switch=False, simulate_reboot=False):
    from aiohttp import web
    from maple.live import NativeSession
    from scripts.qualify_codex_session import user_texts
    from scripts.qualify_native_events import ANSWER, response_events

    root = Path('/fixture')
    home, work, state = root / 'home', root / 'work', root / 'state'
    if phase in ('first', 'first-active', 'first-empty', 'first-cleared'):
        home.mkdir(mode=0o700)
        work.mkdir()
        (home / 'config.toml').write_text(
            'model_provider = "maple"\nmodel = "offline-test"\n'
            '[model_providers.maple]\nname = "Maple"\n'
            'base_url = "http://127.0.0.1:19003/v1"\nwire_api = "responses"\n'
            'requires_openai_auth = false\n'
            f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n')
    requests = asyncio.Queue()

    async def respond(request):
        body = await request.json()
        await requests.put(body)
        if phase == 'first-active' and SECOND in user_texts(body):
            await asyncio.Event().wait()
        response = web.StreamResponse(headers={'Content-Type': 'text/event-stream'})
        await response.prepare(request)
        for event in response_events():
            await response.write(('data: ' + json.dumps(event, ensure_ascii=True) + '\n\n').encode())
        await response.write_eof()
        return response

    app = web.Application()
    app.router.add_post('/v1/responses', respond)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, '127.0.0.1', 19003).start()
    first_phase = phase in ('first', 'first-active', 'first-empty', 'first-cleared')
    empty_phase = phase in ('first-empty', 'second-empty', 'first-cleared', 'second-cleared')
    session = NativeSession('/codex/bin/codex', work, state, home,
        environment={'HOME': str(root), 'PATH': '/codex/bin:/usr/bin:/bin', 'LANG': 'C.UTF-8'},
        persist_empty=empty_phase,
        model='maple-worker' if model_switch and not first_phase else None,
        reasoning_effort='low' if model_switch and not first_phase else None)
    try:
        if phase == 'second':
            # Simulate seven hours while using the actual startup and resume
            # path in the replacement container; this does not reboot a host.
            from unittest.mock import patch
            if simulate_reboot:
                original_boot=session.input_boot_id
                session.input_boot_id=('00000000-0000-4000-8000-000000000002'
                    if original_boot=='00000000-0000-4000-8000-000000000001'
                    else '00000000-0000-4000-8000-000000000001')
                wall=(state/'last-user-input').stat().st_mtime_ns+7*60*60*1_000_000_000
                with patch('maple.live.time.time_ns',return_value=wall):
                    await session.start()
                    if time.monotonic_ns()-session.last_input_activity_ns<=6*60*60*1_000_000_000:
                        raise RuntimeError('The input time was not restored after a simulated host reboot')
                print('The native input timestamp survived a simulated host reboot.',flush=True)
            else:
                clock=time.monotonic_ns
                with patch('maple.live.time.monotonic_ns',side_effect=lambda:clock()+7*60*60*1_000_000_000):
                    await session.start()
                    if time.monotonic_ns()-session.last_input_activity_ns<=6*60*60*1_000_000_000:
                        raise RuntimeError('The prior native inactivity time was not restored after the worker crash')
            print('The previous native input timestamp survived the worker crash.',flush=True)
        else:
            await session.start()
        if phase in ('second', 'second-active', 'second-empty', 'second-cleared'):
            if session.thread != (root / 'thread').read_text() or not session.yolo_confirmed():
                raise RuntimeError('The saved native thread or execution mode did not resume')
        if phase == 'first-empty':
            (root / 'thread').write_text(session.thread)
            print('READY_FOR_KILL', flush=True)
            await asyncio.Event().wait()
        if phase in ('second-empty', 'second-cleared'):
            restored = await session.call('thread/read',{'threadId':session.thread,'includeTurns':True})
            if restored['thread']['turns'] or restored['thread']['section'] is not None:
                raise RuntimeError('The empty native session gained history or a section')
        expected = FIRST if first_phase or phase == 'second-empty' else SECOND
        sent = await session.send(expected, 'crash-fixture-' + phase)
        turn_id = sent['turn']['id']
        async with asyncio.timeout(60):
            while True:
                request = await requests.get()
                texts = user_texts(request)
                if expected in texts:
                    break
            if not first_phase and not empty_phase and (FIRST not in texts or ANSWER not in json.dumps(request, ensure_ascii=False)):
                raise RuntimeError('The resumed model request did not retain the prior conversation')
            if phase == 'second-cleared' and FIRST in texts:
                raise RuntimeError('The cleared native session retained the earlier conversation')
            if model_switch and not first_phase and (request.get('model')!='maple-worker'
                    or request.get('reasoning',{}).get('effort')!='low'):
                raise RuntimeError('The resumed model request did not use the configured model and effort')
            while True:
                method, params = await session.events.get()
                turn = params.get('turn', {})
                if method == 'turn/completed' and turn.get('id') == turn_id and turn.get('status') == 'completed':
                    break
        if first_phase:
            if phase == 'first-cleared':
                await session.wait_status_idle(deadline=asyncio.get_running_loop().time() + 20)
                previous = session.thread
                session.terminal.send('/clear')
                async with asyncio.timeout(30):
                    while session.thread == previous or not session.ready.is_set():
                        if session.failed.is_set():
                            raise RuntimeError('Native clear failed: ' + str(session.failure))
                        await asyncio.sleep(.05)
            (root / 'thread').write_text(session.thread)
            if phase == 'first-active':
                await session.send(SECOND, 'crash-fixture-active')
                async with asyncio.timeout(60):
                    while SECOND not in user_texts(await requests.get()):
                        pass
            print('READY_FOR_KILL', flush=True)
            await asyncio.Event().wait()
        if phase == 'second-cleared':
            print('The empty native session created by /clear resumed after SIGKILL and accepted its first message.', flush=True)
        else:
            print('The empty native session resumed after SIGKILL and accepted its first message.' if empty_phase else
                  'The resumed native model request contained both user turns and the earlier assistant answer.', flush=True)
        if model_switch: print('The resumed native request used the replacement model and reasoning effort.', flush=True)
    finally:
        await session.close()
        await runner.cleanup()


def qualify(image, codex, *, active=False, resume_timeout=120, model_switch=False, empty=False, cleared=False,
            simulate_reboot=False):
    if os.geteuid() != 0:
        raise ValueError('Run with the local Docker administrator')
    if not isinstance(image, str) or re.fullmatch(r'sha256:[0-9a-f]{64}', image) is None:
        raise ValueError('A pinned local runtime image digest is required')
    codex = Path(codex).resolve(strict=True)
    if not (codex / 'bin' / 'codex').is_file(): raise ValueError('A native Codex package is required')
    subprocess.run(['docker', 'image', 'inspect', image], check=True, capture_output=True, timeout=20)
    probe = Path(__file__).resolve(strict=True)
    temporary = tempfile.mkdtemp(prefix='maple-crash-fixture-', dir='/tmp')
    containers = []
    process = None
    try:
        os.chown(temporary, 10000, 10000)
        identity = uuid.uuid4().hex
        name = 'maple-crash-fixture-' + identity
        common = ['docker', 'create', '--network', 'none', '--user', '10000:10000',
                  '--label', 'maple.fixture.native-crash=' + identity,
                  '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
                  '--env', 'PYTHONPATH=/probe-root:/opt/maple',
                  '--tmpfs', '/tmp:rw,nosuid,nodev,uid=10000,gid=10000,mode=0700',
                  '--mount', f'type=bind,source={temporary},target=/fixture',
                  '--mount', f'type=bind,source={codex},target=/codex,readonly',
                  '--mount', f'type=bind,source={probe.parent.parent / "maple"},target=/probe-root/maple,readonly',
                  '--mount', f'type=bind,source={probe.parent.parent / "config"},target=/probe-root/config,readonly',
                  '--mount', f'type=bind,source={probe.parent},target=/probe-root/scripts,readonly',
                  '--mount', f'type=bind,source={probe},target=/probe.py,readonly',
                  '--entrypoint', 'python3', image, '/probe.py']
        first = 'first-cleared' if cleared else ('first-empty' if empty else ('first-active' if active else 'first'))
        second_phase = 'second-cleared' if cleared else ('second-empty' if empty else ('second-active' if active else 'second'))
        for suffix, phase in (('first', first), ('resumed', second_phase)):
            created = subprocess.run([*common[:2], '--name', name + '-' + suffix, *common[2:], phase,
                                      *(['--model-switch'] if model_switch else []),
                                      *(['--simulate-reboot'] if simulate_reboot else [])],
                                     check=True, capture_output=True, text=True, timeout=20).stdout.strip()
            if re.fullmatch(r'[0-9a-f]{64}', created) is None:
                raise RuntimeError('Fixture container identity was not confirmed')
            containers.append(created)
        process = subprocess.Popen(['docker', 'start', '--attach', containers[0]],
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        try:
            deadline = time.monotonic() + 100
            output = []
            while True:
                if time.monotonic() >= deadline: raise TimeoutError('First fixture did not become ready')
                if select.select([process.stdout], [], [], 0.5)[0]:
                    line = process.stdout.readline()
                    if line.strip() == 'READY_FOR_KILL': break
                    output.append(line)
                    if not line and process.poll() is not None:
                        raise RuntimeError('First fixture exited before the crash: ' + ''.join(output))
                elif process.poll() is not None:
                    raise RuntimeError('First fixture exited before the crash: ' + ''.join(output) + process.stdout.read())
            subprocess.run(['docker', 'kill', '--signal', 'KILL', containers[0]], check=True, capture_output=True, timeout=20)
            if process.wait(timeout=20) != 137: raise RuntimeError('Fixture container did not exit from SIGKILL')
            try:
                second = subprocess.run(['docker', 'start', '--attach', containers[1]], check=True,
                                        capture_output=True, text=True, timeout=resume_timeout)
            except subprocess.CalledProcessError as error:
                raise RuntimeError('Resumed fixture failed: ' + error.stdout + error.stderr) from error
            print(second.stdout.strip())
            print('The container was killed after native /clear and before a new user message.' if cleared else
                  ('The container was killed before any user message.' if empty else
                   ('The container was killed with a model request in progress.' if active else
                    'The container was killed after the first turn completed.')))
            print('Fixture only: no real Slack service, persistent volume or model was used.')
        finally:
            if process.stdout is not None: process.stdout.close()
    finally:
        errors = []
        for container in reversed(containers):
            try:
                subprocess.run(['docker', 'rm', '--force', container], check=True, capture_output=True, timeout=20)
            except (subprocess.SubprocessError, OSError) as error:
                errors.append(error)
        if process is not None and process.poll() is None:
            try: process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                process.kill(); process.wait(timeout=20)
        if errors:
            raise RuntimeError('Fixture cleanup failed; retained temporary directory ' + temporary) from errors[0]
        shutil.rmtree(temporary)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', nargs='?')
    parser.add_argument('codex', nargs='?')
    parser.add_argument('--active', action='store_true', help='kill while a model request is in progress')
    parser.add_argument('--empty', action='store_true', help='kill before the first user message')
    parser.add_argument('--cleared', action='store_true', help='clear the native session before killing it')
    parser.add_argument('--model-switch', action='store_true', help='select a new model and effort on resume')
    parser.add_argument('--simulate-reboot', action='store_true', help='simulate a new host boot and elapsed wall time')
    args = parser.parse_args()
    if args.image in ('first', 'second', 'first-active', 'second-active', 'first-empty', 'second-empty',
                       'first-cleared', 'second-cleared') and args.codex is None:
        asyncio.run(worker(args.image,model_switch=args.model_switch,simulate_reboot=args.simulate_reboot))
    else:
        if not args.image or not args.codex: parser.error('a pinned image and Codex package are required')
        if args.empty and (args.active or args.model_switch or args.cleared):
            parser.error('--empty cannot be combined with other modes')
        if args.cleared and (args.active or args.model_switch):
            parser.error('--cleared cannot be combined with other modes')
        if args.simulate_reboot and (args.active or args.empty or args.cleared):
            parser.error('--simulate-reboot requires a completed first turn')
        qualify(args.image, args.codex, active=args.active,model_switch=args.model_switch,empty=args.empty,
                cleared=args.cleared,simulate_reboot=args.simulate_reboot)
