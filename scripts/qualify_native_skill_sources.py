"""Check native Codex discovery of skills in linked workspace submodules.

Runs without external network or model credentials. Repositories and skills are
synthetic; repository publication and governance are not tested.
"""

import argparse
import asyncio
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile

from maple.tui import verify_version
from scripts.qualify_codex import response


SOURCES = (
    ('shared-one', 'fixture-shared-one'),
    ('shared-two', 'fixture-shared-two'),
    ('private-one', 'fixture-private-one'),
)


async def qualify_live_session(binary, root, workspace, environment):
    """Observe native model input as a linked submodule gains and loses a skill."""
    from aiohttp import web
    from maple.live import NativeSession
    from scripts.qualify_codex_session import user_texts
    from scripts.qualify_native_events import response_events

    requests=asyncio.Queue()
    async def model(request):
        await requests.put(await request.json())
        raw=b''.join(('data: '+json.dumps(event,ensure_ascii=True)+'\n\n').encode()
                     for event in response_events())
        return web.Response(body=raw,content_type='text/event-stream')
    app=web.Application(); app.router.add_post('/v1/responses',model)
    runner=web.AppRunner(app); await runner.setup()
    site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
    port=site._server.sockets[0].getsockname()[1]
    native_home=root/'live-native-home'; native_home.mkdir(mode=0o700)
    (native_home/'config.toml').write_text('model_provider = "maple"\nmodel = "offline-test"\n'
        '[model_providers.maple]\nname = "Maple"\n'+f'base_url = "http://127.0.0.1:{port}/v1"\n'
        'wire_api = "responses"\nrequires_openai_auth = false\n'
        +f'[projects.{json.dumps(str(workspace))}]\ntrust_level = "trusted"\n',encoding='utf-8')
    session=NativeSession(binary,workspace,root/'live-state',native_home,
        environment={'HOME':environment['HOME'],'PATH':environment['PATH'],'LANG':'C.UTF-8'})
    async def turn(text):
        await session.send(text,text)
        async with asyncio.timeout(40):
            while True:
                body=await requests.get()
                if text in user_texts(body): break
            while True:
                method,params=await session.events.get()
                if method=='turn/completed':
                    if params['turn']['status']!='completed': raise RuntimeError('Native fixture turn failed')
                    return json.dumps(body,ensure_ascii=False)
    try:
        await session.start(); thread=session.thread
        before=await turn('skill-before')
        skill=workspace/'.agents'/'sources'/'shared-one'/'skills'/'fixture-added'/'SKILL.md'
        if 'fixture-added' in before: raise RuntimeError('Uncreated skill was already visible')
        skill.parent.mkdir(); skill.write_text('---\nname: fixture-added\n'
            'description: Synthetic newly added skill.\n---\n\nFixture.\n',encoding='utf-8')
        added=await turn('skill-after-add')
        if 'fixture-added' not in added or session.thread!=thread:
            raise RuntimeError('The same native session did not discover the added skill')
        skill.write_text('---\nname: fixture-added\n'
            'description: Updated fictional release convention.\n---\n\nFixture.\n',encoding='utf-8')
        updated=await turn('skill-after-update')
        if 'Updated fictional release convention' not in updated or session.thread!=thread:
            raise RuntimeError('The same native session did not discover the updated skill')
        skill.unlink(); skill.parent.rmdir()
        await turn('skill-after-remove')
        # The old conversation remains in the request, so check the native
        # catalog directly rather than searching all earlier message content.
        catalog=await session.call('skills/list',{'cwds':[str(workspace)],'forceReload':False})
        names=[item['name'] for group in catalog['data'] for item in group['skills']]
        if 'fixture-added' in names or session.thread!=thread:
            raise RuntimeError('The same native session retained a removed skill')
    finally:
        await session.close(); await runner.cleanup()


def qualify(binary):
    binary = Path(binary).resolve(strict=True)
    verify_version(binary)
    with tempfile.TemporaryDirectory(prefix='maple-native-skills-') as temporary:
        root = Path(temporary)
        home = root / 'home'
        home.mkdir(mode=0o700)
        codex_home = home / 'codex'
        codex_home.mkdir(mode=0o700)
        workspace = root / 'workspace'
        workspace.mkdir()
        environment = {'HOME': str(home), 'CODEX_HOME': str(codex_home),
                       'PATH': f'{binary.parent}:/usr/bin:/bin', 'LANG': 'C.UTF-8',
                       'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null',
                       'GIT_TERMINAL_PROMPT': '0', 'GIT_ALLOW_PROTOCOL': 'file'}

        def git(directory, *args):
            return subprocess.run(['/usr/bin/git', '-C', str(directory), '-c', 'user.name=Fixture',
                '-c', 'user.email=fixture@example.org', '-c', 'commit.gpgsign=false',
                '-c', 'core.hooksPath=/dev/null', *args], env=environment, check=True,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30).stdout

        git(workspace, 'init', '-q')
        expected = {}
        for repository, skill in SOURCES:
            source = root / ('source-' + repository)
            source.mkdir()
            git(source, 'init', '-q')
            path = source / 'skills' / skill / 'SKILL.md'
            path.parent.mkdir(parents=True)
            path.write_text(f'---\nname: {skill}\ndescription: Synthetic skill fixture.\n---\n\nFixture.\n',
                            encoding='utf-8')
            git(source, 'add', 'skills')
            git(source, 'commit', '-qm', 'Synthetic fixture skill')
            submodule = '.agents/sources/' + repository
            git(workspace, '-c', 'protocol.file.allow=always', 'submodule', 'add', '-q', str(source), submodule)
            expected[skill] = (workspace / submodule / 'skills' / skill / 'SKILL.md').resolve(strict=True)
        git(workspace, 'add', '.gitmodules', '.agents/sources')
        git(workspace, 'commit', '-qm', 'Synthetic workspace submodules')
        for repository, _ in SOURCES:
            status = git(workspace, 'submodule', 'status', '--', '.agents/sources/' + repository)
            if not status.startswith(b' '): raise RuntimeError('Fixture submodule is not initialized')

        discovery = workspace / '.agents' / 'skills'
        discovery.mkdir()
        process = subprocess.Popen([str(binary), 'app-server', '--listen', 'stdio://'], cwd=workspace,
            env=environment, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            start_new_session=True)
        try:
            pending = bytearray()
            response(process, 1, 'initialize', {'clientInfo': {'name': 'maple-skill-qualification',
                     'title': 'Maple skill qualification', 'version': '1'}}, pending)
            process.stdin.write(b'{"method":"initialized","params":{}}\n')
            process.stdin.flush()

            def scan(identifier):
                result = response(process, identifier, 'skills/list',
                                  {'cwds': [str(workspace)], 'forceReload': True}, pending)
                entries = result.get('data')
                if not isinstance(entries, list) or len(entries) != 1 or entries[0].get('errors'):
                    raise RuntimeError('Native skill scan reported an error')
                return [item for item in entries[0]['skills'] if item['name'].startswith('fixture-')]

            (discovery / SOURCES[0][0]).symlink_to('../sources/' + SOURCES[0][0], target_is_directory=True)
            first = scan(2)
            if [item['name'] for item in first] != [SOURCES[0][1]]:
                raise RuntimeError('Initial repository link was not discovered')
            for repository, _ in SOURCES[1:]:
                (discovery / repository).symlink_to('../sources/' + repository, target_is_directory=True)
            found = scan(3)
            if {item['name'] for item in found} != set(expected) or len(found) != len(expected):
                raise RuntimeError('Native discovery did not return each linked skill exactly once')
            for item in found:
                if not item['enabled'] or Path(item['path']).resolve(strict=True) != expected[item['name']]:
                    raise RuntimeError('Discovered skill does not point to its submodule')
        finally:
            # Keep the child identity pinned until the whole fixture group is stopped.
            os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=10)
            process.stdin.close()
            process.stdout.close()
        asyncio.run(qualify_live_session(binary,root,workspace,environment))
    print('Native Codex discovered all three synthetic skills through linked Git submodules.')
    print('A forced native rescan discovered links added after the first scan.')
    print('One native session discovered an added and updated skill, then removed it from the catalog.')
    print('No external network, real repositories, protected PRs or live Slack session were used.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', help='Pinned native Codex executable')
    qualify(parser.parse_args().binary)
