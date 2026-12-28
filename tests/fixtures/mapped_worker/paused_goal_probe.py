"""Real pinned NativeSession recovery with a synthetic paused goal and local model."""
import asyncio
import json
import os
from pathlib import Path
import sys
import tempfile

from aiohttp import web
from maple.live import NativeSession


async def qualify(manifest, *, expect_failure=False):
    requests = []
    async def model(request):
        body = await request.json()
        requests.append(body)
        event = {'type': 'response.completed', 'response': {
            'id': 'paused-goal-fixture', 'object': 'response', 'status': 'completed',
            'model': 'offline-test', 'output': [],
            'usage': {'input_tokens': 1, 'output_tokens': 1, 'total_tokens': 2}}}
        return web.Response(text='data: ' + json.dumps(event) + '\n\n',
                            content_type='text/event-stream')
    app = web.Application()
    app.router.add_post('/v1/responses', model)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, '127.0.0.1', 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    try:
        with tempfile.TemporaryDirectory(prefix='maple-paused-goal-') as temporary:
            root = Path(temporary)
            home, work = root/'home', root/'work'
            home.mkdir(mode=0o700)
            work.mkdir()
            (home/'config.toml').write_text(
                'model_provider = "fixture"\nmodel = "offline-test"\n'
                '[model_providers.fixture]\nname = "Fixture"\n'
                f'base_url = "http://127.0.0.1:{port}/v1"\nwire_api = "responses"\n'
                'requires_openai_auth = false\n'
                f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n')
            def create():
                return NativeSession('/codex/bin/codex', work, root/'state', home,
                    environment={'HOME': str(root), 'PATH': '/codex/bin:/usr/bin:/bin',
                                 'LANG': 'C.UTF-8'}, model='offline-test',
                    approved_skills_directory='/approved-skills',
                    approved_skills_manifest_sha256=manifest, approved_skills_uid=0)
            native = create()
            try:
                await native.start()
                thread = native.thread
                assert native.yolo_confirmed()
                seeded = await native.send('Materialize this synthetic conversation.', 'fixture-seed')
                async with asyncio.timeout(45):
                    while seeded['turn']['id'] not in native.finished:
                        await asyncio.sleep(.02)
                assert len(requests) == 1
                requests.clear()
                await native.call('thread/goal/set', {
                    'threadId': thread, 'objective': 'Synthetic paused goal: never run during resume.',
                    'status': 'paused'})
                before = await native.call('thread/goal/get', {'threadId': thread})
                assert before['goal']['status'] == 'paused'
                assert not requests
                await native.close()
                native = create()
                try:
                    await native.start()
                except Exception:
                    receipt = json.loads((root/'state/binding-failure.json').read_text())
                    if not expect_failure:
                        print(json.dumps({'startup_failure': {k: receipt.get(k) for k in
                            ['phase', 'error', 'guard_state', 'frame_complete']},
                            'recognized_goal_prompt': NativeSession.resume_goal_prompt(receipt['screen']),
                            'synthetic_menu_lines': [line for line in receipt['screen'].splitlines()
                                if any(word in line for word in ['Resume paused goal?', 'Resume goal',
                                                                'Leave paused', 'enter select'])]}), flush=True)
                        raise
                    assert receipt['phase'] == 'displayed native Session ID'
                    assert 'Resume paused goal?' in receipt['screen']
                    assert receipt['thread'] == thread and not requests
                    print(json.dumps({'baseline_reproduced': True, 'same_thread': True,
                                      'failure_phase': receipt['phase'], 'model_requests': 0}), flush=True)
                    return
                assert not expect_failure, 'Baseline unexpectedly started'
                assert native.thread == thread and native.yolo_confirmed()
                assert await native.call('thread/goal/get', {'threadId': thread}) == before
                assert not requests, 'Startup resumed goal work'
                result = await native.send('Answer this new synthetic request only.', 'fixture-after-resume')
                turn = result['turn']['id']
                async with asyncio.timeout(45):
                    while turn not in native.finished:
                        await asyncio.sleep(.02)
                assert len(requests) == 1 and 'Answer this new synthetic request only.' in json.dumps(requests[0])
                after = await native.call('thread/goal/get', {'threadId': thread})
                assert after['goal']['status'] == 'paused'
                assert after['goal']['objective'] == before['goal']['objective']
                print(json.dumps({'passed': True, 'same_thread': True, 'full_access': True,
                    'goal_record_unchanged_at_resume': True, 'goal_still_paused_after_new_request': True,
                    'unsolicited_model_requests': 0, 'new_request_model_calls': len(requests)}), flush=True)
            finally:
                await native.close()
    finally:
        await runner.cleanup()


if __name__ == '__main__':
    asyncio.run(qualify(sys.argv[1], expect_failure='--expect-failure' in sys.argv[2:]))
