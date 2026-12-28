"""Qualify native final-answer observations with the real pinned Codex TUI.

Run inside the network-disabled qualification container with the pinned Codex
binary mounted read-only. Model responses and audit are local test fixtures;
this does not establish deployed isolation or a real Slack journey.
"""

import argparse
import asyncio
import base64
import json
import shlex
from pathlib import Path
import tempfile

from aiohttp import web

from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.agent import ControlRefused
from maple.live import NativeSession
from maple.worker_events import WorkerEventClient, is_native_user_observation, is_tool_observation
from maple.worker_service import serve
from maple.worker_transport import WorkerClient


ANSWER = 'Fixture answer Ω'
PROGRESS = 'Checking the fixture.'


def response_events(*, with_progress=False, progress_phase='commentary'):
    """A first-party Responses stream with a completed assistant message."""
    part = {'type':'output_text', 'text':ANSWER, 'annotations':[], 'logprobs':[]}
    item = {'id':'msg_fixture', 'type':'message', 'role':'assistant', 'status':'completed', 'content':[part]}
    response = {'id':'response_fixture', 'object':'response', 'status':'completed', 'model':'offline-test',
                'output':[item], 'usage':{'input_tokens':1, 'output_tokens':1, 'total_tokens':2}}
    yield {'type':'response.created', 'response':{**response, 'status':'in_progress', 'output':[]}}
    if with_progress:
        progress_part = {'type':'output_text', 'text':PROGRESS, 'annotations':[], 'logprobs':[]}
        progress_item = {'id':'msg_progress', 'type':'message', 'role':'assistant', 'status':'completed',
                         'phase':progress_phase, 'content':[progress_part]}
        yield {'type':'response.output_item.added', 'output_index':0,
               'item':{**progress_item, 'status':'in_progress', 'content':[]}}
        yield {'type':'response.content_part.added', 'item_id':'msg_progress', 'output_index':0, 'content_index':0,
               'part':{**progress_part, 'text':''}}
        yield {'type':'response.output_text.delta', 'item_id':'msg_progress', 'output_index':0, 'content_index':0,
               'delta':PROGRESS, 'logprobs':[]}
        yield {'type':'response.output_text.done', 'item_id':'msg_progress', 'output_index':0, 'content_index':0,
               'text':PROGRESS, 'logprobs':[]}
        yield {'type':'response.content_part.done', 'item_id':'msg_progress', 'output_index':0, 'content_index':0,
               'part':progress_part}
        yield {'type':'response.output_item.done', 'output_index':0, 'item':progress_item}
    index = int(with_progress)
    yield {'type':'response.output_item.added', 'output_index':index,
           'item':{**item, 'status':'in_progress', 'content':[]}}
    yield {'type':'response.content_part.added', 'item_id':item['id'], 'output_index':index, 'content_index':0,
           'part':{**part, 'text':''}}
    yield {'type':'response.output_text.delta', 'item_id':item['id'], 'output_index':index, 'content_index':0,
           'delta':ANSWER, 'logprobs':[]}
    yield {'type':'response.output_text.done', 'item_id':item['id'], 'output_index':index, 'content_index':0,
           'text':ANSWER, 'logprobs':[]}
    yield {'type':'response.content_part.done', 'item_id':item['id'], 'output_index':index, 'content_index':0,
           'part':part}
    yield {'type':'response.output_item.done', 'output_index':index, 'item':item}
    yield {'type':'response.completed', 'response':{**response,
           'output':[progress_item, item] if with_progress else [item]}}


def command_events(*, coding=False, streaming=False):
    """Ask the real native worker to execute a harmless local fixture command."""
    if coding:
        edit = ('from pathlib import Path; p=Path("fixture_app.py"); '
                'p.write_text(p.read_text().replace("a - b", "a + b"))')
        command = 'python3 -c ' + shlex.quote(edit) + ' && python3 -m unittest -v fixture_test'
    elif streaming:
        command="python3 -u -c " + shlex.quote(
            "import time; print('first',flush=True); time.sleep(.15); "
            "print('second',flush=True); time.sleep(.15); print('third',flush=True)")
    else:
        command = "printf 'observed fixture output\\n'"
    arguments=json.dumps({'cmd':command})
    item={'id':'call_item_fixture','type':'function_call','name':'exec_command',
          'call_id':'call_fixture','arguments':arguments,'status':'completed'}
    response={'id':'response_tool_fixture','object':'response','status':'completed',
              'model':'offline-test','output':[item],
              'usage':{'input_tokens':1,'output_tokens':1,'total_tokens':2}}
    yield {'type':'response.created','response':{**response,'status':'in_progress','output':[]}}
    yield {'type':'response.output_item.added','output_index':0,
           'item':{**item,'status':'in_progress','arguments':''}}
    yield {'type':'response.function_call_arguments.delta','item_id':item['id'],'output_index':0,'delta':arguments}
    yield {'type':'response.function_call_arguments.done','item_id':item['id'],'output_index':0,'arguments':arguments}
    yield {'type':'response.output_item.done','output_index':0,'item':item}
    yield {'type':'response.completed','response':response}


async def check_controls(inputs, requests, first):
    from maple.agent import ControlRefused

    async def wait_for(predicate):
        async with asyncio.timeout(20):
            while not predicate():
                await asyncio.sleep(.05)

    await inputs.send('Can you help me write a short invitation for dinner on Friday?', 'initial')
    await wait_for(lambda: requests)
    snapshot = await inputs.worker_snapshot('before')
    assert snapshot.pop('status') == 'active' and snapshot['turn']
    correction = 'Actually, make it Saturday.'
    steered = await inputs.direct_turn('correction', text=correction, **snapshot)
    assert steered['turnId'] == snapshot['turn']
    first.set()
    await wait_for(lambda: any(correction in json.dumps(request['input']) for request in requests))
    await inputs.direct_turn('interrupt', **snapshot)
    async with asyncio.timeout(10):
        while await inputs.thread_status('after') != 'idle':
            await asyncio.sleep(.05)
    try:
        await inputs.direct_turn('stale', text=correction, **snapshot)
    except ControlRefused:
        print('Real Codex received steering, returned to idle after cancellation and refused stale steering.')
    else:
        raise AssertionError('An expired turn accepted a correction')


async def qualify(binary, *, controls=False, with_tool=False, with_coding=False, with_streaming_tool=False, progress_phase='commentary'):
    requests=[]
    first = asyncio.Event()
    async def provider(request):
        request_body=await request.json(); requests.append(request_body)
        if controls:
            if len(requests) == 1:
                await first.wait()
                if stop.is_set():
                    return web.Response(status=503)
            else:
                await stop.wait()
                return web.Response(status=503)
        response = web.StreamResponse(headers={'Content-Type':'text/event-stream'})
        await response.prepare(request)
        events=(command_events(coding=with_coding,streaming=with_streaming_tool)
                if (with_tool or with_coding or with_streaming_tool) and len(requests)==1
                else response_events(with_progress=True,progress_phase=progress_phase))
        for event in events:
            await response.write(('data: '+json.dumps(event, ensure_ascii=True)+'\n\n').encode())
        await response.write_eof()
        return response

    app = web.Application(); app.router.add_post('/v1/responses', provider)
    runner = web.AppRunner(app); await runner.setup()
    site = web.TCPSite(runner, '127.0.0.1', 0); await site.start()
    port = site._server.sockets[0].getsockname()[1]
    binary = Path(binary).resolve(strict=True)
    try:
        with tempfile.TemporaryDirectory(prefix='maple-native-events-', dir=Path.home()) as temporary:
            root = Path(temporary); home = root/'home'; work = root/'work'
            home.mkdir(mode=0o700); work.mkdir()
            if with_coding:
                (work/'fixture_app.py').write_text('def add(a, b):\n    return a - b\n')
                (work/'fixture_test.py').write_text(
                    'import unittest\nfrom fixture_app import add\n'
                    'class AdditionTest(unittest.TestCase):\n'
                    '    def test_positive(self): self.assertEqual(add(2, 3), 5)\n'
                    '    def test_negative(self): self.assertEqual(add(-4, 3), -1)\n')
            (home/'config.toml').write_text('model_provider = "maple"\nmodel = "offline-test"\n'
                '[model_providers.maple]\nname = "Maple"\n'+f'base_url = "http://127.0.0.1:{port}/v1"\n'
                'wire_api = "responses"\nrequires_openai_auth = false\n'
                +f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n')
            env = {'HOME':str(root), 'PATH':f'{binary.parent}:/usr/bin:/bin', 'LANG':'C.UTF-8'}
            session = NativeSession(binary, work, root/'state', home, environment=env)
            journal = AuditJournal(root/'audit'); audit = AuditLatch(journal)
            stop = asyncio.Event(); service = None
            try:
                service = asyncio.create_task(serve(session, root/'worker.sock', root/'events.sock', stop,
                                                    socket_state_directory=root/'socket-state'))
                async with asyncio.timeout(40):
                    while not (root/'worker.sock').exists() or not (root/'events.sock').exists():
                        if service.done(): await service
                        await asyncio.sleep(.05)
                inputs = WorkerClient(root/'worker.sock', audit)
                events = WorkerEventClient(root/'events.sock', audit, principal='fixture@example.org')
                if controls:
                    await check_controls(inputs, requests, first)
                    return
                original_input='Fix the addition bug and run the fixture tests.' if with_coding else 'Fixture input'
                await inputs.send(original_input,'fixture-correlation')
                progress_seen = False; activity=[]; activity_events=[]; native_user=None
                async with asyncio.timeout(40):
                    while True:
                        event = await events.next()
                        if event['event']['type'] == 'progress':
                            assert event['event']['text'] == PROGRESS
                            progress_seen = True
                        if event['event']['type'] == 'tool_activity':
                            activity.append(event['event']); activity_events.append(event)
                        if event['event']['type'] == 'native_user_input': native_user=event['event']
                        if event['event']['type'] == 'final_answer':
                            assert event['event']['text'] == ANSWER
                            assert await events.next() == event
                            await events.ack(event['id'])
                            break
                        await events.ack(event['id'])
                assert progress_seen
                assert is_native_user_observation(native_user) and 'native_wire_base64' in native_user
                assert any(part.get('text')==original_input for part in native_user['params']['item']['content'])
                original_wire=json.loads(base64.b64decode(native_user['native_wire_base64']))
                assert original_wire['params']==native_user['params']
                print('Real Codex user-message observation and native wire reached the audited worker event path.')
                if with_tool or with_coding or with_streaming_tool:
                    assert len(requests)>=2 and any(tool.get('name')=='exec_command' for tool in requests[0]['tools'])
                    if with_coding:
                        assert 'Fix the addition bug and run the fixture tests.' in json.dumps(requests[0])
                    commands=[event for event in activity if event['method'] in ('item/started','item/completed')
                              and event['params']['item'].get('type')=='commandExecution']
                    assert {event['method'] for event in commands}=={'item/started','item/completed'}
                    completed=next(event for event in commands if event['method']=='item/completed')
                    assert is_tool_observation(completed) and 'native_wire_base64' in completed
                    original=json.loads(base64.b64decode(completed['native_wire_base64']))
                    assert original['method']==completed['method'] and original['params']==completed['params']
                    output=completed['params']['item'].get('aggregatedOutput','')
                    if with_coding:
                        assert 'fixture_test' in completed['params']['item']['command']
                        assert 'Ran 2 tests' in output and 'OK' in output
                        assert (work/'fixture_app.py').read_text()=='def add(a, b):\n    return a + b\n'
                    elif with_streaming_tool:
                        assert 'first' in output and 'second' in output and 'third' in output
                    else:
                        assert 'printf' in completed['params']['item']['command']
                        assert 'observed fixture output' in output
                    assert completed['params']['item']['exitCode']==0
                    deltas=[event for event in activity if event['method']=='item/commandExecution/outputDelta']
                    print('Native command output delta events observed:',len(deltas))
                    if with_tool:
                        if deltas: raise RuntimeError('Fixture emitted deltas; completion-only qualification did not run')
                    if with_streaming_tool:
                        if len(deltas)<2: raise RuntimeError('Fixture did not emit enough output deltas to test retention')
                    observations=[json.loads(base64.b64decode(json.loads(raw)['raw_base64'])).get('event')
                                  for (raw,) in journal.db.execute("SELECT raw FROM observations "
                                                                   "WHERE kind='worker_event_response'")]
                    assert completed in observations
                    print('Real Codex local command start, completion and output reached the audited worker event path.')
                    if with_coding: print('The scripted coding fixture repaired the file and passed both Python tests.')
                rows = [row[0] for row in journal.db.execute('SELECT kind FROM observations ORDER BY sequence')]
                assert 'worker_event_response' in rows and 'worker_transport_response' in rows
                async with asyncio.timeout(20):
                    while session.active is not None: await asyncio.sleep(.05)
                previous = session.thread
                marker = work/'fixture-marker'; marker.write_text('retained')
                assert await inputs.control('stop', 'fixture-stop') == 'Nothing is running.'
                try:
                    await inputs.control('clear', 'fixture-clear')
                except ControlRefused as error:
                    if 'Use the native terminal to clear' not in str(error): raise
                else:
                    raise RuntimeError('Unsafe remote clear was accepted')
                assert session.thread == previous and session.yolo_confirmed() and marker.read_text() == 'retained'
                if with_coding: assert (work/'fixture_app.py').read_text()=='def add(a, b):\n    return a + b\n'
                print('Real Codex worker service returned audited progress and final events; unacknowledged redelivery matched.')
                print('Audited stop and refused unguarded clear retained the worktree and native YOLO settings.')
                print('Fixture only: no live Slack, hosted model, restart recovery or deployed isolation was tested.')
            finally:
                first.set()
                stop.set()
                try:
                    if service is not None: await asyncio.wait_for(service, 20)
                finally:
                    await journal.close()
    finally:
        await runner.cleanup()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument('binary')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--controls',action='store_true')
    mode.add_argument('--with-tool',action='store_true')
    mode.add_argument('--with-coding',action='store_true')
    mode.add_argument('--with-streaming-tool',action='store_true')
    parser.add_argument('--progress-phase',choices=('commentary','partial_answer'),default='commentary')
    args=parser.parse_args()
    asyncio.run(qualify(args.binary,controls=args.controls,with_tool=args.with_tool,with_coding=args.with_coding,
                        with_streaming_tool=args.with_streaming_tool,progress_phase=args.progress_phase))
