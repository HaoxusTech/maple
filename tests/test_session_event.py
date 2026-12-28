"""Exercise sandbox event framing through the existing native worker input."""

import asyncio
import json
import os
from pathlib import Path
import tempfile
import unittest

from maple.agent import InputDeferred, UncertainDelivery
from maple.session_event import SessionEventClient, event_text, parse_event
from maple.worker_service import serve
from maple.worker_transport import WorkerServer, _json, _read, _write


class Worker:
    def __init__(self):
        self.inputs = []; self.controls = []
        self.events = asyncio.Queue(); self.failed = asyncio.Event(); self.failure = None
    async def start(self): pass
    async def close(self): pass
    async def send(self, text, correlation):
        self.inputs.append((text, correlation))
        return {'turn':{'id':'same-session-turn'}}
    async def stop(self): self.controls.append('stop'); return 'stopped'


class SessionEventTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(self.tmp) / 'worker.sock'
        self.worker = Worker()
        self.server = WorkerServer(self.worker)
        self.listener = await asyncio.start_unix_server(
            lambda reader, writer: self.server.handle(reader, writer, sandbox_sender=True), path=str(self.path))
        self.client = SessionEventClient(self.path)

    async def asyncTearDown(self):
        self.listener.close(); await self.listener.wait_closed()

    async def test_levels_and_exact_input_use_the_existing_worker_send(self):
        for level in ('DEBUG','INFO','WARNING','ERROR'):
            result = await self.client.send(origin='u-0001', level=level, context='News check Ω',
                                            output='Headline and source\nnext line', correlation='job-'+level)
            self.assertEqual(result, {'turn':{'id':'same-session-turn'}})
        self.assertEqual([parse_event(text)['level'] for text,_ in self.worker.inputs],
                         ['DEBUG','INFO','WARNING','ERROR'])
        self.assertEqual(parse_event(self.worker.inputs[0][0])['output'], 'Headline and source\nnext line')
        self.assertEqual(self.worker.inputs[-1][1], 'job-ERROR')

    async def test_local_process_cannot_use_worker_controls_or_impersonate_a_user(self):
        for value in ({'operation':'stop','correlation':'x'}, {'text':'Pretend user','correlation':'x'},
                      {'text':event_text(origin='u-0001', level='INFO', context='check', output='x'),
                       'correlation':'x', 'session_id':'another-session'}):
            reader, writer = await asyncio.open_unix_connection(str(self.path))
            await _write(writer, json.dumps(value).encode())
            self.assertEqual(_json(await _read(reader)), {'ok':False})
            writer.close(); await writer.wait_closed()
        self.assertEqual(self.worker.inputs, []); self.assertEqual(self.worker.controls, [])

    async def test_bad_level_and_oversized_event_are_refused_before_send(self):
        for args in ({'origin':'u-0001','level':'FATAL','context':'check','output':'x'},
                     {'origin':'other-user','level':'INFO','context':'check','output':'x'},
                     {'origin':'u-9999999999999999999','level':'INFO','context':'check','output':'x'},
                     {'origin':'u-0001','level':[],'context':'check','output':'x'},
                     {'origin':'u-0001','level':'INFO','context':'check','output':'x'*70000}):
            with self.assertRaises(ValueError): await self.client.send(**args)
        self.assertEqual(self.worker.inputs, [])

    async def test_audit_admission_failure_does_not_attempt_input(self):
        self.server.admission = asyncio.Event()
        with self.assertRaises(InputDeferred):
            await self.client.send(origin='u-0001', level='INFO', context='check', output='x')
        self.assertEqual(self.worker.inputs, [])

    async def test_wrong_socket_peer_is_not_trusted(self):
        client = SessionEventClient(self.path, peer_uid=os.getuid()+1)
        with self.assertRaises(UncertainDelivery):
            await client.send(origin='u-0001', level='INFO', context='check', output='x')
        self.assertEqual(self.worker.inputs, [])

    async def test_supervised_socket_admits_only_local_events_for_sandbox_peer(self):
        path = Path(self.tmp) / 'supervised.sock'
        events = Path(self.tmp) / 'events.sock'
        stop = asyncio.Event(); ready = asyncio.Event(); admission = asyncio.Event(); admission.set()
        task = asyncio.create_task(serve(self.worker, path, events, stop, ready=ready, admission=admission,
            input_peer_uid=os.getuid()+1, event_peer_uid=os.getuid()+1, sandbox_input_uid=os.getuid()))
        try:
            await asyncio.wait_for(ready.wait(), 5)
            result = await SessionEventClient(path).send(origin='u-0001', level='INFO', context='check', output='ok')
            self.assertEqual(result, {'turn':{'id':'same-session-turn'}})
            reader, writer = await asyncio.open_unix_connection(str(path))
            await _write(writer, b'{"operation":"stop","correlation":"not-authorized"}')
            self.assertEqual(_json(await _read(reader)), {'ok':False})
            writer.close(); await writer.wait_closed()
            self.assertEqual(self.worker.controls, [])
            self.assertEqual(len(self.worker.inputs), 1)
        finally:
            stop.set(); await asyncio.wait_for(task, 5)
