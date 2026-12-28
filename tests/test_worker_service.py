"""Supervision checks for the native worker service."""

import asyncio
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

from maple.agent import ControlRefused, NativeError, UncertainDelivery
from maple.audit_latch import AuditLatch
from maple.live import NativeSession
from maple.worker_events import WorkerEventClient
from maple.worker_service import serve
from maple.worker_transport import WorkerClient


class Audit:
    async def record(self, kind, raw): pass


class Worker:
    def __init__(self):
        self.events = asyncio.Queue(); self.failed = asyncio.Event(); self.failure = None
        self.started = self.closed = False
    async def start(self): self.started = True
    async def close(self): self.closed = True
    async def send(self, text, correlation): return {'turn':{'id':correlation}, 'text':text}


@unittest.skipUnless(hasattr(asyncio, 'start_unix_server'), 'Unix sockets required')
class WorkerServiceTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = self.enterContext(tempfile.TemporaryDirectory()); self.root = Path(self.temporary)
        self.worker = Worker(); self.stop = asyncio.Event()
        self.input, self.events = self.root/'input.sock', self.root/'events.sock'

    async def wait_for_sockets(self):
        async with asyncio.timeout(3):
            while not self.input.exists() or not self.events.exists(): await asyncio.sleep(.01)

    async def test_service_exposes_both_sockets_and_closes_on_stop(self):
        task = asyncio.create_task(serve(self.worker, self.input, self.events, self.stop))
        try:
            await self.wait_for_sockets()
            audit = AuditLatch(Audit())
            result = await WorkerClient(self.input, audit).send('exact Ω', 'turn-1')
            self.assertEqual(result['text'], 'exact Ω')
            self.worker.events.put_nowait(('turn/started', {'turn':{'id':'turn-1'}}))
            source = WorkerEventClient(self.events, audit, principal='fixture@example.org')
            event = await source.next(); self.assertEqual(event['event']['turn_id'], 'turn-1')
            await source.ack(event['id'])
            self.stop.set(); await asyncio.wait_for(task, 3)
            self.assertTrue(self.worker.closed)
        finally:
            if not task.done(): task.cancel(); await asyncio.gather(task, return_exceptions=True)

    async def test_terminal_control_is_disabled_by_default(self):
        async def status(): return {'generation':'fixture'}
        self.worker.terminal_status=status
        task=asyncio.create_task(serve(self.worker,self.input,self.events,self.stop))
        try:
            await self.wait_for_sockets()
            with self.assertRaises(UncertainDelivery):
                await WorkerClient(self.input,AuditLatch(Audit())).terminal_attach('fixture','disabled')
        finally:
            self.stop.set(); await asyncio.wait_for(task,3)

    async def test_governance_worker_cannot_enable_terminal_control(self):
        admission=asyncio.Event(); admission.set()
        with self.assertRaises(ValueError):
            await serve(self.worker,self.input,self.events,self.stop,governance_events=True,terminal_control=True,
                        input_peer_uid=os.getuid(),admission=admission)
        self.assertFalse(self.worker.started)

    async def test_terminal_control_requires_a_peer_and_audit_admission(self):
        with self.assertRaises(ValueError):
            await serve(self.worker,self.input,self.events,self.stop,terminal_control=True)
        self.assertFalse(self.worker.started)

    @unittest.skipUnless(os.geteuid()==0,'root required to exercise distinct Unix identities')
    async def test_input_and_events_accept_only_their_configured_peer(self):
        ingress,collector,group=10001,10002,10010
        self.root.chmod(0o755); received=[]
        async def send(text,correlation):
            received.append(text); return {'turn':{'id':correlation}}
        self.worker.send=send; ready=asyncio.Event()
        task=asyncio.create_task(serve(self.worker,self.input,self.events,self.stop,
            socket_state_directory=self.root/'state',socket_gid=group,input_peer_uid=ingress,
            event_peer_uid=collector,ready=ready))
        def identity(uid):
            def change(): os.setgroups([group]); os.setgid(group); os.setuid(uid)
            return change
        program='''import json,socket,struct,sys\ns=socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect(sys.argv[1])\npayload=json.dumps({'text':'fixture','correlation':'test'} if sys.argv[2]=='input' else {'operation':'probe'}).encode()\ntry:\n s.sendall(struct.pack('!I',len(payload))+payload); h=s.recv(4); print('accepted' if h else 'closed')\nexcept (ConnectionResetError,BrokenPipeError): print('closed')'''
        try:
            await asyncio.wait_for(ready.wait(),5)
            for path,kind,allowed,denied in ((self.input,'input',ingress,collector),
                                             (self.events,'events',collector,ingress)):
                for uid,expected in ((allowed,b'accepted\n'),(denied,b'closed\n')):
                    peer=await asyncio.create_subprocess_exec(sys.executable,'-c',program,str(path),kind,
                        stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,preexec_fn=identity(uid))
                    output,error=await asyncio.wait_for(peer.communicate(),5)
                    self.assertEqual((peer.returncode,output,error),(0,expected,b''))
            self.assertEqual(received,['fixture'])
        finally:
            self.stop.set(); await asyncio.wait_for(task,5)

    async def test_native_failure_stops_service(self):
        task = asyncio.create_task(serve(self.worker, self.input, self.events, self.stop))
        await self.wait_for_sockets()
        self.worker.failure = 'fixture native failure'; self.worker.failed.set()
        with self.assertRaisesRegex(NativeError, 'fixture native failure'): await asyncio.wait_for(task, 3)
        self.assertTrue(self.worker.closed)

    async def test_existing_or_equal_paths_fail_before_start(self):
        with self.assertRaises(ValueError): await serve(self.worker, self.input, self.input, self.stop)
        self.input.touch()
        with self.assertRaises(ValueError): await serve(self.worker, self.input, self.events, self.stop)
        self.assertFalse(self.worker.started)

    async def test_crash_recovers_recorded_sockets_and_fences_a_second_service(self):
        state = self.root/'socket-state'
        program = '''
import asyncio, sys
from pathlib import Path
from maple.worker_service import serve
class Worker:
    def __init__(self):
        self.events = asyncio.Queue(); self.failed = asyncio.Event(); self.failure = None
    async def start(self): pass
    async def close(self): pass
    async def send(self, text, correlation): return {'text':text}
asyncio.run(serve(Worker(), sys.argv[1], sys.argv[2], asyncio.Event(), socket_state_directory=sys.argv[3]))
'''
        process = await asyncio.create_subprocess_exec(sys.executable, '-c', program,
                  str(self.input), str(self.events), str(state))
        try:
            async with asyncio.timeout(5):
                while not all((state/name/'checkbox-socket.json').is_file() for name in ('input','events')):
                    if process.returncode is not None: self.fail('first worker exited before startup')
                    await asyncio.sleep(.02)
            with self.assertRaises(BlockingIOError):
                await serve(self.worker, self.input, self.events, self.stop, socket_state_directory=state)
            self.assertFalse(self.worker.started)
            process.kill(); await process.wait()
            self.assertTrue(self.input.is_socket() and self.events.is_socket())
            task = asyncio.create_task(serve(self.worker, self.input, self.events, self.stop,
                                             socket_state_directory=state))
            try:
                async with asyncio.timeout(5):
                    while not self.worker.started or not self.events.is_socket():
                        if task.done(): await task
                        await asyncio.sleep(.02)
                result = await WorkerClient(self.input, AuditLatch(Audit())).send('after restart','turn-2')
                self.assertEqual(result['text'],'after restart')
                self.stop.set(); await asyncio.wait_for(task,5)
                self.assertFalse(os.path.lexists(self.input) or os.path.lexists(self.events))
            finally:
                if not task.done(): task.cancel(); await asyncio.gather(task, return_exceptions=True)
        finally:
            if process.returncode is None: process.kill(); await process.wait()

    async def test_unrecorded_socket_is_preserved(self):
        peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            peer.bind(str(self.input))
            with self.assertRaises(ValueError):
                await serve(self.worker,self.input,self.events,self.stop,socket_state_directory=self.root/'state')
            self.assertTrue(self.input.is_socket()); self.assertFalse(self.worker.started)
        finally: peer.close()

    async def test_selected_event_and_ack_recover_after_process_loss(self):
        state = self.root/'socket-state'
        program = '''
import asyncio, sys
from pathlib import Path
from maple.worker_service import serve
class Worker:
    def __init__(self):
        self.events=asyncio.Queue(); self.failed=asyncio.Event(); self.failure=None
    async def start(self):
        self.events.put_nowait(('item/completed',{'turnId':'turn-1','item':{
            'type':'agentMessage','phase':'final_answer','text':'fixture result'}}))
    async def close(self): pass
    async def send(self, text, correlation): return {'text':text}
async def main():
    root=Path(sys.argv[1]); await serve(Worker(),root/'input.sock',root/'events.sock',asyncio.Event(),
                                      socket_state_directory=root/'socket-state')
asyncio.run(main())
'''
        process=await asyncio.create_subprocess_exec(sys.executable,'-c',program,str(self.root))
        try:
            await self.wait_for_sockets()
            source=WorkerEventClient(self.events,AuditLatch(Audit()),principal='fixture@example.org')
            selected=await asyncio.wait_for(source.next(),3)
            self.assertEqual(selected['event']['text'],'fixture result')
            process.kill(); await process.wait()
            ready=asyncio.Event()
            task=asyncio.create_task(serve(self.worker,self.input,self.events,self.stop,
                                           socket_state_directory=state,ready=ready))
            try:
                await asyncio.wait_for(ready.wait(),5)
                self.assertEqual(await asyncio.wait_for(source.next(),3),selected)
                await source.ack(selected['id'])
                self.stop.set(); await asyncio.wait_for(task,5)
            finally:
                if not task.done(): task.cancel(); await asyncio.gather(task,return_exceptions=True)
            self.stop=asyncio.Event(); ready=asyncio.Event()
            task=asyncio.create_task(serve(Worker(),self.input,self.events,self.stop,
                                           socket_state_directory=state,ready=ready))
            try:
                await asyncio.wait_for(ready.wait(),5)
                await source.ack(selected['id'])
                self.stop.set(); await asyncio.wait_for(task,5)
            finally:
                if not task.done(): task.cancel(); await asyncio.gather(task,return_exceptions=True)
        finally:
            if process.returncode is None: process.kill(); await process.wait()

    async def test_event_spool_failure_stops_worker_service(self):
        ready=asyncio.Event()
        with patch('maple.worker_event_spool.WorkerEventSpool.save',side_effect=OSError('fixture failure')):
            task=asyncio.create_task(serve(self.worker,self.input,self.events,self.stop,
                                           socket_state_directory=self.root/'state',ready=ready))
            try:
                await asyncio.wait_for(ready.wait(),5)
                self.worker.events.put_nowait(('turn/started',{'turn':{'id':'turn-1'}}))
                source=WorkerEventClient(self.events,AuditLatch(Audit()),principal='fixture@example.org')
                with self.assertRaises((EOFError,ConnectionError)):
                    await asyncio.wait_for(source.next(),3)
                with self.assertRaisesRegex(NativeError,'event recovery failed'):
                    await asyncio.wait_for(task,5)
                self.assertTrue(self.worker.closed)
            finally:
                if not task.done(): task.cancel(); await asyncio.gather(task,return_exceptions=True)

    async def test_shutdown_closes_incomplete_clients(self):
        task = asyncio.create_task(serve(self.worker,self.input,self.events,self.stop,
                                          socket_state_directory=self.root/'state'))
        try:
            await self.wait_for_sockets()
            reader,writer = await asyncio.open_unix_connection(self.input)
            writer.write(b'\x00'); await writer.drain()
            await asyncio.sleep(.02)
            self.stop.set(); await asyncio.wait_for(task,5)
            self.assertEqual(await asyncio.wait_for(reader.read(),2),b'')
            writer.close(); await writer.wait_closed()
        finally:
            if not task.done(): task.cancel(); await asyncio.gather(task, return_exceptions=True)

    async def test_event_overflow_signals_supervisor(self):
        work = self.root/'work'; work.mkdir()
        session = NativeSession(sys.executable, work, self.root/'state', self.root/'home',
                                environment={'HOME':str(self.root), 'PATH':'/usr/bin:/bin'})
        session.events = asyncio.Queue(maxsize=1); session.ready.set()
        session.publish('first', {}); session.publish('second', {})
        self.assertTrue(session.failed.is_set())
        self.assertFalse(session.ready.is_set())
        self.assertIn('consumer stopped', session.failure)
        await session.close()

    async def test_native_prompt_observation_retains_its_original_wire(self):
        work=self.root/'work'; work.mkdir()
        session=NativeSession(sys.executable,work,self.root/'state',self.root/'home',
                              environment={'HOME':str(self.root),'PATH':'/usr/bin:/bin'})
        session.thread='thread-1'
        frame={'id':7,'method':'item/tool/requestUserInput','params':{
            'threadId':'thread-1','turnId':'turn-1','questions':[{'id':'q1','header':'Choice','question':'Which?'}]}}
        wire=json.dumps(frame,indent=2)+'\n'
        await session.observe(frame,native_wire=wire)
        method,params=session.events.get_nowait()
        self.assertEqual(method,'maple/prompt')
        self.assertEqual(params['params'],frame['params'])
        self.assertEqual(params.native_wire,wire)
        self.assertIn(params['token'],session.pending)
        await session.close()

    async def test_native_clear_refuses_busy_state_before_sending_a_key(self):
        work = self.root/'work'; work.mkdir()
        session = NativeSession(sys.executable, work, self.root/'state', self.root/'home',
                                environment={'HOME':str(self.root), 'PATH':'/usr/bin:/bin'})
        session.ensure_ready = lambda: None
        session.text = lambda: ''
        session.active = 'active-turn'
        class Terminal:
            def __init__(self): self.sent=[]
            def send(self, value): self.sent.append(value)
        terminal = Terminal(); session.terminal = terminal
        with self.assertRaisesRegex(ControlRefused,'No key was sent'):
            await session.clear()
        self.assertEqual(terminal.sent,[])
        session.terminal = None
        await session.close()
