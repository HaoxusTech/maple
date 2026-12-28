"""First-party checks for the local worker transport and uncertain delivery."""

import asyncio
import base64
import json
from pathlib import Path
import struct
import sys
import tempfile
import threading
import unittest
from types import MethodType
from unittest.mock import patch
from aiohttp import ClientError
import pyte

from maple.agent import ControlRefused, InputDeferred, UncertainDelivery
from maple.live import NativeSession
from maple.tui import Terminal
from maple.worker_transport import WorkerClient, WorkerServer


class Audit:
    def __init__(self): self.rows, self.fail = [], None
    async def record(self, kind, raw):
        if kind == self.fail: raise OSError('audit unavailable')
        self.rows.append((kind, json.loads(raw)))


class Worker:
    _persist_input_activity=NativeSession._persist_input_activity
    _record_input_activity=NativeSession._record_input_activity
    def __init__(self):
        self.inputs, self.controls, self.answers, self.error = [], [], [], False
        self.private_workspace=None
        self.input_files=[]
        self.managed_script=None
        self.enabled_optional_modules=None
        self.optional_profile=None
        self.optional_skill_guides=()
    async def send(self, text, correlation):
        self.inputs.append((text, correlation))
        if self.error: raise RuntimeError('native response lost')
        return {'accepted':True}
    async def clear(self): self.controls.append('clear'); return 'Conversation cleared.'
    async def stop(self): self.controls.append('stop'); return 'Stop requested.'
    async def answer(self,token,result):
        self.answers.append((token,result))
        if self.error: raise RuntimeError('native answer response lost')
        return 'Native question answered.'


@unittest.skipUnless(hasattr(asyncio, 'start_unix_server'), 'Unix sockets required')
class WorkerTransportTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(self.tmp) / 'worker.sock'
        self.audit, self.worker = Audit(), Worker()
        self.worker.directory=Path(self.tmp)
        self.worker.environment={'HOME':self.tmp}
        self.worker.input_boot_id='fixture'
        self.worker.last_input_activity_ns=0
        self.server = await WorkerServer(self.worker).listen(self.path)
        self.client = WorkerClient(self.path, self.audit)

    async def asyncTearDown(self):
        self.server.close(); await self.server.wait_closed()

    async def test_generated_attachment_reads_only_the_bound_message_directory(self):
        self.worker.thread='thread-1'; self.worker.input_lock=asyncio.Lock()
        self.worker.ensure_ready=lambda:None
        self.worker.workspace_attachment=MethodType(NativeSession.workspace_attachment,self.worker)
        root=Path(self.tmp)/'.maple'/'outgoing'/'u-0001'
        root.mkdir(parents=True)
        output=root/'generated.txt'
        output.write_bytes(b'unchanged report\x00\xff')
        result=await self.client.workspace_attachment(
            'u-0001','capture',expected_session='thread-1',generated=True)
        self.assertEqual(result,('generated.txt',b'unchanged report\x00\xff'))
        with self.assertRaises(ControlRefused):
            await self.client.workspace_attachment('u-0001','wrong-session',expected_session='thread-2',generated=True)
        self.assertIsNone(await self.client.workspace_attachment(
            'u-0002','another-request',expected_session='thread-1',generated=True))
        with self.assertRaises(ValueError):
            await self.client.workspace_attachment('../u-0001','traversal',expected_session='thread-1',generated=True)
        outside=Path(self.tmp)/'outside.txt'
        outside.write_bytes(b'outside the request')
        output.unlink()
        output.symlink_to(outside)
        self.assertIsNone(await self.client.workspace_attachment(
            'u-0001','linked-file',expected_session='thread-1',generated=True))

    async def test_thread_status_reads_the_native_session_through_audited_transport(self):
        self.worker.thread='thread-1'; self.worker.input_lock=asyncio.Lock()
        self.worker.ensure_ready=lambda:None
        async def call(method,params):
            self.assertEqual((method,params),('thread/read',{'threadId':'thread-1'}))
            return {'thread':{'id':'thread-1','status':{'type':'idle'}}}
        self.worker._call=call
        self.worker.thread_status=MethodType(NativeSession.thread_status,self.worker)
        self.assertEqual(await self.client.thread_status('recovery-status'),'idle')
        self.assertTrue(any(kind=='worker_transport_response' for kind,_ in self.audit.rows))

    async def test_control_targets_only_the_observed_native_turn(self):
        from unittest.mock import AsyncMock
        worker = self.worker
        worker.thread = 'thread-1'
        worker.active = 'turn-1'
        worker.serial_control = False
        worker.input_lock = asyncio.Lock()
        worker.ensure_ready = lambda: None
        worker.thread_status = MethodType(NativeSession.thread_status, worker)
        worker.stop = MethodType(NativeSession.stop, worker)
        worker.send = MethodType(NativeSession.send, worker)
        worker._call = AsyncMock(return_value={'thread':{'id':'thread-1','status':{'type':'active'}}})
        worker.call = AsyncMock(return_value={'turnId':'turn-1'})
        observed = await self.client.worker_snapshot('snapshot')
        self.assertEqual(observed.pop('status'), 'active')
        await self.client.direct_turn('correct', text='Use the second document.', **observed)
        method, params = worker.call.await_args.args
        self.assertEqual((method, params['expectedTurnId']), ('turn/steer', 'turn-1'))
        self.assertEqual(params['input'][0]['text'], 'Use the second document.')
        await self.client.direct_turn('cancel', **observed)
        self.assertEqual(worker.call.await_args.args, ('turn/interrupt', {'threadId':'thread-1','turnId':'turn-1'}))
        for worker.active in ('turn-2', None):
            for text in (None, 'Use the second document.'):
                with self.assertRaises(ControlRefused):
                    await self.client.direct_turn('obsolete', text=text, **observed)
        self.assertEqual(worker.call.await_count, 2)

    async def test_idle_only_schedule_input_cannot_steer_an_active_native_turn(self):
        self.worker.thread='thread-1'
        self.worker.active='active-turn'
        self.worker.pending={}
        self.worker.input_lock=asyncio.Lock()
        self.worker.ensure_ready=lambda:None
        self.worker.send=MethodType(NativeSession.send,self.worker)
        with self.assertRaisesRegex(InputDeferred,'Native work is active'):
            await self.client.send('scheduled','scheduled-active',expected_session='thread-1',idle_only=True)
        self.assertEqual(self.worker.last_input_activity_ns,0)

    async def test_approved_modules_reads_the_bound_native_catalog(self):
        from maple.approved_skills import MANIFEST

        root=Path(self.tmp)
        path='skills/menu/SKILL.md'
        base='skills/base/SKILL.md'
        enabled_base={'path':str(root/base),'enabled':True}
        skills=[{'path':str(root/path),'enabled':True},enabled_base]
        (root/MANIFEST).write_text(json.dumps({
            'files':[{'path':path},{'path':base}],
            'modules':{'menu':{'skills':[path],'approval':{'revision':'c'*40}}},
        }))
        self.worker.thread='thread-1'; self.worker.input_lock=asyncio.Lock()
        self.worker.ensure_ready=lambda:None
        self.worker.worktree=root
        self.worker.approved_skills_root=root/'skills'
        self.worker.approved_skills=(root,'b'*64,0)
        self.worker.approved_modules=MethodType(NativeSession.approved_modules,self.worker)
        async def call(method,params):
            self.assertEqual((method,params),('skills/list',{'cwds':[str(root)],'forceReload':True}))
            return {'data':[{'errors':[],'skills':skills}]}
        self.worker._call=call
        observed=await self.client.approved_modules('profile',expected_session='thread-1')
        self.assertEqual(observed,{'manifest_sha256':'b'*64,'modules':{'menu':'c'*40}})
        with self.assertRaises(ControlRefused):
            await self.client.approved_modules('wrong',expected_session='thread-2')
        skills.pop()
        self.assertEqual(await self.client.approved_modules('cached', expected_session='thread-1'), observed)
        # A replacement worker starts without the verified inventory cache.
        self.worker.optional_profile = None
        with self.assertRaises(UncertainDelivery):
            await self.client.approved_modules('missing-base',expected_session='thread-1')
        skills.append({**enabled_base,'enabled':False})
        with self.assertRaises(UncertainDelivery):
            await self.client.approved_modules('disabled-base',expected_session='thread-1')

    async def test_profile_switch_fences_ingress_until_the_connection_closes(self):
        busy=True
        async def confirm(session_id):
            self.assertEqual(session_id,'thread-1')
            return not busy
        self.worker.confirm_profile_switch_idle=confirm
        with self.assertRaises(ControlRefused):
            async with self.client.hold_for_profile_switch('busy',expected_session='thread-1'):
                self.fail('The busy worker granted a hold')
        self.assertEqual(await self.client.send('before','before'),{'accepted':True})
        busy=False
        async with self.client.hold_for_profile_switch('switch',expected_session='thread-1'):
            with self.assertRaises(InputDeferred):
                await self.client.send('during','during')
            with self.assertRaises(ControlRefused):
                async with self.client.hold_for_profile_switch('duplicate',expected_session='thread-1'):
                    self.fail('Two hosts held a switch at once')
            self.assertEqual(self.worker.inputs,[('before','before')])
        async with asyncio.timeout(2):
            while True:
                try:
                    await self.client.send('after','after')
                    break
                except InputDeferred:
                    await asyncio.sleep(0.01)
        self.assertEqual(self.worker.inputs,[('before','before'),('after','after')])

    async def test_workspace_guidance_is_bound_to_the_worker_and_native_session(self):
        first=Path(self.tmp)/'first'; second=Path(self.tmp)/'second'; first.mkdir(); second.mkdir()
        (first/'AGENTS.md').write_text('First workspace')
        (second/'AGENTS.md').write_text('Second workspace')
        self.worker.thread='thread-1'; self.worker.input_lock=asyncio.Lock()
        self.worker.ensure_ready=lambda:None; self.worker.worktree=first
        self.worker.workspace_guidance=MethodType(NativeSession.workspace_guidance,self.worker)
        other=Worker(); other.thread='thread-2'; other.input_lock=asyncio.Lock()
        other.ensure_ready=lambda:None; other.worktree=second
        other.workspace_guidance=MethodType(NativeSession.workspace_guidance,other)
        other_path=Path(self.tmp)/'other.sock'; server=await WorkerServer(other).listen(other_path)
        try:
            other_client=WorkerClient(other_path,self.audit)
            self.assertEqual(await self.client.workspace_guidance('first',expected_session='thread-1'),
                             'First workspace')
            self.assertEqual(await other_client.workspace_guidance('second',expected_session='thread-2'),
                             'Second workspace')
            with self.assertRaises(ControlRefused):
                await self.client.workspace_guidance('wrong',expected_session='thread-2')
            self.assertTrue(any(kind=='worker_transport_response' for kind,_ in self.audit.rows))
        finally:
            server.close(); await server.wait_closed()

    async def test_workspace_read_does_not_hold_native_input_lock_and_rechecks_session(self):
        self.worker.thread='thread-1'; self.worker.input_lock=asyncio.Lock()
        self.worker.ensure_ready=lambda:None; self.worker.worktree=Path(self.tmp)
        self.worker.workspace_guidance=MethodType(NativeSession.workspace_guidance,self.worker)
        started=threading.Event(); release=threading.Event()
        def slow_read(_):
            started.set(); release.wait(5); return 'Original guidance'
        with patch('maple.workspace_guidance.read_workspace_guidance',side_effect=slow_read):
            task=asyncio.create_task(self.client.workspace_guidance('slow',expected_session='thread-1'))
            try:
                self.assertTrue(await asyncio.to_thread(started.wait,3))
                async with asyncio.timeout(1):
                    async with self.worker.input_lock: self.worker.thread='thread-2'
                release.set()
                with self.assertRaises(ControlRefused): await task
            finally:
                release.set()
                if not task.done(): task.cancel(); await asyncio.gather(task,return_exceptions=True)

    async def test_scoped_input_is_refused_if_native_session_changes(self):
        self.worker.thread='thread-1'; self.worker.input_lock=asyncio.Lock()
        self.worker.ensure_ready=lambda:None
        self.worker.session_identity=MethodType(NativeSession.session_identity,self.worker)
        self.worker.send=MethodType(NativeSession.send,self.worker)
        self.worker.serial_control=False; self.worker.active=None; self.worker.finished=set()
        self.worker.worktree=Path('/workspace')
        self.worker.model='fast-model'; self.worker.reasoning_model='deep-model'
        calls=[]
        async def call(method,params):
            calls.append((method,params))
            return {'data':[{'errors':[]}]} if method=='skills/list' else {'turn':{'id':'turn-1','status':'inProgress'}}
        self.worker.call=call
        self.assertEqual(await self.client.session_identity('identify'),'thread-1')
        self.worker.thread='thread-2'
        with self.assertRaises(InputDeferred):
            await self.client.send('must not arrive','send-1',expected_session='thread-1')
        self.assertEqual(calls,[])
        from maple.slack_attachments import worker_files
        image = b"\x89PNG\r\n\x1a\n" + b"x" * 1677722
        pdf = b"%PDF-1.4\nfixture"
        uploads = worker_files([
            dict(type="input_image", image_url="data:image/png;base64," + base64.b64encode(image).decode()),
            dict(type="input_text", text="Attachment 2 unavailable."),
            dict(type="input_file", file_data="data:application/pdf;base64," + base64.b64encode(pdf).decode())])
        with self.assertRaises(ValueError):
            await self.client.send("invalid", "bad", expected_session="thread-2", uploads=[("../path", pdf)])
        with self.assertRaises(InputDeferred):
            await self.client.send("changed", "stale", expected_session="thread-1", uploads=uploads)
        self.assertFalse(self.worker.input_files)
        await self.client.send('deliver','send-2',expected_session='thread-2',effort='medium',uploads=uploads)
        self.addCleanup(self.worker.input_files[0].cleanup)
        folder = Path(self.worker.input_files[0].name)
        self.assertEqual(folder.stat().st_mode & 0o777, 0o700)
        self.assertEqual((folder / "attachment-1.png").read_bytes(), image)
        self.assertEqual((folder / "attachment-3.pdf").read_bytes(), pdf)
        self.assertNotIn("data:image", repr(self.audit.rows))
        self.assertEqual(calls[-1][1]['threadId'],'thread-2')
        self.assertEqual(calls[-1][1]['model'],'deep-model')
        self.assertEqual(calls[-1][1]['effort'],'medium')
        text = calls[-1][1]['input'][0]['text']
        self.assertTrue(text.startswith("deliver\n"))
        self.assertIn(str(folder / "attachment-1.png"), text)
        self.assertIn(str(folder / "attachment-3.pdf"), text)
        self.worker.active = None
        await self.client.send("next", "send-3", expected_session="thread-2")
        self.assertFalse(folder.exists())
        self.worker.active = None
        await self.client.send("diagram", "draw", expected_session="thread-2",
                               effort="low", worker_model="visual-v2")
        self.assertEqual(calls[-1][1]["model"], "visual-v2")
        await self.client.send("change", "adjust", expected_session="thread-2",
                               effort="low", worker_model="visual-v2")
        self.assertEqual(calls[-1][0], "turn/steer")
        self.assertNotIn("model", calls[-1][1])
        self.worker.active = None
        await self.client.send("report", "ordinary", expected_session="thread-2", effort="low")
        self.assertEqual(calls[-1][1]["model"], "fast-model")

    async def test_exact_input_and_observed_response_are_recorded(self):
        original = '  sensitive Ω\nsecond line  '
        self.assertEqual(await self.client.send(original, 'correlation-1'), {'accepted':True})
        self.assertEqual(self.worker.inputs, [(original, 'correlation-1')])
        rows = {kind: row for kind, row in self.audit.rows}
        self.assertEqual(json.loads(base64.b64decode(rows['worker_transport_request']['raw_base64']))['text'], original)
        self.assertEqual(json.loads(base64.b64decode(rows['worker_transport_response']['raw_base64']))['result'],
                         {'accepted':True})

    async def test_native_answer_is_serialized_audited_and_not_replayed(self):
        token='a'*32; answer={'answers':{'q1':{'answers':['actual response']}}}
        self.assertEqual(await self.client.answer(token,answer,'answer-1'),'Native question answered.')
        self.assertEqual(self.worker.answers,[(token,answer)])
        requests=[json.loads(base64.b64decode(row['raw_base64'])) for kind,row in self.audit.rows
                  if kind=='worker_transport_request']
        self.assertEqual(requests[0]['result'],answer)
        self.worker.error=True
        with self.assertRaises(UncertainDelivery): await self.client.answer(token,answer,'answer-2')
        self.assertEqual(len(self.worker.answers),2)

    async def test_invalid_native_answer_is_rejected_before_any_effect(self):
        for token,result in (('invalid',{'answers':{'q':{'answers':['yes']}}}),
                             ('a'*32,{'answers':{}}),
                             ('a'*32,{'answers':{'q':{'answers':['']}}}),
                             ('a'*32,{'answers':{'q':{'answers':['x'*3001]}}})):
            with self.subTest(token=token,result=result),self.assertRaises(ValueError):
                await self.client.answer(token,result,'invalid')
        self.assertEqual(self.worker.answers,[])
        self.assertEqual(self.audit.rows,[])

    async def test_native_refusal_is_audited_without_a_retry(self):
        async def refuse(*_): raise ControlRefused('Question is stale.')
        self.worker.answer=refuse
        with self.assertRaisesRegex(ControlRefused,'Question is stale'):
            await self.client.answer('a'*32,{'answers':{'q':{'answers':['yes']}}},'answer')
        response=[row for kind,row in self.audit.rows if kind=='worker_transport_response'][0]
        self.assertTrue(json.loads(base64.b64decode(response['raw_base64']))['refused'])

    async def test_uncertain_native_answer_fences_a_second_submission(self):
        root=Path(self.tmp); work=root/'work'; work.mkdir()
        session=NativeSession(sys.executable,work,root/'state',root/'home',
                              environment={'HOME':str(root),'PATH':'/usr/bin:/bin'})
        session.ensure_ready=lambda:None; session.thread='thread-1'; token='a'*32
        session.pending[token]={'id':7,'method':'item/tool/requestUserInput',
            'params':{'questions':[{'id':'q1'}]},'generation':session.generation,'thread':session.thread,
            'claimed':False,'resolved':asyncio.Event()}
        class LostResponse:
            async def send_json(_,value): raise ClientError('connection lost')
        session.upstream=LostResponse()
        answer={'answers':{'q1':{'answers':['yes']}}}
        with self.assertRaises(UncertainDelivery): await session.answer(token,answer)
        with self.assertRaises(ControlRefused): await session.answer(token,answer)
        session.upstream=None
        await session.close()

    async def test_trusted_terminal_reader_captures_real_pty_output_and_audits_it(self):
        terminal=Terminal([sys.executable,'-u','-c',"import sys,time; print('NATIVE-OUTPUT',flush=True); time.sleep(30)"],
                          self.tmp,Path(self.tmp)/'terminal')
        self.addCleanup(terminal.close)
        self.worker.terminal=terminal
        self.worker.terminal_read_slots=asyncio.Semaphore(2)
        self.worker.terminal_status=MethodType(NativeSession.terminal_status,self.worker)
        self.worker.terminal_read=MethodType(NativeSession.terminal_read,self.worker)
        status=await self.client.terminal_status('viewer-status')
        offset=0; output=bytearray()
        async with asyncio.timeout(3):
            while b'NATIVE-OUTPUT' not in output:
                chunk=await self.client.terminal_read(status['generation'],offset,'viewer-read',wait=.25)
                output.extend(base64.b64decode(chunk['data'])); offset=chunk['next']
        rows=[row for kind,row in self.audit.rows if kind=='worker_transport_response' and row['correlation']=='viewer-read']
        self.assertEqual(json.loads(base64.b64decode(rows[-1]['raw_base64']))['result'],chunk)
        with self.assertRaisesRegex(ControlRefused,'reconnect explicitly'):
            await self.client.terminal_read('wrong-generation',0,'bad-generation')
        self.audit.fail='worker_transport_request'
        with self.assertRaises(OSError): await self.client.terminal_read(status['generation'],chunk['next'],'audit-failed')
        self.audit.fail='worker_transport_response'
        with self.assertRaises(UncertainDelivery):
            await self.client.terminal_read(status['generation'],chunk['next'],'response-audit-failed')

    async def test_terminal_read_does_not_block_chat_input(self):
        started,release=threading.Event(),threading.Event()
        class SlowTerminal:
            def read(self,offset,generation,*,wait):
                started.set(); release.wait(2)
                return {'generation':generation,'offset':offset,'next':offset,'data':'',
                        'exit_code':None,'eof':False,'error':None}
        self.worker.terminal=SlowTerminal()
        self.worker.terminal_read_slots=asyncio.Semaphore(2)
        self.worker.terminal_read=MethodType(NativeSession.terminal_read,self.worker)
        task=asyncio.create_task(self.client.terminal_read('generation',0,'read'))
        try:
            self.assertTrue(await asyncio.to_thread(started.wait,1))
            self.assertEqual(await asyncio.wait_for(self.client.send('chat','chat-id'),1),{'accepted':True})
        finally:
            release.set(); await task

    async def test_cancelled_terminal_read_keeps_its_slot_until_the_read_stops(self):
        started,release=threading.Event(),threading.Event()
        class SlowTerminal:
            def __init__(self): self.calls=0
            def read(self,offset,generation,*,wait):
                self.calls+=1; started.set(); release.wait(2)
                return {'generation':generation,'offset':offset,'next':offset,'data':'',
                        'exit_code':None,'eof':False,'error':None}
        self.worker.terminal=SlowTerminal(); self.worker.terminal_read_slots=asyncio.Semaphore(1)
        self.worker.terminal_read=MethodType(NativeSession.terminal_read,self.worker)
        first=asyncio.create_task(self.worker.terminal_read('generation',0,.25))
        second=None
        try:
            self.assertTrue(await asyncio.to_thread(started.wait,1))
            first.cancel()
            second=asyncio.create_task(self.worker.terminal_read('generation',0,.25))
            await asyncio.sleep(.05)
            self.assertEqual(self.worker.terminal.calls,1)
        finally:
            release.set()
            with self.assertRaises(asyncio.CancelledError): await first
            if second is not None: await second
        self.assertEqual(self.worker.terminal.calls,2)

    async def test_terminal_read_refuses_bad_frames_and_untrusted_results(self):
        for generation,offset in (('',0),('generation',-1)):
            with self.assertRaises(ValueError): await self.client.terminal_read(generation,offset,'invalid')
        async def invalid(*_):
            return {'generation':'g','offset':0,'next':2,'data':'eA==','exit_code':None,'eof':False,'error':None}
        self.worker.terminal_read=invalid
        with self.assertRaises(UncertainDelivery): await self.client.terminal_read('g',0,'invalid-result')

    async def enable_terminal_controls(self,terminal):
        self.server.close(); await self.server.wait_closed(); self.path.unlink()
        self.server=await WorkerServer(self.worker,terminal_control=True).listen(self.path)
        self.worker.terminal=terminal; self.worker.input_lock=asyncio.Lock()
        self.worker.screen_lock=asyncio.Lock(); self.worker.screen=pyte.HistoryScreen(120,40)
        self.worker.terminal_input_uncertain=False
        self.worker.terminal_read_slots=asyncio.Semaphore(2); self.worker.ensure_ready=lambda:None
        for name in ('terminal_status','terminal_read','terminal_write','terminal_resize'):
            setattr(self.worker,name,MethodType(getattr(NativeSession,name),self.worker))

    async def test_terminal_controls_are_disabled_by_default(self):
        with self.assertRaises(UncertainDelivery): await self.client.terminal_write('generation',b'x','disabled')
        with self.assertRaises(UncertainDelivery): await self.client.terminal_resize('generation',80,24,'disabled')
        with self.assertRaises(UncertainDelivery): await self.client.terminal_attach('generation','disabled')
        with self.assertRaises(ValueError): WorkerServer(self.worker,governance_mode=True,terminal_control=True)

    async def test_terminal_input_is_not_blocked_by_workspace_setup(self):
        class StubTerminal:
            generation='generation'
            def __init__(self): self.writes=[]
            def write_bytes(self,raw):
                self.writes.append(raw)
                return {'state':'written','generation':self.generation,'bytes':len(raw)}
        terminal=StubTerminal();await self.enable_terminal_controls(terminal)
        started=asyncio.Event();release=asyncio.Event()
        async def setup():
            started.set();await release.wait();return []
        async def send(text,correlation,*,workspace_unavailable=None):
            self.worker.inputs.append((text,correlation))
            return {'accepted':True}
        self.worker.workspace_setup=setup;self.worker.workspace_setup_lock=asyncio.Lock()
        self.worker.active=None;self.worker.thread='thread-1'
        self.worker.prepare_workspace_sources=MethodType(NativeSession.prepare_workspace_sources,self.worker)
        self.worker.send=send
        pending=asyncio.create_task(self.client.send('original','chat'))
        try:
            await asyncio.wait_for(started.wait(),1)
            await asyncio.wait_for(self.client.terminal_write('generation',b'input','terminal'),1)
            self.assertEqual(terminal.writes,[b'input'])
        finally:
            release.set()
            await asyncio.wait_for(pending,2)
        self.assertEqual(self.worker.inputs,[('original','chat')])

    async def test_terminal_attachment_checks_the_expected_native_session(self):
        self.server.close(); await self.server.wait_closed(); self.path.unlink()
        self.server=await WorkerServer(self.worker,terminal_control=True).listen(self.path)
        self.worker.thread='thread-1'
        async def status(): return {'generation':'generation'}
        async def identity(): return self.worker.thread
        self.worker.terminal_status=status; self.worker.session_identity=identity
        with self.assertRaises(ControlRefused):
            await self.client.terminal_attach('generation','wrong-session',expected_session='thread-2')
        lease=await self.client.terminal_attach('generation','right-session',expected_session='thread-1')
        try:
            self.assertEqual(await self.client.send('live follow-up','chat'),{'accepted':True})
        finally:
            await lease.close()
        self.worker.thread='thread-2'
        with self.assertRaises(ControlRefused):
            await self.client.terminal_attach('generation','changed-session',expected_session='thread-1')

    async def test_terminal_attachment_and_profile_switch_exclude_each_other(self):
        self.server.close(); await self.server.wait_closed(); self.path.unlink()
        self.server=await WorkerServer(self.worker,terminal_control=True).listen(self.path)
        async def status(): return {'generation':'generation'}
        async def confirm(session_id): return session_id=='thread-1'
        self.worker.terminal_status=status
        self.worker.confirm_profile_switch_idle=confirm
        terminal=await self.client.terminal_attach('generation','active-terminal')
        try:
            with self.assertRaises(ControlRefused):
                async with self.client.hold_for_profile_switch('active-terminal-switch',expected_session='thread-1'):
                    self.fail('The switch acquired a worker with an attached terminal')
        finally:
            await terminal.close()
        async with self.client.hold_for_profile_switch('switch-after-detach',expected_session='thread-1'):
            with self.assertRaises(ControlRefused):
                await self.client.terminal_attach('generation','during-switch')

    async def test_terminal_lease_serializes_chat_and_audits_raw_keys(self):
        class StubTerminal:
            generation='generation'
            def __init__(self): self.writes=[]; self.columns=120; self.rows=40
            def status(self): return {'generation':self.generation,'start':0,'end':0,'error':None,
                'output_complete':False,'columns':self.columns,'rows':self.rows}
            def read(self,offset,generation,*,wait): return {'generation':generation,'offset':offset,'next':offset,
                'data':'','exit_code':None,'eof':False,'error':None}
            def write_bytes(self,raw):
                self.writes.append(raw); return {'state':'written','generation':self.generation,'bytes':len(raw)}
            def resize(self,columns,rows): self.columns,self.rows=columns,rows
        terminal=StubTerminal(); await self.enable_terminal_controls(terminal)
        self.worker.fail=lambda message:None
        with self.assertRaises(ControlRefused): await self.client.terminal_attach('wrong','stale')
        lease=await self.client.terminal_attach('generation','attach-1')
        try:
            self.assertEqual(await self.client.send('live chat','chat-1'),{'accepted':True})
            with self.assertRaises(InputDeferred): await self.client.control('stop','control-1')
            with self.assertRaises(InputDeferred):
                await self.client.answer('a'*32,{'answers':{'q':{'answers':['yes']}}},'answer-1')
            self.assertEqual(self.worker.inputs,[('live chat','chat-1')])
            self.assertEqual(self.worker.controls,[])
            self.assertEqual(self.worker.answers,[])
            raw=b'\x1b[Ahi\r'
            self.assertEqual((await lease.write(raw))['bytes'],len(raw))
            self.assertEqual((await lease.resize(80,24))['state'],'resized')
            self.assertEqual((await self.client.terminal_read('generation',0,'read'))['data'],'')
            self.assertEqual(terminal.writes,[raw])
        finally:
            await lease.close()
        self.assertEqual(await self.client.send('queued chat','chat-after'),{'accepted':True})
        frames=[json.loads(base64.b64decode(row['raw_base64'])) for kind,row in self.audit.rows
                if kind=='terminal_frame_request']
        self.assertEqual(base64.b64decode(frames[0]['data_base64']),raw)
        self.assertEqual([frame['operation'] for frame in frames],['write','resize','detach'])

    async def test_terminal_lease_audit_failure_closes_and_releases_chat(self):
        class StubTerminal:
            generation='generation'
            def __init__(self): self.writes=[]
            def status(self): return {'generation':self.generation}
            def write_bytes(self,raw):
                self.writes.append(raw); return {'state':'written','generation':self.generation,'bytes':len(raw)}
        terminal=StubTerminal(); await self.enable_terminal_controls(terminal)
        self.worker.terminal_status=lambda:asyncio.sleep(0,result={'generation':'generation'})
        lease=await self.client.terminal_attach('generation','attach-2')
        self.assertEqual(await self.client.send('during attachment','chat-2'),{'accepted':True})
        self.audit.fail='terminal_frame_request'
        with self.assertRaises(UncertainDelivery): await lease.write(b'x')
        self.assertEqual(terminal.writes,[]); self.assertTrue(lease.closed)
        self.audit.fail=None
        await asyncio.sleep(.05)
        self.assertEqual(await self.client.send('queued','chat-after'),{'accepted':True})

    async def test_terminal_lease_defers_message_for_serial_tui_control(self):
        class StubTerminal:
            generation='generation'
        await self.enable_terminal_controls(StubTerminal())
        self.worker.serial_control=True
        self.worker.terminal_status=lambda:asyncio.sleep(0,result={'generation':'generation'})
        lease=await self.client.terminal_attach('generation','serial-attach')
        try:
            with self.assertRaises(InputDeferred): await self.client.send('chat','serial-chat')
            self.assertEqual(self.worker.inputs,[])
        finally:
            await lease.close()

    async def test_terminal_lease_lost_audit_response_fences_replay(self):
        class StubTerminal:
            generation='generation'
            def __init__(self): self.writes=[]
            def write_bytes(self,raw):
                self.writes.append(raw); return {'state':'written','generation':self.generation,'bytes':len(raw)}
        terminal=StubTerminal(); await self.enable_terminal_controls(terminal)
        self.worker.terminal_status=lambda:asyncio.sleep(0,result={'generation':'generation'})
        lease=await self.client.terminal_attach('generation','attach-3')
        self.audit.fail='terminal_frame_response'
        with self.assertRaises(UncertainDelivery): await lease.write(b'\r')
        with self.assertRaises(UncertainDelivery): await lease.write(b'\r')
        self.assertEqual(terminal.writes,[b'\r'])

    async def test_terminal_lease_disconnect_releases_queued_chat(self):
        class StubTerminal:
            generation='generation'
        await self.enable_terminal_controls(StubTerminal())
        self.worker.terminal_status=lambda:asyncio.sleep(0,result={'generation':'generation'})
        lease=await self.client.terminal_attach('generation','attach-4')
        self.assertEqual(await self.client.send('during attachment','chat-4'),{'accepted':True})
        lease.writer.transport.abort()
        await asyncio.sleep(.05)
        self.assertEqual(await self.client.send('queued','chat-after'),{'accepted':True})
        await lease._close()

    async def test_terminal_attach_refuses_an_untrusted_worker_peer(self):
        class StubTerminal:
            generation='generation'
        await self.enable_terminal_controls(StubTerminal())
        self.worker.terminal_status=lambda:asyncio.sleep(0,result={'generation':'generation'})
        untrusted=WorkerClient(self.path,self.audit,peer_uid=4294967294)
        with self.assertRaises(UncertainDelivery): await untrusted.terminal_attach('generation','untrusted')
        self.assertEqual(await self.client.send('chat','next'),{'accepted':True})

    async def test_terminal_attach_respects_worker_audit_admission(self):
        class StubTerminal:
            generation='generation'
        await self.enable_terminal_controls(StubTerminal())
        self.worker.terminal_status=lambda:asyncio.sleep(0,result={'generation':'generation'})
        self.server.close(); await self.server.wait_closed(); self.path.unlink()
        admission=asyncio.Event()
        self.server=await WorkerServer(self.worker,terminal_control=True,admission=admission).listen(self.path)
        with self.assertRaises(UncertainDelivery): await self.client.terminal_attach('generation','audit-down')
        admission.set()
        lease=await self.client.terminal_attach('generation','audit-restored')
        await lease.close()

    async def test_cancelled_terminal_lease_write_keeps_chat_waiting_until_native_write_stops(self):
        started,release=threading.Event(),threading.Event()
        class StubTerminal:
            generation='generation'
            def __init__(self): self.writes=[]
            def write_bytes(self,raw):
                self.writes.append(raw); started.set(); release.wait(2)
                return {'state':'written','generation':self.generation,'bytes':len(raw)}
        terminal=StubTerminal(); await self.enable_terminal_controls(terminal)
        self.worker.terminal_status=lambda:asyncio.sleep(0,result={'generation':'generation'})
        lease=await self.client.terminal_attach('generation','attach-cancel')
        writing=asyncio.create_task(lease.write(b'x'))
        chat=None
        try:
            self.assertTrue(await asyncio.to_thread(started.wait,1))
            writing.cancel()
            with self.assertRaises(asyncio.CancelledError): await writing
            chat=asyncio.create_task(self.client.send('queued','chat-cancel'))
            await asyncio.sleep(.05); self.assertFalse(chat.done())
        finally:
            release.set()
        self.assertEqual(await asyncio.wait_for(chat,1),{'accepted':True})
        await asyncio.sleep(.05)
        self.assertEqual(await self.client.send('queued','after-cancel'),{'accepted':True})
        self.assertEqual(terminal.writes,[b'x'])

    async def test_terminal_write_preserves_native_bytes_and_audits_before_effect(self):
        raw=b'\x1b[Ahi\xc3\xa9\x7f\r'
        child=("import base64,os,tty; tty.setraw(0); os.write(1,b'READY\\n'); data=b''; "
               f"exec(\"while len(data)<{len(raw)}:\\n data+=os.read(0,4096)\"); "
               "os.write(1,b'RECEIVED:'+base64.b64encode(data)+b'\\n')")
        terminal=Terminal([sys.executable,'-u','-c',child],self.tmp,Path(self.tmp)/'terminal-input')
        self.addCleanup(terminal.close); await self.enable_terminal_controls(terminal)
        generation=(await self.client.terminal_status('status'))['generation']; offset=0; output=bytearray()
        async def read_until(marker):
            nonlocal offset
            async with asyncio.timeout(3):
                while marker not in output:
                    chunk=await self.client.terminal_read(generation,offset,'read',wait=.25)
                    output.extend(base64.b64decode(chunk['data'])); offset=chunk['next']
        await read_until(b'READY')
        with self.assertRaises(ControlRefused): await self.client.terminal_write('wrong-generation',raw,'stale')
        self.audit.fail='worker_transport_request'
        with self.assertRaises(OSError): await self.client.terminal_write(generation,raw,'audit-failed')
        self.audit.fail=None
        result=await self.client.terminal_write(generation,raw,'write')
        self.assertEqual(result['bytes'],len(raw))
        await read_until(b'RECEIVED:'+base64.b64encode(raw))
        request=next(row for kind,row in self.audit.rows if kind=='worker_transport_request' and row['correlation']=='write')
        self.assertEqual(base64.b64decode(json.loads(base64.b64decode(request['raw_base64']))['data_base64']),raw)

    async def test_unconfirmed_write_is_not_replayed(self):
        class StubTerminal:
            generation='generation'
            def __init__(self): self.writes=[]
            def write_bytes(self,raw):
                self.writes.append(raw); return {'state':'written','generation':self.generation,'bytes':len(raw)}
        terminal=StubTerminal(); await self.enable_terminal_controls(terminal)
        self.audit.fail='worker_transport_response'
        with self.assertRaises(UncertainDelivery): await self.client.terminal_write('generation',b'\r','uncertain')
        self.assertEqual(terminal.writes,[b'\r'])

    async def test_partial_native_write_fences_further_terminal_input(self):
        class StubTerminal:
            generation='generation'
            def __init__(self): self.writes=[]
            def write_bytes(self,raw):
                self.writes.append(raw); raise OSError('partial native write')
        terminal=StubTerminal(); await self.enable_terminal_controls(terminal)
        with self.assertRaises(UncertainDelivery): await self.client.terminal_write('generation',b'first','one')
        with self.assertRaisesRegex(ControlRefused,'uncertain'):
            await self.client.terminal_write('generation',b'second','two')
        self.assertEqual(terminal.writes,[b'first'])

    async def test_terminal_resize_updates_pty_and_renderer_and_is_audited(self):
        terminal=Terminal([sys.executable,'-c','import time; time.sleep(30)'],self.tmp,Path(self.tmp)/'terminal-resize')
        self.addCleanup(terminal.close); await self.enable_terminal_controls(terminal)
        self.worker.fail=lambda message:None
        generation=(await self.client.terminal_status('status'))['generation']
        with self.assertRaises(ControlRefused): await self.client.terminal_resize('wrong',80,24,'stale')
        self.audit.fail='worker_transport_request'
        with self.assertRaises(OSError): await self.client.terminal_resize(generation,80,24,'audit-failed')
        self.assertEqual((terminal.columns,terminal.rows),(120,40))
        self.audit.fail=None
        result=await self.client.terminal_resize(generation,80,24,'resize')
        self.assertEqual(result,{'state':'resized','generation':generation,'columns':80,'rows':24})
        self.assertEqual((terminal.columns,terminal.rows),(80,24))
        self.assertEqual((self.worker.screen.columns,self.worker.screen.lines),(80,24))
        request=next(row for kind,row in self.audit.rows if kind=='worker_transport_request' and row['correlation']=='resize')
        self.assertEqual(json.loads(base64.b64decode(request['raw_base64']))['columns'],80)

    async def test_cancelled_resize_updates_renderer_before_releasing_input(self):
        started,release=threading.Event(),threading.Event()
        class StubTerminal:
            generation='generation'
            def resize(self,columns,rows): started.set(); release.wait(2)
        await self.enable_terminal_controls(StubTerminal()); self.worker.fail=lambda message:None
        task=asyncio.create_task(self.worker.terminal_resize('generation',80,24))
        async def chat():
            async with self.worker.input_lock: return 'chat admitted'
        try:
            self.assertTrue(await asyncio.to_thread(started.wait,1))
            task.cancel(); following=asyncio.create_task(chat())
            await asyncio.sleep(.05); self.assertFalse(following.done())
        finally:
            release.set()
            with self.assertRaises(asyncio.CancelledError): await task
        self.assertEqual((self.worker.screen.columns,self.worker.screen.lines),(80,24))
        self.assertEqual(await following,'chat admitted')

    async def test_failed_resize_fails_the_native_session(self):
        class StubTerminal:
            generation='generation'
            def resize(self,columns,rows): raise OSError('fixture resize failed')
        await self.enable_terminal_controls(StubTerminal()); failures=[]
        self.worker.fail=failures.append
        with self.assertRaises(UncertainDelivery): await self.client.terminal_resize('generation',80,24,'failed')
        self.assertEqual(failures,['Native terminal resize could not be reconciled.'])

    async def test_invalid_terminal_frames_cannot_write(self):
        class StubTerminal:
            generation='generation'
            def __init__(self): self.writes=[]
            def write_bytes(self,raw): self.writes.append(raw)
        terminal=StubTerminal(); await self.enable_terminal_controls(terminal)
        for value in ('','***','eA==extra'):
            reader,writer=await asyncio.open_unix_connection(self.path)
            raw=json.dumps({'operation':'terminal_write','generation':'generation','data_base64':value,
                            'correlation':'invalid'}).encode()
            writer.write(struct.pack('!I',len(raw))+raw); await writer.drain()
            size=struct.unpack('!I',await reader.readexactly(4))[0]
            self.assertEqual(json.loads(await reader.readexactly(size)),{'ok':False})
            writer.close(); await writer.wait_closed()
        self.assertEqual(terminal.writes,[])

    async def test_cancelled_terminal_write_holds_input_lock_until_write_finishes(self):
        started,release=threading.Event(),threading.Event()
        class StubTerminal:
            generation='generation'
            def write_bytes(self,raw):
                started.set(); release.wait(2)
                return {'state':'written','generation':self.generation,'bytes':len(raw)}
        await self.enable_terminal_controls(StubTerminal())
        task=asyncio.create_task(self.worker.terminal_write('generation',b'x'))
        async def chat():
            async with self.worker.input_lock: return 'chat admitted'
        try:
            self.assertTrue(await asyncio.to_thread(started.wait,1))
            task.cancel(); following=asyncio.create_task(chat())
            await asyncio.sleep(.05); self.assertFalse(following.done())
        finally:
            release.set()
            with self.assertRaises(asyncio.CancelledError): await task
        self.assertEqual(await following,'chat admitted')
        self.assertTrue(self.worker.terminal_input_uncertain)
        with self.assertRaises(ControlRefused): await self.worker.terminal_write('generation',b'y')

    async def test_native_controls_are_audited_and_unknown_operations_are_rejected(self):
        self.assertEqual(await self.client.control('clear', 'clear-1'), 'Conversation cleared.')
        self.assertEqual(await self.client.control('stop', 'stop-1'), 'Stop requested.')
        self.assertEqual(self.worker.controls, ['clear', 'stop'])
        requests = [json.loads(base64.b64decode(row['raw_base64'])) for kind,row in self.audit.rows
                    if kind == 'worker_transport_request']
        self.assertEqual(requests, [{'operation':'clear','correlation':'clear-1'},
                                    {'operation':'stop','correlation':'stop-1'}])
        with self.assertRaises(ValueError): await self.client.control('arbitrary', 'bad')
        self.audit.fail = 'worker_transport_request'
        with self.assertRaises(OSError): await self.client.control('clear', 'blocked')
        self.assertEqual(self.worker.controls, ['clear', 'stop'])
        self.audit.fail = 'worker_transport_response'
        with self.assertRaises(UncertainDelivery): await self.client.control('stop', 'uncertain')
        self.assertEqual(self.worker.controls, ['clear', 'stop', 'stop'])

    async def test_server_refuses_unsupported_control_frames(self):
        for frame in ({'operation':'restart','correlation':'bad'},
                      {'operation':'stop','correlation':'bad','text':'unexpected'},
                      {'operation':'governance_format_retry','correlation':'bad'},
                      {'operation':'workspace_sync_base','correlation':'bad'},
                      {'operation':'synchronize_workspace','expected':'a'*40,'target':'b'*40,'correlation':'bad'},
                      {'operation':'observe_workspace_recovery','expected':'a'*40,'target':'b'*40,'correlation':'bad'},
                      {'operation':'synchronize_workspace_bundle','expected':'a'*40,'target':'b'*40,
                       'size':1,'sha256':'0'*64,'correlation':'bad'}):
            reader, writer = await asyncio.open_unix_connection(self.path)
            raw = json.dumps(frame).encode()
            writer.write(struct.pack('!I',len(raw))+raw); await writer.drain()
            size = struct.unpack('!I',await reader.readexactly(4))[0]
            self.assertEqual(json.loads(await reader.readexactly(size)),{'ok':False})
            writer.close(); await writer.wait_closed()
        self.assertEqual(self.worker.controls,[])

    async def test_governance_worker_does_not_expose_workspace_object_control(self):
        path=Path(self.tmp)/'governance.sock'
        server=await WorkerServer(self.worker,governance_mode=True).listen(path)
        try:
            client=WorkerClient(path,self.audit)
            with self.assertRaises(UncertainDelivery): await client.workspace_object_base('not-supported')
            with self.assertRaises(UncertainDelivery): await client.terminal_status('not-supported')
            with self.assertRaises(UncertainDelivery):
                await client.answer('a'*32,{'answers':{'q':{'answers':['yes']}}},'not-supported')
        finally:
            server.close(); await server.wait_closed()

    async def test_confirmed_control_refusal_is_audited_and_does_not_stop_following_control(self):
        async def busy(): raise ControlRefused('Native work is active; no key was sent.')
        self.worker.clear = busy
        with self.assertRaisesRegex(ControlRefused,'no key was sent'):
            await self.client.control('clear','busy')
        self.assertEqual(await self.client.control('stop','next'),'Stop requested.')
        response = next(row for kind,row in self.audit.rows if kind=='worker_transport_response')
        self.assertEqual(json.loads(base64.b64decode(response['raw_base64']))['refused'],True)

    async def test_audit_failure_or_unconfirmed_result_is_never_acknowledged(self):
        self.audit.fail = 'worker_transport_request'
        with self.assertRaises(OSError): await self.client.send('first', 'one')
        self.assertEqual(self.worker.inputs, [])
        self.audit.fail = 'worker_transport_response'
        with self.assertRaises(UncertainDelivery): await self.client.send('second', 'two')
        self.audit.fail = None; self.worker.error = True
        with self.assertRaises(UncertainDelivery): await self.client.send('third', 'three')
        self.assertEqual([entry[0] for entry in self.worker.inputs], ['second', 'third'])

    async def test_disconnect_preserves_partial_response_and_is_uncertain(self):
        self.server.close(); await self.server.wait_closed(); self.path.unlink()
        async def interrupted(reader, writer):
            await reader.read(4096)
            writer.write(struct.pack('!I', 20) + b'partial'); await writer.drain()
            writer.close(); await writer.wait_closed()
        self.server = await asyncio.start_unix_server(interrupted, path=str(self.path))
        with self.assertRaises(UncertainDelivery): await self.client.send('input', 'four')
        partial = [row for kind, row in self.audit.rows if kind == 'worker_transport_response_partial']
        self.assertEqual(base64.b64decode(partial[0]['raw_base64']), struct.pack('!I', 20) + b'partial')

    async def test_timeout_is_uncertain_and_a_socket_is_not_replaced(self):
        with self.assertRaises(FileExistsError): await WorkerServer(self.worker).listen(self.path)
        async def blocked(*_): await asyncio.Event().wait()
        self.worker.send = blocked
        with patch('maple.worker_transport._TIMEOUT', 0.2):
            with self.assertRaises(UncertainDelivery): await self.client.send('input', 'five')

    async def test_peer_that_stops_reading_cannot_stall_cleanup(self):
        self.server.close(); await self.server.wait_closed(); self.path.unlink()
        connected, release = asyncio.Event(), asyncio.Event()
        async def not_reading(reader, writer):
            connected.set()
            try: await release.wait()
            finally: writer.close(); await writer.wait_closed()
        self.server = await asyncio.start_unix_server(not_reading, path=str(self.path))
        try:
            with patch('maple.worker_transport._TIMEOUT', 0.2), patch('maple.worker_transport._CLOSE_TIMEOUT', 0.2):
                task = asyncio.create_task(self.client.send('x' * 900000, 'backpressure'))
                await asyncio.wait_for(connected.wait(), 1)
                with self.assertRaises(UncertainDelivery): await asyncio.wait_for(task, 2)
        finally:
            release.set()

    async def test_error_response_and_graceful_close_are_bounded(self):
        class Transport:
            def __init__(self): self.aborted = False
            def abort(self): self.aborted = True
        class BlockedWriter:
            def __init__(self): self.transport = Transport(); self.closed = False
            def write(self, raw): pass
            async def drain(self): await asyncio.Event().wait()
            def close(self): self.closed = True
            async def wait_closed(self): await asyncio.Event().wait()
        reader, writer = asyncio.StreamReader(), BlockedWriter()
        reader.feed_data(struct.pack('!I', 2) + b'{}'); reader.feed_eof()
        with patch('maple.worker_transport._CLOSE_TIMEOUT', 0.1):
            await asyncio.wait_for(WorkerServer(self.worker).handle(reader, writer), 1)
        self.assertTrue(writer.closed)
        self.assertTrue(writer.transport.aborted)


if __name__ == '__main__': unittest.main()
