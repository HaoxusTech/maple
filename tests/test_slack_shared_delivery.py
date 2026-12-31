"""Exercise shared delivery controls without a live Slack connection."""

import asyncio
import json
import os
from pathlib import Path
import socket
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest

from maple.audit_latch import AuditLatch
from maple.agent import ControlRefused
from maple.checkbox_service import _lease, _save_marker
from maple.slack_coordination import SlackCoordinator
from maple.slack_pause_control import SlackPauseControl, request
from maple.slack_shared_delivery import SharedSlackDelivery, next_poll


class Writer:
    def __init__(self): self.fail=None; self.events=[]
    async def record(self,kind,raw):
        if kind==self.fail: raise OSError('fixture audit failure')
        self.events.append((kind,raw))


class Receipts:
    team_id='T1'; bot_id='B1'; user_id=None; failed=False
    def __init__(self): self.paused=False; self.schedule_changed=asyncio.Event()
    def scope(self,**_kwargs): pass
    async def pending(self, *, max_attempts=None): return []
    async def pending_pages(self, **options):
        yield await self.pending(**options)
    async def resume_page(self,**_kwargs): return []
    async def delivery_paused(self): return self.paused
    async def set_delivery_paused(self,value): self.paused=value


class ScheduleClockTest(unittest.TestCase):
    def test_poll_slots_stay_aligned_across_slow_queries_and_minute_rollover(self):
        for slot in (9, 19, 29, 39, 49, 59, 69):
            self.assertEqual(next_poll(slot - 0.001), slot)
            self.assertEqual(next_poll(slot), slot + 10)
            self.assertEqual(next_poll(slot + 2.5), slot + 10)


class SharedDeliveryControlTest(unittest.IsolatedAsyncioTestCase):
    async def test_chat_and_timer_share_one_reply_lease_until_both_exit(self):
        from unittest.mock import AsyncMock, patch
        from weakref import WeakValueDictionary
        from maple.shared_user_runtime import SharedUserRuntimeFactory

        factory = SimpleNamespace(_reply_locks=WeakValueDictionary(), _outboxes={},
            reply_secret=None, audit=None, team_id='T1', bot_id='B1', allow_loopback_fixture=True)
        box = AsyncMock()
        with patch('maple.shared_user_runtime.PostgresSlackReplyOutbox.open', return_value=box) as opened:
            chat = SharedUserRuntimeFactory.reply_outbox(factory, 'owner', 'thread')
            timer = SharedUserRuntimeFactory.reply_outbox(factory, 'owner', 'thread')
            async with chat:
                self.assertIs(await timer.__aenter__(), box)
            box.close.assert_not_awaited()
            await timer.__aexit__(None, None, None)
            opened.assert_awaited_once()
            box.close.assert_awaited_once()
            self.assertFalse(factory._outboxes)

    def make_delivery(self):
        from unittest.mock import patch
        self.enterContext(patch("maple.slack_shared_delivery.task_queue.claim", return_value=None))
        writer=Writer(); audit=AuditLatch(writer); receipts=Receipts()
        async def resolve(_request): pass
        async def native(*_args,**_kwargs): pass
        identity=SimpleNamespace(audit=audit,principal=None,team_id='T1',bot_id='B1',resolve=resolve)
        sessions=SimpleNamespace(reserve=native,bind=native,failed=False)
        return SharedSlackDelivery(receipts,audit,identity,sessions,native,team_id='T1',bot_id='B1'),writer,receipts

    def held_delivery(self):
        from test_slack_delivery import frame
        shared,_,receipts = self.make_delivery()
        self.addAsyncCleanup(shared.close)
        shared.set_wake(lambda: None)
        queue, admitted = [], asyncio.Queue()

        def message(number, text, parent=None):
            data = json.loads(frame(str(number),text))
            event = data["payload"]["event"]
            event["ts"] = f"{100+number}.000001"
            if parent is not None:
                event["thread_ts"] = f"{100+parent}.000001"
            return f"event:{number}",json.dumps(data).encode()

        async def pending(*, max_attempts):
            self.assertEqual(max_attempts,4)
            return list(queue)

        async def resolve_chat(request):
            admitted.put_nowait(request.event_id)
            await asyncio.Event().wait()

        shared.identity.resolve_chat = resolve_chat
        receipts.pending = pending
        return shared, queue, admitted, message

    async def test_recovered_requests_are_acknowledged_before_worker_admission(self):
        shared,queue,admitted,message = self.held_delivery()
        while not shared.worker_slots.locked():
            await shared.worker_slots.acquire()
        order = []
        async def acknowledge(req):
            order.append(req.event_id)
        shared.acknowledgements = SimpleNamespace(before_routing=acknowledge)
        queue.append(message(1,"How many minutes are in two hours?"))
        await shared.deliver_next()
        self.assertEqual(await asyncio.wait_for(admitted.get(),2),"event:1")
        self.assertEqual(order,["event:1"])
        self.assertTrue(shared.worker_slots.locked())

    async def admit_eighth(self, shared, queue, admitted):
        queue.pop(0)
        first = next(iter(shared.users.values()))["task"]
        first.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await first
        await shared.deliver_next()
        self.assertEqual(await asyncio.wait_for(admitted.get(),2),"event:8")

    async def test_startup_preserves_pending_order_and_bounds_recovery_tasks(self):
        shared,queue,admitted,message = self.held_delivery()
        queue.extend(message(i,"What time is rehearsal?") for i in range(1,11))
        await shared.deliver_next()
        for i in range(1,8):
            self.assertEqual(await asyncio.wait_for(admitted.get(),2),f"event:{i}")
        self.assertEqual(len(shared.users),7)
        self.assertTrue(shared.chat_slots.locked())
        await self.admit_eighth(shared,queue,admitted)
        self.assertEqual(len(shared.users),7)

    async def test_arrival_wakes_existing_thread_without_occupying_another_slot(self):
        shared,queue,admitted,message = self.held_delivery()
        queue.append(message(1,"What time is rehearsal?"))
        await shared.deliver_next()
        self.assertEqual(await asyncio.wait_for(admitted.get(),2),"event:1")
        entry, = shared.users.values()
        self.assertFalse(entry["wake"].is_set())
        queue[:] = [message(2,"And where is it?",parent=1),message(3,"What is a dividend?")]
        await shared.deliver_next()
        self.assertTrue(entry["wake"].is_set())
        self.assertEqual(await asyncio.wait_for(admitted.get(),2),"event:3")
        self.assertEqual(len(shared.users),2)

    # Saved reply recovery now needs the real inbox and receipt ledger.
    # See test_saved_worker_answer_returns_once_without_worker_capacity.

    async def test_new_questions_precede_quiet_reviews_at_capacity(self):
        shared,queue,admitted,message = self.held_delivery()
        queue.extend(message(i,"What time is rehearsal?") for i in range(1,8))
        shared.quiet = [message(8,"I usually play on Friday.")]
        await shared.deliver_next()
        self.assertEqual([await asyncio.wait_for(admitted.get(),2) for _ in range(7)],
                         [key for key,_ in queue])
        self.assertNotIn("event:8",shared.inflight)
        await self.admit_eighth(shared,queue,admitted)
        self.assertTrue(next(reversed(shared.users.values()))["retro"])

    async def test_cancelled_pause_leaves_global_stop_and_refuses_resume(self):
        shared,writer,receipts=self.make_delivery()
        lock=asyncio.Lock(); await lock.acquire()
        shared.users['U1']={'delivery':SimpleNamespace(lock=lock),'wake':asyncio.Event()}
        task=asyncio.create_task(shared.pause())
        try:
            async with asyncio.timeout(2):
                while not receipts.paused: await asyncio.sleep(0)
            self.assertFalse(task.done())
            task.cancel()
            with self.assertRaises(asyncio.CancelledError): await task
            self.assertTrue(receipts.paused); self.assertTrue(shared.failed)
            with self.assertRaises(RuntimeError): await shared.resume()
            self.assertNotIn('shared_slack_paused',[kind for kind,_ in writer.events])
        finally:
            lock.release()
            if not task.done(): task.cancel(); await asyncio.gather(task,return_exceptions=True)

    async def test_audit_failure_never_reopens_global_delivery(self):
        shared,writer,receipts=self.make_delivery()
        wake=asyncio.Event(); shared.set_wake(wake.set)
        receipts.paused=True; writer.fail='shared_slack_resume_requested'
        with self.assertRaises(OSError): await shared.resume()
        self.assertTrue(receipts.paused); self.assertTrue(shared.failed); self.assertTrue(wake.is_set())

    async def test_resume_waits_for_pause_to_drain(self):
        shared,writer,receipts=self.make_delivery()
        lock=asyncio.Lock(); await lock.acquire(); wake=asyncio.Event()
        shared.users['U1']={'delivery':SimpleNamespace(lock=lock),'wake':wake}
        pause=asyncio.create_task(shared.pause()); resume=None
        try:
            async with asyncio.timeout(2):
                while not receipts.paused: await asyncio.sleep(0)
            resume=asyncio.create_task(shared.resume()); await asyncio.sleep(0)
            self.assertFalse(pause.done()); self.assertFalse(resume.done()); self.assertTrue(receipts.paused)
            lock.release(); await asyncio.wait_for(asyncio.gather(pause,resume),2)
            self.assertFalse(receipts.paused); self.assertTrue(wake.is_set())
            self.assertEqual([kind for kind,_ in writer.events],
                             ['shared_slack_pause_requested','shared_slack_paused','shared_slack_resume_requested'])
        finally:
            if lock.locked(): lock.release()
            for task in (pause,resume):
                if task is not None and not task.done(): task.cancel()
            await asyncio.gather(*(task for task in (pause,resume) if task is not None),return_exceptions=True)

    async def test_unconfirmed_pause_keeps_global_stop(self):
        shared,writer,receipts=self.make_delivery()
        writer.fail='shared_slack_paused'
        with self.assertRaises(OSError): await shared.pause()
        self.assertTrue(receipts.paused); self.assertTrue(shared.failed)

    async def test_private_operator_socket_reuses_global_control_and_recovers_its_stale_socket(self):
        shared,writer,receipts=self.make_delivery(); client=object()
        intake=SimpleNamespace(client=client,receipts=receipts,audit=shared.audit)
        coordinator=SlackCoordinator(intake,shared,shared.audit)
        control=SlackPauseControl(coordinator,shared.audit,peer_uid=os.getuid())
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve(); path=root/'pause.sock'
            lease,directory=_lease(root/'pause-control-state')
            stale=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
            try:
                stale.bind(str(path)); info=path.lstat()
                _save_marker(directory,path,(info.st_dev,info.st_ino))
            finally:
                stale.close(); os.close(lease)
            async with control.listen_private(root):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600)
                self.assertFalse(await request(path,peer_uid=os.getuid(),operation='status'))
                await request(path,peer_uid=os.getuid(),operation='pause')
                self.assertTrue(await request(path,peer_uid=os.getuid(),operation='status'))
                cli=await asyncio.create_subprocess_exec(sys.executable,'-m','maple.slack_pause_control',
                    '--socket',str(path),'--peer-uid',str(os.getuid()),'status',
                    stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
                output,error=await cli.communicate()
                self.assertEqual(cli.returncode,0,error.decode())
                self.assertEqual(output.strip(),b'Message submission paused')
                self.assertEqual(await request(path,peer_uid=os.getuid(),operation='terminal-status'),
                                 {'paused':True,'terminal_active':None})
                with self.assertRaises(BlockingIOError):
                    async with control.listen_private(root): pass
                await request(path,peer_uid=os.getuid(),operation='resume')
                self.assertFalse(await request(path,peer_uid=os.getuid(),operation='status'))
            self.assertFalse(path.exists())
            async with control.listen_private(root):
                self.assertFalse(await request(path,peer_uid=os.getuid(),operation='status'))
            self.assertFalse(path.exists())
            self.assertIn('slack_pause_socket_bound',[kind for kind,_ in writer.events])

    async def test_private_socket_refuses_foreign_socket_and_untrusted_peer(self):
        shared,writer,receipts=self.make_delivery(); client=object()
        coordinator=SlackCoordinator(SimpleNamespace(client=client,receipts=receipts,audit=shared.audit),
                                     shared,shared.audit)
        control=SlackPauseControl(coordinator,shared.audit,peer_uid=os.getuid()+1)
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve(); path=root/'pause.sock'
            foreign=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
            try:
                foreign.bind(str(path)); before=path.lstat().st_ino
                with self.assertRaises(ValueError):
                    async with control.listen_private(root): pass
                self.assertEqual(path.lstat().st_ino,before)
            finally:
                foreign.close(); path.unlink()
            async with control.listen_private(root):
                with self.assertRaises(PermissionError):
                    await request(path,peer_uid=os.getuid(),operation='pause')
                self.assertFalse(receipts.paused)
            self.assertIn('slack_pause_control_refused',[kind for kind,_ in writer.events])

    async def test_shutdown_cancels_unconfirmed_control_and_keeps_the_stop(self):
        shared,writer,receipts=self.make_delivery(); client=object()
        coordinator=SlackCoordinator(SimpleNamespace(client=client,receipts=receipts,audit=shared.audit),
                                     shared,shared.audit)
        control=SlackPauseControl(coordinator,shared.audit,peer_uid=os.getuid())
        lock=asyncio.Lock(); await lock.acquire()
        shared.users['U1']={'delivery':SimpleNamespace(lock=lock),'wake':asyncio.Event()}
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve(); path=root/'pause.sock'
            context=control.listen_private(root); await context.__aenter__()
            task=asyncio.create_task(request(path,peer_uid=os.getuid(),operation='pause'))
            try:
                async with asyncio.timeout(5):
                    while not receipts.paused: await asyncio.sleep(.01)
                self.assertFalse(task.done())
                await context.__aexit__(None,None,None)
                with self.assertRaises(RuntimeError): await task
                self.assertTrue(receipts.paused); self.assertTrue(shared.failed)
                self.assertFalse(path.exists())
            finally:
                lock.release()
                if not task.done(): task.cancel(); await asyncio.gather(task,return_exceptions=True)
    async def test_operator_profile_change_preserves_sessions_and_checks_all_threads(self):
        from maple.native_user_sessions import SlackConversation
        from unittest.mock import AsyncMock
        shared,writer,receipts = self.make_delivery()
        alice,bob = 'alice@example.org','bob@example.org'
        digests = {alice:'a'*64,bob:'a'*64}
        calls = []
        async def stage(principal,digest):
            calls.append(principal)
            previous = digests[principal]
            digests[principal] = digest
            def restore():
                digests[principal] = previous
            return restore
        async def replace(**values):
            return await shared.replace_user_profile(**values,stage_profile=stage)
        async def matches(*,email,user_id,team_id):
            return (email,user_id,team_id)==(alice,'U1','T1')
        shared.native_sessions.has_identity = matches
        shared.native_sessions.reserve_conversation = AsyncMock()
        shared.factory.initial_modules_for = AsyncMock(return_value=['maple-syrup'])
        shared.factory.view_panes = SimpleNamespace(revoke_owner=AsyncMock())
        coordinator = SlackCoordinator(SimpleNamespace(client=object(),receipts=receipts,audit=shared.audit),
                                       shared,shared.audit)
        control = SlackPauseControl(coordinator,shared.audit,peer_uid=os.getuid(),replace_profile=replace)
        active = ('U1',SlackConversation('D1','111.01'))
        other = ('U2',SlackConversation('D2','123.45'))
        shared.users[other] = {}
        shared.users[active] = {}
        with tempfile.TemporaryDirectory() as temp:
            async with control.listen_private(Path(temp).resolve()):
                async def switch(digest,principal=alice):
                    return await request(Path(temp)/'pause.sock',peer_uid=os.getuid(),operation='replace-profile',
                        profile={'user_id':'U1','principal':principal,'manifest_sha256':digest})
                with self.assertRaises(ControlRefused):
                    await switch('b'*64)
                del shared.users[active]
                with self.assertRaises(ControlRefused):
                    await switch('b'*64,bob)
                self.assertEqual(calls,[])
                result = await switch('b'*64)
                self.assertEqual(result,dict(manifest_sha256='b'*64,applies_to='next_runtime'))
                shared.factory.initial_modules_for.assert_awaited_once_with(alice)
                self.assertFalse(receipts.paused)
                self.assertIn('shared_slack_profile_switch_confirmed',[kind for kind,_ in writer.events])
                shared.factory.initial_modules_for.return_value = None
                with self.assertRaises(ControlRefused):
                    await switch('c'*64)
                self.assertEqual(digests,{alice:'b'*64,bob:'a'*64})
                self.assertEqual(calls,[alice,alice])
                self.assertEqual(set(shared.users),{other})
                shared.native_sessions.reserve_conversation.assert_not_awaited()
                self.assertIn('shared_slack_profile_switch_restored',[kind for kind,_ in writer.events])
                shared.factory.view_panes.revoke_owner.assert_awaited_once_with(alice)


if __name__=='__main__': unittest.main()
