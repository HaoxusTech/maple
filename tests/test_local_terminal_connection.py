"""Exercise local peer authentication and descriptor handoff without UI automation."""

import asyncio
import base64
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import termios
import tempfile
import unittest
from unittest.mock import patch
import tty

from maple.agent import UncertainDelivery
from maple.audit_latch import AuditLatch
from maple.local_terminal_connection import LocalTerminalConnection, _receive_fds, connect
from maple.slack_delivery import SlackDelivery
from maple.slack_receipts import SlackReceipts
from maple.terminal_bridge import TerminalHistoryUnavailable
from maple.worker_transport import WorkerClient, WorkerServer
from test_terminal_bridge import Native


class Audit:
    def __init__(self): self.events=[]
    async def record(self,kind,raw): self.events.append((kind,json.loads(raw)))


class TerminalConnectionTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import pty
        self.tmp=self.enterContext(tempfile.TemporaryDirectory())
        self.master,self.slave=pty.openpty()
        self.addCleanup(os.close,self.master); self.addCleanup(os.close,self.slave)
        import fcntl,struct
        fcntl.ioctl(self.slave,termios.TIOCSWINSZ,struct.pack('HHHH',24,80,0,0))
        self.original=termios.tcgetattr(self.slave)
        self.native=Native(); self.audit=Audit()
        self.worker_path=Path(self.tmp)/'worker.sock'
        self.worker_server=await WorkerServer(self.native,terminal_control=True).listen(self.worker_path)
        self.worker=WorkerClient(self.worker_path,self.audit,peer_uid=os.getuid())
        self.receipts=SlackReceipts(Path(self.tmp)/'receipts'); self.addCleanup(self.receipts.close)
        self.delivery=SlackDelivery(self.receipts,self.audit,lambda request:None,self.worker,
            team_id='T1',bot_id='B1',principal='owner@example.org')
        self.path=str(Path(self.tmp)/'terminal.sock')
        self.listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.listener.bind(self.path); self.listener.listen()
        self.stop=asyncio.Event()
        self.gateway=LocalTerminalConnection(self.worker,self.audit,principal='owner@example.org',peer_uid=os.getuid(),
                                             delivery=self.delivery)
        self.service=asyncio.create_task(self.gateway.serve(self.listener,self.stop))
    async def asyncTearDown(self):
        self.stop.set(); await self.service
        self.listener.close(); self.worker_server.close(); await self.worker_server.wait_closed()
    async def wait_for(self,predicate):
        async with asyncio.timeout(3):
            while not predicate(): await asyncio.sleep(.01)
    async def test_authorized_peer_passes_raw_terminal_and_disconnect_restores_it(self):
        client=asyncio.create_task(connect(self.path,peer_uid=os.getuid(),input_fd=self.slave,output_fd=self.slave))
        await self.wait_for(lambda:bool(self.native.sizes))
        os.write(self.master,b'\x1b[Ahello\r')
        await self.wait_for(lambda:bool(self.native.writes))
        self.assertEqual(b''.join(self.native.writes),b'\x1b[Ahello\r')
        client.cancel()
        with self.assertRaises(asyncio.CancelledError): await client
        await self.wait_for(lambda:not self.gateway.lock.locked())
        self.assertEqual(termios.tcgetattr(self.slave),self.original)
        records=[v for k,v in self.audit.events if k=='terminal_local_access']
        self.assertEqual(records[0]['principal'],'owner@example.org')
        self.assertEqual(records[0]['peer_uid'],os.getuid())
        self.assertEqual(records[0]['outcome'],'authorized')
        self.assertIn('disconnected_unconfirmed',[v['outcome'] for k,v in self.audit.events if k=='terminal_local_result'])

    async def disconnect_during_audit(self,blocked_kind,operation=None):
        entered,release=asyncio.Event(),asyncio.Event()
        writer=self.audit
        original=writer.record
        async def blocked(kind,raw):
            if kind==blocked_kind:
                request=json.loads(base64.b64decode(json.loads(raw)['raw_base64']))
                if operation is None or request.get('operation')==operation:
                    entered.set(); await release.wait()
            await original(kind,raw)
        writer.record=blocked
        audit=AuditLatch(writer)
        self.worker.audit=self.delivery.audit=self.gateway.audit=audit
        client=asyncio.create_task(connect(self.path,peer_uid=os.getuid(),input_fd=self.slave,output_fd=self.slave))
        try:
            await asyncio.wait_for(entered.wait(),3)
            client.cancel()
            await asyncio.sleep(.05)
            self.assertFalse(audit.failed)
        finally:
            release.set()
        with self.assertRaises(asyncio.CancelledError): await asyncio.wait_for(client,3)
        await self.wait_for(lambda:not self.gateway.lock.locked())
        self.assertFalse(audit.failed)
        self.assertFalse(self.service.done())
        self.native.sizes.clear()
        replacement=asyncio.create_task(connect(self.path,peer_uid=os.getuid(),input_fd=self.slave,output_fd=self.slave))
        try:
            await self.wait_for(lambda:bool(self.native.sizes))
        finally:
            replacement.cancel()
            await asyncio.gather(replacement,return_exceptions=True)
        self.assertFalse(self.service.done())

    async def test_disconnect_does_not_cancel_an_inflight_terminal_read_audit(self):
        await self.disconnect_during_audit('worker_transport_request','terminal_read')

    async def test_disconnect_does_not_cancel_an_inflight_terminal_attach_audit(self):
        await self.disconnect_during_audit('terminal_attach_request')

    async def test_disallowed_local_uid_never_reaches_worker(self):
        self.gateway.peer_uid=os.getuid()+1
        with self.assertRaises(PermissionError):
            await connect(self.path,peer_uid=os.getuid(),input_fd=self.slave,output_fd=self.slave)
        self.assertEqual(self.native.sizes,[]); self.assertEqual(self.native.writes,[])
        self.assertIn('refused',[v['outcome'] for k,v in self.audit.events if k=='terminal_local_access'])

    async def test_paused_owner_refuses_new_terminal_until_resumed(self):
        await self.delivery.pause()
        replacement=SlackDelivery(self.receipts,self.audit,lambda request:None,self.worker,
            team_id='T1',bot_id='B1',principal='owner@example.org')
        self.assertFalse(replacement.paused)
        self.gateway.delivery=replacement
        with self.assertRaisesRegex(RuntimeError,'Terminal access is paused'):
            await connect(self.path,peer_uid=os.getuid(),input_fd=self.slave,output_fd=self.slave)
        self.assertEqual(self.native.sizes,[]); self.assertEqual(self.native.writes,[])
        self.assertIn('paused',[v['outcome'] for k,v in self.audit.events if k=='terminal_local_access'])
        await replacement.resume()
        client=asyncio.create_task(connect(self.path,peer_uid=os.getuid(),input_fd=self.slave,output_fd=self.slave))
        try:
            await self.wait_for(lambda:bool(self.native.sizes))
            os.write(self.master,b'after resume')
            await self.wait_for(lambda:bool(self.native.writes))
            self.assertEqual(b''.join(self.native.writes),b'after resume')
        finally:
            client.cancel()
            with self.assertRaises(asyncio.CancelledError): await client

    async def test_pause_keeps_existing_terminal_and_refuses_another(self):
        client=asyncio.create_task(connect(self.path,peer_uid=os.getuid(),input_fd=self.slave,output_fd=self.slave))
        try:
            await self.wait_for(lambda:bool(self.native.sizes))
            await self.delivery.pause()
            os.write(self.master,b'continue existing session')
            await self.wait_for(lambda:bool(self.native.writes))
            with self.assertRaisesRegex(RuntimeError,'Terminal access is paused'):
                await connect(self.path,peer_uid=os.getuid(),input_fd=self.slave,output_fd=self.slave)
            self.assertEqual(b''.join(self.native.writes),b'continue existing session')
            os.write(self.master,b' still active')
            await self.wait_for(lambda:b''.join(self.native.writes).endswith(b' still active'))
        finally:
            client.cancel()
            with self.assertRaises(asyncio.CancelledError): await client

    async def test_pause_waits_for_inflight_terminal_admission(self):
        entered,release=asyncio.Event(),asyncio.Event(); original=self.receipts.delivery_paused
        async def delayed():
            entered.set(); await release.wait()
            return original()
        self.receipts.delivery_paused=delayed
        client=asyncio.create_task(connect(self.path,peer_uid=os.getuid(),input_fd=self.slave,output_fd=self.slave))
        pause=None
        try:
            await asyncio.wait_for(entered.wait(),3)
            pause=asyncio.create_task(self.delivery.pause())
            await asyncio.sleep(.05); self.assertFalse(pause.done())
            release.set(); await asyncio.wait_for(pause,3)
            await self.wait_for(lambda:bool(self.native.sizes))
            with self.assertRaisesRegex(RuntimeError,'Terminal access is paused'):
                await connect(self.path,peer_uid=os.getuid(),input_fd=self.slave,output_fd=self.slave)
        finally:
            release.set()
            if pause is not None: await asyncio.gather(pause,return_exceptions=True)
            client.cancel(); await asyncio.gather(client,return_exceptions=True)

    async def test_cancelled_pause_lookup_fences_owner_without_reserving_terminal(self):
        entered=asyncio.Event()
        async def stalled():
            entered.set(); await asyncio.Event().wait()
        self.receipts.delivery_paused=stalled
        task=asyncio.create_task(self.delivery.reserve_terminal(self.gateway.lock))
        await asyncio.wait_for(entered.wait(),3)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError): await task
        self.assertTrue(self.delivery.failed)
        self.assertFalse(self.gateway.lock.locked())

    async def test_expired_history_reports_refusal_to_local_client(self):
        async def expired():
            return {'generation':'fixture','start':1,'end':len(self.native.output),'error':None,
                    'output_complete':False,'columns':120,'rows':40}
        self.native.terminal_status=expired
        with self.assertRaisesRegex(TerminalHistoryUnavailable,'history has expired'):
            await connect(self.path,peer_uid=os.getuid(),input_fd=self.slave,output_fd=self.slave)
        self.assertEqual(self.native.writes,[]); self.assertEqual(self.native.sizes,[])
        self.assertEqual(termios.tcgetattr(self.slave),self.original)
        self.assertIn('history_unavailable',[v['outcome'] for k,v in self.audit.events if k=='terminal_local_result'])

    async def test_client_rejects_an_untrusted_service_before_handoff(self):
        with self.assertRaises(PermissionError):
            await connect(self.path,peer_uid=os.getuid()+1,input_fd=self.slave,output_fd=self.slave)
        await self.wait_for(lambda:not self.gateway.lock.locked())
        self.assertEqual(self.native.sizes,[]); self.assertEqual(self.native.writes,[])

    async def test_audit_failure_prevents_descriptor_handoff(self):
        class BrokenAudit:
            async def record(self,*_): raise OSError('audit unavailable')
        broken=BrokenAudit()
        worker=WorkerClient(self.worker_path,broken,peer_uid=os.getuid())
        gateway=LocalTerminalConnection(worker,broken,principal='owner@example.org',peer_uid=os.getuid())
        server,client=socket.socketpair()
        try:
            with self.assertRaises(OSError): await gateway.serve_peer(server)
            self.assertEqual(client.recv(1),b'')
            self.assertEqual(self.native.sizes,[]); self.assertEqual(self.native.writes,[])
        finally:
            client.close()

    async def test_second_connection_is_refused_while_attached(self):
        client=asyncio.create_task(connect(self.path,peer_uid=os.getuid(),input_fd=self.slave,output_fd=self.slave))
        try:
            await self.wait_for(lambda:bool(self.native.sizes))
            with self.assertRaisesRegex(RuntimeError,'already attached'):
                await connect(self.path,peer_uid=os.getuid(),input_fd=self.slave,output_fd=self.slave)
        finally:
            client.cancel()
            with self.assertRaises(asyncio.CancelledError): await client
        await self.wait_for(lambda:not self.gateway.lock.locked())
        self.assertEqual(termios.tcgetattr(self.slave),self.original)

    async def test_unconfirmed_write_ends_connection_without_replay(self):
        self.native.fail_write=True
        client=asyncio.create_task(connect(self.path,peer_uid=os.getuid(),input_fd=self.slave,output_fd=self.slave))
        await self.wait_for(lambda:bool(self.native.sizes))
        os.write(self.master,b'unsure')
        with self.assertRaises(UncertainDelivery): await asyncio.wait_for(client,3)
        self.assertEqual(self.native.writes,[b'unsure'])
        self.assertEqual(termios.tcgetattr(self.slave),self.original)

    async def test_replay_failure_discards_queued_keys_before_local_error(self):
        reading,release=asyncio.Event(),asyncio.Event()
        async def failed_read(generation,offset,wait):
            reading.set(); await release.wait()
            raise ValueError('fixture output expired')
        self.native.terminal_read=failed_read
        client=asyncio.create_task(connect(self.path,peer_uid=os.getuid(),input_fd=self.slave,output_fd=self.slave))
        await asyncio.wait_for(reading.wait(),3)
        os.write(self.master,b'do not reach local shell\n')
        release.set()
        with self.assertRaisesRegex(UncertainDelivery,'unread keys were discarded'):
            await asyncio.wait_for(client,3)
        self.assertEqual(self.native.writes,[])
        self.assertEqual(termios.tcgetattr(self.slave),self.original)
        previous=os.get_blocking(self.slave)
        try:
            os.set_blocking(self.slave,False)
            with self.assertRaises(BlockingIOError): os.read(self.slave,65536)
        finally: os.set_blocking(self.slave,previous)
        self.assertIn('uncertain',[v['outcome'] for k,v in self.audit.events if k=='terminal_local_result'])

    async def test_keys_typed_after_service_restore_are_discarded_before_client_returns(self):
        self.native.fail_write=True
        restored,release=asyncio.Event(),asyncio.Event(); record=self.audit.record
        async def delayed_record(kind,raw):
            if kind=='terminal_local_result':
                restored.set(); await release.wait()
            await record(kind,raw)
        self.audit.record=delayed_record
        client=asyncio.create_task(connect(self.path,peer_uid=os.getuid(),input_fd=self.slave,output_fd=self.slave))
        try:
            await self.wait_for(lambda:bool(self.native.sizes))
            os.write(self.master,b'first')
            await asyncio.wait_for(restored.wait(),3)
            self.assertEqual(termios.tcgetattr(self.slave),self.original)
            os.write(self.master,b'do not reach local shell\n')
        finally:
            release.set()
        with self.assertRaises(UncertainDelivery): await asyncio.wait_for(client,3)
        previous=os.get_blocking(self.slave)
        try:
            os.set_blocking(self.slave,False)
            with self.assertRaises(BlockingIOError): os.read(self.slave,65536)
        finally: os.set_blocking(self.slave,previous)

    async def test_client_restores_terminal_if_service_cleanup_cannot_be_confirmed(self):
        self.native.fail_write=True
        restored,release=asyncio.Event(),asyncio.Event(); record=self.audit.record
        async def delayed_record(kind,raw):
            if kind=='terminal_local_result':
                restored.set(); await release.wait()
            await record(kind,raw)
        self.audit.record=delayed_record
        with patch('maple.local_terminal_connection._CLEANUP_TIMEOUT',.1):
            client=asyncio.create_task(connect(self.path,peer_uid=os.getuid(),input_fd=self.slave,output_fd=self.slave))
            try:
                await self.wait_for(lambda:bool(self.native.sizes))
                os.write(self.master,b'first')
                await asyncio.wait_for(restored.wait(),3)
                os.write(self.master,b'do not reach local shell\n')
                client.cancel()
                with self.assertRaisesRegex(UncertainDelivery,'cleanup was not confirmed'):
                    await asyncio.wait_for(client,3)
                self.assertEqual(termios.tcgetattr(self.slave),self.original)
                previous=os.get_blocking(self.slave)
                try:
                    os.set_blocking(self.slave,False)
                    with self.assertRaises(BlockingIOError): os.read(self.slave,65536)
                finally: os.set_blocking(self.slave,previous)
            finally:
                release.set()
                await self.wait_for(lambda:not self.gateway.lock.locked())

    async def test_client_rejects_extra_cleanup_data_without_losing_terminal_settings(self):
        path=str(Path(self.tmp)/'unexpected.sock')
        listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        listener.bind(path); listener.listen(); listener.setblocking(False)
        async def unexpected():
            peer,_=await asyncio.get_running_loop().sock_accept(listener); peer.setblocking(False)
            fds=[]
            try:
                await asyncio.get_running_loop().sock_sendall(peer,b'A')
                fds=await _receive_fds(peer)
                await asyncio.get_running_loop().sock_sendall(peer,b'CC')
            finally:
                for fd in fds: os.close(fd)
                peer.close()
        server=asyncio.create_task(unexpected())
        try:
            with self.assertRaisesRegex(UncertainDelivery,'unexpected cleanup data'):
                await connect(path,peer_uid=os.getuid(),input_fd=self.slave,output_fd=self.slave)
            await asyncio.wait_for(server,3)
            self.assertEqual(termios.tcgetattr(self.slave),self.original)
        finally:
            listener.close()
            if not server.done(): server.cancel(); await asyncio.gather(server,return_exceptions=True)

    async def test_client_restores_and_discards_unread_keys_after_service_process_dies(self):
        path=str(Path(self.tmp)/'crash.sock')
        listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); listener.bind(path); listener.listen()
        ready_read,ready_write=os.pipe(); control_read,control_write=os.pipe()
        program=r'''
import array, os, socket, sys, termios, tty
listener=socket.socket(fileno=int(sys.argv[1])); peer,_=listener.accept(); peer.sendall(b'A')
raw,ancillary,flags,_=peer.recvmsg(1,socket.CMSG_SPACE(2*array.array('i').itemsize))
fds=[]
for level,kind,data in ancillary:
    if level==socket.SOL_SOCKET and kind==socket.SCM_RIGHTS:
        values=array.array('i'); values.frombytes(data[:len(data)-(len(data)%values.itemsize)]); fds.extend(values)
if raw!=b'T' or len(fds)!=2 or flags & (socket.MSG_TRUNC|socket.MSG_CTRUNC): os._exit(2)
tty.setraw(fds[0],termios.TCSANOW); os.write(int(sys.argv[2]),b'R')
os.read(int(sys.argv[3]),1)
os._exit(0)
'''
        process=subprocess.Popen([sys.executable,'-c',program,str(listener.fileno()),str(ready_write),str(control_read)],
                                 pass_fds=(listener.fileno(),ready_write,control_read))
        client=asyncio.create_task(connect(path,peer_uid=os.getuid(),input_fd=self.slave,output_fd=self.slave))
        try:
            from maple.terminal_bridge import _ready
            await asyncio.wait_for(_ready(ready_read),3)
            self.assertEqual(os.read(ready_read,1),b'R')
            os.write(self.master,b'not for the local shell\n')
            os.write(control_write,b'X')
            with self.assertRaises(UncertainDelivery): await asyncio.wait_for(client,3)
            self.assertEqual(await asyncio.to_thread(process.wait,5),0)
            self.assertEqual(termios.tcgetattr(self.slave),self.original)
            previous=os.get_blocking(self.slave)
            try:
                os.set_blocking(self.slave,False)
                with self.assertRaises(BlockingIOError): os.read(self.slave,65536)
            finally: os.set_blocking(self.slave,previous)
        finally:
            if not client.done(): client.cancel(); await asyncio.gather(client,return_exceptions=True)
            if process.poll() is None: process.kill(); await asyncio.to_thread(process.wait,5)
            listener.close()
            for fd in (ready_read,ready_write,control_read,control_write): os.close(fd)

    async def test_service_shutdown_restores_terminal_and_reports_uncertainty(self):
        client=asyncio.create_task(connect(self.path,peer_uid=os.getuid(),input_fd=self.slave,output_fd=self.slave))
        await self.wait_for(lambda:bool(self.native.sizes))
        self.stop.set(); await self.service
        with self.assertRaises(UncertainDelivery): await asyncio.wait_for(client,3)
        self.assertEqual(termios.tcgetattr(self.slave),self.original)
        self.assertIn('interrupted_unconfirmed',
                      [v['outcome'] for k,v in self.audit.events if k=='terminal_local_result'])

    async def test_disconnect_overlapping_shutdown_cannot_interrupt_terminal_cleanup(self):
        started,cleaning,finish=asyncio.Event(),asyncio.Event(),asyncio.Event()
        async def slow_bridge(worker,input_fd,output_fd,correlation):
            before=termios.tcgetattr(input_fd)
            tty.setraw(input_fd,termios.TCSANOW); started.set()
            try:
                await asyncio.Event().wait()
            finally:
                cleaning.set()
                await finish.wait()
                termios.tcsetattr(input_fd,termios.TCSANOW,before)
        with patch('maple.local_terminal_connection.run_terminal_bridge',new=slow_bridge):
            client=asyncio.create_task(connect(self.path,peer_uid=os.getuid(),input_fd=self.slave,output_fd=self.slave))
            await asyncio.wait_for(started.wait(),3)
            client.cancel()
            await asyncio.wait_for(cleaning.wait(),3)
            self.stop.set()
            client.cancel()
            await asyncio.sleep(.05)
            self.assertFalse(self.service.done())
            self.assertFalse(client.done())
            finish.set()
            with self.assertRaises(asyncio.CancelledError): await asyncio.wait_for(client,3)
            await asyncio.wait_for(self.service,3)
        self.assertEqual(termios.tcgetattr(self.slave),self.original)

    async def test_bridge_cleanup_failure_is_propagated_by_service(self):
        started=asyncio.Event()
        async def broken_bridge(*_):
            started.set()
            try: await asyncio.Event().wait()
            finally: raise OSError('fixture terminal cleanup failure')
        with patch('maple.local_terminal_connection.run_terminal_bridge',new=broken_bridge):
            client=asyncio.create_task(connect(self.path,peer_uid=os.getuid(),input_fd=self.slave,output_fd=self.slave))
            await asyncio.wait_for(started.wait(),3)
            self.stop.set()
            with self.assertRaisesRegex(RuntimeError,'Terminal peer cleanup failed'):
                await asyncio.wait_for(self.service,3)
            with self.assertRaises(UncertainDelivery): await asyncio.wait_for(client,3)
            self.service=asyncio.create_task(asyncio.sleep(0))

    async def test_shutdown_does_not_hide_a_completed_bridge_failure(self):
        started,fail,monitor_stopping=asyncio.Event(),asyncio.Event(),asyncio.Event()
        loop=asyncio.get_running_loop(); original_recv=loop.sock_recv
        async def delayed_recv(sock,size):
            if sock.getsockname()==self.path:
                try: return await original_recv(sock,size)
                finally:
                    monitor_stopping.set()
                    await asyncio.Event().wait()
            return await original_recv(sock,size)
        async def broken_bridge(*_):
            started.set(); await fail.wait()
            raise OSError('fixture terminal failure')
        with patch('maple.local_terminal_connection.run_terminal_bridge',new=broken_bridge), \
             patch.object(loop,'sock_recv',new=delayed_recv):
            client=asyncio.create_task(connect(self.path,peer_uid=os.getuid(),input_fd=self.slave,output_fd=self.slave))
            await asyncio.wait_for(started.wait(),3)
            fail.set(); await asyncio.wait_for(monitor_stopping.wait(),3)
            self.stop.set()
            with self.assertRaisesRegex(RuntimeError,'Terminal peer cleanup failed'):
                await asyncio.wait_for(self.service,3)
            with self.assertRaises(UncertainDelivery): await asyncio.wait_for(client,3)
            self.service=asyncio.create_task(asyncio.sleep(0))
