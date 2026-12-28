"""Exercise raw terminal forwarding through the production worker transport."""

import asyncio
import base64
import fcntl
import os
import pty
import struct
import termios
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from maple.agent import UncertainDelivery
from maple.terminal_bridge import TerminalHistoryUnavailable, _ready, run_terminal_bridge
from maple.terminal_lease import TerminalLease
from maple.worker_transport import WorkerClient, WorkerServer


class Audit:
    def __init__(self): self.kinds=[]
    async def record(self,kind,raw): self.kinds.append(kind)


class Native:
    def __init__(self):
        self.writes=[]; self.sizes=[]; self.changed=asyncio.Event(); self.output=b'\x1b[2Jnative screen\r\n'
        self.fail_write=False
    async def send(self,text,correlation): return {'turn':{'id':'fixture'}}
    async def terminal_status(self):
        return {'generation':'fixture','start':0,'end':len(self.output),'error':None,
                'output_complete':False,'columns':120,'rows':40}
    async def terminal_read(self,generation,offset,wait):
        await asyncio.sleep(.01)
        raw=self.output[offset:]
        return {'generation':generation,'offset':offset,'next':offset+len(raw),
                'data':base64.b64encode(raw).decode(),'exit_code':None,'eof':False,'error':None}
    async def terminal_write(self,generation,content):
        self.writes.append(content); self.changed.set()
        if self.fail_write: raise RuntimeError('unconfirmed native write')
        return {'state':'written','generation':generation,'bytes':len(content)}
    async def terminal_resize(self,generation,columns,rows):
        self.sizes.append((columns,rows)); self.changed.set()
        return {'state':'resized','generation':generation,'columns':columns,'rows':rows}


@unittest.skipUnless(hasattr(asyncio,'start_unix_server'),'Unix terminal required')
class TerminalBridgeTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp=self.enterContext(tempfile.TemporaryDirectory())
        self.master,self.slave=pty.openpty()
        self.addCleanup(os.close,self.master); self.addCleanup(os.close,self.slave)
        self.set_size(100,30)
        self.original=termios.tcgetattr(self.slave)
        self.native=Native(); self.audit=Audit()
        self.server=await WorkerServer(self.native,terminal_control=True).listen(Path(self.tmp)/'worker.sock')
        self.client=WorkerClient(Path(self.tmp)/'worker.sock',self.audit)
    async def asyncTearDown(self):
        self.server.close(); await self.server.wait_closed()
    def set_size(self,columns,rows):
        fcntl.ioctl(self.slave,termios.TIOCSWINSZ,struct.pack('HHHH',rows,columns,0,0))
    async def wait_for(self,predicate):
        async with asyncio.timeout(3):
            while not predicate():
                self.native.changed.clear()
                if not predicate(): await self.native.changed.wait()
    def assert_no_pending_input(self):
        previous=os.get_blocking(self.slave)
        try:
            os.set_blocking(self.slave,False)
            with self.assertRaises(BlockingIOError): os.read(self.slave,65536)
        finally: os.set_blocking(self.slave,previous)
    async def test_native_bytes_resize_and_terminal_restore(self):
        task=asyncio.create_task(run_terminal_bridge(self.client,self.slave,self.slave,'bridge'))
        try:
            await self.wait_for(lambda:bool(self.native.sizes))
            await asyncio.wait_for(_ready(self.master),3)
            self.assertEqual(os.read(self.master,65536),self.native.output)
            keys=b'\x1b[Ahello \xc3\xa9\x7f\r\x03\x1b[200~paste\x1b[201~'
            os.write(self.master,keys)
            await self.wait_for(lambda:bool(self.native.writes))
            self.assertEqual(b''.join(self.native.writes),keys)
            self.set_size(80,24)
            await self.wait_for(lambda:(80,24) in self.native.sizes)
        finally:
            task.cancel()
            with self.assertRaises(asyncio.CancelledError): await task
        self.assertEqual(termios.tcgetattr(self.slave),self.original)
        self.assertTrue(os.get_blocking(self.slave))
        self.assertIn('terminal_frame_request',self.audit.kinds)
        self.assertIn('terminal_frame_response',self.audit.kinds)

    async def test_unconfirmed_native_write_stops_without_replay(self):
        self.native.fail_write=True
        task=asyncio.create_task(run_terminal_bridge(self.client,self.slave,self.slave,'bridge-failure'))
        await self.wait_for(lambda:bool(self.native.sizes))
        os.write(self.master,b'input')
        with self.assertRaises(UncertainDelivery): await asyncio.wait_for(task,3)
        self.assertEqual(self.native.writes,[b'input'])
        self.assertEqual(termios.tcgetattr(self.slave),self.original)

    async def test_expired_history_is_refused_before_resize_or_input(self):
        async def expired():
            return {'generation':'fixture','start':1,'end':len(self.native.output),'error':None,
                    'output_complete':False,'columns':120,'rows':40}
        self.native.terminal_status=expired
        with self.assertRaises(TerminalHistoryUnavailable):
            await run_terminal_bridge(self.client,self.slave,self.slave,'expired')
        self.assertEqual(self.native.sizes,[]); self.assertEqual(self.native.writes,[])
        self.assertEqual(termios.tcgetattr(self.slave),self.original)

    async def test_failed_initial_status_discards_connecting_keys_before_restoring_terminal(self):
        entered,release=asyncio.Event(),asyncio.Event()
        async def unavailable():
            entered.set(); await release.wait()
            return {'generation':'fixture','start':0,'end':len(self.native.output),'error':'fixture failure',
                    'output_complete':False,'columns':120,'rows':40}
        self.native.terminal_status=unavailable
        bridge=asyncio.create_task(run_terminal_bridge(self.client,self.slave,self.slave,'initial-failure'))
        await asyncio.wait_for(entered.wait(),3)
        os.write(self.master,b'not a shell command\n')
        release.set()
        with self.assertRaises(UncertainDelivery): await asyncio.wait_for(bridge,3)
        self.assertEqual(self.native.writes,[])
        self.assertEqual(termios.tcgetattr(self.slave),self.original)
        self.assert_no_pending_input()

    async def test_input_waits_until_initial_history_is_replayed(self):
        reading,release=asyncio.Event(),asyncio.Event()
        read=self.native.terminal_read
        async def delayed_read(generation,offset,wait):
            reading.set(); await release.wait()
            return await read(generation,offset,wait)
        self.native.terminal_read=delayed_read
        bridge=asyncio.create_task(run_terminal_bridge(self.client,self.slave,self.slave,'replay'))
        try:
            await asyncio.wait_for(reading.wait(),3)
            os.write(self.master,b'queued keys')
            await asyncio.sleep(.1)
            self.assertEqual(self.native.writes,[])
            release.set()
            await self.wait_for(lambda:bool(self.native.writes))
            self.assertEqual(b''.join(self.native.writes),b'queued keys')
        finally:
            bridge.cancel()
            with self.assertRaises(asyncio.CancelledError): await bridge

    async def test_input_waits_for_output_retained_during_attachment_and_resize(self):
        original=self.native.output; tail=b'new output during resize\r\n'
        reading_tail,release=asyncio.Event(),asyncio.Event()
        resize=self.native.terminal_resize
        async def with_output(generation,columns,rows):
            result=await resize(generation,columns,rows)
            self.native.output+=tail
            return result
        async def split_read(generation,offset,wait):
            if offset==0: raw=original
            else:
                reading_tail.set(); await release.wait()
                raw=self.native.output[offset:]
            return {'generation':generation,'offset':offset,'next':offset+len(raw),
                    'data':base64.b64encode(raw).decode(),'exit_code':None,'eof':False,'error':None}
        self.native.terminal_resize=with_output; self.native.terminal_read=split_read
        bridge=asyncio.create_task(run_terminal_bridge(self.client,self.slave,self.slave,'late-output'))
        try:
            await asyncio.wait_for(reading_tail.wait(),3)
            os.write(self.master,b'queued keys')
            await asyncio.sleep(.1)
            self.assertEqual(self.native.writes,[])
            release.set()
            await self.wait_for(lambda:bool(self.native.writes))
            self.assertEqual(b''.join(self.native.writes),b'queued keys')
        finally:
            release.set(); bridge.cancel()
            with self.assertRaises(asyncio.CancelledError): await bridge

    async def test_changed_generation_after_lease_is_refused_and_releases_input(self):
        calls=0
        async def changed():
            nonlocal calls
            calls+=1
            return {'generation':'other' if calls>=3 else 'fixture','start':0,'end':len(self.native.output),
                    'error':None,'output_complete':False,'columns':120,'rows':40}
        self.native.terminal_status=changed
        with self.assertRaisesRegex(UncertainDelivery,'changed during attachment'):
            await run_terminal_bridge(self.client,self.slave,self.slave,'changed')
        self.assertEqual(self.native.sizes,[]); self.assertEqual(self.native.writes,[])
        self.assertEqual(termios.tcgetattr(self.slave),self.original)
        self.assertEqual(await self.client.send('after refusal','after-refusal'),{'turn':{'id':'fixture'}})

    async def test_history_expiring_after_resize_refuses_before_input_and_releases_lease(self):
        calls=0
        async def expires():
            nonlocal calls
            calls+=1
            return {'generation':'fixture','start':1 if calls>=4 else 0,'end':len(self.native.output),
                    'error':None,'output_complete':False,'columns':120,'rows':40}
        self.native.terminal_status=expires
        with self.assertRaises(TerminalHistoryUnavailable):
            await run_terminal_bridge(self.client,self.slave,self.slave,'expired-after-resize')
        self.assertEqual(self.native.sizes,[(100,30)]); self.assertEqual(self.native.writes,[])
        self.assertEqual(termios.tcgetattr(self.slave),self.original)
        self.assertEqual(await self.client.send('after refusal','after-refusal'),{'turn':{'id':'fixture'}})

    async def test_history_expiring_during_replay_never_forwards_keys(self):
        reading,release=asyncio.Event(),asyncio.Event()
        async def failed_read(generation,offset,wait):
            reading.set(); await release.wait()
            raise ValueError('output cursor expired')
        self.native.terminal_read=failed_read
        bridge=asyncio.create_task(run_terminal_bridge(self.client,self.slave,self.slave,'expired-during-replay'))
        await asyncio.wait_for(reading.wait(),3)
        os.write(self.master,b'do not deliver\n')
        release.set()
        with self.assertRaises((RuntimeError,UncertainDelivery)): await asyncio.wait_for(bridge,3)
        self.assertEqual(self.native.writes,[])
        self.assertEqual(termios.tcgetattr(self.slave),self.original)
        self.assert_no_pending_input()

    async def test_keys_typed_during_lease_cleanup_are_not_returned_to_shell(self):
        closing,release=asyncio.Event(),asyncio.Event()
        original_close=TerminalLease.close
        async def delayed_close(lease):
            closing.set(); await release.wait()
            await original_close(lease)
        with patch.object(TerminalLease,'close',new=delayed_close):
            bridge=asyncio.create_task(run_terminal_bridge(self.client,self.slave,self.slave,'delayed-close'))
            await self.wait_for(lambda:bool(self.native.sizes))
            bridge.cancel()
            try:
                await asyncio.wait_for(closing.wait(),3)
                os.write(self.master,b'not for the shell\n')
            finally:
                release.set()
            with self.assertRaises(asyncio.CancelledError): await asyncio.wait_for(bridge,3)
        self.assertEqual(self.native.writes,[])
        self.assertEqual(termios.tcgetattr(self.slave),self.original)
        self.assert_no_pending_input()

    async def test_cancel_with_unread_terminal_output_still_restores_settings(self):
        self.native.output=b'x'*65536
        reading=asyncio.Event(); original_read=self.native.terminal_read
        async def observed_read(generation,offset,wait):
            reading.set()
            return await original_read(generation,offset,wait)
        self.native.terminal_read=observed_read
        bridge=asyncio.create_task(run_terminal_bridge(self.client,self.slave,self.slave,'blocked-output'))
        await asyncio.wait_for(reading.wait(),3)
        await asyncio.sleep(.1)  # Leave the terminal output unread while the PTY buffer fills.
        bridge.cancel()
        with self.assertRaises(asyncio.CancelledError): await asyncio.wait_for(bridge,3)
        self.assertEqual(termios.tcgetattr(self.slave),self.original)

    async def test_disconnect_during_natural_cleanup_restores_terminal_and_releases_lease(self):
        output_end,cleaning,finish=asyncio.Event(),asyncio.Event(),asyncio.Event()
        async def ending_output(generation,offset,wait):
            if offset==0:
                return {'generation':generation,'offset':0,'next':len(self.native.output),
                        'data':base64.b64encode(self.native.output).decode(),
                        'exit_code':None,'eof':False,'error':None}
            await output_end.wait()
            return {'generation':generation,'offset':offset,'next':offset,'data':'',
                    'exit_code':0,'eof':True,'error':None}
        async def slow_input(fd,*,write=False):
            try: await asyncio.Event().wait()
            finally:
                cleaning.set()
                await finish.wait()
        self.native.terminal_read=ending_output
        with patch('maple.terminal_bridge._ready',new=slow_input):
            bridge=asyncio.create_task(run_terminal_bridge(self.client,self.slave,self.slave,'cleanup'))
            await self.wait_for(lambda:bool(self.native.sizes))
            os.write(self.master,b'do not return to shell\n')
            output_end.set()
            await asyncio.wait_for(cleaning.wait(),3)
            bridge.cancel()
            await asyncio.sleep(.05)
            self.assertFalse(bridge.done())
            finish.set()
            with self.assertRaises(asyncio.CancelledError): await asyncio.wait_for(bridge,3)
        self.assertEqual(termios.tcgetattr(self.slave),self.original)
        self.assertTrue(os.get_blocking(self.slave))
        self.assert_no_pending_input()
        self.assertEqual(await self.client.send('after detach','after-cleanup'),{'turn':{'id':'fixture'}})

    async def test_nonterminal_is_rejected_before_worker_use(self):
        read_fd,write_fd=os.pipe()
        try:
            with self.assertRaises(ValueError):
                await run_terminal_bridge(self.client,read_fd,write_fd,'invalid')
            self.assertEqual(self.audit.kinds,[])
        finally:
            os.close(read_fd); os.close(write_fd)
