"""Exercise socket ownership and trusted local terminal service lifecycle."""

import asyncio
import os
from pathlib import Path
import socket
import stat
import sys
import tempfile
import unittest

from maple.audit_latch import AuditLatch
from maple.local_terminal_connection import LocalTerminalConnection
from maple.local_terminal_service import serve
from maple.worker_transport import WorkerClient


class Audit:
    def __init__(self): self.events=[]
    async def record(self,kind,raw): self.events.append((kind,raw)); return len(self.events)


@unittest.skipUnless(hasattr(asyncio,'start_unix_server'),'Unix sockets required')
class LocalTerminalServiceTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp=self.enterContext(tempfile.TemporaryDirectory()); self.root=Path(self.tmp)
        self.path=self.root/'terminal.sock'; self.state=self.root/'state'
        self.audit=AuditLatch(Audit())
        self.worker=WorkerClient(self.root/'worker.sock',self.audit,peer_uid=os.getuid())
        self.connection=LocalTerminalConnection(self.worker,self.audit,principal='owner@example.org',peer_uid=os.getuid())
        self.stop=asyncio.Event(); self.ready=asyncio.Event()
    def service(self,**changes):
        options={'path':self.path,'state_directory':self.state,'socket_gid':os.getgid(),
                 'stop':self.stop,'ready':self.ready}
        options.update(changes)
        return serve(self.connection,**options)
    async def test_service_binds_restricted_socket_and_removes_it_on_stop(self):
        task=asyncio.create_task(self.service())
        try:
            await asyncio.wait_for(self.ready.wait(),3)
            info=self.path.lstat()
            self.assertTrue(stat.S_ISSOCK(info.st_mode)); self.assertEqual(stat.S_IMODE(info.st_mode),0o660)
            self.assertEqual(info.st_uid,os.getuid()); self.assertEqual(info.st_gid,os.getgid())
            with self.assertRaises(BlockingIOError):
                await self.service(stop=asyncio.Event(),ready=asyncio.Event())
        finally:
            self.stop.set(); await asyncio.wait_for(task,3)
        self.assertFalse(self.path.exists())
        self.assertEqual([kind for kind,_ in self.audit.writer.events],
                         ['terminal_socket_intent','terminal_socket_bound','terminal_socket_remove_intent'])
    async def test_unrecognized_existing_path_is_not_replaced(self):
        self.path.write_text('keep this')
        with self.assertRaises(ValueError): await self.service()
        self.assertEqual(self.path.read_text(),'keep this')
        self.assertFalse(self.ready.is_set())
    async def test_invalid_configuration_is_rejected(self):
        with self.assertRaises(ValueError): await self.service(path='relative.sock')
        with self.assertRaises(ValueError): await self.service(socket_gid=-1)
        self.assertFalse(self.path.exists())

    async def test_stopped_service_never_opens_socket(self):
        self.stop.set()
        await self.service()
        self.assertFalse(self.path.exists()); self.assertFalse(self.ready.is_set())
        self.assertEqual(self.audit.writer.events,[])

    async def test_listener_propagates_peer_shutdown_failure_after_socket_cleanup(self):
        async def broken(listener,stop):
            try: await stop.wait()
            finally: raise OSError('fixture peer shutdown failure')
        self.connection.serve=broken
        task=asyncio.create_task(self.service())
        await asyncio.wait_for(self.ready.wait(),3)
        task.cancel()
        with self.assertRaisesRegex(RuntimeError,'Local terminal shutdown failed'):
            await asyncio.wait_for(task,3)
        self.assertFalse(self.path.exists())

    async def test_killed_owner_can_recover_its_recorded_socket(self):
        program='''
import asyncio,os,sys
from maple.audit_latch import AuditLatch
from maple.local_terminal_connection import LocalTerminalConnection
from maple.local_terminal_service import serve
from maple.worker_transport import WorkerClient
class Audit:
 async def record(self,kind,raw): return 1
async def main():
 audit=AuditLatch(Audit())
 worker=WorkerClient(sys.argv[1]+'.worker',audit,peer_uid=os.getuid())
 connection=LocalTerminalConnection(worker,audit,principal='owner@example.org',peer_uid=os.getuid())
 await serve(connection,path=sys.argv[1],state_directory=sys.argv[2],socket_gid=os.getgid(),stop=asyncio.Event())
asyncio.run(main())
'''
        process=await asyncio.create_subprocess_exec(sys.executable,'-c',program,str(self.path),str(self.state))
        try:
            async with asyncio.timeout(5):
                while not (self.path.is_socket() and (self.state/'checkbox-socket.json').is_file()):
                    if process.returncode is not None: self.fail('fixture owner exited during startup')
                    await asyncio.sleep(.02)
            process.kill(); await process.wait()
            self.assertTrue(self.path.is_socket())
            task=asyncio.create_task(self.service())
            try:
                await asyncio.wait_for(self.ready.wait(),3)
                self.assertTrue(self.path.is_socket())
            finally:
                self.stop.set(); await asyncio.wait_for(task,3)
            self.assertFalse(self.path.exists())
        finally:
            if process.returncode is None: process.kill(); await process.wait()
