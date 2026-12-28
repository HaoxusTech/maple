"""Observe local-shell exposure when a terminal client is killed in a fixture.

The PTY, worker, audit and socket are disposable. This characterizes a race;
not observing it in a run does not establish that the race is closed.
"""

import argparse
import asyncio
import base64
import fcntl
import os
from pathlib import Path
import pty
import socket
import struct
import subprocess
import sys
import tempfile
import termios
from unittest.mock import patch

from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.local_terminal_connection import LocalTerminalConnection
from maple.terminal_lease import TerminalLease
from maple.worker_transport import WorkerClient, WorkerServer


class Native:
    def __init__(self): self.entered=asyncio.Event(); self.release=asyncio.Event()
    async def send(self,text,correlation): return {'turn':{'id':'fixture'}}
    async def terminal_status(self):
        return {'generation':'fixture','start':0,'end':4,'error':None,
                'output_complete':False,'columns':80,'rows':24}
    async def terminal_read(self,generation,offset,wait):
        self.entered.set(); await self.release.wait()
        raw=b'test'[offset:]
        return {'generation':generation,'offset':offset,'next':offset+len(raw),
                'data':base64.b64encode(raw).decode(),'exit_code':None,'eof':False,'error':None}
    async def terminal_resize(self,generation,columns,rows):
        return {'state':'resized','generation':generation,'columns':columns,'rows':rows}
    async def terminal_write(self,generation,data):
        raise RuntimeError('Fixture did not expect input to reach the worker')


async def qualify():
    with tempfile.TemporaryDirectory(prefix='maple-terminal-death-') as temporary:
        root=Path(temporary); master,slave=pty.openpty()
        fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack('HHHH',24,80,0,0))
        journal=AuditJournal(root/'audit'); audit=AuditLatch(journal); native=Native()
        worker_server=await WorkerServer(native,terminal_control=True).listen(root/'worker.sock')
        worker=WorkerClient(root/'worker.sock',audit,peer_uid=os.getuid())
        listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        path=str(root/'terminal.sock'); listener.bind(path); listener.listen()
        gateway=LocalTerminalConnection(worker,audit,principal='fixture@example.org',peer_uid=os.getuid())
        stop=asyncio.Event(); service=asyncio.create_task(gateway.serve(listener,stop))
        closing,release=asyncio.Event(),asyncio.Event(); close=TerminalLease.close
        async def delayed_close(lease):
            closing.set(); await release.wait(); await close(lease)
        code=('import asyncio,os,sys; from maple.local_terminal_connection import connect; '
              'asyncio.run(connect(sys.argv[1],peer_uid=os.getuid(),input_fd=0,output_fd=1))')
        process=None
        try:
            with patch.object(TerminalLease,'close',new=delayed_close):
                process=subprocess.Popen([sys.executable,'-c',code,path],stdin=slave,stdout=slave,
                                         stderr=subprocess.DEVNULL)
                await asyncio.wait_for(native.entered.wait(),5)
                os.write(master,b'fixture input\n')
                process.kill(); await asyncio.to_thread(process.wait,5)
                await asyncio.wait_for(closing.wait(),5)
                os.set_blocking(slave,False)
                try: observed=os.read(slave,65536)
                except BlockingIOError: observed=b''
                print('Queued fixture input visible to the local reader before service cleanup:',bool(observed),flush=True)
                if observed and observed!=b'fixture input\n': raise RuntimeError('Unexpected fixture input')
                print('Observation only: this is not a deployed terminal or a complete crash guarantee.',flush=True)
        finally:
            native.release.set(); release.set()
            try:
                if process is not None and process.poll() is None:
                    process.kill(); await asyncio.to_thread(process.wait,5)
                stop.set(); await asyncio.wait_for(service,10)
            finally:
                listener.close(); worker_server.close()
                try:
                    await worker_server.wait_closed(); await journal.close()
                finally:
                    os.close(master); os.close(slave)


if __name__=='__main__':
    argparse.ArgumentParser(description=__doc__).parse_args()
    asyncio.run(qualify())
