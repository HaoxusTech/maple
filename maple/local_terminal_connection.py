"""Local, OS-authenticated terminal descriptor handoff to a trusted bridge.

The deployment creates and protects the listening socket and binds the allowed
OS UID to the already configured Slack principal. This is not an internet
listener or a proof that an OS account controls a particular Slack account.
"""

import array
import argparse
import asyncio
import json
import os
import socket
import struct
import sys
import termios
import uuid

from .agent import UncertainDelivery
from .slack_ingress import canonical_principal
from .terminal_bridge import TerminalHistoryUnavailable, _ready, run_terminal_bridge


_CLEANUP_TIMEOUT=10


def _uid(sock):
    return struct.unpack('3i',sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))[1]


def _record(principal,uid,correlation,outcome):
    return json.dumps({'principal':principal,'peer_uid':uid,'correlation':correlation,'outcome':outcome},
                      ensure_ascii=True,separators=(',',':')).encode()


async def _receive_fds(sock):
    """Receive exactly two descriptors, closing all received descriptors on rejection."""
    fds=[]
    try:
        await _ready(sock.fileno())
        raw,ancillary,flags,_=sock.recvmsg(1,socket.CMSG_SPACE(2*array.array('i').itemsize),socket.MSG_CMSG_CLOEXEC)
        invalid=False
        for level,kind,data in ancillary:
            if level!=socket.SOL_SOCKET or kind!=socket.SCM_RIGHTS:
                invalid=True
            else:
                values=array.array('i'); values.frombytes(data[:len(data)-(len(data)%values.itemsize)])
                fds.extend(values)
        if invalid or raw!=b'T' or flags & (socket.MSG_TRUNC|socket.MSG_CTRUNC) or len(fds)!=2:
            raise ValueError('Invalid terminal descriptors')
        return fds
    except BaseException:
        for fd in fds: os.close(fd)
        raise


async def _send(sock,content):
    try: await asyncio.get_running_loop().sock_sendall(sock,content)
    except (BrokenPipeError,ConnectionResetError): pass


async def _settle(task):
    """Cancel a child once and wait through repeated owner cancellation."""
    if not task.done(): task.cancel()
    while not task.done():
        try: await asyncio.shield(task)
        except asyncio.CancelledError: continue
        except Exception: break
    return None if task.cancelled() else task.exception()


class LocalTerminalConnection:
    """Authenticate a local socket peer before granting an exclusive bridge."""

    def __init__(self,worker,audit,*,principal,peer_uid,delivery=None):
        if (not callable(getattr(worker,'terminal_attach',None)) or not callable(getattr(audit,'record',None))
                or getattr(worker,'audit',None) is not audit or type(getattr(worker,'peer_uid',None)) is not int
                or worker.peer_uid<0 or type(peer_uid) is not int or peer_uid<0):
            raise ValueError('A trusted worker, audit, principal and OS UID are required')
        if canonical_principal(principal)!=principal: raise ValueError('A canonical verified principal is required')
        if delivery is not None and (getattr(delivery,'audit',None) is not audit
                or getattr(delivery,'principal',None)!=principal
                or not callable(getattr(delivery,'reserve_terminal',None))):
            raise ValueError('Terminal admission must share the Slack delivery owner and audit')
        self.worker,self.audit,self.principal,self.peer_uid=worker,audit,principal,peer_uid
        self.delivery=delivery
        self.lock=asyncio.Lock()

    async def reserve(self):
        if self.delivery is not None: return await self.delivery.reserve_terminal(self.lock)
        if self.lock.locked(): return 'busy'
        await self.lock.acquire()
        return 'admitted'

    async def serve(self,listener,stop):
        """Supervise accepted peers on a prebound, deployment-protected socket."""
        if (not isinstance(listener,socket.socket) or listener.family!=socket.AF_UNIX
                or listener.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN)!=1
                or not isinstance(stop,asyncio.Event)):
            raise ValueError('A listening Unix socket and stop event are required')
        listener.setblocking(False); loop=asyncio.get_running_loop(); tasks=set()
        stopping=asyncio.create_task(stop.wait()); accepting=None
        try:
            while not stopping.done():
                if accepting is None: accepting=asyncio.create_task(loop.sock_accept(listener))
                done,_=await asyncio.wait({stopping,accepting,*tasks},return_when=asyncio.FIRST_COMPLETED)
                for task in done & tasks:
                    tasks.remove(task); task.result()
                if stopping in done:
                    if accepting.done() and not accepting.cancelled(): accepting.result()[0].close()
                    break
                if accepting in done:
                    peer,_=accepting.result(); accepting=None
                    tasks.add(asyncio.create_task(self.serve_peer(peer)))
        finally:
            owner=asyncio.current_task(); cancellations=owner.cancelling()
            failures=[]
            if accepting is not None and not accepting.done(): accepting.cancel()
            stopping.cancel()
            for task in tasks: task.cancel()
            for task in tasks|{stopping}|({accepting} if accepting is not None else set()):
                error=await _settle(task)
                if task in tasks and isinstance(error,Exception): failures.append(error)
            if accepting is not None and not accepting.cancelled() and accepting.exception() is None:
                accepting.result()[0].close()
            if failures: raise RuntimeError('Terminal peer cleanup failed') from failures[0]
            if owner.cancelling()>cancellations: raise asyncio.CancelledError

    async def serve_peer(self,sock):
        """Serve one accepted Unix socket, closing it and any transferred descriptors."""
        sock.setblocking(False); uid=_uid(sock); correlation=uuid.uuid4().hex
        fds=[]; bridge=None; monitor=None; bridge_observed=False; reserved=False
        try:
            if uid!=self.peer_uid:
                await self.audit.record('terminal_local_access',_record(self.principal,uid,correlation,'refused'))
                await _send(sock,b'R')
                return
            admission=await self.reserve()
            if admission not in ('admitted','busy','paused'): raise ValueError('Invalid terminal admission')
            if admission!='admitted':
                await self.audit.record('terminal_local_access',_record(self.principal,uid,correlation,admission))
                await _send(sock,b'B' if admission=='busy' else b'P')
                return
            reserved=True
            await self.audit.record('terminal_local_access',_record(self.principal,uid,correlation,'authorized'))
            await _send(sock,b'A')
            try:
                async with asyncio.timeout(10): fds=await _receive_fds(sock)
            except Exception:
                await self.audit.record('terminal_local_result',_record(self.principal,uid,correlation,'invalid_terminal'))
                await _send(sock,b'F')
                return
            bridge=asyncio.create_task(run_terminal_bridge(self.worker,fds[0],fds[1],correlation))
            monitor=asyncio.create_task(asyncio.get_running_loop().sock_recv(sock,1))
            done,_=await asyncio.wait((bridge,monitor),return_when=asyncio.FIRST_COMPLETED)
            if monitor in done:
                # Any extra client bytes or disconnect terminate the bridge; no input is replayed.
                await asyncio.gather(monitor,return_exceptions=True)
                error=await _settle(bridge)
                bridge_observed=True
                if isinstance(error,Exception): raise RuntimeError('Terminal bridge cleanup failed') from error
                if asyncio.current_task().cancelling(): raise asyncio.CancelledError
                await self.audit.record('terminal_local_result',_record(self.principal,uid,correlation,'disconnected_unconfirmed'))
                return
            monitor.cancel(); await asyncio.gather(monitor,return_exceptions=True)
            try:
                await bridge
            except TerminalHistoryUnavailable:
                bridge_observed=True
                outcome,code='history_unavailable',b'H'
            except UncertainDelivery:
                bridge_observed=True
                outcome,code='uncertain',b'U'
            except Exception:
                bridge_observed=True
                outcome,code='failed',b'F'
            else:
                bridge_observed=True
                outcome,code='closed',b'C'
            await self.audit.record('terminal_local_result',_record(self.principal,uid,correlation,outcome))
            await _send(sock,code)
        except asyncio.CancelledError:
            await self.audit.record('terminal_local_result',_record(self.principal,uid,correlation,'interrupted_unconfirmed'))
            raise
        finally:
            owner=asyncio.current_task(); cancellations=owner.cancelling()
            failures=[]
            try:
                for task in (bridge,monitor):
                    if task is not None:
                        error=await _settle(task)
                        if task is bridge and not bridge_observed and isinstance(error,Exception): failures.append(error)
                for fd in fds: os.close(fd)
                sock.close()
            finally:
                if reserved: self.lock.release()
            if failures: raise RuntimeError('Terminal bridge cleanup failed') from failures[0]
            if owner.cancelling()>cancellations: raise asyncio.CancelledError


async def connect(path,*,peer_uid,input_fd=0,output_fd=1):
    """Hand one terminal to a trusted local service; do not replay input on failure."""
    if (not isinstance(path,str) or not os.path.isabs(path) or '..' in path.split('/')
            or type(peer_uid) is not int or peer_uid<0
            or type(input_fd) is not int or type(output_fd) is not int
            or not os.isatty(input_fd) or not os.isatty(output_fd)
            or os.fstat(input_fd).st_rdev!=os.fstat(output_fd).st_rdev):
        raise ValueError('An absolute local socket, trusted UID and one terminal are required')
    original=termios.tcgetattr(input_fd); blocking=os.get_blocking(output_fd)
    sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); sock.setblocking(False)
    transferred=False; outcome_received=False
    try:
        loop=asyncio.get_running_loop()
        async with asyncio.timeout(10): await loop.sock_connect(sock,path)
        if _uid(sock)!=peer_uid: raise PermissionError('Untrusted terminal service')
        async with asyncio.timeout(10): admission=await loop.sock_recv(sock,1)
        if admission==b'R': raise PermissionError('Terminal access was refused')
        if admission==b'B': raise RuntimeError('The terminal is already attached')
        if admission==b'P': raise RuntimeError('Terminal access is paused; try again after maintenance')
        if admission!=b'A': raise UncertainDelivery('Terminal access was not confirmed')
        rights=array.array('i',(input_fd,output_fd))
        while True:
            try:
                sent=sock.sendmsg([b'T'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,rights)])
                break
            except BlockingIOError: await _ready(sock.fileno(),write=True)
        if sent!=1: raise OSError('Terminal descriptors were not handed off')
        transferred=True
        code=await loop.sock_recv(sock,1)
        outcome_received=bool(code)
        if code==b'C': return
        if code==b'H': raise TerminalHistoryUnavailable(
            'Native terminal history has expired; the screen cannot be restored safely. Keys typed while connecting were not delivered.')
        if code==b'U': raise UncertainDelivery(
            'Terminal input or output was not confirmed; unread keys were discarded. Do not replay input blindly.')
        raise UncertainDelivery('Terminal connection ended without a confirmed outcome; do not replay input')
    finally:
        async def cleanup():
            try:
                if transferred:
                    try: sock.shutdown(socket.SHUT_WR)
                    except OSError: pass
                    try:
                        async with asyncio.timeout(_CLEANUP_TIMEOUT):
                            tail=await asyncio.get_running_loop().sock_recv(sock,2)
                            if (tail and (outcome_received or tail not in (b'C',b'H',b'U',b'F')
                                    or await asyncio.get_running_loop().sock_recv(sock,1))):
                                raise UncertainDelivery('Terminal service sent unexpected cleanup data')
                    except (TimeoutError,ConnectionError,OSError) as error:
                        raise UncertainDelivery('Terminal service cleanup was not confirmed') from error
            finally:
                sock.close()
                if transferred:
                    try: os.set_blocking(output_fd,blocking)
                    finally: termios.tcsetattr(input_fd,termios.TCSAFLUSH,original)
        owner=asyncio.current_task(); cancellations=owner.cancelling()
        cleaning=asyncio.create_task(cleanup())
        while not cleaning.done():
            try: await asyncio.shield(cleaning)
            except asyncio.CancelledError: continue
            except Exception: break
        cleaning.result()
        if owner.cancelling()>cancellations: raise asyncio.CancelledError


if __name__=='__main__':
    parser=argparse.ArgumentParser(description='Attach the current terminal to a configured local Maple session.')
    parser.add_argument('--socket',required=True)
    parser.add_argument('--peer-uid',required=True,type=int)
    args=parser.parse_args()
    try:
        asyncio.run(connect(args.socket,peer_uid=args.peer_uid))
        print('Terminal disconnected. Unsent keys were discarded.',file=sys.stderr)
    except (ValueError,PermissionError,RuntimeError,OSError) as error:
        parser.exit(1,f'{error}\n')
