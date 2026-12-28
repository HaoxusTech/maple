"""Trusted collector liveness for one principal-bound Sandbox worker.

The host must isolate socket mounts and peer identities. A heartbeat is not
proof of complete audit coverage or durable recovery after an interruption.
"""

import asyncio
import json
import os
from pathlib import Path
import socket
import stat
import struct
import uuid

from .audit_latch import AuditLatch
from .checkbox_service import _lease, _marker, _remove_socket, _save_marker
from .worker_events import WorkerEventClient
from .worker_transport import _close


def _encode(value): return json.dumps(value,ensure_ascii=True,separators=(',',':')).encode()


class WorkerEventSourceLost(RuntimeError):
    """A previously connected worker event source is no longer reachable."""


async def serve(source, audit, *, path, state_directory, peer_uid, socket_gid, stop, ready=None,
                interval=2.0, probe_timeout=8.0, native_sessions=None, team_id=None,worker_started=None):
    """Advertise storage, then verified worker-event connectivity and liveness."""
    path=Path(path); state=Path(state_directory)
    if (not isinstance(audit,AuditLatch) or not isinstance(source,WorkerEventClient) or source.audit is not audit
            or type(peer_uid) is not int or peer_uid<0
            or type(socket_gid) is not int or socket_gid<0
            or not path.is_absolute() or '..' in path.parts or not state.is_absolute() or '..' in state.parts
            or not isinstance(stop,asyncio.Event) or (ready is not None and
                (not isinstance(ready,asyncio.Event) or ready.is_set() or ready is stop))
            or type(interval) not in (int,float) or not 0<interval<=10
            or type(probe_timeout) not in (int,float) or not 0<probe_timeout<=10):
        raise ValueError('Trusted collector health configuration is required')
    if (native_sessions is None) != (team_id is None) or (native_sessions is not None
            and (not callable(getattr(native_sessions,'lookup_principal',None)) or not isinstance(team_id,str))):
        raise ValueError('Native session lookup and Slack workspace must be configured together')
    lease,directory=_lease(state); parent=identity=server=None
    tasks=[]; handlers=set(); connected=asyncio.Event(); pulse=asyncio.Event()
    fatal=asyncio.get_running_loop().create_future()
    async def record(kind,**values): await audit.record(kind,_encode({'principal':source.principal,**values}))

    async def probe():
        nonlocal pulse
        if worker_started is not None:
            await worker_started.wait()
        while True:
            try: await source.probe(timeout=probe_timeout,wait_for_audit=True)
            except Exception as error:
                phase=getattr(source,'probe_phase',None)
                if phase not in ('connect','peer_check','send','receive','audit_response','decode','close','validate'):
                    phase='unknown'
                await record('collector_health_probe_failure',operation='probe',type=type(error).__name__,phase=phase)
                if not isinstance(error,(OSError,EOFError,TimeoutError)): raise
                # A slow audit append does not prove that the worker was lost.
                # Heartbeats still wait for audit and the Sandbox watchdog will
                # stop admission if the audit itself remains stalled.
                slow_audit=isinstance(error,TimeoutError) and phase=='audit_response'
                if connected.is_set() and not slow_audit:
                    raise WorkerEventSourceLost('Worker event source was lost') from None
            else:
                connected.set()
                # The combined probe request and response are durable before
                # any watcher receives a heartbeat.
                previous,pulse=pulse,asyncio.Event()
                previous.set()
            await asyncio.sleep(interval)

    async def handle(reader,writer):
        task=asyncio.current_task(); handlers.add(task)
        try:
            peer=writer.get_extra_info('socket')
            uid=struct.unpack('3i',peer.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))[1]
            if uid!=peer_uid:
                await record('collector_health_peer_refused',uid=uid); return
            await record('collector_health_connected',uid=uid)
            if native_sessions is None:
                writer.write(b'\x01')
            else:
                try:
                    thread_id=await native_sessions.lookup_principal(principal=source.principal,team_id=team_id)
                    if thread_id is not None and (not isinstance(thread_id,str) or str(uuid.UUID(thread_id))!=thread_id):
                        raise ValueError('Native session lookup returned an invalid ID')
                except Exception as error:
                    await record('native_session_resume_lookup_failed',type=type(error).__name__)
                    raise
                await record('native_session_resume_lookup',thread_id=thread_id)
                raw=thread_id.encode('ascii') if thread_id is not None else b''
                writer.write(b'\x04'+bytes([len(raw)])+raw)
            await writer.drain()
            closed=asyncio.create_task(reader.read(1)); waiting=None; first=True
            try:
                while True:
                    waiting=asyncio.create_task(pulse.wait())
                    done,_=await asyncio.wait((waiting,closed),return_when=asyncio.FIRST_COMPLETED)
                    if closed in done: return
                    # Do not advertise health while an earlier audit append is
                    # still pending or has failed, even after a probe succeeded.
                    async with audit.lock:
                        if audit.failed: raise OSError('Trusted audit is unavailable')
                        writer.write(b'\x02' if first else b'\x03')
                    await writer.drain(); first=False
            finally:
                if waiting is not None: waiting.cancel()
                closed.cancel()
                await asyncio.gather(*(task for task in (waiting,closed) if task is not None),return_exceptions=True)
        except asyncio.CancelledError: raise
        except Exception as error:
            if (audit.failed or getattr(native_sessions,'failed',False)) and not fatal.done():
                fatal.set_result(type(error).__name__)
        finally:
            handlers.discard(task); await _close(writer)

    try:
        previous=_marker(directory,path)
        await record('collector_health_socket_intent',path=str(path),previous=previous)
        parent=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        _remove_socket(parent,path.name,expected=previous)
        server=await asyncio.start_unix_server(handle,path=str(path))
        info=os.stat(path.name,dir_fd=parent,follow_symlinks=False)
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid!=os.getuid():
            raise ValueError('Collector health socket identity is invalid')
        identity=(info.st_dev,info.st_ino)
        os.chown(path.name,-1,socket_gid,dir_fd=parent,follow_symlinks=False)
        os.chmod(path.name,0o660,dir_fd=parent)
        info=os.stat(path.name,dir_fd=parent,follow_symlinks=False)
        if (not stat.S_ISSOCK(info.st_mode) or info.st_uid!=os.getuid() or info.st_gid!=socket_gid
                or stat.S_IMODE(info.st_mode)!=0o660 or (info.st_dev,info.st_ino)!=identity):
            raise ValueError('Collector health socket identity is invalid')
        _save_marker(directory,path,identity)
        await record('collector_health_socket_bound',path=str(path),device=identity[0],inode=identity[1])
        serving=asyncio.create_task(server.serve_forever()); probing=asyncio.create_task(probe())
        stopping=asyncio.create_task(stop.wait()); tasks=[serving,probing,stopping,fatal]
        if ready is not None: ready.set()
        done,_=await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
        if fatal in done: raise OSError('Collector health audit failed')
        for task in (serving,probing):
            if task in done:
                await task
                raise RuntimeError('Collector health component stopped unexpectedly')
    finally:
        if server is not None: server.close()
        await asyncio.sleep(0)
        for task in [*tasks,*tuple(handlers)]: task.cancel()
        await asyncio.gather(*tasks,*tuple(handlers),return_exceptions=True)
        if server is not None: await server.wait_closed()
        try:
            if parent is not None and identity is not None:
                try:
                    if not audit.failed:
                        await record('collector_health_socket_remove_intent',path=str(path),identity=identity)
                finally:
                    _remove_socket(parent,path.name,expected=identity)
        finally:
            if parent is not None: os.close(parent)
            os.close(lease)
