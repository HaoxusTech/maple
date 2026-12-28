"""Watch the trusted collector from one Sandbox supervisor."""

import asyncio
from pathlib import Path
import socket
import struct
import uuid

from .worker_transport import _close


class CollectorHeartbeatTimeout(TimeoutError):
    """The connected collector stopped sending timely heartbeats."""


# Allow one full collector probe, its polling interval, and delivery of the
# audited heartbeat. Socket closure still clears admission immediately.
async def watch(path, *, peer_uid, storage_ready, connected, admission=None, session_id=None,
                heartbeat_timeout=15.0, startup_timeout=60.0):
    path=Path(path)
    if (not path.is_absolute() or '..' in path.parts or type(peer_uid) is not int or peer_uid<0
            or not isinstance(storage_ready,asyncio.Event) or not isinstance(connected,asyncio.Event)
            or storage_ready.is_set() or connected.is_set() or storage_ready is connected
            or (admission is not None and (not isinstance(admission,asyncio.Event)
                or admission is storage_ready or admission is connected))
            or (session_id is not None and (not isinstance(session_id,asyncio.Future) or session_id.done()))
            or type(heartbeat_timeout) not in (int,float) or not 0<heartbeat_timeout<=60
            or type(startup_timeout) not in (int,float) or not 0<startup_timeout<=120):
        raise ValueError('Trusted collector watch configuration is required')
    writer=None
    try:
        # The trusted service may start after this Sandbox. Wait only for an
        # absent or stale socket; other failures and an untrusted peer fail closed.
        async with asyncio.timeout(startup_timeout):
            while True:
                try:
                    reader,writer=await asyncio.wait_for(asyncio.open_unix_connection(path),heartbeat_timeout)
                    break
                except (FileNotFoundError,ConnectionRefusedError):
                    await asyncio.sleep(.1)
        peer=writer.get_extra_info('socket')
        uid=struct.unpack('3i',peer.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))[1]
        if uid!=peer_uid: raise ValueError('Untrusted collector health peer')
        marker=await asyncio.wait_for(reader.readexactly(1),heartbeat_timeout)
        if marker==b'\x04' and session_id is not None:
            size=(await asyncio.wait_for(reader.readexactly(1),heartbeat_timeout))[0]
            if size not in (0,36): raise ValueError('Native session ID has invalid length')
            value=(await asyncio.wait_for(reader.readexactly(size),heartbeat_timeout)).decode('ascii') if size else None
            if value is not None and str(uuid.UUID(value))!=value:
                raise ValueError('Native session ID is invalid')
            session_id.set_result(value)
        elif marker==b'\x01':
            if session_id is not None: session_id.set_result(None)
        else:
            raise ValueError('Collector storage was not confirmed')
        storage_ready.set()
        if await asyncio.wait_for(reader.readexactly(1),startup_timeout)!=b'\x02':
            raise ValueError('Collector connection was not confirmed')
        connected.set()
        paused = False
        while True:
            try:
                marker=await asyncio.wait_for(reader.readexactly(1),heartbeat_timeout)
            except TimeoutError as error:
                # An audited probe can be delayed behind other writes. Stop taking
                # input immediately, but allow one interval for the same peer to recover.
                if paused or admission is None or not admission.is_set():
                    raise CollectorHeartbeatTimeout('Collector heartbeat timed out') from error
                admission.clear()
                paused = True
                continue
            if marker!=b'\x03':
                raise ValueError('Collector heartbeat is invalid')
            if paused:
                admission.set()
                paused = False
    finally:
        connected.clear()
        if admission is not None: admission.clear()
        if writer is not None: await _close(writer)
