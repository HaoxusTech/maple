"""Supervise one native worker and its local input and observation sockets.

The host must supply the Sandbox network boundary, socket mounts and model
configuration. This service alone does not provide governed egress or audit.
"""

import asyncio
import os
from pathlib import Path
import socket
import stat
import struct

from .agent import NativeError
from .checkbox_service import _lease, _marker, _remove_socket, _save_marker
from .private_storage import private_directory
from .worker_event_spool import WorkerEventSpool
from .worker_events import WorkerEventServer
from .worker_transport import WorkerServer, _close


async def serve(session, worker_socket, event_socket, stop, *, socket_state_directory=None, ready=None, admission=None,
                socket_gid=None, input_peer_uid=None, event_peer_uid=None, governance_events=False,
                terminal_control=False, sandbox_input_uid=None):
    """Run both sockets until stop, or fail if either socket/session fails."""
    paths = [Path(worker_socket), Path(event_socket)]
    if (any(not path.is_absolute() or '..' in path.parts for path in paths)
            or paths[0] == paths[1] or (socket_state_directory is None and any(os.path.lexists(path) for path in paths))
            or not isinstance(stop, asyncio.Event) or (ready is not None and
                (not isinstance(ready,asyncio.Event) or ready.is_set() or ready is stop))
            or (admission is not None and not isinstance(admission,asyncio.Event)) or type(governance_events) is not bool
            or type(terminal_control) is not bool or governance_events and terminal_control
            or terminal_control and (input_peer_uid is None or admission is None)
            or (sandbox_input_uid is not None and (type(sandbox_input_uid) is not int or sandbox_input_uid < 0
                or input_peer_uid is None or sandbox_input_uid == input_peer_uid or admission is None
                or governance_events))
            or any(value is not None and (type(value) is not int or value<0)
                   for value in (input_peer_uid,event_peer_uid))
            or (socket_gid is not None and (type(socket_gid) is not int or socket_gid<0
                                            or socket_state_directory is None))):
        raise ValueError('Distinct, unused absolute socket paths and a stop event are required')
    entries, servers, tasks, handlers, started = [], [], [], set(), False
    spool = None
    try:
        if socket_state_directory is not None:
            state = private_directory(socket_state_directory, require_absolute=True)
            for name, path in zip(('input', 'events'), paths):
                lease, directory = _lease(state/name)
                entry = {'lease':lease, 'parent':None, 'identity':None, 'path':path, 'directory':directory}
                entries.append(entry)
                previous = _marker(directory, path)
                entry['parent'] = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
                _remove_socket(entry['parent'], path.name, expected=previous)
            spool = WorkerEventSpool(state/'event-spool')
        await session.start(); started = True
        event_listener = WorkerEventServer(session,spool=spool,governance_mode=governance_events)
        for index, listener in enumerate((WorkerServer(session,admission=admission,governance_mode=governance_events,
                                                        terminal_control=terminal_control), event_listener)):
            original = listener.handle
            async def tracked(reader, writer, callback=original, peer_uid=(input_peer_uid,event_peer_uid)[index],
                              local_uid=(sandbox_input_uid if index == 0 else None)):
                task = asyncio.current_task(); handlers.add(task)
                try:
                    if peer_uid is not None:
                        try:
                            peer=writer.get_extra_info('socket')
                            uid=struct.unpack('3i',peer.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,
                                                                  struct.calcsize('3i')))[1]
                        except BaseException:
                            await _close(writer); raise
                        if uid!=peer_uid and uid!=local_uid:
                            await _close(writer); return
                        if uid == local_uid:
                            await callback(reader, writer, sandbox_sender=True)
                            return
                    await callback(reader, writer)
                finally: handlers.discard(task)
            listener.handle = tracked
            servers.append(await listener.listen(paths[index]))
            if entries:
                entry = entries[index]
                info = os.stat(paths[index].name, dir_fd=entry['parent'], follow_symlinks=False)
                if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
                    raise ValueError('Bound worker socket identity is invalid')
                entry['identity'] = (info.st_dev, info.st_ino)
                if socket_gid is not None:
                    os.chown(paths[index].name,-1,socket_gid,dir_fd=entry['parent'],follow_symlinks=False)
                    os.chmod(paths[index].name,0o660,dir_fd=entry['parent'])
                    info = os.stat(paths[index].name,dir_fd=entry['parent'],follow_symlinks=False)
                    if ((info.st_dev,info.st_ino)!=entry['identity'] or info.st_gid!=socket_gid
                            or stat.S_IMODE(info.st_mode)!=0o660):
                        raise ValueError('Worker socket group or identity is invalid')
                _save_marker(entry['directory'], paths[index], entry['identity'])
        if ready is not None: ready.set()
        tasks = [asyncio.create_task(server.serve_forever()) for server in servers]
        failure = asyncio.create_task(session.failed.wait()); stopping = asyncio.create_task(stop.wait())
        spool_failure = asyncio.create_task(event_listener.failed.wait())
        tasks.extend((failure, stopping, spool_failure))
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        if failure in done and failure.result():
            raise NativeError(session.failure or 'Native worker failed')
        if spool_failure in done and spool_failure.result():
            raise NativeError('Worker event recovery failed')
        if stopping in done and stopping.result():
            return
        for task in done: task.result()
        raise NativeError('Worker socket stopped unexpectedly')
    finally:
        for server in servers: server.close()
        await asyncio.sleep(0)
        for task in [*tasks, *tuple(handlers)]: task.cancel()
        await asyncio.gather(*tasks, *tuple(handlers), return_exceptions=True)
        for server in servers: await server.wait_closed()
        try:
            if started: await session.close()
        finally:
            errors = []
            if spool is not None:
                try: spool.close()
                except OSError as error: errors.append(type(error).__name__)
            for entry in reversed(entries):
                try:
                    if entry['parent'] is not None and entry['identity'] is not None:
                        _remove_socket(entry['parent'], entry['path'].name, expected=entry['identity'])
                except Exception as error:
                    errors.append(type(error).__name__)
                finally:
                    if entry['parent'] is not None: os.close(entry['parent'])
                    os.close(entry['lease'])
            if errors: raise RuntimeError('Worker socket cleanup could not be confirmed: '+','.join(errors))
