"""Own and supervise the optional trusted local terminal socket."""

import asyncio
import json
import os
from pathlib import Path
import socket
import stat

from .checkbox_service import _lease, _marker, _remove_socket, _save_marker
from .local_terminal_connection import LocalTerminalConnection, _settle


def _record(path,**fields):
    return json.dumps({'socket':str(path),**fields},ensure_ascii=True,separators=(',',':')).encode()


async def serve(connection,*,path,state_directory,socket_gid,stop,ready=None):
    """Bind a fenced, group-restricted socket and supervise terminal peers."""
    path=Path(path); state=Path(state_directory)
    if (not isinstance(connection,LocalTerminalConnection) or not path.is_absolute() or '..' in path.parts
            or not state.is_absolute() or '..' in state.parts or path==state
            or type(socket_gid) is not int or socket_gid<0 or not isinstance(stop,asyncio.Event)
            or ready is not None and (not isinstance(ready,asyncio.Event) or ready.is_set() or ready is stop)):
        raise ValueError('Distinct absolute terminal paths, group and lifecycle events are required')
    if stop.is_set(): return
    lease=parent=listener=component=None; identity=None
    try:
        lease,directory=_lease(state)
        previous=_marker(directory,path)
        parent=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        await connection.audit.record('terminal_socket_intent',_record(path,previous=previous))
        _remove_socket(parent,path.name,expected=previous)
        listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        listener.bind(str(path)); listener.listen()
        info=os.stat(path.name,dir_fd=parent,follow_symlinks=False)
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid!=os.getuid():
            raise ValueError('Bound terminal socket identity is invalid')
        identity=(info.st_dev,info.st_ino)
        os.chown(path.name,-1,socket_gid,dir_fd=parent,follow_symlinks=False)
        os.chmod(path.name,0o660,dir_fd=parent)
        info=os.stat(path.name,dir_fd=parent,follow_symlinks=False)
        if (not stat.S_ISSOCK(info.st_mode) or (info.st_dev,info.st_ino)!=identity
                or info.st_gid!=socket_gid or stat.S_IMODE(info.st_mode)!=0o660):
            raise ValueError('Terminal socket group or identity is invalid')
        _save_marker(directory,path,identity)
        await connection.audit.record('terminal_socket_bound',_record(path,device=info.st_dev,inode=info.st_ino))
        component=asyncio.create_task(connection.serve(listener,stop))
        if ready is not None: ready.set()
        await asyncio.shield(component)
    finally:
        owner=asyncio.current_task(); cancellations=owner.cancelling()
        failure=None
        try:
            if component is not None: failure=await _settle(component)
            if listener is not None: listener.close()
            if parent is not None and identity is not None:
                try:
                    if not getattr(connection.audit,'failed',False):
                        await connection.audit.record('terminal_socket_remove_intent',_record(path,identity=identity))
                finally: _remove_socket(parent,path.name,expected=identity)
        finally:
            if parent is not None: os.close(parent)
            if lease is not None: os.close(lease)
        if isinstance(failure,Exception): raise RuntimeError('Local terminal shutdown failed') from failure
        if owner.cancelling()>cancellations: raise asyncio.CancelledError
