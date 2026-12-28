"""Serve PostgreSQL-backed audit to authenticated trusted local roles.

The deployment must protect the database, credentials, socket mounts and UID
assignments. This service does not establish complete audit or restart recovery.
"""

import asyncio
import json
import os
from pathlib import Path
import stat

from .audit_latch import AuditLatch
from .checkbox_audit import CheckBoxAuditServer
from .checkbox_postgres import CheckBoxPostgresAudit
from .checkbox_service import _lease, _marker, _remove_socket, _save_marker
from .checkbox_transport import _path
from .private_storage import private_directory


async def serve(*, secret_path, state_directory, inkbox_socket, checkbox_socket,
                inkbox_uid, checkbox_uid, sandbox_uid, socket_gid, sandbox_gid,
                stop, ready=None, allow_insecure_loopback_fixture=False,
                allow_same_uid_fixture=False):
    """Confirm appends only after PostgreSQL does; stop on audit failure."""
    paths=[_path(inkbox_socket),_path(checkbox_socket)]
    state=Path(state_directory)
    identities=(inkbox_uid,checkbox_uid,sandbox_uid,socket_gid,sandbox_gid)
    if (any(type(value) is not int or value<0 for value in identities)
            or type(allow_same_uid_fixture) is not bool
            or type(allow_insecure_loopback_fixture) is not bool
            or not isinstance(stop,asyncio.Event)
            or (ready is not None and not isinstance(ready,asyncio.Event))
            or not state.is_absolute() or '..' in state.parts
            or len(set(paths+[state]))!=3 or checkbox_uid!=os.getuid()
            or (not allow_same_uid_fixture and
                (len({inkbox_uid,checkbox_uid,sandbox_uid})!=3 or socket_gid==sandbox_gid))):
        raise ValueError('Distinct trusted identities, sockets and lifecycle events are required')

    entries=[]; handlers=set(); writer=audit=None
    try:
        state=private_directory(state,require_absolute=True)
        writer=await CheckBoxPostgresAudit.open(
            secret_path,allow_insecure_loopback_fixture=allow_insecure_loopback_fixture)
        audit=AuditLatch(writer)
        for name,path,peer_uid in zip(('inkbox','checkbox'),paths,(inkbox_uid,checkbox_uid)):
            lease,directory=_lease(state/name)
            entry={'lease':lease,'parent':None,'server':None,'identity':None,'path':path}
            entries.append(entry)
            previous=_marker(directory,path)
            await audit.record('postgres_audit_socket_intent',json.dumps(
                {'role':name,'socket':str(path),'previous':previous},separators=(',',':')).encode())
            entry['parent']=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
            _remove_socket(entry['parent'],path.name,expected=previous)
            listener=CheckBoxAuditServer(audit,peer_uid=peer_uid)
            original=listener.handle
            async def tracked(reader,stream,callback=original):
                task=asyncio.current_task(); handlers.add(task)
                try: await callback(reader,stream)
                finally: handlers.discard(task)
            listener.handle=tracked
            entry['server']=await listener.listen(path)
            info=os.stat(path.name,dir_fd=entry['parent'],follow_symlinks=False)
            if not stat.S_ISSOCK(info.st_mode) or info.st_uid!=os.getuid():
                raise ValueError('PostgreSQL audit socket identity is invalid')
            entry['identity']=(info.st_dev,info.st_ino)
            os.chown(path.name,-1,socket_gid,dir_fd=entry['parent'],follow_symlinks=False)
            os.chmod(path.name,0o660,dir_fd=entry['parent'])
            info=os.stat(path.name,dir_fd=entry['parent'],follow_symlinks=False)
            if ((info.st_dev,info.st_ino)!=entry['identity'] or info.st_gid!=socket_gid
                    or stat.S_IMODE(info.st_mode)!=0o660):
                raise ValueError('PostgreSQL audit socket group or identity is invalid')
            _save_marker(directory,path,entry['identity'])
            await audit.record('postgres_audit_socket_bound',json.dumps(
                {'role':name,'socket':str(path),'device':info.st_dev,'inode':info.st_ino},
                separators=(',',':')).encode())
        await audit.record('postgres_audit_service_ready',b'{}')
        if ready is not None: ready.set()
        while not stop.is_set():
            if audit.failed: raise OSError('PostgreSQL audit path is unavailable')
            try: await asyncio.wait_for(stop.wait(),.1)
            except TimeoutError: pass
        if audit.failed: raise OSError('PostgreSQL audit path is unavailable')
        await audit.record('postgres_audit_service_stopping',b'{}')
    finally:
        cleanup_error=None
        for entry in entries:
            if entry['server'] is not None: entry['server'].close()
        for task in tuple(handlers): task.cancel()
        await asyncio.gather(*tuple(handlers),return_exceptions=True)
        for entry in reversed(entries):
            try:
                if entry['server'] is not None: await entry['server'].wait_closed()
                if entry['parent'] is not None and entry['identity'] is not None:
                    try:
                        if audit is not None and not audit.failed:
                            await audit.record('postgres_audit_socket_remove_intent',json.dumps(
                                {'socket':str(entry['path']),'device':entry['identity'][0],
                                 'inode':entry['identity'][1]},separators=(',',':')).encode())
                    finally:
                        _remove_socket(entry['parent'],entry['path'].name,expected=entry['identity'])
            except BaseException as error:
                if cleanup_error is None: cleanup_error=error
            finally:
                if entry['parent'] is not None: os.close(entry['parent'])
                os.close(entry['lease'])
        try:
            if writer is not None: await writer.close()
        except BaseException as error:
            if cleanup_error is None: cleanup_error=error
        if cleanup_error is not None: raise cleanup_error
