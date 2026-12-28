"""Trusted local control of message submission; not a live-cutover readiness check."""

import argparse
import asyncio
from contextlib import asynccontextmanager
import json
import os
from pathlib import Path
import socket
import stat
import struct

from .audit_latch import AuditLatch
from .agent import ControlRefused
from .cancellation import finish_on_cancel
from .checkbox_transport import _path, _peer
from .checkbox_service import _lease, _marker, _remove_socket, _save_marker
from .local_terminal_connection import LocalTerminalConnection
from .slack_coordination import SlackCoordinator
from .worker_transport import _close, _json, _read, _write


def _record(principal,uid,operation,**values):
    return json.dumps({'principal':principal,'uid':uid,'operation':operation,**values},separators=(',',':')).encode()


_UPGRADE = {'upgrade-check':b'U', 'upgrade-verify':b'V', 'upgrade-finish':b'F'}


class SlackPauseControl:
    """Accept one bounded operation from a configured trusted host identity."""

    def __init__(self,coordinator,audit,*,peer_uid,terminal=None,replace_profile=None,upgrade=None):
        if (not isinstance(coordinator,SlackCoordinator) or not isinstance(audit,AuditLatch)
                or coordinator.audit is not audit or type(peer_uid) is not int or peer_uid<0):
            raise ValueError('A shared coordinator, audit and trusted operator UID are required')
        if terminal is not None and (not isinstance(terminal,LocalTerminalConnection)
                or terminal.delivery is not coordinator.delivery or terminal.audit is not audit):
            raise ValueError('Terminal observation must share the delivery owner and audit')
        self.coordinator,self.audit,self.peer_uid=coordinator,audit,peer_uid
        self.terminal=terminal
        self.replace_profile=replace_profile
        self.upgrade=upgrade
        principal=getattr(coordinator.delivery,'principal',None)
        self.principal=principal if principal is not None else 'workspace:'+coordinator.delivery.team_id

    async def listen(self,path):
        return await asyncio.start_unix_server(self.handle,path=str(_path(path)))

    @asynccontextmanager
    async def listen_private(self,root):
        """Own a restartable socket inside the InkBox-only runtime root."""
        root=Path(root); path=root/'pause.sock'; lease=parent=server=None; identity=None
        handlers=set(); original=self.handle
        async def tracked(reader,writer):
            task=asyncio.current_task(); handlers.add(task)
            try: await original(reader,writer)
            finally: handlers.discard(task)
        try:
            if not root.is_absolute() or '..' in root.parts or root.resolve(strict=True)!=root:
                raise ValueError('A canonical private runtime root is required')
            parent=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
            info=os.fstat(parent)
            if info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o700:
                raise ValueError('Pause socket parent must be private to InkBox')
            lease,directory=_lease(root/'pause-control-state')
            previous=_marker(directory,path)
            await self.audit.record('slack_pause_socket_intent',_record(self.principal,self.peer_uid,'bind',
                                                                        socket=str(path),previous=previous))
            _remove_socket(parent,path.name,expected=previous)
            self.handle=tracked
            server=await self.listen(path)
            info=os.stat(path.name,dir_fd=parent,follow_symlinks=False)
            if not stat.S_ISSOCK(info.st_mode) or info.st_uid!=os.getuid():
                raise ValueError('Pause socket identity is invalid')
            identity=(info.st_dev,info.st_ino)
            os.chmod(path.name,0o600,dir_fd=parent,follow_symlinks=False)
            info=os.stat(path.name,dir_fd=parent,follow_symlinks=False)
            if (not stat.S_ISSOCK(info.st_mode) or (info.st_dev,info.st_ino)!=identity
                    or stat.S_IMODE(info.st_mode)!=0o600):
                raise ValueError('Pause socket mode or identity is invalid')
            _save_marker(directory,path,identity)
            await self.audit.record('slack_pause_socket_bound',_record(self.principal,self.peer_uid,'bind',
                socket=str(path),device=identity[0],inode=identity[1]))
            yield server,handlers
        finally:
            async def cleanup():
                if server is not None:
                    server.close()
                    await asyncio.sleep(0)
                for task in tuple(handlers): task.cancel()
                await asyncio.gather(*tuple(handlers),return_exceptions=True)
                if server is not None: await server.wait_closed()
                self.handle=original
                try:
                    if parent is not None and identity is not None:
                        _remove_socket(parent,path.name,expected=identity)
                finally:
                    if parent is not None: os.close(parent)
                    if lease is not None: os.close(lease)
            await finish_on_cancel(cleanup())

    async def handle(self,reader,writer):
        uid=None; name='unknown'
        try:
            uid=_peer(writer)
            if uid!=self.peer_uid:
                await self.audit.record('slack_pause_control_refused',_record(self.principal,uid,'peer'))
                writer.write(b'D'); await writer.drain()
                return
            async with asyncio.timeout(10): operation=await reader.readexactly(1)
            if operation in _UPGRADE.values() and self.upgrade:
                name=next(key for key,value in _UPGRADE.items() if value==operation)
                async with asyncio.timeout(10):
                    event=(await _read(reader,limit=4096)).decode()
                result=await self.upgrade(name,event)
                await self.audit.record('upgrade_control',_record(self.principal,uid,name,**result))
                writer.write(b'K')
                await _write(writer,json.dumps(result).encode(),limit=4096)
                return
            if operation==b'K' and self.replace_profile is not None:
                name='replace-profile'
                async with asyncio.timeout(10):
                    values=_json(await _read(reader,limit=4096))
                if (not isinstance(values,dict) or set(values)!={'user_id','principal','manifest_sha256'}
                        or not all(isinstance(value,str) and value for value in values.values())):
                    raise ValueError('Invalid profile switch request')
                try:
                    profile=await self.replace_profile(**values)
                except ControlRefused:
                    writer.write(b'B'); await writer.drain()
                    return
                writer.write(b'K')
                await _write(writer,json.dumps(profile,separators=(',',':')).encode(),limit=4096)
                return
            if operation not in (b'P',b'R',b'S',b'T'):
                await self.audit.record('slack_pause_control_refused',_record(self.principal,uid,'invalid'))
                return
            name={b'P':'pause',b'R':'resume',b'S':'status',b'T':'terminal-status'}[operation]
            await self.audit.record('slack_pause_control_request',_record(self.principal,uid,name))
            if operation==b'P': await self.coordinator.pause_delivery()
            elif operation==b'R': await self.coordinator.resume_delivery()
            elif operation==b'S': paused=await self.coordinator.delivery.pause_status()
            else:
                status=await self.coordinator.delivery.terminal_admission_status(
                    None if self.terminal is None else self.terminal.lock)
            await self.audit.record('slack_pause_control_confirmed',_record(self.principal,uid,name,
                                    **({'paused':paused} if operation==b'S' else status if operation==b'T' else {})))
            if operation==b'T':
                active={None:b'N',False:b'0',True:b'1'}[status['terminal_active']]
                response=(b'P' if status['paused'] else b'A')+active
            else: response=(b'P' if paused else b'A') if operation==b'S' else b'K'
            writer.write(response); await writer.drain()
        except asyncio.CancelledError: raise
        except Exception as error:
            # No response confirms neither success nor failure. Do not retry
            # blindly: the state change may already have been committed.
            if not self.audit.failed:
                await self.audit.record('slack_pause_control_error',_record(self.principal,uid,name,
                                        error=type(error).__name__))
        finally:
            await _close(writer)


async def request(path,*,peer_uid,operation,timeout=30,profile=None,event='-'):
    """Request pause or resume; EOF or timeout means the outcome is uncertain."""
    if (type(peer_uid) is not int or peer_uid<0
            or operation not in ('pause','resume','status','terminal-status','replace-profile',*_UPGRADE)
            or (profile is not None)!=(operation=='replace-profile')
            or type(timeout) not in (int,float) or not 0<timeout<=300):
        raise ValueError('A trusted UID, operation and bounded timeout are required')
    path=_path(path)
    writer=None
    try:
        async with asyncio.timeout(timeout):
            reader,writer=await asyncio.open_unix_connection(str(path))
            peer=writer.get_extra_info('socket')
            uid=struct.unpack('3i',peer.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))[1]
            if uid!=peer_uid: raise PermissionError('Untrusted Slack pause service')
            writer.write({**_UPGRADE,'pause':b'P','resume':b'R','status':b'S','terminal-status':b'T',
                          'replace-profile':b'K'}[operation]); await writer.drain()
            if operation in _UPGRADE:
                await _write(writer,event.encode(),limit=4096)
            if profile is not None:
                await _write(writer,json.dumps(profile,separators=(',',':')).encode(),limit=4096)
            response=await reader.readexactly(1)
            if response==b'D': raise PermissionError('Operator is not authorized')
            if operation in _UPGRADE and response==b'K':
                return _json(await _read(reader,limit=4096))
            if operation=='replace-profile':
                if response==b'B': raise ControlRefused('Finish active work before changing plugins.')
                if response==b'K': return _json(await _read(reader,limit=4096))
            if operation=='status' and response in (b'P',b'A'): return response==b'P'
            if operation=='terminal-status' and response in (b'P',b'A'):
                active=await reader.readexactly(1)
                if active in (b'N',b'0',b'1'):
                    return {'paused':response==b'P','terminal_active':{b'N':None,b'0':False,b'1':True}[active]}
            if operation in ('pause','resume') and response==b'K': return None
            else:
                raise RuntimeError('Slack pause request outcome is uncertain; reconcile before retrying')
    except PermissionError:
        raise
    except (TimeoutError,EOFError,asyncio.IncompleteReadError,OSError) as error:
        raise RuntimeError('Slack pause request outcome is uncertain; reconcile before retrying') from error
    finally:
        if writer is not None: await _close(writer)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--socket',required=True)
    parser.add_argument('--peer-uid',required=True,type=int)
    parser.add_argument('operation',choices=('pause','resume','status','terminal-status','replace-profile',*_UPGRADE))
    parser.add_argument('--event',default='-')
    parser.add_argument('--user-id')
    parser.add_argument('--principal')
    parser.add_argument('--manifest-sha256')
    args=parser.parse_args()
    profile=None
    if args.operation=='replace-profile':
        if not all((args.user_id,args.principal,args.manifest_sha256)):
            parser.error('replace-profile needs --user-id, --principal and --manifest-sha256')
        profile={'user_id':args.user_id,'principal':args.principal,'manifest_sha256':args.manifest_sha256}
    try:
        result=asyncio.run(request(args.socket,peer_uid=args.peer_uid,operation=args.operation,profile=profile,event=args.event,
                                   timeout=120 if profile is not None else 30))
        if isinstance(result,dict): print(json.dumps(result,separators=(',',':')))
        elif result is not None: print('Message submission paused' if result else 'Message submission enabled')
    except (ControlRefused,ValueError,PermissionError,RuntimeError,OSError) as error: parser.exit(1,f'{error}\n')
