"""One-shot, audited host-to-worker handoff of a cgroup placement capability.

The host must protect the socket directory and configure the exact Sandbox
process identity. This does not implement quiescence or authorize updates.
"""

import array
import asyncio
import errno
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import stat
import struct

from .audit_latch import AuditLatch
from .cgroup_placement import duplicate_cgroup_procs
from .namespace import boot_id, start_time


def _path(value):
    path = Path(value)
    if not path.is_absolute() or '..' in path.parts:
        raise ValueError('An absolute socket or cgroup path is required')
    return path


def _peer(sock):
    return struct.unpack('3i', sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i')))


def _record(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(',', ':'), sort_keys=True).encode()


def _process_group(pid):
    lines = Path(f'/proc/{pid}/cgroup').read_text().splitlines()
    matches = [line[3:] for line in lines if line.startswith('0::/')]
    if len(matches) != 1: raise ValueError('Peer cgroup v2 membership is unavailable')
    root = Path('/sys/fs/cgroup')
    path = root / matches[0].lstrip('/')
    if path.resolve(strict=True) != path or not path.is_relative_to(root):
        raise ValueError('Peer cgroup path is not canonical')
    return path


def _alive(pidfd):
    poller=select.poll(); poller.register(pidfd, select.POLLIN)
    if poller.poll(0): raise ProcessLookupError('Bound worker has exited')
    signal.pidfd_send_signal(pidfd, 0)


def _no_acl(path):
    try:
        os.getxattr(path,'system.posix_acl_access',follow_symlinks=False)
    except OSError as error:
        if error.errno not in (errno.ENODATA,errno.ENOTSUP,errno.EOPNOTSUPP): raise
    else:
        raise ValueError('Placement handoff path must not have an access ACL')


def _restricted(path):
    info=path.stat()
    if info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ValueError('Placement cgroup ownership or permissions are unsafe')
    _no_acl(path)


def _exclusive_parent(parent, group, pid):
    if (set((parent/'cgroup.procs').read_text().split())!={str(pid)}
            or {item.name for item in parent.iterdir() if item.is_dir()}!={group.name}):
        raise ValueError('Sandbox cgroup contains unexpected processes or child groups')


async def serve_once(*, path, group, peer_pid, peer_uid, peer_start_time, peer_boot_id,
                     principal, session_id, socket_gid, audit, timeout=60, exclusive_parent=False):
    """Hand one descriptor to a pinned, live worker process and then stop."""
    path, group = _path(path), _path(group)
    if (not isinstance(audit, AuditLatch) or type(peer_pid) is not int or peer_pid <= 1
            or type(peer_uid) is not int or peer_uid < 0 or peer_uid == os.geteuid()
            or not isinstance(peer_start_time,str) or not peer_start_time.isascii()
            or not peer_start_time.isdigit() or len(peer_start_time)>32
            or not isinstance(peer_boot_id,str)
            or re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',peer_boot_id) is None
            or not isinstance(principal,str) or not principal or len(principal.encode('utf-8'))>512
            or any(char.isspace() or ord(char)<33 or ord(char)==127 for char in principal)
            or not isinstance(session_id,str) or re.fullmatch(r'[A-Za-z0-9._:-]{1,128}',session_id) is None
            or type(socket_gid) is not int or socket_gid < 0
            or type(exclusive_parent) is not bool
            or type(timeout) not in (int, float) or not 0 < timeout <= 300):
        raise ValueError('A distinct peer, audit and bounded handoff are required')
    pidfd = os.pidfd_open(peer_pid); descriptor = listener = parent_fd = None
    socket_identity = None
    try:
        _alive(pidfd)
        if boot_id()!=peer_boot_id or start_time(peer_pid)!=peer_start_time:
            raise ValueError('Worker process identity changed')
        peer_group = _process_group(peer_pid)
        _alive(pidfd)
        if group.resolve(strict=True) != group or group.parent != peer_group:
            raise ValueError('Placement group must be a canonical direct child of the peer cgroup')
        for directory in (peer_group, group):
            _restricted(directory)
            _restricted(directory/'cgroup.procs')
        if ('populated 0' not in (group/'cgroup.events').read_text()
                or any(item.is_dir() for item in group.iterdir())):
            raise ValueError('Placement cgroup must be empty and contain no child groups')
        if exclusive_parent: _exclusive_parent(peer_group,group,peer_pid)
        descriptor = os.open(group/'cgroup.procs', os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        checked = duplicate_cgroup_procs(descriptor); os.close(checked)
        info = os.fstat(descriptor)
        binding = {'peer_pid':peer_pid, 'peer_uid':peer_uid, 'peer_start_time':peer_start_time,
                   'peer_boot_id':peer_boot_id, 'principal':principal, 'session_id':session_id,
                   'group_device':info.st_dev, 'group_inode':info.st_ino, 'exclusive_parent':exclusive_parent}
        parent = path.parent
        parent_info = parent.stat()
        if (parent.resolve(strict=True) != parent or parent_info.st_uid != os.geteuid()
                or parent_info.st_gid != socket_gid or parent_info.st_mode & 0o022):
            raise ValueError('Socket directory ownership or permissions are unsafe')
        _no_acl(parent)
        parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        if os.path.lexists(path): raise FileExistsError('Placement handoff socket already exists')
        await audit.record('cgroup_handoff_socket_intent', _record({**binding, 'path':str(path)}))
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.setblocking(False); listener.bind(str(path)); listener.listen(4)
        info = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid():
            raise ValueError('Handoff socket identity is invalid')
        socket_identity = (info.st_dev, info.st_ino)
        os.chown(path.name, -1, socket_gid, dir_fd=parent_fd, follow_symlinks=False)
        os.chmod(path.name, 0o660, dir_fd=parent_fd, follow_symlinks=False)
        info = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
        if ((info.st_dev, info.st_ino) != socket_identity or info.st_gid != socket_gid
                or stat.S_IMODE(info.st_mode) != 0o660):
            raise ValueError('Handoff socket identity is invalid')
        _no_acl(path)
        await audit.record('cgroup_handoff_socket_bound', _record({**binding, 'path':str(path)}))
        loop = asyncio.get_running_loop()
        async with asyncio.timeout(timeout):
            while True:
                connection, _ = await loop.sock_accept(listener)
                try:
                    pid, uid, _ = _peer(connection)
                    if pid != peer_pid or uid != peer_uid:
                        await audit.record('cgroup_handoff_peer_refused', _record({**binding, 'observed_pid':pid,
                                                                                  'observed_uid':uid}))
                        continue
                    _alive(pidfd)
                    if _process_group(peer_pid) != peer_group:
                        raise ValueError('Worker moved from the bound cgroup')
                    request = await asyncio.wait_for(loop.sock_recv(connection, 1), timeout=3)
                    if request != b'P':
                        await audit.record('cgroup_handoff_request_refused', _record(binding))
                        continue
                    _alive(pidfd)
                    if ('populated 0' not in (group/'cgroup.events').read_text()
                            or _process_group(peer_pid) != peer_group):
                        raise ValueError('Placement or peer state changed')
                    await audit.record('cgroup_handoff_delivery_intent', _record(binding))
                    _alive(pidfd)
                    current=os.stat(group/'cgroup.procs',follow_symlinks=False)
                    _restricted(peer_group/'cgroup.procs'); _restricted(group/'cgroup.procs')
                    if ((current.st_dev,current.st_ino)!=(binding['group_device'],binding['group_inode'])
                            or _process_group(peer_pid)!=peer_group
                            or 'populated 0' not in (group/'cgroup.events').read_text()
                            or any(item.is_dir() for item in group.iterdir())):
                        raise ValueError('Placement or peer state changed after audit')
                    if exclusive_parent: _exclusive_parent(peer_group,group,peer_pid)
                    sent = connection.sendmsg([b'P'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                                         array.array('i', [descriptor]))])
                    if sent != 1: raise OSError('Placement descriptor delivery was not confirmed')
                    await audit.record('cgroup_handoff_delivery_observed', _record(binding))
                    await loop.sock_sendall(connection,b'C')
                    return
                finally:
                    connection.close()
    finally:
        if listener is not None: listener.close()
        if parent_fd is not None:
            try:
                if socket_identity is not None:
                    try: info = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
                    except FileNotFoundError: info = None
                    if info is not None and (info.st_dev, info.st_ino) == socket_identity and stat.S_ISSOCK(info.st_mode):
                        os.unlink(path.name, dir_fd=parent_fd)
            finally: os.close(parent_fd)
        if descriptor is not None: os.close(descriptor)
        os.close(pidfd)


async def _recvmsg(sock):
    loop=asyncio.get_running_loop(); future=loop.create_future(); number=sock.fileno()
    def ready():
        if future.done():
            return
        try: result=sock.recvmsg(1, socket.CMSG_SPACE(16*array.array('i').itemsize), socket.MSG_CMSG_CLOEXEC)
        except BlockingIOError: return
        except Exception as error:
            if not future.done(): future.set_exception(error)
        else:
            if not future.done(): future.set_result(result)
        loop.remove_reader(number)
    loop.add_reader(number, ready)
    try:
        return await future
    except asyncio.CancelledError:
        if future.done() and not future.cancelled() and future.exception() is None:
            for level, kind, raw in future.result()[1]:
                if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                    values=array.array('i'); values.frombytes(raw[:len(raw)-(len(raw)%values.itemsize)])
                    for fd in values: os.close(fd)
        raise
    finally: loop.remove_reader(number)


async def receive(*, path, host_uid, timeout=30):
    """Authenticate the host and receive one validated placement descriptor."""
    path = _path(path)
    if (type(host_uid) is not int or host_uid < 0 or host_uid == os.geteuid()
            or type(timeout) not in (int, float) or not 0 < timeout <= 300):
        raise ValueError('A distinct host UID and bounded handoff are required')
    loop=asyncio.get_running_loop(); descriptor=None; received=[]
    try:
        async with asyncio.timeout(timeout):
            while True:
                sock=socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); sock.setblocking(False)
                try:
                    await loop.sock_connect(sock,str(path))
                    break
                except (FileNotFoundError, ConnectionRefusedError):
                    sock.close(); await asyncio.sleep(0.1)
                except BaseException:
                    sock.close(); raise
            try:
                _, uid, _ = _peer(sock)
                if uid != host_uid: raise ValueError('Untrusted placement host')
                await loop.sock_sendall(sock,b'P')
                data, ancillary, flags, _ = await _recvmsg(sock)
                unexpected=False
                for level, kind, raw in ancillary:
                    if level != socket.SOL_SOCKET or kind != socket.SCM_RIGHTS:
                        unexpected=True; continue
                    values=array.array('i'); usable=len(raw)-(len(raw)%values.itemsize)
                    values.frombytes(raw[:usable]); received.extend(values)
                    if usable != len(raw): unexpected=True
                if (data != b'P' or flags & (socket.MSG_CTRUNC | socket.MSG_TRUNC)
                        or unexpected or len(received) != 1):
                    raise ValueError('Invalid placement handoff')
                if await loop.sock_recv(sock,1) != b'C':
                    raise ValueError('Placement handoff audit was not confirmed')
                descriptor=duplicate_cgroup_procs(received[0])
                return descriptor
            finally: sock.close()
    finally:
        for fd in received: os.close(fd)


async def acquire_configured(descriptor, path, host_uid):
    """Resolve an inherited descriptor or a host socket, never both."""
    if ((descriptor is not None and path is not None)
            or (path is None) != (host_uid is None)):
        raise ValueError('Choose an inherited placement descriptor or a host socket and UID')
    if path is not None:
        return await receive(path=path, host_uid=host_uid), True
    return descriptor, False
