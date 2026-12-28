"""Validate a host-provided cgroup v2 process-placement capability.

This only places newly started processes. It does not establish an idle state,
freeze a group, provide a recovery owner, or authorize workspace updates.
"""

import ctypes
import fcntl
import os
import stat


_CGROUP2_SUPER_MAGIC = 0x63677270


def attach_current(descriptor):
    """Attach the forked child before exec and discard its placement fd."""
    if os.write(descriptor, b'0') != 1:
        raise RuntimeError('Native process placement failed')
    os.close(descriptor)


def duplicate_cgroup_procs(descriptor):
    """Duplicate a writable cgroup-v2 `cgroup.procs` fd, or fail closed.

    The caller must obtain the fd from its trusted host and bind it to the
    intended session. This function checks its file type, not host authority.
    """
    if type(descriptor) is not int or descriptor < 3:
        raise ValueError('A writable cgroup v2 process descriptor is required')
    copy = os.dup(descriptor)
    try:
        info = os.fstat(copy)
        flags = fcntl.fcntl(copy, fcntl.F_GETFL)
        link = os.readlink(f'/proc/self/fd/{copy}')
        buffer = ctypes.create_string_buffer(256)
        libc = ctypes.CDLL(None, use_errno=True)
        if (not stat.S_ISREG(info.st_mode) or flags & os.O_ACCMODE == os.O_RDONLY
                or not link.endswith('/cgroup.procs') or libc.fstatfs(copy, buffer) != 0
                or ctypes.c_ulong.from_buffer(buffer).value != _CGROUP2_SUPER_MAGIC):
            raise ValueError('A writable cgroup v2 process descriptor is required')
        return copy
    except BaseException:
        os.close(copy)
        raise
