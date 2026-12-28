"""Require host-enforced resource bounds before accepting Git bundles."""

import os
from pathlib import Path
import re
import stat


_MAX_QUARANTINE = 128 * 1024 * 1024
_MAX_MEMORY = 2 * 1024 * 1024 * 1024
_MAX_PROCESSES = 256


def _unescape(value):
    return re.sub(r'\\([0-7]{3})', lambda match: chr(int(match.group(1), 8)), value)


def require_git_quarantine(path):
    """Check a dedicated bounded tmpfs and finite cgroup-v2 resource limits.

    The host controls mounts and cgroups. This startup check is a snapshot; it
    does not prevent a privileged host administrator from changing them later.
    """
    path = Path(path)
    try:
        if not path.is_absolute() or '..' in path.parts or path.resolve(strict=True) != path:
            raise ValueError
        info = path.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise ValueError
        mounts = []
        for line in Path('/proc/self/mountinfo').read_text(encoding='utf-8').splitlines():
            before, after = line.split(' - ', 1)
            fields, details = before.split(), after.split()
            if len(fields) < 6 or len(details) < 1:
                raise ValueError
            mounts.append((Path(_unescape(fields[4])), set(fields[5].split(',')), details[0]))
        exact = [(options, filesystem) for point, options, filesystem in mounts if point == path]
        if (not exact or exact[-1][1] != 'tmpfs' or 'rw' not in exact[-1][0]
                or any(path in point.parents for point, _, _ in mounts)):
            raise ValueError
        space = os.statvfs(path)
        if not 0 < space.f_blocks * space.f_frsize <= _MAX_QUARANTINE:
            raise ValueError
        entries = [line[3:] for line in Path('/proc/self/cgroup').read_text(encoding='utf-8').splitlines()
                   if line.startswith('0::')]
        if len(entries) != 1:
            raise ValueError
        relative = Path(entries[0].lstrip('/'))
        if '..' in relative.parts:
            raise ValueError
        group = Path('/sys/fs/cgroup') / relative
        for filename, maximum in (('memory.max', _MAX_MEMORY), ('memory.swap.max', _MAX_MEMORY),
                                  ('pids.max', _MAX_PROCESSES)):
            value = (group / filename).read_text(encoding='ascii').strip()
            if not value.isascii() or not value.isdigit() or not 0 <= int(value) <= maximum:
                raise ValueError
            if filename != 'memory.swap.max' and int(value) == 0:
                raise ValueError
    except (OSError, UnicodeError, ValueError, TypeError, OverflowError):
        raise ValueError('A dedicated bounded Git quarantine and cgroup are required') from None
    return path
