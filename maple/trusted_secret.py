"""Read a provisioned service secret from protected non-Git storage."""

import os
from pathlib import Path
import stat

from .private_storage import private_directory


def read_private_bytes(path, *, limit):
    """Capture one owner-only file without following its final symlink."""
    if type(limit) is not int or limit < 1:
        raise ValueError('A positive file size limit is required')
    path = Path(path)
    if not path.is_absolute() or '..' in path.parts or not path.parent.is_dir():
        raise ValueError('An absolute protected secret path is required')
    private_directory(path.parent,require_absolute=True)
    descriptor = os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        info=os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_nlink!=1
                or info.st_mode & 0o077 or info.st_size>limit):
            raise ValueError('Secret must be an owner-only regular file')
        raw=os.read(descriptor,limit+1)
        after=os.fstat(descriptor)
        if (len(raw)!=info.st_size or (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns)
                != (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)):
            raise ValueError('Secret file changed during capture')
        return raw
    finally:
        os.close(descriptor)


def read_secret(path):
    raw=read_private_bytes(path,limit=4096)
    try: value=raw.decode('ascii').strip()
    except UnicodeError: raise ValueError('Secret file is invalid') from None
    if len(raw)>4096 or not value or any(ord(char)<33 or ord(char)>126 for char in value):
        raise ValueError('Secret file is invalid')
    return value
