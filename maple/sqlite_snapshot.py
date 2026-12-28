"""Read an owner-only standalone SQLite backup for an offline import."""

from contextlib import contextmanager
import os
from pathlib import Path
import sqlite3
import stat

from .private_storage import private_directory


@contextmanager
def open_snapshot(snapshot):
    path = Path(snapshot)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError('SQLite snapshot must be an owner-only regular file')
    private_directory(path.parent, require_absolute=True)
    for suffix in ('-wal', '-shm', '-journal'):
        sidecar = Path(str(path) + suffix)
        if sidecar.exists() or sidecar.is_symlink():
            raise ValueError('Use a standalone SQLite backup without WAL or journal sidecars')
    connection = sqlite3.connect(path.as_uri() + '?mode=ro&immutable=1', uri=True)
    try:
        yield connection
    finally:
        connection.close()
