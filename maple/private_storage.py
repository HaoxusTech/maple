"""Owner-only native runtime state, adapted from the Maple reference."""

import os
import json
from pathlib import Path
import stat
import subprocess
import tempfile


def private_directory(path, *, require_absolute=False):
    path = Path(path)
    if (require_absolute and not path.is_absolute()) or ".." in path.parts:
        raise ValueError("private storage requires an absolute path without parent traversal")
    path = path.absolute()
    for directory in reversed((path, *path.parents)):
        if directory.is_symlink() or directory.name == ".git" or (directory / ".git").exists():
            raise ValueError("private storage must be outside Git and symlinks")
        if not directory.exists():
            directory.mkdir(mode=0o700)
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("private storage must belong to this user with mode 0700")
    result = subprocess.run(["git", "-C", str(path), "rev-parse", "--is-inside-work-tree"],
                            capture_output=True, check=False)
    if result.returncode == 0:
        raise ValueError("private storage must be outside every Git checkout")
    return path


def write_private_json(path, value):
    """Atomically replace JSON in a previously verified private directory."""
    fd, temporary = tempfile.mkstemp(prefix='.maple-', dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(value, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
