"""Read the current worktree's bounded chat guidance without following links."""

import os
from pathlib import Path
import stat

from .agent import ControlRefused


MAX_GUIDANCE_BYTES = 64 * 1024
MAX_USER_PROFILE_BYTES = 4096
MAX_USER_MEMORY_BYTES = MAX_GUIDANCE_BYTES


def read_workspace_guidance(worktree):
    """Return the AGENTS.md snapshot, or None when the file is absent."""
    return _read_markdown(worktree, 'AGENTS.md', MAX_GUIDANCE_BYTES)


def read_user_profile(private_workspace):
    """Read the bound user's compact profile without blocking chat on an unsafe file."""
    return _read_optional_markdown(private_workspace, 'USER.md', MAX_USER_PROFILE_BYTES)


def read_user_context(private_workspace):
    """Read the bound user's prompt files and prior preference record."""
    return (
        read_user_profile(private_workspace),
        _read_optional_markdown(private_workspace, 'MEMORY.md', MAX_USER_MEMORY_BYTES),
        _read_optional_markdown(private_workspace, 'preferences.md', MAX_USER_PROFILE_BYTES),
    )


def _read_optional_markdown(worktree, filename, size_limit):
    try:
        text = _read_markdown(worktree, filename, size_limit)
    except ControlRefused:
        return None
    return text if text and text.strip() else None


def _read_markdown(worktree, filename, size_limit):
    directory = descriptor = None
    try:
        path=Path(worktree)
        if not path.is_absolute() or '..' in path.parts:
            raise ValueError('A canonical worktree is required')
        flags=os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        directory=os.open('/',flags)
        for part in path.parts[1:]:
            child=os.open(part,flags,dir_fd=directory)
            os.close(directory); directory=child
        try:
            descriptor = os.open(filename, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
                                 dir_fd=directory)
        except FileNotFoundError:
            return None
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > size_limit:
            raise ValueError('Workspace guidance is not a bounded regular file')
        data = bytearray()
        while len(data) <= size_limit:
            chunk = os.read(descriptor, min(8192, size_limit + 1 - len(data)))
            if not chunk: break
            data.extend(chunk)
        after = os.fstat(descriptor)
        if (len(data) > size_limit or len(data) != after.st_size
                or (before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                != (after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            raise ValueError('Workspace guidance changed while reading')
        return bytes(data).decode('utf-8')
    except (OSError, UnicodeError, ValueError):
        raise ControlRefused('Workspace guidance is unavailable') from None
    finally:
        if descriptor is not None: os.close(descriptor)
        if directory is not None: os.close(directory)
