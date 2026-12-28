"""Supervise a separately isolated, credential-free native gh executor."""

import asyncio
import os
from pathlib import Path
import stat

from .checkbox_service import _lease, _marker, _remove_socket, _save_marker
from .gh_api import GhApiRunner
from .gh_command_transport import GhExecutorServer, _path


async def serve(*, binary, binary_sha256, relay_socket, command_socket, state_directory,
                inkbox_uid, socket_gid, owner, repository, stop, ready=None):
    """Own and supervise the executor socket until stopped or a component fails."""
    command_path, relay_path = _path(command_socket), _path(relay_socket)
    state = Path(state_directory)
    if (command_path == relay_path or not state.is_absolute() or '..' in state.parts
            or state in (command_path, relay_path) or type(socket_gid) is not int or socket_gid < 0
            or not isinstance(stop, asyncio.Event)
            or ready is not None and not isinstance(ready, asyncio.Event)):
        raise ValueError('Distinct executor paths, socket group and lifecycle events are required')
    # Runner validation must happen before touching a previous socket.
    runner = GhApiRunner(binary=binary, binary_sha256=binary_sha256,
                         relay_socket=relay_path, relay_uid=inkbox_uid)
    executor = GhExecutorServer(runner, owner=owner, repository=repository, inkbox_uid=inkbox_uid)
    lease, directory = _lease(state)
    parent = server = identity = None
    handlers = set()
    serving = stopping = None
    try:
        previous = _marker(directory, command_path)
        parent = os.open(command_path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        _remove_socket(parent, command_path.name, expected=previous)
        original = executor.handle
        async def tracked(reader, writer):
            task = asyncio.current_task()
            handlers.add(task)
            try:
                await original(reader, writer)
            finally:
                handlers.discard(task)
        executor.handle = tracked
        server = await executor.listen(command_path)
        info = os.stat(command_path.name, dir_fd=parent, follow_symlinks=False)
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
            raise ValueError('Bound gh executor socket identity is invalid')
        identity = (info.st_dev, info.st_ino)
        os.chown(command_path.name, -1, socket_gid, dir_fd=parent, follow_symlinks=False)
        os.chmod(command_path.name, 0o660, dir_fd=parent)
        info = os.stat(command_path.name, dir_fd=parent, follow_symlinks=False)
        if ((info.st_dev, info.st_ino) != identity or info.st_gid != socket_gid
                or stat.S_IMODE(info.st_mode) != 0o660):
            raise ValueError('gh executor socket group or identity is invalid')
        _save_marker(directory, command_path, identity)
        serving = asyncio.create_task(server.serve_forever())
        stopping = asyncio.create_task(stop.wait())
        if ready is not None:
            ready.set()
        done, _ = await asyncio.wait((serving, stopping), return_when=asyncio.FIRST_COMPLETED)
        if serving in done:
            await serving
            raise RuntimeError('gh executor listener stopped unexpectedly')
    finally:
        if server is not None:
            server.close()
        for task in (serving, stopping, *tuple(handlers)):
            if task is not None:
                task.cancel()
        await asyncio.gather(*(task for task in (serving, stopping, *tuple(handlers)) if task is not None),
                             return_exceptions=True)
        try:
            if server is not None:
                await server.wait_closed()
            if parent is not None and identity is not None:
                _remove_socket(parent, command_path.name, expected=identity)
        finally:
            if parent is not None:
                os.close(parent)
            os.close(lease)
