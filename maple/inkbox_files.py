"""Capture Sandbox files into private, read-only InkBox snapshots on Linux."""

import ctypes
from dataclasses import dataclass
import errno
import hashlib
import os
import platform
import secrets
import stat
from typing import BinaryIO


_SYS_OPENAT2 = 437
_RESOLVE_NO_MAGICLINKS = 0x02
_RESOLVE_IN_ROOT = 0x10


class _OpenHow(ctypes.Structure):
    _fields_ = [("flags", ctypes.c_uint64), ("mode", ctypes.c_uint64), ("resolve", ctypes.c_uint64)]


@dataclass
class FileSnapshot:
    """A private read-only stream and the digest of exactly its captured bytes."""

    stream: BinaryIO
    sha256: str
    size: int

    def close(self):
        self.stream.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def _open_in_root(root_fd, path):
    if platform.system() != "Linux" or platform.machine() not in {"x86_64", "aarch64"}:
        raise OSError("openat2 is required on a supported Linux architecture")
    if not isinstance(path, str) or not path.startswith("/") or "\0" in path:
        raise ValueError("a Sandbox absolute path without NUL is required")
    how = _OpenHow(os.O_PATH | os.O_CLOEXEC, 0, _RESOLVE_IN_ROOT | _RESOLVE_NO_MAGICLINKS)
    libc = ctypes.CDLL(None, use_errno=True)
    descriptor = libc.syscall(ctypes.c_long(_SYS_OPENAT2), ctypes.c_int(root_fd),
                              ctypes.c_char_p(os.fsencode(path)), ctypes.byref(how),
                              ctypes.c_size_t(ctypes.sizeof(how)))
    if descriptor < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), path)
    return descriptor


def _private_file(directory_fd):
    try:
        return os.open(".", os.O_TMPFILE | os.O_RDWR | os.O_CLOEXEC, 0o600, dir_fd=directory_fd)
    except OSError as error:
        if error.errno not in {errno.EOPNOTSUPP, errno.EINVAL, errno.ENOSYS}:
            raise
    # Some filesystems do not support O_TMPFILE. Unlink the private, empty
    # file before any captured bytes are written to it.
    name = ".maple-snapshot-" + secrets.token_hex(16)
    descriptor = os.open(name, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_RDWR | os.O_CLOEXEC,
                         0o600, dir_fd=directory_fd)
    try:
        os.unlink(name, dir_fd=directory_fd)
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def capture_file(sandbox_root, path, private_directory):
    """Capture a regular file from a mounted Sandbox root into private storage.

    The caller supplies a read-only view of the Sandbox and an InkBox-private
    directory inaccessible to the Sandbox. Relative symlinks and absolute
    Sandbox symlinks resolve within that root; magic links and escapes do not.
    The caller must use the returned stream for both review and execution.
    """
    root_fd = os.open(sandbox_root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    private_fd = source_path_fd = source_fd = snapshot_fd = reader_fd = None
    try:
        private_fd = os.open(private_directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
        info = os.fstat(private_fd)
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise PermissionError("InkBox snapshot directory must be owned by this user and private")
        source_path_fd = _open_in_root(root_fd, path)
        if not stat.S_ISREG(os.fstat(source_path_fd).st_mode):
            raise ValueError("only regular Sandbox files can be captured")
        # Reopen the checked inode, not the mutable path. O_PATH avoids opening
        # a device or FIFO before its type is verified.
        source_fd = os.open(f"/proc/self/fd/{source_path_fd}", os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
        snapshot_fd = _private_file(private_fd)
        digest = hashlib.sha256()
        size = 0
        with os.fdopen(snapshot_fd, "w+b") as destination:
            snapshot_fd = None
            while True:
                chunk = os.read(source_fd, 1024 * 1024)
                if not chunk:
                    break
                destination.write(chunk)
                digest.update(chunk)
                size += len(chunk)
            destination.flush()
            reader_fd = os.open(f"/proc/self/fd/{destination.fileno()}", os.O_RDONLY | os.O_CLOEXEC)
        stream = os.fdopen(reader_fd, "rb")
        reader_fd = None
        return FileSnapshot(stream, digest.hexdigest(), size)
    finally:
        for descriptor in (reader_fd, snapshot_fd, source_fd, source_path_fd, private_fd, root_fd):
            if descriptor is not None:
                os.close(descriptor)
