"""Capture an original file for its verified Slack request."""

from contextlib import contextmanager
import os
from pathlib import PurePosixPath
import re
import stat

from .slack_presentation import MAX_RESPONSE_BYTES
from .workspace_file_request import valid_workspace_path


ATTACHMENT_REPLY = "Here’s the file you requested."
_MESSAGE_ID = re.compile(r"u-[0-9]{4,19}")


def valid_generated_file_id(message_id):
    return isinstance(message_id, str) and _MESSAGE_ID.fullmatch(message_id) is not None


def valid_attachment_path(path):
    if not valid_workspace_path(path):
        return False
    parts = PurePosixPath(path).parts
    try:
        size = len(parts[-1].encode('utf-8')) if parts else 0
    except UnicodeError:
        return False
    return bool(parts and '.git' not in parts and PurePosixPath(path).suffix
                and size <= 255 and not any(char in path for char in '\\<>\x7f'))


@contextmanager
def _open_directory(root, parts):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open(root, flags)
    try:
        for part in parts:
            next_directory = os.open(part, flags, dir_fd=directory)
            os.close(directory)
            directory = next_directory
        yield directory
    finally:
        os.close(directory)


def _read_file(directory, filename):
    descriptor = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(descriptor, 'rb') as file:
        before = os.fstat(file.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or not 0 < before.st_size <= MAX_RESPONSE_BYTES:
            raise ValueError('Attachment is not an available bounded file')
        data = file.read(MAX_RESPONSE_BYTES + 1)
        after = os.fstat(file.fileno())
        if (len(data) != before.st_size or after.st_size != before.st_size
                or after.st_mtime_ns != before.st_mtime_ns or after.st_ctime_ns != before.st_ctime_ns
                or after.st_nlink != 1):
            raise ValueError('Attachment changed while reading')
        return data


def read_attachment(root, path):
    """Open each component relative to an already-open directory without following links."""
    if not valid_attachment_path(path):
        raise ValueError('Invalid attachment path')
    parts = PurePosixPath(path).parts
    with _open_directory(root, parts[:-1]) as directory:
        return _read_file(directory, parts[-1])


def read_generated_attachment(home, message_id):
    """Capture a single file from this request's directory outside the worktree."""
    if not valid_generated_file_id(message_id):
        raise ValueError('Invalid generated file request')
    with _open_directory(home, ('.maple', 'outgoing', message_id)) as directory:
        with os.scandir(directory) as entries:
            entry = next(entries, None)
            if entry is None or next(entries, None) is not None or not valid_attachment_path(entry.name):
                raise ValueError('A generated attachment must contain exactly one eligible file')
        return entry.name, _read_file(directory, entry.name)
