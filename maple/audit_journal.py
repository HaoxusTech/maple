"""Local raw audit journal foundation; not a complete audit plane.

The caller must place this in InkBox-private storage inaccessible to the
Sandbox. Local SQLite durability is not permanent retention or a resolution
of audit-write recursion. No authorization or history access is provided.
"""

import asyncio
import fcntl
import hashlib
import os
import re
import sqlite3
import stat
import time

from .private_storage import private_directory


class AuditUnavailable(RuntimeError):
    """An audit append was not confirmed; the writer cannot be reused."""


class AuditJournal:
    """One exclusive writer for raw observations in a private local directory."""

    def __init__(self, directory):
        self.directory = private_directory(directory, require_absolute=True)
        self.owner = os.open(self.directory / "audit-owner.lock",
                             os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        self.db = None
        self.failed = False
        self.lock = asyncio.Lock()
        try:
            self._check_file(self.owner)
            fcntl.flock(self.owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
            path = self.directory / "audit.sqlite3"
            descriptor = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                self._check_file(descriptor)
            finally:
                os.close(descriptor)
            self.db = sqlite3.connect(path, isolation_level=None, timeout=5)
            if self.db.execute("PRAGMA journal_mode=WAL").fetchone()[0].lower() != "wal":
                raise RuntimeError("Audit journal requires SQLite WAL mode")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.executescript("""
                CREATE TABLE IF NOT EXISTS observations (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    observed_ns INTEGER NOT NULL,
                    kind TEXT NOT NULL,
                    raw BLOB NOT NULL
                );
                CREATE TRIGGER IF NOT EXISTS observations_immutable_update
                    BEFORE UPDATE ON observations BEGIN SELECT RAISE(ABORT, 'audit observations are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS observations_immutable_delete
                    BEFORE DELETE ON observations BEGIN SELECT RAISE(ABORT, 'audit observations are immutable'); END;
            """)
        except BaseException:
            if self.db is not None:
                self.db.close()
            os.close(self.owner)
            raise

    @staticmethod
    def _check_file(descriptor):
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("Audit files must be owner-only regular files")

    async def record(self, kind, raw):
        """Append exact bytes before returning; uncertain writes latch failure.

        This call is deliberately synchronous once it acquires the async lock:
        cancellation cannot leave a background write racing a subsequent call.
        """
        if not isinstance(kind, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", kind):
            raise ValueError("Invalid audit observation kind")
        if not isinstance(raw, bytes):
            raise ValueError("Audit observations must be raw bytes")
        async with self.lock:
            if self.failed or self.db is None:
                raise AuditUnavailable("Audit journal is unavailable")
            try:
                cursor = self.db.execute("INSERT INTO observations(observed_ns, kind, raw) VALUES (?, ?, ?)",
                                         (time.time_ns(), kind, raw))
                return cursor.lastrowid
            except Exception:
                self.failed = True
                raise AuditUnavailable("Audit append could not be confirmed") from None
            except BaseException:
                self.failed = True
                raise

    async def backup(self, directory):
        """Capture the live journal to a new private directory without overwriting.

        The caller must supply an existing, durable private directory, protect
        it, audit the backup operation and arrange off-host retention. A failed
        backup may leave a partial file; it is never removed or reused here.
        """
        if not os.path.isdir(directory):
            raise ValueError('Audit backup directory must already exist')
        destination = private_directory(directory, require_absolute=True)
        if any(destination.iterdir()):
            raise ValueError('Audit backup destination must be empty')
        path = destination / 'audit.sqlite3'
        async with self.lock:
            if self.failed or self.db is None:
                raise AuditUnavailable('Audit journal is unavailable')
            descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            os.close(descriptor)
            target = sqlite3.connect(path, isolation_level=None, timeout=5)
            try:
                target.execute('PRAGMA synchronous=FULL')
                self.db.backup(target)
                if target.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
                    raise AuditUnavailable('Audit backup integrity check failed')
                source = self.db.execute('SELECT COUNT(*), COALESCE(MAX(sequence), 0) FROM observations').fetchone()
                result = target.execute('SELECT COUNT(*), COALESCE(MAX(sequence), 0) FROM observations').fetchone()
                if result != source:
                    raise AuditUnavailable('Audit backup does not match the captured source')
            finally:
                target.close()
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                self._check_file(descriptor)
                with os.fdopen(descriptor, 'rb', closefd=False) as stream:
                    digest = hashlib.file_digest(stream, 'sha256').hexdigest()
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            descriptor = os.open(destination, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try: os.fsync(descriptor)
            finally: os.close(descriptor)
            return {'path': str(path), 'sha256': digest, 'observations': result[0], 'last_sequence': result[1]}

    async def close(self):
        async with self.lock:
            if self.owner is None:
                return
            try:
                if self.db is not None:
                    self.db.close()
                    self.db = None
            finally:
                os.close(self.owner)
                self.owner = None
