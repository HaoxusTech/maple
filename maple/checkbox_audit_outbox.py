"""Durably stage CheckBox observations until trusted InkBox confirms them.

This private queue is not the authoritative audit plane or permanent storage.
Its own writes are part of the unresolved audit-write recursion problem.
"""

import asyncio
import fcntl
import os
import sqlite3
import stat

from .checkbox_audit import CheckBoxAuditClient, CheckBoxAuditUnavailable, _KIND
from .private_storage import private_directory


class CheckBoxAuditOutbox:
    """Retain exact bytes and retry unconfirmed appends after reopening."""

    def __init__(self, directory, client):
        if not isinstance(client, CheckBoxAuditClient): raise ValueError('CheckBox audit client required')
        self.directory = private_directory(directory, require_absolute=True)
        self.client, self.failed, self.lock = client, False, asyncio.Lock()
        self.owner = os.open(self.directory/'owner.lock', os.O_CREAT | os.O_RDWR | os.O_NONBLOCK |
                             os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        self.db = None
        try:
            self._check(self.owner); fcntl.flock(self.owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
            path = self.directory/'checkbox-audit-outbox.sqlite3'
            descriptor = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try: self._check(descriptor)
            finally: os.close(descriptor)
            self.db = sqlite3.connect(path, isolation_level=None, timeout=5)
            if self.db.execute('PRAGMA journal_mode=WAL').fetchone()[0].lower() != 'wal':
                raise RuntimeError('CheckBox audit outbox requires SQLite WAL mode')
            self.db.execute('PRAGMA synchronous=FULL')
            self.db.executescript('''
                CREATE TABLE IF NOT EXISTS binding (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1), path TEXT NOT NULL, peer_uid INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS observations (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, raw BLOB NOT NULL,
                    state TEXT NOT NULL CHECK(state IN ('pending','delivered')), remote_sequence INTEGER);
                CREATE TRIGGER IF NOT EXISTS no_binding_update BEFORE UPDATE ON binding
                    BEGIN SELECT RAISE(ABORT, 'audit outbox binding is immutable'); END;
                CREATE TRIGGER IF NOT EXISTS no_binding_delete BEFORE DELETE ON binding
                    BEGIN SELECT RAISE(ABORT, 'audit outbox binding is immutable'); END;
                CREATE TRIGGER IF NOT EXISTS no_observation_delete BEFORE DELETE ON observations
                    BEGIN SELECT RAISE(ABORT, 'audit outbox observations are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS no_observation_content_update BEFORE UPDATE OF kind,raw ON observations
                    BEGIN SELECT RAISE(ABORT, 'audit outbox content is immutable'); END;
                CREATE INDEX IF NOT EXISTS pending_observations ON observations(sequence) WHERE state='pending';
            ''')
            self.binding = (client.path, client.peer_uid)
            binding = self.db.execute('SELECT path,peer_uid FROM binding WHERE singleton=1').fetchone()
            if binding is None:
                if self.db.execute('SELECT COUNT(*) FROM observations').fetchone()[0]:
                    raise ValueError('Unbound audit outbox requires reconciliation')
                self.db.execute('INSERT INTO binding(singleton,path,peer_uid) VALUES (1,?,?)',self.binding)
            elif binding != self.binding:
                raise ValueError('Audit outbox belongs to a different trusted endpoint')
        except BaseException:
            if self.db is not None: self.db.close()
            os.close(self.owner)
            raise

    @staticmethod
    def _check(descriptor):
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
                or info.st_mode & 0o077):
            raise ValueError('CheckBox audit outbox files must be owner-only regular files')

    def _insert(self, kind, raw):
        return self.db.execute("INSERT INTO observations(kind,raw,state) VALUES (?,?,'pending')",(kind,raw)).lastrowid

    async def _flush(self):
        if (self.client.path,self.client.peer_uid) != self.binding:
            raise ValueError('Audit outbox endpoint changed')
        delivered = 0
        while True:
            row = self.db.execute("SELECT sequence,kind,raw FROM observations WHERE state='pending' "
                                  "ORDER BY sequence LIMIT 1").fetchone()
            if row is None: return delivered
            sequence, kind, raw = row
            try:
                remote = await self.client.record(kind, bytes(raw))
            except (CheckBoxAuditUnavailable, asyncio.CancelledError) as error:
                observed = getattr(error,'partial',b'')
                if observed: self._insert('checkbox_audit_ack_unconfirmed', observed)
                raise
            changed = self.db.execute("UPDATE observations SET state='delivered',remote_sequence=? "
                                      "WHERE sequence=? AND state='pending'",(remote,sequence)).rowcount
            if changed != 1: raise OSError('CheckBox audit outbox state changed')
            delivered += 1

    async def flush(self):
        async with self.lock:
            if self.failed or self.db is None: raise OSError('CheckBox audit outbox is unavailable')
            try: return await self._flush()
            except BaseException:
                self.failed = True
                raise

    async def record(self, kind, raw):
        if not isinstance(kind, str) or not _KIND.fullmatch(kind) or not isinstance(raw, bytes):
            raise ValueError('Audit kind and original bytes are required')
        async with self.lock:
            if self.failed or self.db is None: raise OSError('CheckBox audit outbox is unavailable')
            try:
                sequence = self._insert(kind, raw)
                await self._flush()
                row = self.db.execute('SELECT remote_sequence FROM observations WHERE sequence=?',(sequence,)).fetchone()
                if row is None or type(row[0]) is not int or row[0] <= 0:
                    raise OSError('CheckBox audit acknowledgement is unavailable')
                return row[0]
            except BaseException:
                self.failed = True
                raise

    async def close(self):
        async with self.lock:
            if self.owner is None: return
            try:
                if self.db is not None: self.db.close(); self.db = None
            finally:
                os.close(self.owner); self.owner = None
