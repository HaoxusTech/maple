"""First-party local durability and failure checks for audit observations."""

import asyncio
import hashlib
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from maple.audit_journal import AuditJournal, AuditUnavailable


class AuditJournalTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = self.enterContext(tempfile.TemporaryDirectory())
        self.directory = Path(self.temporary) / "private"
        self.directory.mkdir(mode=0o700)
        self.journal = AuditJournal(self.directory)

    async def asyncTearDown(self):
        await self.journal.close()

    async def test_exact_raw_observations_survive_reopen_and_cannot_be_updated(self):
        observations = [("slack_frame", b"original\0sensitive\xff"),
                        ("decision", b'{"decision":true,"explaination":"ok"}')]
        for kind, raw in observations:
            await self.journal.record(kind, raw)
        with self.assertRaises(BlockingIOError):
            AuditJournal(self.directory)
        await self.journal.close()
        self.journal = AuditJournal(self.directory)
        rows = self.journal.db.execute("SELECT sequence, kind, raw FROM observations ORDER BY sequence").fetchall()
        self.assertEqual(rows, [(1, *observations[0]), (2, *observations[1])])
        with self.assertRaises(sqlite3.IntegrityError):
            self.journal.db.execute("UPDATE observations SET raw = x'00'")
        with self.assertRaises(sqlite3.IntegrityError):
            self.journal.db.execute("DELETE FROM observations")

    async def test_concurrent_appends_are_complete_and_sequenced(self):
        ids = await asyncio.gather(*(self.journal.record("event", str(i).encode()) for i in range(30)))
        self.assertEqual(ids, list(range(1, 31)))
        self.assertEqual(self.journal.db.execute("SELECT COUNT(*) FROM observations").fetchone()[0], 30)

    async def test_bad_input_is_rejected_and_write_failure_latches(self):
        for kind, raw in (("Bad Kind", b"x"), ("event", "not bytes")):
            with self.assertRaises(ValueError):
                await self.journal.record(kind, raw)
        self.journal.db.close()
        with self.assertRaises(AuditUnavailable):
            await self.journal.record("event", b"data")
        with self.assertRaises(AuditUnavailable):
            await self.journal.record("event", b"again")

    async def test_shared_directory_and_symlink_database_are_refused(self):
        await self.journal.close()
        self.directory.chmod(0o755)
        with self.assertRaises(ValueError):
            AuditJournal(self.directory)
        self.directory.chmod(0o700)
        database = self.directory / "audit.sqlite3"
        database.unlink()
        database.symlink_to(Path(self.temporary) / "outside")
        with self.assertRaises(OSError):
            AuditJournal(self.directory)

    async def test_live_backup_restores_exact_raw_rows_and_immutable_history(self):
        raw = b'original\0sensitive\xff'
        await self.journal.record('message', raw)
        await self.journal.record('decision', b'{"decision":true}')
        destination = Path(self.temporary) / 'backup'
        destination.mkdir(mode=0o700)
        result = await self.journal.backup(destination)
        self.assertEqual((result['observations'], result['last_sequence']), (2, 2))
        with (destination / 'audit.sqlite3').open('rb') as stream:
            self.assertEqual(result['sha256'], hashlib.file_digest(stream, 'sha256').hexdigest())
        await self.journal.record('later', b'not in snapshot')
        restored = AuditJournal(destination)
        try:
            rows = restored.db.execute('SELECT sequence, kind, raw FROM observations ORDER BY sequence').fetchall()
            self.assertEqual(rows, [(1, 'message', raw), (2, 'decision', b'{"decision":true}')])
            with self.assertRaises(sqlite3.IntegrityError): restored.db.execute('DELETE FROM observations')
            self.assertEqual(await restored.record('resumed', b'after restore'), 3)
        finally:
            await restored.close()

    async def test_backup_never_overwrites_existing_or_partial_data(self):
        destination = Path(self.temporary) / 'backup'; destination.mkdir(mode=0o700)
        sentinel = destination / 'sentinel'; sentinel.write_bytes(b'keep')
        with self.assertRaises(ValueError): await self.journal.backup(destination)
        self.assertEqual(sentinel.read_bytes(), b'keep')
        partial = Path(self.temporary) / 'partial'
        partial.mkdir(mode=0o700)
        with patch('maple.audit_journal.os.fsync', side_effect=OSError('fixture failure')):
            with self.assertRaises(OSError): await self.journal.backup(partial)
        self.assertTrue((partial / 'audit.sqlite3').exists())
        with self.assertRaises(ValueError): await self.journal.backup(partial)
        self.assertEqual(await self.journal.record('after_backup_failure', b'preserved'), 1)


if __name__ == "__main__":
    unittest.main()
