"""CheckBox audit retry retains original data across an unconfirmed append."""

import asyncio
import base64
import json
import os
from pathlib import Path
import sqlite3
import struct
import tempfile
import unittest

from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditClient, CheckBoxAuditServer, CheckBoxAuditUnavailable
from maple.checkbox_audit_outbox import CheckBoxAuditOutbox
from maple.worker_transport import _read


class AuditOutboxTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.journal=AuditJournal(self.root/'journal'); self.path=self.root/'audit.sock'
        self.server=await CheckBoxAuditServer(AuditLatch(self.journal),peer_uid=os.getuid()).listen(self.path)
        self.client=CheckBoxAuditClient(self.path,peer_uid=os.getuid())
        self.outbox=CheckBoxAuditOutbox(self.root/'outbox',self.client)

    async def asyncTearDown(self):
        await self.outbox.close(); self.server.close(); await self.server.wait_closed(); await self.journal.close()

    def observations(self):
        rows=self.journal.db.execute("SELECT raw FROM observations WHERE kind='checkbox_observation' ORDER BY sequence")
        return [json.loads(row[0]) for row in rows]

    async def restart_endpoint(self,audit):
        self.server.close(); await self.server.wait_closed(); self.path.unlink()
        self.server=await CheckBoxAuditServer(audit,peer_uid=os.getuid()).listen(self.path)

    async def reopen_outbox(self):
        await self.outbox.close(); self.outbox=CheckBoxAuditOutbox(self.root/'outbox',self.client)

    async def test_confirmed_data_is_immutable_and_sequenced(self):
        raw=b'original\x00sensitive\xff'
        remote=await self.outbox.record('fixture_event',raw)
        row=self.outbox.db.execute('SELECT kind,raw,state,remote_sequence FROM observations').fetchone()
        self.assertEqual(row,('fixture_event',raw,'delivered',remote))
        self.assertEqual(base64.b64decode(self.observations()[0]['raw_base64']),raw)
        with self.assertRaises(sqlite3.IntegrityError): self.outbox.db.execute('DELETE FROM observations')
        with self.assertRaises(sqlite3.IntegrityError): self.outbox.db.execute("UPDATE observations SET raw=x'00'")
        self.assertEqual((self.root/'outbox'/'checkbox-audit-outbox.sqlite3').stat().st_mode & 0o777,0o600)

    async def test_unconfirmed_append_is_retried_after_restart_and_may_duplicate(self):
        class Failure:
            async def record(inner,kind,raw):
                if kind=='checkbox_audit_result': raise OSError('fixture outcome failure')
                return await self.journal.record(kind,raw)
        await self.restart_endpoint(AuditLatch(Failure()))
        with self.assertRaises(CheckBoxAuditUnavailable): await self.outbox.record('fixture_event',b'exact')
        self.assertTrue(self.outbox.failed)
        self.assertEqual(self.outbox.db.execute('SELECT state FROM observations').fetchone()[0],'pending')
        await self.reopen_outbox(); await self.restart_endpoint(AuditLatch(self.journal))
        self.assertEqual(await self.outbox.flush(),1)
        self.assertEqual([base64.b64decode(row['raw_base64']) for row in self.observations()],[b'exact',b'exact'])
        self.assertEqual(self.outbox.db.execute('SELECT state FROM observations').fetchone()[0],'delivered')

    async def test_partial_ack_is_retained_and_replayed_after_original(self):
        self.server.close(); await self.server.wait_closed(); self.path.unlink()
        async def interrupted(reader,writer):
            await _read(reader); writer.write(struct.pack('!I',20)+b'partial'); await writer.drain()
            writer.close(); await writer.wait_closed()
        self.server=await asyncio.start_unix_server(interrupted,path=str(self.path))
        with self.assertRaises(CheckBoxAuditUnavailable): await self.outbox.record('fixture_event',b'exact')
        rows=self.outbox.db.execute('SELECT kind,raw,state FROM observations ORDER BY sequence').fetchall()
        self.assertEqual(rows,[('fixture_event',b'exact','pending'),
                               ('checkbox_audit_ack_unconfirmed',struct.pack('!I',20)+b'partial','pending')])
        await self.reopen_outbox(); await self.restart_endpoint(AuditLatch(self.journal))
        self.assertEqual(await self.outbox.flush(),2)
        observed=self.observations()
        self.assertEqual([row['kind'] for row in observed],['fixture_event','checkbox_audit_ack_unconfirmed'])
        self.assertEqual(base64.b64decode(observed[1]['raw_base64']),struct.pack('!I',20)+b'partial')

    async def test_exclusive_owner_and_invalid_input(self):
        with self.assertRaises(BlockingIOError): CheckBoxAuditOutbox(self.root/'outbox',self.client)
        with self.assertRaises(ValueError): await self.outbox.record('Invalid Kind',b'x')
        with self.assertRaises(ValueError): await self.outbox.record('valid','not bytes')
        self.assertEqual(self.outbox.db.execute('SELECT COUNT(*) FROM observations').fetchone()[0],0)

    async def test_outbox_cannot_be_retargeted_on_restart_or_while_running(self):
        await self.outbox.record('fixture_event',b'exact')
        with self.assertRaises(sqlite3.IntegrityError): self.outbox.db.execute("UPDATE binding SET path='/other'")
        await self.outbox.close()
        with self.assertRaises(ValueError):
            CheckBoxAuditOutbox(self.root/'outbox',CheckBoxAuditClient(self.root/'other.sock',peer_uid=os.getuid()))
        with self.assertRaises(ValueError):
            CheckBoxAuditOutbox(self.root/'outbox',CheckBoxAuditClient(self.path,peer_uid=os.getuid()+1))
        self.outbox=CheckBoxAuditOutbox(self.root/'outbox',self.client)
        self.client.path=str(self.root/'other.sock')
        with self.assertRaises(ValueError): await self.outbox.record('fixture_event',b'second')
        self.assertEqual(self.outbox.db.execute('SELECT state FROM observations ORDER BY sequence').fetchall(),
                         [('delivered',),('pending',)])
        self.client.path=str(self.path); await self.reopen_outbox()
        self.assertEqual(await self.outbox.flush(),1)

    async def test_complete_invalid_ack_is_also_retained(self):
        self.server.close(); await self.server.wait_closed(); self.path.unlink()
        body=b'\x01{"id":"incorrect","sequence":1}'
        async def invalid(reader,writer):
            await _read(reader); writer.write(struct.pack('!I',len(body))+body); await writer.drain()
            writer.close(); await writer.wait_closed()
        self.server=await asyncio.start_unix_server(invalid,path=str(self.path))
        with self.assertRaises(CheckBoxAuditUnavailable): await self.outbox.record('fixture_event',b'exact')
        rows=self.outbox.db.execute('SELECT kind,raw,state FROM observations ORDER BY sequence').fetchall()
        self.assertEqual(rows,[('fixture_event',b'exact','pending'),
                               ('checkbox_audit_ack_unconfirmed',struct.pack('!I',len(body))+body,'pending')])

    async def test_cancelled_partial_ack_is_retained(self):
        self.server.close(); await self.server.wait_closed(); self.path.unlink()
        sent, release = asyncio.Event(), asyncio.Event()
        async def interrupted(reader,writer):
            try:
                await _read(reader); writer.write(struct.pack('!I',20)+b'partial'); await writer.drain()
                sent.set(); await release.wait()
            finally:
                writer.close(); await writer.wait_closed()
        self.server=await asyncio.start_unix_server(interrupted,path=str(self.path))
        task=asyncio.create_task(self.outbox.record('fixture_event',b'exact'))
        try:
            await asyncio.wait_for(sent.wait(),2); await asyncio.sleep(.05)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError): await task
            rows=self.outbox.db.execute('SELECT kind,raw,state FROM observations ORDER BY sequence').fetchall()
            self.assertEqual(rows,[('fixture_event',b'exact','pending'),
                                   ('checkbox_audit_ack_unconfirmed',struct.pack('!I',20)+b'partial','pending')])
        finally:
            release.set()
            if not task.done(): task.cancel()
            await asyncio.gather(task,return_exceptions=True)
