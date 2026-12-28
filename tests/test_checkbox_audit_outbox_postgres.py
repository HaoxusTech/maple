"""Exercise PostgreSQL audit retry state with disposable loopback databases."""

import asyncio
import base64
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from urllib.parse import urlsplit
import uuid

from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditClient, CheckBoxAuditServer, CheckBoxAuditUnavailable
from maple.checkbox_audit_outbox_postgres import PostgresAuditOutbox
from maple.checkbox_postgres import CheckBoxPostgresAudit
from maple.worker_transport import _read, _write


class MemoryAudit:
    def __init__(self): self.records=[]
    async def record(self,kind,raw):
        self.records.append((kind,raw))
        return len(self.records)


@unittest.skipUnless(os.environ.get('MAPLE_TEST_PG_ADMIN'),'Set the disposable loopback PostgreSQL fixture URI')
class PostgresAuditOutboxTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import asyncpg
        uri=os.environ['MAPLE_TEST_PG_ADMIN']; parsed=urlsplit(uri)
        if (parsed.scheme not in ('postgres','postgresql') or parsed.hostname!='127.0.0.1'
                or parsed.username!='postgres' or parsed.path!='/maple_audit_fixture'
                or parsed.query!='sslmode=disable' or parsed.port is None):
            raise ValueError('A dedicated loopback PostgreSQL fixture administrator is required')
        self.admin=await asyncpg.connect(uri)
        self.owner=self.outbox=self.server=None; self.created_role=self.created_db=False
        suffix=uuid.uuid4().hex
        self.database='maple_outbox_fixture_'+suffix; self.role='maple_outbox_writer_'+suffix
        self.addAsyncCleanup(self._cleanup_postgres)
        await self.admin.execute(f'CREATE ROLE "{self.role}" LOGIN PASSWORD \'fixture-password\'')
        self.created_role=True
        await self.admin.execute(f'CREATE DATABASE "{self.database}"')
        self.created_db=True
        self.owner=await asyncpg.connect(uri,database=self.database)
        migration=(Path(__file__).resolve().parents[1]/'config'/'audit-outbox-postgres.sql').read_text()
        await self.owner.execute(migration)
        await self.owner.execute(f'''
            GRANT USAGE ON SCHEMA maple_audit_outbox TO "{self.role}";
            GRANT SELECT,INSERT ON ALL TABLES IN SCHEMA maple_audit_outbox TO "{self.role}";
            GRANT UPDATE(state,remote_sequence) ON maple_audit_outbox.observations TO "{self.role}";
            GRANT USAGE ON ALL SEQUENCES IN SCHEMA maple_audit_outbox TO "{self.role}";
        ''')
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.secret=self.root/'postgres-uri'
        self.secret.write_text(f'postgresql://{self.role}:fixture-password@127.0.0.1:{parsed.port}/'
                               f'{self.database}?sslmode=disable',encoding='ascii')
        self.secret.chmod(0o600)
        self.path=self.root/'audit.sock'; self.memory=MemoryAudit()
        self.server=await CheckBoxAuditServer(AuditLatch(self.memory),peer_uid=os.getuid()).listen(self.path)
        self.client=CheckBoxAuditClient(self.path,peer_uid=os.getuid())
        self.outbox=await self._open()

    async def _cleanup_postgres(self):
        if self.outbox is not None: await self.outbox.close()
        if self.server is not None: self.server.close(); await self.server.wait_closed()
        if self.owner is not None: await self.owner.close()
        try:
            if self.created_db: await self.admin.execute(f'DROP DATABASE "{self.database}"')
            if self.created_role: await self.admin.execute(f'DROP ROLE "{self.role}"')
        finally: await self.admin.close()

    async def _open(self,client=None):
        return await PostgresAuditOutbox.open(self.secret,client or self.client,allow_insecure_loopback_fixture=True)

    async def test_import_stopped_sqlite_outbox_keeps_uncertain_and_confirmed_observations(self):
        import sqlite3
        import asyncpg

        from maple.checkbox_audit_outbox import CheckBoxAuditOutbox
        from scripts.migrate_sqlite_audit_outbox import import_snapshot

        confirmed = b'confirmed review\0\xff'
        pending = b'unconfirmed effect\0\xfe'
        legacy = CheckBoxAuditOutbox(self.root/'legacy', self.client)
        try:
            remote_sequence = await legacy.record('review_decision', confirmed)
            self.server.close()
            await self.server.wait_closed()
            with self.assertRaises(CheckBoxAuditUnavailable):
                await legacy.record('effect_result', pending)
        finally:
            await legacy.close()

        source_file = self.root/'legacy'/'checkbox-audit-outbox.sqlite3'
        snapshot = self.root/'outbox-backup.sqlite3'
        snapshot.touch(mode=0o600)
        source = sqlite3.connect(source_file)
        backup = sqlite3.connect(snapshot)
        try:
            source.backup(backup)
        finally:
            backup.close()
            source.close()
        snapshot_bytes = snapshot.read_bytes()

        async def migrate(socket_path=self.path):
            return await import_snapshot(self.owner, snapshot, socket_path=socket_path, peer_uid=os.getuid())

        with self.assertRaises(BlockingIOError):
            await migrate()
        await self.outbox.close()
        self.outbox = None
        await self.owner.execute('DELETE FROM maple_audit_outbox.binding')
        with self.assertRaisesRegex(ValueError, 'another trusted endpoint'):
            await migrate(self.root/'different.sock')

        await self.owner.execute(
            'ALTER TABLE maple_audit_outbox.observations ADD CONSTRAINT fixture_interruption CHECK(sequence<2)'
        )
        with self.assertRaises(asyncpg.CheckViolationError):
            await migrate()
        self.assertEqual(await self.owner.fetchval('SELECT count(*) FROM maple_audit_outbox.binding'), 0)
        self.assertEqual(await self.owner.fetchval('SELECT count(*) FROM maple_audit_outbox.observations'), 0)
        await self.owner.execute('ALTER TABLE maple_audit_outbox.observations DROP CONSTRAINT fixture_interruption')
        before = list(self.memory.records)
        self.assertEqual(await migrate(), {'pending': 1, 'delivered': 1})
        self.assertEqual(self.memory.records, before)
        self.assertEqual(snapshot.read_bytes(), snapshot_bytes)
        rows = await self.owner.fetch('SELECT * FROM maple_audit_outbox.observations ORDER BY sequence')
        self.assertEqual([tuple(row) for row in rows], [
            (1, 'review_decision', confirmed, 'delivered', remote_sequence),
            (2, 'effect_result', pending, 'pending', None),
        ])
        with self.assertRaisesRegex(ValueError, 'empty and unbound'):
            await migrate()

        self.outbox = await self._open()
        with self.assertRaises(CheckBoxAuditUnavailable):
            await self.outbox.flush()
        await self._reopen()
        await self._restart_server(AuditLatch(self.memory))
        self.assertEqual(await self.outbox.flush(), 1)
        self.assertEqual(await self.outbox.flush(), 0)
        await self.outbox.record('next_observation', b'next')
        rows = await self.owner.fetch('SELECT sequence,state FROM maple_audit_outbox.observations ORDER BY sequence')
        self.assertEqual([tuple(row) for row in rows], [(1, 'delivered'), (2, 'delivered'), (3, 'delivered')])
        self.assertEqual(
            [(item['kind'], base64.b64decode(item['raw_base64'])) for item in self.observations()],
            [('review_decision', confirmed), ('effect_result', pending), ('next_observation', b'next')],
        )

    async def test_standalone_collector_drains_postgres_audit_after_restart(self):
        from maple.worker_events import WorkerEventServer
        from test_worker_events import Worker

        await self.outbox.close()
        self.outbox=None
        await self.owner.execute((Path(__file__).resolve().parents[1]/'config'/'worker-events-postgres.sql').read_text())
        await self.owner.execute(f'''
            GRANT USAGE ON SCHEMA maple_worker_events TO "{self.role}";
            GRANT SELECT,INSERT ON ALL TABLES IN SCHEMA maple_worker_events TO "{self.role}";
            GRANT UPDATE(processed) ON maple_worker_events.events TO "{self.role}";
            GRANT USAGE ON ALL SEQUENCES IN SCHEMA maple_worker_events TO "{self.role}";
        ''')
        worker=Worker()
        event_socket=self.root/'events.sock'
        source=WorkerEventServer(worker)
        server=await source.listen(event_socket)
        process=None

        async def start():
            return await asyncio.create_subprocess_exec(
                sys.executable,'-m','scripts.run_event_collector','--event-socket',str(event_socket),
                '--principal','owner@example.org','--inbox-postgres-secret-file',str(self.secret),
                '--postgres-audit-socket',str(self.path),'--audit-peer-uid',str(os.getuid()),
                '--audit-outbox-postgres-secret-file',str(self.secret),'--allow-loopback-fixture',
                stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,
            )

        async def await_observations(count):
            async with asyncio.timeout(10):
                while await self.owner.fetchval('SELECT count(*) FROM maple_worker_events.events')<count:
                    if process.returncode is not None:
                        _,error=await process.communicate()
                        self.fail(f'Collector exited early: {error!r}')
                    await asyncio.sleep(.02)

        try:
            process=await start()
            worker.events.put_nowait(('turn/started',{'turn':{'id':'first'}}))
            await await_observations(1)
            self.server.close()
            await self.server.wait_closed()
            worker.events.put_nowait(('turn/started',{'turn':{'id':'after-outage'}}))
            self.assertNotEqual(await asyncio.wait_for(process.wait(),10),0)
            await process.communicate()
            self.assertGreater(await self.owner.fetchval(
                "SELECT count(*) FROM maple_audit_outbox.observations WHERE state='pending'"),0)
            self.assertEqual(await self.owner.fetchval('SELECT count(*) FROM maple_worker_events.events'),1)

            await self._restart_server(AuditLatch(self.memory))
            process=await start()
            await await_observations(2)
            process.terminate()
            self.assertEqual(await asyncio.wait_for(process.wait(),10),0)
            await process.communicate()
            self.outbox=await self._open()
            self.assertEqual(await self.outbox.flush(),0)
            facts=await self.owner.fetch(
                "SELECT kind,state FROM maple_audit_outbox.observations WHERE kind='worker_event_response'")
            self.assertTrue(facts and all(row['state']=='delivered' for row in facts))
            self.assertFalse(list(self.root.rglob('audit.sqlite3')))
        finally:
            if process is not None and process.returncode is None:
                process.terminate()
                await asyncio.wait_for(process.communicate(),10)
            server.close()
            await server.wait_closed()

    async def test_collector_heartbeat_reuses_confirmed_probe_audit(self):
        from maple.collector_health import serve
        from maple.collector_watch import watch
        from maple.worker_events import WorkerEventClient
        event=self.root/'events.sock'; health=self.root/'health.sock'
        async def peer(reader,writer):
            try:
                self.assertEqual(json.loads(await _read(reader)),{'operation':'probe'})
                await _write(writer,b'{"ready":true}')
            finally:
                writer.close(); await writer.wait_closed()
        server=await asyncio.start_unix_server(peer,path=str(event))
        audit=AuditLatch(self.outbox); source=WorkerEventClient(event,audit,principal='owner@example.org')
        stop=asyncio.Event(); ready=asyncio.Event(); storage=asyncio.Event(); connected=asyncio.Event()
        admission=asyncio.Event(); admission.set()
        collector=asyncio.create_task(serve(source,audit,path=health,state_directory=self.root/'health-state',
            peer_uid=os.getuid(),socket_gid=os.getgid(),stop=stop,ready=ready,interval=.02,probe_timeout=1))
        watcher=None
        try:
            await asyncio.wait_for(ready.wait(),5)
            watcher=asyncio.create_task(watch(health,peer_uid=os.getuid(),storage_ready=storage,
                connected=connected,admission=admission,heartbeat_timeout=1,startup_timeout=5))
            await asyncio.wait_for(connected.wait(),5)
            async with asyncio.timeout(10):
                while await self.owner.fetchval("SELECT count(*) FROM maple_audit_outbox.observations "
                                                "WHERE kind='worker_event_response'")<30:
                    await asyncio.sleep(.02)
            counts=await self.owner.fetch('SELECT kind,count(*) AS n FROM maple_audit_outbox.observations '
                                          'GROUP BY kind ORDER BY kind')
            counts={row['kind']:row['n'] for row in counts}
            total=await self.owner.fetchval('SELECT pg_total_relation_size(\'maple_audit_outbox.observations\')')
            print('collector_storage_fixture',counts,'relation_bytes',total,flush=True)
            self.assertEqual(counts.get('worker_event_request',0),0)
            self.assertGreaterEqual(counts.get('worker_event_response',0),30)
            self.assertEqual(counts.get('collector_health_heartbeat',0),0)
            self.assertTrue(connected.is_set()); self.assertTrue(admission.is_set())

            # Losing the actual audit endpoint still fences the Sandbox; the
            # unconfirmed PostgreSQL observation remains available for replay.
            self.server.close(); await self.server.wait_closed()
            stopped=await asyncio.wait_for(asyncio.gather(collector,watcher,return_exceptions=True),8)
            self.assertTrue(any(isinstance(value,Exception) for value in stopped))
            self.assertFalse(connected.is_set()); self.assertFalse(admission.is_set())
            self.assertTrue(audit.failed); self.assertTrue(self.outbox.failed)
            self.assertGreater(await self.owner.fetchval("SELECT count(*) FROM maple_audit_outbox.observations "
                                                        "WHERE state='pending'"),0)

            await self._restart_server(AuditLatch(self.memory)); await self._reopen()
            audit=AuditLatch(self.outbox); source=WorkerEventClient(event,audit,principal='owner@example.org')
            stop=asyncio.Event(); ready=asyncio.Event(); storage=asyncio.Event(); connected=asyncio.Event()
            admission=asyncio.Event(); admission.set()
            collector=asyncio.create_task(serve(source,audit,path=health,state_directory=self.root/'health-state',
                peer_uid=os.getuid(),socket_gid=os.getgid(),stop=stop,ready=ready,interval=.02,probe_timeout=1))
            await asyncio.wait_for(ready.wait(),5)
            watcher=asyncio.create_task(watch(health,peer_uid=os.getuid(),storage_ready=storage,
                connected=connected,admission=admission,heartbeat_timeout=1,startup_timeout=5))
            await asyncio.wait_for(connected.wait(),5)
            self.assertTrue(admission.is_set())
            self.assertEqual(await self.owner.fetchval("SELECT count(*) FROM maple_audit_outbox.observations "
                                                       "WHERE state='pending'"),0)
        finally:
            stop.set()
            for task in (collector,watcher):
                if task is not None and not task.done(): task.cancel()
            await asyncio.gather(*(task for task in (collector,watcher) if task is not None),return_exceptions=True)
            server.close(); await server.wait_closed()

    async def test_stalled_remote_audit_fences_postgres_backed_watchdog(self):
        from maple.collector_health import serve
        from maple.collector_watch import CollectorHeartbeatTimeout, watch
        from maple.worker_events import WorkerEventClient
        class StalledAudit(MemoryAudit):
            def __init__(self):
                super().__init__(); self.block=False; self.started=asyncio.Event(); self.release=asyncio.Event()
            async def record(self,kind,raw):
                if self.block and kind=='checkbox_observation':
                    self.started.set(); await self.release.wait()
                return await super().record(kind,raw)
        remote=StalledAudit(); await self._restart_server(AuditLatch(remote))
        event=self.root/'events.sock'; health=self.root/'health.sock'
        async def peer(reader,writer):
            try: await _read(reader); await _write(writer,b'{"ready":true}')
            finally: writer.close(); await writer.wait_closed()
        server=await asyncio.start_unix_server(peer,path=str(event))
        audit=AuditLatch(self.outbox); source=WorkerEventClient(event,audit,principal='owner@example.org')
        stop=asyncio.Event(); ready=asyncio.Event(); storage=asyncio.Event(); connected=asyncio.Event()
        admission=asyncio.Event(); admission.set()
        collector=asyncio.create_task(serve(source,audit,path=health,state_directory=self.root/'health-state',
            peer_uid=os.getuid(),socket_gid=os.getgid(),stop=stop,ready=ready,interval=.02,probe_timeout=1))
        watcher=None
        try:
            await asyncio.wait_for(ready.wait(),5)
            watcher=asyncio.create_task(watch(health,peer_uid=os.getuid(),storage_ready=storage,
                connected=connected,admission=admission,heartbeat_timeout=.8,startup_timeout=5))
            await asyncio.wait_for(connected.wait(),5); remote.block=True
            await asyncio.wait_for(remote.started.wait(),5)
            with self.assertRaises(CollectorHeartbeatTimeout): await asyncio.wait_for(watcher,5)
            self.assertFalse(connected.is_set()); self.assertFalse(admission.is_set())
            self.assertGreater(await self.owner.fetchval("SELECT count(*) FROM maple_audit_outbox.observations "
                                                        "WHERE state='pending'"),0)
        finally:
            remote.release.set(); stop.set()
            for task in (collector,watcher):
                if task is not None and not task.done(): task.cancel()
            await asyncio.gather(*(task for task in (collector,watcher) if task is not None),return_exceptions=True)
            server.close(); await server.wait_closed()

    async def _restart_server(self,audit):
        self.server.close(); await self.server.wait_closed(); self.path.unlink()
        self.server=await CheckBoxAuditServer(audit,peer_uid=os.getuid()).listen(self.path)

    async def _reopen(self):
        await self.outbox.close(); self.outbox=await self._open()

    def observations(self):
        return [json.loads(raw) for kind,raw in self.memory.records if kind=='checkbox_observation']

    async def test_confirmed_bytes_and_immutable_queue(self):
        import asyncpg
        raw=b'original\0\xff'
        sequence=await self.outbox.record('fixture_event',raw)
        row=await self.owner.fetchrow('SELECT kind,raw,state,remote_sequence FROM maple_audit_outbox.observations')
        self.assertEqual((row['kind'],bytes(row['raw']),row['state'],row['remote_sequence']),
                         ('fixture_event',raw,'delivered',sequence))
        self.assertEqual(base64.b64decode(self.observations()[0]['raw_base64']),raw)
        with self.assertRaises(asyncpg.InsufficientPrivilegeError):
            await self.outbox.connection.execute('DELETE FROM maple_audit_outbox.observations')
        with self.assertRaises(asyncpg.InsufficientPrivilegeError):
            await self.outbox.connection.execute("UPDATE maple_audit_outbox.observations SET raw='changed'")

    async def test_unconfirmed_delivery_replays_after_reopen_and_can_duplicate(self):
        class Failure:
            async def record(_,kind,raw):
                if kind=='checkbox_audit_result': raise OSError('fixture acknowledgement failure')
                return await self.memory.record(kind,raw)
        await self._restart_server(AuditLatch(Failure()))
        with self.assertRaises(CheckBoxAuditUnavailable): await self.outbox.record('fixture_event',b'exact')
        self.assertTrue(self.outbox.failed)
        self.assertEqual(await self.owner.fetchval('SELECT state FROM maple_audit_outbox.observations'),'pending')
        await self._reopen(); await self._restart_server(AuditLatch(self.memory))
        self.assertEqual(await self.outbox.flush(),1)
        self.assertEqual([base64.b64decode(item['raw_base64']) for item in self.observations()],[b'exact',b'exact'])

    async def test_failed_canonical_append_replays_the_retained_post_effect_observation(self):
        class Failure:
            async def record(_,kind,raw):
                if kind=='checkbox_observation': raise OSError('fixture append failure')
                return await self.memory.record(kind,raw)
        await self._restart_server(AuditLatch(Failure()))
        raw=b'external effect outcome\0\xff'
        with self.assertRaises(CheckBoxAuditUnavailable): await self.outbox.record('effect_result',raw)
        row=await self.owner.fetchrow('SELECT kind,raw,state FROM maple_audit_outbox.observations')
        self.assertEqual((row['kind'],bytes(row['raw']),row['state']),('effect_result',raw,'pending'))
        self.assertEqual(self.observations(),[])
        await self._reopen(); await self._restart_server(AuditLatch(self.memory))
        self.assertEqual(await self.outbox.flush(),1)
        self.assertEqual(base64.b64decode(self.observations()[0]['raw_base64']),raw)

    async def test_large_pending_review_observation_replays_after_restart(self):
        class Failure:
            async def record(_,kind,raw):
                if kind=='checkbox_observation': raise OSError('fixture append failure')
                return await self.memory.record(kind,raw)
        await self._restart_server(AuditLatch(Failure()))
        raw=(bytes(range(256))*3089)[:790549]
        with self.assertRaises(CheckBoxAuditUnavailable):
            await self.outbox.record('checkbox_transport_request',raw)
        row=await self.owner.fetchrow('SELECT kind,raw,state FROM maple_audit_outbox.observations')
        self.assertEqual((row['kind'],bytes(row['raw']),row['state']),
                         ('checkbox_transport_request',raw,'pending'))
        await self._reopen(); await self._restart_server(AuditLatch(self.memory))
        self.assertEqual(await self.outbox.flush(),1)
        row=await self.owner.fetchrow('SELECT state,remote_sequence FROM maple_audit_outbox.observations')
        self.assertEqual(row['state'],'delivered')
        self.assertGreater(row['remote_sequence'],0)
        self.assertEqual(base64.b64decode(self.observations()[0]['raw_base64']),raw)

    async def _audit_journal(self):
        writer=urlsplit(os.environ['MAPLE_TEST_PG_WRITER'])
        admin=urlsplit(os.environ['MAPLE_TEST_PG_ADMIN'])
        if (writer.scheme not in ('postgres','postgresql') or writer.hostname!='127.0.0.1'
                or writer.username!='maple_audit_writer' or writer.path!='/maple_audit_fixture'
                or writer.query!='sslmode=disable' or writer.port!=admin.port):
            raise ValueError('A dedicated loopback audit writer is required')
        secret=self.root/'audit-writer-uri'
        secret.write_text(os.environ['MAPLE_TEST_PG_WRITER'],encoding='ascii'); secret.chmod(0o600)
        journal=await CheckBoxPostgresAudit.open(secret,allow_insecure_loopback_fixture=True)
        self.addAsyncCleanup(journal.close)
        return journal

    @unittest.skipUnless(os.environ.get('MAPLE_TEST_PG_WRITER'),'Set the disposable audit writer URI')
    async def test_failed_receipt_rolls_back_pair_and_preserves_pending_bytes(self):
        journal=await self._audit_journal()
        await self._restart_server(AuditLatch(journal))
        raw=b'confirmed effect\0\xff'
        before=await self.admin.fetchval('SELECT COALESCE(MAX(sequence),0) FROM maple_checkbox_audit.observations')
        await self.admin.execute("""ALTER TABLE maple_checkbox_audit.observations
            ADD CONSTRAINT reject_receipt CHECK (kind <> 'checkbox_audit_result') NOT VALID""")
        try:
            with self.assertRaises(CheckBoxAuditUnavailable):
                await self.outbox.record('effect_result',raw)
            self.assertTrue(journal.failed)
            self.assertEqual(await self.admin.fetchval(
                "SELECT count(*) FROM maple_checkbox_audit.observations WHERE sequence>$1",before),0)
            row=await self.owner.fetchrow("SELECT state,raw FROM maple_audit_outbox.observations "
                                          "WHERE kind='effect_result'")
            self.assertEqual((row['state'],row['raw']),('pending',raw))
        finally:
            await self.admin.execute("ALTER TABLE maple_checkbox_audit.observations DROP CONSTRAINT reject_receipt")
        await self._reopen()
        await self._restart_server(AuditLatch(await self._audit_journal()))
        await self.outbox.flush()
        row=await self.owner.fetchrow("SELECT state,remote_sequence FROM maple_audit_outbox.observations "
                                     "WHERE kind='effect_result'")
        self.assertEqual(row['state'],'delivered')
        saved=await self.admin.fetchval("SELECT raw FROM maple_checkbox_audit.observations WHERE sequence=$1",
                                        row['remote_sequence'])
        self.assertEqual(base64.b64decode(json.loads(saved)['raw_base64']),raw)

    @unittest.skipUnless(os.environ.get('MAPLE_TEST_PG_WRITER'),'Set the disposable audit writer URI')
    async def test_postgres_canonical_append_survives_lost_acknowledgement(self):
        journal=await self._audit_journal()
        class Failure:
            async def record(_,kind,raw):
                if kind=='checkbox_audit_result': raise OSError('fixture acknowledgement failure')
                return await journal.record(kind,raw)
        raw=b'confirmed external effect\0\xff'
        before=await self.admin.fetchval('SELECT COALESCE(MAX(sequence),0) FROM maple_checkbox_audit.observations')
        try:
            await self._restart_server(AuditLatch(Failure()))
            with self.assertRaises(CheckBoxAuditUnavailable): await self.outbox.record('effect_result',raw)
            self.assertEqual(await self.owner.fetchval('SELECT state FROM maple_audit_outbox.observations'),'pending')
            await self._reopen(); await self._restart_server(AuditLatch(journal))
            self.assertEqual(await self.outbox.flush(),1)
            rows=await self.admin.fetch('SELECT kind,raw FROM maple_checkbox_audit.observations '
                                        'WHERE sequence>$1 ORDER BY sequence',before)
            captured=[json.loads(bytes(row['raw'])) for row in rows if row['kind']=='checkbox_observation']
            self.assertEqual([item['kind'] for item in captured],['effect_result','effect_result'])
            self.assertEqual([base64.b64decode(item['raw_base64']) for item in captured],[raw,raw])
            self.assertNotIn('checkbox_audit_request',[row['kind'] for row in rows])
        finally:
            self.server.close(); await self.server.wait_closed(); self.server=None

    async def test_unconfirmed_disclosure_chunk_replays_without_false_completion_or_effect(self):
        from maple.mediation import Mediator
        from test_mediation import CheckBox, Executor, Loader
        class Failure:
            chunk=False
            async def record(inner,kind,raw):
                if kind=='checkbox_observation' and json.loads(raw)['kind']=='model_disclosure_chunk':
                    inner.chunk=True
                    return await self.memory.record(kind,raw)
                if kind=='checkbox_audit_result' and inner.chunk:
                    raise OSError('fixture lost chunk acknowledgement')
                return await self.memory.record(kind,raw)
        await self._restart_server(AuditLatch(Failure()))
        audit=AuditLatch(self.outbox); checkbox=CheckBox(); executor=Executor()
        def mediator(current):
            return Mediator(current,Loader(current),checkbox,executor,model_context=True,
                            model_ingress_id='fixture-ingress',model_audit_capture='raw-v1')
        request=b'x'*70000
        with self.assertRaises(CheckBoxAuditUnavailable):
            await mediator(audit).handle(principal='alice@example.org',request=request)
        self.assertEqual(checkbox.material,[]); self.assertEqual(executor.material,[])
        self.assertTrue(self.outbox.failed)
        self.assertEqual(await self.owner.fetchval("SELECT count(*) FROM maple_audit_outbox.observations "
                                                   "WHERE kind='model_disclosure_chunk' AND state='pending'"),1)
        await self._reopen(); await self._restart_server(AuditLatch(self.memory))
        await self.outbox.flush()
        observations=self.observations()
        chunks=[json.loads(base64.b64decode(item['raw_base64'])) for item in observations
                if item['kind']=='model_disclosure_chunk']
        self.assertEqual(len(chunks),2); self.assertEqual(chunks[0],chunks[1])
        self.assertFalse(any(item['kind']=='model_disclosure_complete' for item in observations))
        resumed=await mediator(AuditLatch(self.outbox)).handle(principal='alice@example.org',request=request)
        self.assertTrue(resumed.decision); self.assertEqual(len(executor.material),1)
        observations=self.observations()
        complete=[json.loads(base64.b64decode(item['raw_base64'])) for item in observations
                  if item['kind']=='model_disclosure_complete']
        self.assertEqual(len(complete),1); self.assertEqual(complete[0]['request_id'],resumed.request_id)
        self.assertNotEqual(chunks[0]['request_id'],resumed.request_id)

    async def test_partial_ack_is_preserved_and_replayed(self):
        self.server.close(); await self.server.wait_closed(); self.path.unlink()
        async def interrupted(reader,writer):
            await _read(reader); writer.write(struct.pack('!I',20)+b'partial'); await writer.drain()
            writer.close(); await writer.wait_closed()
        self.server=await asyncio.start_unix_server(interrupted,path=str(self.path))
        with self.assertRaises(CheckBoxAuditUnavailable): await self.outbox.record('fixture_event',b'exact')
        rows=await self.owner.fetch('SELECT kind,raw,state FROM maple_audit_outbox.observations ORDER BY sequence')
        self.assertEqual([(row['kind'],bytes(row['raw']),row['state']) for row in rows],
            [('fixture_event',b'exact','pending'),('checkbox_audit_ack_unconfirmed',
             struct.pack('!I',20)+b'partial','pending')])
        await self._reopen(); await self._restart_server(AuditLatch(self.memory))
        self.assertEqual(await self.outbox.flush(),2)
        self.assertEqual([item['kind'] for item in self.observations()],
                         ['fixture_event','checkbox_audit_ack_unconfirmed'])

    async def test_cancellation_preserves_partial_ack(self):
        from unittest.mock import patch
        self.server.close(); await self.server.wait_closed(); self.path.unlink()
        observed=asyncio.Event(); release=asyncio.Event(); collected=bytearray()
        async def interrupted(reader,writer):
            try:
                await _read(reader); writer.write(struct.pack('!I',20)+b'partial'); await writer.drain()
                await release.wait()
            finally: writer.close(); await writer.wait_closed()
        self.server=await asyncio.start_unix_server(interrupted,path=str(self.path))
        original_open=asyncio.open_unix_connection
        async def observing_open(*args,**kwargs):
            reader,writer=await original_open(*args,**kwargs)
            class ObservedReader:
                async def read(_,size):
                    data=await reader.read(size); collected.extend(data)
                    if bytes(collected)==struct.pack('!I',20)+b'partial': observed.set()
                    return data
            return ObservedReader(),writer
        task=None
        try:
            with patch('maple.checkbox_audit.asyncio.open_unix_connection',side_effect=observing_open):
                task=asyncio.create_task(self.outbox.record('fixture_event',b'exact'))
                await asyncio.wait_for(observed.wait(),5)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError): await task
                rows=await self.owner.fetch('SELECT kind,raw,state FROM maple_audit_outbox.observations ORDER BY sequence')
                self.assertEqual([(row['kind'],bytes(row['raw']),row['state']) for row in rows],
                    [('fixture_event',b'exact','pending'),('checkbox_audit_ack_unconfirmed',
                     struct.pack('!I',20)+b'partial','pending')])
        finally:
            release.set()
            if task is not None:
                if not task.done(): task.cancel()
                await asyncio.gather(task,return_exceptions=True)

    async def test_binding_and_exclusive_owner_are_enforced(self):
        with self.assertRaises(BlockingIOError): await self._open()
        await self.outbox.record('fixture_event',b'exact')
        await self.outbox.close(); self.outbox=None
        with self.assertRaises(ValueError):
            await self._open(CheckBoxAuditClient(self.root/'other.sock',peer_uid=os.getuid()))
        self.outbox=await self._open()
        self.client.path=str(self.root/'other.sock')
        with self.assertRaises(ValueError): await self.outbox.record('fixture_event',b'pending')
        self.client.path=str(self.path)
        await self._reopen()
        self.assertEqual(await self.outbox.flush(),1)

    async def test_killed_owner_replays_the_pending_observation(self):
        await self.outbox.close(); self.outbox=None
        self.server.close(); await self.server.wait_closed(); self.path.unlink()
        received=asyncio.Event(); release=asyncio.Event(); closed=asyncio.Event()
        async def blocked(reader,writer):
            try:
                await _read(reader); received.set(); await release.wait()
            finally:
                writer.close(); await writer.wait_closed(); closed.set()
        self.server=await asyncio.start_unix_server(blocked,path=str(self.path))
        code='''
import asyncio,os,sys
from maple.checkbox_audit import CheckBoxAuditClient
from maple.checkbox_audit_outbox_postgres import PostgresAuditOutbox
async def main():
    outbox=await PostgresAuditOutbox.open(sys.argv[1],CheckBoxAuditClient(sys.argv[2],peer_uid=os.getuid()),
                                           allow_insecure_loopback_fixture=True)
    await outbox.record('fixture_event',b'interrupted')
asyncio.run(main())
'''
        process=await asyncio.create_subprocess_exec(sys.executable,'-c',code,str(self.secret),str(self.path),
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        try: await asyncio.wait_for(received.wait(),10)
        finally:
            if process.returncode is None: process.kill()
            await asyncio.wait_for(process.communicate(),5)
            release.set()
            if received.is_set(): await asyncio.wait_for(closed.wait(),5)
        self.assertEqual(await self.owner.fetchval('SELECT state FROM maple_audit_outbox.observations'),'pending')
        await self._restart_server(AuditLatch(self.memory))
        async with asyncio.timeout(5):
            while self.outbox is None:
                try: self.outbox=await self._open()
                except BlockingIOError: await asyncio.sleep(.05)
        self.assertEqual(await self.outbox.flush(),1)
        self.assertEqual(base64.b64decode(self.observations()[0]['raw_base64']),b'interrupted')

    async def test_restricted_role_rejects_immutable_column_and_database_create(self):
        await self.outbox.close(); self.outbox=None
        await self.owner.execute(f'GRANT UPDATE(raw) ON maple_audit_outbox.observations TO "{self.role}"')
        with self.assertRaises(ValueError): await self._open()
        await self.owner.execute(f'REVOKE UPDATE(raw) ON maple_audit_outbox.observations FROM "{self.role}"')
        await self.admin.execute(f'GRANT CREATE ON DATABASE "{self.database}" TO "{self.role}"')
        with self.assertRaises(ValueError): await self._open()
        await self.admin.execute(f'REVOKE CREATE ON DATABASE "{self.database}" FROM "{self.role}"')
        self.outbox=await self._open()

    async def test_checkbox_service_uses_postgres_audit_outbox(self):
        from test_checkbox_service import MemoryAudit as ClientAudit
        from test_checkbox_whole_service import CheckBoxWholeServiceTest
        from maple.checkbox_service import serve
        from maple.checkbox_transport import CheckBoxClient
        from maple.mediation import ReviewMaterial
        from maple.request_binding import BoundRequest

        await self.outbox.close(); self.outbox=None
        fixture=CheckBoxWholeServiceTest('test_factory_builder_receives_service_audit')
        fixture.enterContext=self.enterContext
        await fixture.asyncSetUp()
        task=None; stop=asyncio.Event(); ready=asyncio.Event()
        try:
            audit=AuditLatch(ClientAudit()); review_socket=self.root/'review.sock'; state=self.root/'checkbox-state'
            args={**fixture.args,'state_directory':state,'review_socket':review_socket,'audit_socket':self.path,
                  'audit_peer_uid':os.getuid(),'audit_outbox_postgres_secret_file':self.secret,
                  'allow_insecure_loopback_fixture':True,'stop':stop,'ready':ready}
            task=asyncio.create_task(serve(**args))
            await asyncio.wait_for(ready.wait(),10)
            client=CheckBoxClient(review_socket,audit,peer_uid=os.getuid())
            reference=await client.load_current()
            bound=BoundRequest(b'fixture request',b'fixture reason','owner@example.org',
                               reference.revision,(),reference.digest())
            result=await client.review(ReviewMaterial('outbox-fixture',bound,reference,()))
            self.assertTrue(json.loads(result)['decision'])
            rows=await self.owner.fetch('SELECT kind,state FROM maple_audit_outbox.observations')
            self.assertIn(('checkbox_server_request','delivered'),[(row['kind'],row['state']) for row in rows])
            self.assertIn(('checkbox_server_response','delivered'),[(row['kind'],row['state']) for row in rows])
            self.assertFalse((state/'audit-outbox').exists())
        finally:
            stop.set()
            try:
                if task is not None: await asyncio.wait_for(task,10)
            finally:
                await fixture.asyncTearDown()
        self.outbox=await self._open()
        self.assertEqual(await self.outbox.flush(),0)

    async def test_stage_one_launcher_records_decision_in_postgres_outbox(self):
        from maple.checkbox_transport import CheckBoxClient, CheckBoxTransportError
        from maple.mediation import ReviewMaterial
        from maple.request_binding import BoundRequest

        await self.outbox.close()
        self.outbox=None
        state=self.root/'checkbox-state'
        socket=self.root/'review.sock'
        process=await asyncio.create_subprocess_exec(
            sys.executable,'-m','scripts.run_checkbox_service','--state-directory',str(state),
            '--review-socket',str(socket),'--audit-socket',str(self.path),'--inkbox-uid',str(os.getuid()),
            '--audit-outbox-postgres-secret-file',str(self.secret),'--allow-loopback-fixture',
            '--development-allow-all',stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,
        )
        try:
            async with asyncio.timeout(10):
                while not socket.exists():
                    if process.returncode is not None:
                        _,err=await process.communicate()
                        self.fail(f'CheckBox exited before it listened: {err!r}')
                    await asyncio.sleep(.02)
            client=CheckBoxClient(socket,AuditLatch(MemoryAudit()),peer_uid=os.getuid())
            rules=await client.load_current()
            bound=BoundRequest(b'fixture request',b'','owner@example.org',rules.revision,())
            decision=json.loads(await client.review(ReviewMaterial('fixture',bound,rules,())))
            self.assertTrue(decision['decision'])
            rows=await self.owner.fetch('SELECT kind,state FROM maple_audit_outbox.observations')
            self.assertIn(('development_allow_all_decision','delivered'),[tuple(row) for row in rows])
            records=self.observations()
            starts=[json.loads(base64.b64decode(row['raw_base64'])) for row in records
                    if row['kind']=='checkbox_service_start']
            self.assertEqual([row['reviewer_mode'] for row in starts],['development_allow_all'])
            self.assertFalse((state/'audit-outbox').exists())
            self.server.close()
            await self.server.wait_closed()
            with self.assertRaises(CheckBoxTransportError):
                await client.review(ReviewMaterial('audit-down',bound,rules,()))
            self.assertNotEqual(await asyncio.wait_for(process.wait(),10),0)
            self.assertGreater(await self.owner.fetchval(
                "SELECT count(*) FROM maple_audit_outbox.observations WHERE state='pending'"),0)
        finally:
            if process.returncode is None:
                process.terminate()
            await asyncio.wait_for(process.communicate(),10)
        await self._restart_server(AuditLatch(self.memory))
        self.outbox=await self._open()
        self.assertGreater(await self.outbox.flush(),0)
        self.assertEqual(await self.outbox.flush(),0)
