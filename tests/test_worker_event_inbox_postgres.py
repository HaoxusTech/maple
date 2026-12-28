"""Exercise PostgreSQL worker-event receipts against disposable databases."""

import asyncio
import hashlib
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
import unittest
from urllib.parse import urlsplit
import uuid

from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditServer
from maple.native_user_sessions import SlackConversation
from maple.worker_event_collector import WorkerEventCollector
from maple.worker_event_contract import CommandOutputLimitExceeded, EventConflict
from maple.worker_event_inbox import WorkerEventInbox
from maple.worker_event_inbox_postgres import PostgresWorkerEventInbox, WorkerInboxUnavailable
from maple.worker_events import WorkerEventServer
from maple.worker_inbox_migration import import_snapshot
from test_worker_events import Worker


class Audit:
    async def record(self,kind,raw): return 1


class Source:
    def __init__(self,audit,event):
        self.audit,self.principal,self.event=audit,'owner@example.org',event
        self.acks=[]; self.fail_ack=False
    async def next(self): return self.event
    async def ack(self,event_id):
        if self.fail_ack: raise OSError('fixture unconfirmed acknowledgement')
        self.acks.append(event_id)


def delta(event_id,text):
    return {'id':event_id,'event':{'type':'tool_activity','turn_id':'turn-1',
        'method':'item/commandExecution/outputDelta','params':{'threadId':'thread-1','turnId':'turn-1',
        'itemId':'command-1','delta':text}}}


def completion(event_id,text):
    return {'id':event_id,'event':{'type':'tool_activity','turn_id':'turn-1','method':'item/completed',
        'params':{'threadId':'thread-1','turnId':'turn-1','item':{'id':'command-1','type':'commandExecution',
        'command':'printf fixture','cwd':'/workspace','status':'completed','aggregatedOutput':text}}}}


@unittest.skipUnless(os.environ.get('MAPLE_TEST_PG_ADMIN'),'Set the disposable loopback PostgreSQL fixture URI')
class PostgresWorkerInboxTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import asyncpg
        uri=os.environ['MAPLE_TEST_PG_ADMIN']; parsed=urlsplit(uri)
        if (parsed.scheme not in ('postgres','postgresql') or parsed.hostname!='127.0.0.1'
                or parsed.username!='postgres' or parsed.path!='/maple_audit_fixture'
                or parsed.query!='sslmode=disable' or parsed.port is None):
            raise ValueError('A dedicated loopback PostgreSQL fixture administrator is required')
        self.admin=await asyncpg.connect(uri)
        self.owner=self.inbox=None; self.created_role=self.created_db=False
        suffix=uuid.uuid4().hex
        self.database='maple_worker_fixture_'+suffix; self.role='maple_worker_writer_'+suffix
        self.addAsyncCleanup(self._cleanup_postgres)
        await self.admin.execute(f'CREATE ROLE "{self.role}" LOGIN PASSWORD \'fixture-password\'')
        self.created_role=True
        await self.admin.execute(f'CREATE DATABASE "{self.database}"')
        self.created_db=True
        self.owner=await asyncpg.connect(uri,database=self.database)
        migration=(Path(__file__).resolve().parents[1]/'config'/'worker-events-postgres.sql').read_text()
        await self.owner.execute(migration)
        await self.owner.execute(f'''
            GRANT USAGE ON SCHEMA maple_worker_events TO "{self.role}";
            GRANT SELECT,INSERT ON ALL TABLES IN SCHEMA maple_worker_events TO "{self.role}";
            GRANT UPDATE(processed) ON maple_worker_events.events TO "{self.role}";
            GRANT USAGE ON ALL SEQUENCES IN SCHEMA maple_worker_events TO "{self.role}";
        ''')
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.secret=root/'postgres-uri'
        self.secret.write_text(f'postgresql://{self.role}:fixture-password@127.0.0.1:{parsed.port}/'
                               f'{self.database}?sslmode=disable',encoding='ascii')
        self.secret.chmod(0o600)
        self.audit=AuditLatch(Audit()); self.inbox=await self._open()

    async def _cleanup_postgres(self):
        if self.inbox is not None: await self.inbox.close()
        if self.owner is not None: await self.owner.close()
        try:
            if self.created_db: await self.admin.execute(f'DROP DATABASE "{self.database}"')
            if self.created_role: await self.admin.execute(f'DROP ROLE "{self.role}"')
        finally: await self.admin.close()

    async def _open(self,*,principal='owner@example.org',conversation=None):
        return await PostgresWorkerEventInbox.open(self.secret,self.audit,principal=principal,
                                                    conversation=conversation,
                                                    allow_insecure_loopback_fixture=True)

    async def test_standalone_collector_resumes_postgres_inbox_after_restart(self):
        await self.inbox.close()
        self.inbox=None
        root=self.secret.parent
        worker=Worker()
        source=WorkerEventServer(worker)
        config=Path(__file__).resolve().parents[1]/'config'
        await self.owner.execute((config/'audit-outbox-postgres.sql').read_text())
        await self.owner.execute(f'''
            GRANT USAGE ON SCHEMA maple_audit_outbox TO "{self.role}";
            GRANT SELECT,INSERT ON ALL TABLES IN SCHEMA maple_audit_outbox TO "{self.role}";
            GRANT UPDATE(state,remote_sequence) ON maple_audit_outbox.observations TO "{self.role}";
            GRANT USAGE ON ALL SEQUENCES IN SCHEMA maple_audit_outbox TO "{self.role}";
        ''')
        audit_path=root/'audit.sock'
        audit_server=await CheckBoxAuditServer(self.audit,peer_uid=os.getuid()).listen(audit_path)
        server=await source.listen(root/'event.sock')
        process=None
        received=[]
        try:
            for turn in ('first','second'):
                worker.events.put_nowait(('turn/started',{'turn':{'id':turn}}))
                process=await asyncio.create_subprocess_exec(sys.executable,'-m','scripts.run_event_collector',
                    '--event-socket',str(root/'event.sock'),'--postgres-audit-socket',str(audit_path),
                    '--audit-peer-uid',str(os.getuid()),'--audit-outbox-postgres-secret-file',str(self.secret),
                    '--inbox-postgres-secret-file',str(self.secret),'--allow-loopback-fixture',
                    '--principal','owner@example.org',stderr=asyncio.subprocess.PIPE)
                async with asyncio.timeout(10):
                    while source.last_ack is None or source.last_ack in received:
                        if process.returncode is not None:
                            self.fail((await process.stderr.read()).decode())
                        await asyncio.sleep(.01)
                received.append(source.last_ack)
                process.send_signal(signal.SIGTERM)
                await asyncio.wait_for(process.wait(),10)
                self.assertEqual(process.returncode,0)
        finally:
            if process is not None and process.returncode is None:
                process.kill()
                await process.wait()
            server.close()
            audit_server.close()
            await asyncio.gather(server.wait_closed(),audit_server.wait_closed())
        self.inbox=await self._open()
        events=await self.inbox.pending()
        self.assertEqual([event['id'] for event in events],received)
        self.assertEqual([event['event']['turn_id'] for event in events],['first','second'])
        self.assertLess(await self.inbox.position(received[0]),await self.inbox.position(received[1]))
        self.assertEqual((await self.owner.fetchval('SELECT count(*) FROM maple_worker_events.events')),2)

    async def test_import_sqlite_inbox_and_resume_at_retained_position(self):
        legacy=WorkerEventInbox(self.secret.parent/'legacy',self.audit,principal='owner@example.org')
        first=delta('d1','one ')
        second=delta('d2','two')
        final={'id':'final','event':{'type':'final_answer','turn_id':'turn-1','text':'answer'}}
        try:
            for event in (first,second,final):
                await legacy.receive(Source(self.audit,event))
            expected=legacy.claim_output_batch('d1',lambda _:True)
            self.assertEqual(expected['event_ids'],('d1','d2'))
            legacy.processed('d1')
            cursor=legacy.position('d1')
            legacy.db.execute("UPDATE sqlite_sequence SET seq=9 WHERE name='events'")
        finally:
            legacy.close()
        snapshot=legacy.directory/'worker-events.sqlite3'
        source=snapshot.read_bytes()
        with self.assertRaises(BlockingIOError):
            await import_snapshot(self.owner,snapshot,principal='owner@example.org')
        await self.inbox.close()
        self.inbox=None
        await self.owner.execute('DELETE FROM maple_worker_events.identity')
        counts=await import_snapshot(self.owner,snapshot,principal='owner@example.org')
        self.assertEqual(counts,{'events':3,'output_batches':1,'output_batch_members':2})
        self.assertEqual(snapshot.read_bytes(),source)
        self.inbox=await self._open()
        self.assertEqual(await self.inbox.position('d1'),cursor)
        self.assertEqual(await self.inbox.pending(),[second,final])
        self.assertEqual(await self.inbox.output_batch('d2'),expected)
        self.assertTrue(await self.inbox.has_final('turn-1'))
        duplicate=Source(self.audit,first)
        await self.inbox.receive(duplicate)
        self.assertEqual(duplicate.acks,['d1'])
        following=completion('later','one two')
        await self.inbox.receive(Source(self.audit,following))
        self.assertEqual(await self.inbox.position('later'),10)
        await self.inbox.close()
        self.inbox=await self._open()
        self.assertEqual(await self.inbox.pending(),[second,final,following])

    async def test_web_reader_observation_matches_turn_url_and_final_position(self):
        url='https://example.org/filing'
        event=completion('before','HTTP 200')
        event['event']['params']['item'].update(command=f"/bin/bash -lc 'maple-web read {url}'",exitCode=0)
        final={'id':'end','event':{'type':'final_answer','turn_id':'turn-1','text':'answer'}}
        await self.inbox.receive(Source(self.audit,event))
        await self.inbox.receive(Source(self.audit,final))
        position=await self.inbox.position('end')
        self.assertEqual(await self.inbox.observed_web_read_command('turn-1',position,url),f'maple-web read {url}')
        self.assertFalse(await self.inbox.observed_web_read_command('turn-2',position,url))
        self.assertFalse(await self.inbox.observed_web_read_command('turn-1',position,'https://example.org/other'))
        self.assertFalse(await self.inbox.observed_web_read_command('turn-1',await self.inbox.position('before'),url))

    async def test_principals_keep_identical_worker_ids_separate_across_restart(self):
        await self.inbox.close(); self.inbox=None
        self.inbox=await self._open(principal='slack:T1:U1')
        other=await self._open(principal='slack:T1:U2')
        event={'id':'one','event':{'type':'final_answer','turn_id':'turn-1','text':'first'}}
        other_event={'id':'one','event':{'type':'final_answer','turn_id':'turn-1','text':'second'}}
        source=Source(self.audit,event); source.principal='slack:T1:U1'
        other_source=Source(self.audit,other_event); other_source.principal='slack:T1:U2'
        try:
            await asyncio.gather(self.inbox.receive(source),other.receive(other_source))
            self.assertEqual(await self.inbox.pending(),[event])
            self.assertEqual(await other.pending(),[other_event])
            with self.assertRaises(ValueError): await self.inbox.receive(other_source)
            await self.inbox.processed('one')
            self.assertEqual(await self.inbox.pending(),[])
            self.assertEqual(await other.pending(),[other_event])
        finally:
            await other.close()
        await self.inbox.close(); self.inbox=None
        self.inbox=await self._open(principal='slack:T1:U1')
        other=await self._open(principal='slack:T1:U2')
        try:
            self.assertEqual(await self.inbox.get('one'),event)
            self.assertEqual(await other.get_pending('one'),other_event)
        finally:
            await other.close()

    async def test_same_principal_conversations_keep_worker_events_separate_across_restart(self):
        first = SlackConversation('C123', '123.001')
        second = SlackConversation('C123', '123.002')
        legacy = delta('d1', 'legacy')
        await self.inbox.receive(Source(self.audit, legacy))
        left = await self._open(conversation=first)
        right = await self._open(conversation=second)
        try:
            with self.assertRaises(BlockingIOError):
                await self._open(conversation=first)
            final={'id':'first-final','event':{'type':'final_answer','turn_id':'first-turn','text':'First answer'}}
            final_source=Source(self.audit,final)
            final_source.conversation=first
            await left.receive(final_source)
            self.assertTrue(await left.has_pending_replies())
            self.assertFalse(await right.has_pending_replies())
            self.assertFalse(await self.inbox.has_pending_replies())
            await left.processed('first-final')
            for index, (left_text, right_text) in enumerate((('first ', 'second '), ('root', 'root')), 1):
                left_source = Source(self.audit, delta(f'd{index}', left_text))
                right_source = Source(self.audit, delta(f'd{index}', right_text))
                left_source.conversation = first
                right_source.conversation = second
                with self.assertRaises(ValueError):
                    await left.receive(right_source)
                self.assertEqual(right_source.acks, [])
                await asyncio.gather(left.receive(left_source), right.receive(right_source))
            left_batch = await left.claim_output_batch('d1', lambda _: True)
            right_batch = await right.claim_output_batch('d1', lambda _: True)
            self.assertEqual(left_batch['text'], 'first root')
            self.assertEqual(right_batch['text'], 'second root')
            await left.processed_many(left_batch['event_ids'])
            self.assertEqual(await left.pending(), [])
            self.assertEqual(len(await right.pending()), 2)
            self.assertEqual(await self.inbox.pending(), [legacy])
        finally:
            await left.close()
            await right.close()
        reopened = await self._open(conversation=second)
        try:
            self.assertEqual((await reopened.output_batch('d2'))['text'], 'second root')
            self.assertEqual(len(await reopened.pending()), 2)
        finally:
            await reopened.close()

    async def test_output_batches_are_scoped_when_ids_and_turns_collide(self):
        other=await self._open(principal='other@example.org')
        try:
            for owner_event,other_event in ((delta('d1','one '),delta('d1','two ')),
                                            (delta('d2','owner'),delta('d2','other'))):
                await self.inbox.receive(Source(self.audit,owner_event))
                source=Source(self.audit,other_event); source.principal='other@example.org'
                await other.receive(source)
            first=await self.inbox.claim_output_batch('d1',lambda _:True)
            second=await other.claim_output_batch('d1',lambda _:True)
            self.assertEqual(first['text'],'one owner')
            self.assertEqual(second['text'],'two other')
            self.assertEqual((await self.inbox.output_batch('d2'))['text'],'one owner')
            self.assertEqual((await other.output_batch('d2'))['text'],'two other')
            await self.inbox.processed_many(first['event_ids'])
            self.assertEqual(len(await other.pending()),2)
        finally:
            await other.close()

    async def test_final_and_completion_lookups_are_scoped_by_principal(self):
        other=await self._open(principal='other@example.org')
        try:
            final={'id':'final','event':{'type':'final_answer','turn_id':'turn-1','text':'answer'}}
            await self.inbox.receive(Source(self.audit,final))
            self.assertTrue(await self.inbox.has_final('turn-1'))
            self.assertFalse(await other.has_final('turn-1'))
            completion={'id':'done','event':{'type':'turn/completed','turn_id':'turn-1','status':'completed'}}
            source=Source(self.audit,completion); source.principal='other@example.org'
            await other.receive(source)
            self.assertFalse(await self.inbox.has_completion('turn-1'))
            self.assertTrue(await other.has_completion('turn-1'))
        finally:
            await other.close()

    async def test_migration_preserves_legacy_events_and_requires_the_old_owner_to_stop(self):
        import asyncpg
        await self.inbox.close(); self.inbox=None
        await self.owner.execute('DROP SCHEMA maple_worker_events CASCADE')
        root=Path(__file__).resolve().parents[1]
        await self.owner.execute((root/'tests/fixtures/worker-events-legacy-postgres.sql').read_text())
        await self.owner.execute("INSERT INTO maple_worker_events.identity(singleton,principal) VALUES(true,'owner@example.org')")
        event=delta('d1','original')
        raw=json.dumps(event,ensure_ascii=True,allow_nan=False,sort_keys=True,separators=(',',':')).encode()
        key=hashlib.sha256(b'd1').digest()
        await self.owner.execute('INSERT INTO maple_worker_events.events(event_key,event_id,payload) VALUES($1,$2,$3)',
                                 key,b'd1',raw)
        await self.owner.execute('INSERT INTO maple_worker_events.output_batches(anchor_key,anchor) VALUES($1,$2)',key,b'd1')
        await self.owner.execute('INSERT INTO maple_worker_events.output_batch_members(event_key,event_id,anchor_key,ordinal) '
                                 'VALUES($1,$2,$1,0)',key,b'd1')
        await self.owner.execute(f'''
            GRANT USAGE ON SCHEMA maple_worker_events TO "{self.role}";
            GRANT SELECT,INSERT ON ALL TABLES IN SCHEMA maple_worker_events TO "{self.role}";
            GRANT UPDATE(processed) ON maple_worker_events.events TO "{self.role}";
            GRANT USAGE ON ALL SEQUENCES IN SCHEMA maple_worker_events TO "{self.role}";
        ''')
        with self.assertRaisesRegex(ValueError,'requires the principal migration'): await self._open()
        migration=(root/'config/worker-events-principals-postgres.sql').read_text()
        await self.owner.execute('SELECT pg_advisory_lock($1::bigint)',0x4D41504C45574556)
        contender=await asyncpg.connect(os.environ['MAPLE_TEST_PG_ADMIN'],database=self.database)
        try:
            with self.assertRaisesRegex(asyncpg.RaiseError,'legacy worker-event owner'):
                await contender.execute(migration)
        finally:
            await contender.close()
            await self.owner.execute('SELECT pg_advisory_unlock($1::bigint)',0x4D41504C45574556)
        await self.owner.execute(migration)
        await self.owner.execute((root/'config/worker-events-conversations-postgres.sql').read_text())
        self.inbox=await self._open()
        self.assertEqual(await self.inbox.get('d1'),event)
        self.assertEqual((await self.inbox.output_batch('d1'))['text'],'original')
        other=await self._open(principal='other@example.org')
        try:
            self.assertIsNone(await other.get('d1'))
            self.assertEqual(await other.pending(),[])
        finally:
            await other.close()

    async def test_migration_refuses_unbound_legacy_events_without_partial_changes(self):
        import asyncpg
        await self.inbox.close(); self.inbox=None
        await self.owner.execute('DROP SCHEMA maple_worker_events CASCADE')
        root=Path(__file__).resolve().parents[1]
        await self.owner.execute((root/'tests/fixtures/worker-events-legacy-postgres.sql').read_text())
        await self.owner.execute('INSERT INTO maple_worker_events.events(event_key,event_id,payload) VALUES($1,$2,$3)',
                                 hashlib.sha256(b'orphan').digest(),b'orphan',b'{}')
        migration=(root/'config/worker-events-principals-postgres.sql').read_text()
        with self.assertRaisesRegex(asyncpg.RaiseError,'Unbound worker events'):
            await self.owner.execute(migration)
        await self.owner.execute('ROLLBACK')
        self.assertEqual(await self.owner.fetchval('SELECT count(*) FROM maple_worker_events.events'),1)
        self.assertFalse(await self.owner.fetchval("SELECT EXISTS(SELECT 1 FROM information_schema.columns "
            "WHERE table_schema='maple_worker_events' AND table_name='events' AND column_name='principal')"))

    async def test_unconfirmed_ack_replays_without_losing_or_changing_event(self):
        event={'id':'one','event':{'type':'final_answer','turn_id':'turn-1','text':'exact Ω\n'}}
        source=Source(self.audit,event); source.fail_ack=True
        with self.assertRaises(OSError): await self.inbox.receive(source)
        self.assertEqual(await self.inbox.pending(),[event]); self.assertTrue(await self.inbox.has_final('turn-1'))
        await self.inbox.close(); self.inbox=await self._open()
        source.fail_ack=False; self.assertEqual(await self.inbox.receive(source),event)
        self.assertEqual(source.acks,['one']); self.assertEqual(await self.inbox.pending(),[event])
        source.event={'id':'one','event':{'type':'final_answer','turn_id':'turn-1','text':'changed'}}
        with self.assertRaises(EventConflict): await self.inbox.receive(source)
        self.assertEqual(source.acks,['one']); self.assertEqual(await self.inbox.get('one'),event)

    async def test_native_prompt_stays_pending_after_reopen(self):
        event={'id':'prompt-1','event':{'type':'native_prompt','turn_id':'turn-1',
            'prompt':{'token':'opaque','method':'item/tool/requestUserInput','params':{'turnId':'turn-1',
                'questions':[{'id':'q1','header':'Choice','question':'Which?'}]}},
            'native_wire_base64':'eyJpZCI6N30='}}
        source=Source(self.audit,event)
        await self.inbox.receive(source)
        self.assertEqual(source.acks,['prompt-1'])
        await self.inbox.close(); self.inbox=await self._open()
        self.assertEqual(await self.inbox.get_pending('prompt-1'),event)

    async def test_unusual_identifiers_and_text_are_retained_without_postgres_text_coercion(self):
        for index,event_id in enumerate(('nul\x00id','x'*5000,'surrogate-\ud800')):
            event={'id':event_id,'event':{'type':'final_answer','turn_id':'t\x00'+str(index),
                                          'text':'value\x00\ud800'}}
            await self.inbox.receive(Source(self.audit,event))
            self.assertEqual(await self.inbox.get(event_id),event)
            self.assertTrue(await self.inbox.has_final('t\x00'+str(index)))
        self.assertEqual(len(await self.inbox.pending()),3)

    async def test_positions_survive_processing_and_reopen(self):
        for event in (delta('one','a'),delta('two','b')):
            await self.inbox.receive(Source(self.audit,event))
        first=await self.inbox.position('one')
        self.assertLess(first,await self.inbox.position('two'))
        await self.inbox.processed('one')
        await self.inbox.close(); self.inbox=await self._open()
        self.assertEqual(await self.inbox.position('one'),first)
        self.assertIsNone(await self.inbox.position('missing'))

    async def test_completion_lookup_handles_unusual_retained_json_and_exact_turn(self):
        await self.inbox.receive(Source(self.audit,{'id':'other','event':{
            'type':'progress','turn_id':'turn-1','text':'value\x00\ud800'}}))
        self.assertFalse(await self.inbox.has_completion('turn-1'))
        await self.inbox.receive(Source(self.audit,{'id':'done','event':{
            'type':'turn/completed','turn_id':'turn-1','status':'completed'}}))
        self.assertTrue(await self.inbox.has_completion('turn-1'))
        self.assertFalse(await self.inbox.has_completion('turn-2'))
        await self.inbox.receive(Source(self.audit,{'id':'limited','event':{
            'type':'turn/completed','turn_id':'turn-2','status':'failed','failure_reason':'usage_limit'}}))
        await self.inbox.receive(Source(self.audit,{'id':'invalid','event':{
            'type':'turn/completed','turn_id':'turn-3','status':'failed','failure_reason':'unknown'}}))
        await self.inbox.receive(Source(self.audit,{'id':'oversized','event':{
            'type':'turn/completed','turn_id':'turn-4','status':'failed','failure_reason':'request_too_large'}}))
        self.assertTrue(await self.inbox.has_completion('turn-2'))
        self.assertFalse(await self.inbox.has_completion('turn-3'))
        self.assertTrue(await self.inbox.has_completion('turn-4'))
        await self.inbox.close(); self.inbox=await self._open()
        self.assertTrue(await self.inbox.has_completion('turn-4'))
        self.assertTrue(await self.inbox.has_completion('turn-1'))
        self.assertTrue(await self.inbox.has_completion('turn-2'))

    async def test_slow_status_lookup_releases_connection_for_normal_event_reads(self):
        event={'id':'one','event':{'type':'progress','turn_id':'turn-1','text':'answer'}}
        await self.inbox.receive(Source(self.audit,event))
        original=self.inbox.connection
        class SlowStatusQuery:
            def __getattr__(self,name): return getattr(original,name)
            async def fetch(self,query,*args,**kwargs):
                self.timeout=kwargs['timeout']
                return await original.fetch('SELECT pg_sleep(5)',timeout=self.timeout)
        proxy=SlowStatusQuery(); self.inbox.connection=proxy
        try:
            # A timeout defers the status instead of latching the inbox or waiting
            # for the full five-second query.
            self.assertIsNone(await asyncio.wait_for(self.inbox.has_completion('turn-1'),2))
            self.assertEqual(await asyncio.wait_for(self.inbox.get('one'),2),event)
            self.assertFalse(self.inbox.failed)
        finally:
            self.inbox.connection=original
        self.assertFalse(await self.inbox.has_completion('turn-1'))

    async def test_command_batch_and_processed_transaction_preserve_all_sources(self):
        events=[delta('d1','one '),delta('d2','two'),completion('done','one two')]
        for event in events: await self.inbox.receive(Source(self.audit,event))
        self.assertEqual(await self.inbox.output_batch_candidates('d1'),('d1','d2','done'))
        batch=await self.inbox.claim_output_batch('d1',lambda _:True)
        self.assertEqual(batch,{'anchor':'d1','event_ids':('d1','d2','done'),'turn_id':'turn-1','text':'one two'})
        self.assertEqual(await self.inbox.output_batch('d2'),batch)
        with self.assertRaises(KeyError): await self.inbox.processed_many(('d1','missing'))
        self.assertIsNotNone(await self.inbox.get_pending('d1'))
        await self.inbox.processed_many(('d1','d2','done'))
        self.assertEqual(await self.inbox.pending(),[])
        self.assertEqual(await self.inbox.command_output_prefix('done'),('one two',('d1','d2'),('d1','d2')))
        self.assertEqual(await self.inbox.command_output_tail('d2'),
                         {'text':'one two','event_ids':('d1','d2'),'omitted':False})
        await self.inbox.close(); self.inbox=await self._open()
        self.assertEqual(await self.inbox.output_batch('done'),batch)

    async def test_malformed_final_does_not_suppress_progress(self):
        event={'id':'bad-final','event':{'type':'final_answer','turn_id':'turn-1'}}
        await self.inbox.receive(Source(self.audit,event))
        self.assertFalse(await self.inbox.has_final('turn-1'))
        with self.assertRaises(ValueError): await self.inbox.pending_page(after=2**63)
        self.assertEqual(await self.inbox.pending(),[event])

    async def test_reconciliation_limit_is_distinct_and_retains_the_completion(self):
        for event in (delta('d1','x'*600000),delta('d2','x'*600000),completion('done','x'*100)):
            await self.inbox.receive(Source(self.audit,event))
        with self.assertRaises(CommandOutputLimitExceeded):
            await self.inbox.command_output_prefix('done')
        self.assertEqual(await self.inbox.get_pending('done'),completion('done','x'*100))
        await self.inbox.close(); self.inbox=await self._open()
        self.assertEqual(await self.inbox.get_pending('done'),completion('done','x'*100))

    async def test_malformed_matching_delta_is_not_silently_omitted_from_completion(self):
        invalid=delta('bad-delta','inconsistent')
        invalid['event']['params']['turnId']='other-turn'
        await self.inbox.receive(Source(self.audit,invalid))
        await self.inbox.receive(Source(self.audit,completion('done','inconsistent')))
        with self.assertRaises(ValueError): await self.inbox.command_output_prefix('done')
        self.assertIsNotNone(await self.inbox.get_pending('done'))

    async def test_invalid_prior_identifier_cannot_enter_a_command_snapshot(self):
        await self.inbox.receive(Source(self.audit,delta('bad\ud800id','untrusted')))
        await self.inbox.receive(Source(self.audit,delta('good','safe')))
        with self.assertRaises(ValueError): await self.inbox.command_output_tail('good')

    async def test_prior_delta_prevents_completion_from_being_absorbed_into_later_batch(self):
        await self.inbox.receive(Source(self.audit,delta('d1','one ')))
        await self.inbox.processed('d1')
        await self.inbox.receive(Source(self.audit,delta('d2','two')))
        await self.inbox.receive(Source(self.audit,completion('done','one two')))
        batch=await self.inbox.claim_output_batch('d2',lambda _:True)
        self.assertEqual(batch['event_ids'],('d2',))
        self.assertIsNone(await self.inbox.output_batch('done'))

    async def test_waiting_for_source_does_not_block_inbox_reads(self):
        source=Source(self.audit,delta('one','output')); entered=asyncio.Event(); release=asyncio.Event()
        async def next_event(): entered.set(); await release.wait(); return source.event
        source.next=next_event
        task=asyncio.create_task(self.inbox.receive(source))
        try:
            await asyncio.wait_for(entered.wait(),2)
            self.assertEqual(await asyncio.wait_for(self.inbox.pending(),2),[])
            release.set(); await asyncio.wait_for(task,2)
            self.assertEqual(source.acks,['one'])
        finally:
            release.set()
            if not task.done(): task.cancel(); await asyncio.gather(task,return_exceptions=True)

    async def test_identity_lease_and_immutable_payload_grants(self):
        import asyncpg
        with self.assertRaises(BlockingIOError): await self._open()
        await self.inbox.receive(Source(self.audit,delta('one','output')))
        with self.assertRaises(asyncpg.InsufficientPrivilegeError):
            await self.inbox.connection.execute("UPDATE maple_worker_events.events SET payload='modified'")
        with self.assertRaises(asyncpg.InsufficientPrivilegeError):
            await self.inbox.connection.execute('DELETE FROM maple_worker_events.events')
        await self.inbox.close(); self.inbox=None
        other=await self._open(principal='other@example.org')
        self.assertEqual(await other.pending(),[])
        await other.close()
        self.inbox=await self._open()

    async def test_database_failure_stops_collector_without_acknowledging(self):
        source=Source(self.audit,delta('one','output'))
        pid=await self.inbox.connection.fetchval('SELECT pg_backend_pid()')
        await self.admin.fetchval('SELECT pg_terminate_backend($1)',pid)
        collector=WorkerEventCollector(self.inbox,source,self.audit,retry_delay=.01)
        with self.assertRaises(WorkerInboxUnavailable): await asyncio.wait_for(collector.run(),3)
        self.assertEqual(source.acks,[]); self.assertTrue(self.inbox.failed)
        await self.inbox.close(); self.inbox=await self._open()
        await self.inbox.receive(source)
        self.assertEqual(source.acks,['one'])

    async def test_killed_owner_recovers_event_stored_before_ack(self):
        await self.inbox.close(); self.inbox=None
        code='''
import asyncio,sys
from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditServer
from maple.native_user_sessions import SlackConversation
from maple.worker_event_inbox_postgres import PostgresWorkerEventInbox
class Audit:
    async def record(self,kind,raw): return 1
class Source:
    principal='owner@example.org'
    def __init__(self,audit): self.audit=audit
    async def next(self): return {'id':'crash','event':{'type':'final_answer','turn_id':'turn','text':'retained'}}
    async def ack(self,event_id):
        print('stored',flush=True)
        await asyncio.Event().wait()
async def main():
    audit=AuditLatch(Audit())
    inbox=await PostgresWorkerEventInbox.open(sys.argv[1],audit,principal='owner@example.org',
                                               allow_insecure_loopback_fixture=True)
    await inbox.receive(Source(audit))
asyncio.run(main())
'''
        process=await asyncio.create_subprocess_exec(sys.executable,'-c',code,str(self.secret),
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        try: self.assertEqual(await asyncio.wait_for(process.stdout.readline(),10),b'stored\n')
        finally:
            if process.returncode is None: process.kill()
            await asyncio.wait_for(process.communicate(),5)
        async with asyncio.timeout(5):
            while self.inbox is None:
                try: self.inbox=await self._open()
                except BlockingIOError: await asyncio.sleep(.05)
        event={'id':'crash','event':{'type':'final_answer','turn_id':'turn','text':'retained'}}
        self.assertEqual(await self.inbox.pending(),[event])
        source=Source(self.audit,event); await self.inbox.receive(source)
        self.assertEqual(source.acks,['crash']); self.assertEqual(await self.inbox.pending(),[event])


if __name__=='__main__': unittest.main()
