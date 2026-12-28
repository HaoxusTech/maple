"""Exercise session-scoped audit snapshots against a disposable PostgreSQL DB."""

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from urllib.parse import quote, urlsplit
import uuid

from aiohttp import web

from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditClient, CheckBoxAuditServer
from maple.checkbox_postgres import CheckBoxPostgresAudit, _dsn
from maple.checkbox_history_indexes import HistoryIndexSetupError, install as install_history_indexes
from maple.checkbox_transport import CheckBoxClient, CheckBoxServer, CheckBoxTransportError
from maple.checkbox_service import serve
from maple.decision_notes import DecisionNoteClient, DecisionNoteRelay, NoteInvalid
from maple.development_reviewer import DevelopmentReviewer, DevelopmentRules
from maple.governance_history_tool import GovernanceHistoryClient, GovernanceHistoryServer
from maple.github_repository import GitHubRepository
from maple.github_outbox_postgres import PostgresGitHubOutbox
from maple.mediation import CapturedFile, EffectNotApplied, EffectUncertain, Mediator
from maple.session_audit_history import (PostgresSessionAuditReader, SessionHistoryUnavailable,
                                         _MEDIATION_PAGE, _MEDIATION_SCAN, _MEDIATION_TYPES, _SCOPED_SCAN,
                                         _SCOPED_PAGE, _SCOPED_GROUP_SCAN,
                                         _MEDIATION_PAGE_SCAN, _MEDIATION_GROUP_SCAN)
from maple.session_ledger_postgres import PostgresSessionLedger
from maple.native_user_sessions import PostgresNativeUserSessions
from maple.session_review_context import SessionReviewBinder, SharedSessionReviewBinder
from maple.review_scope_postgres import PostgresReviewScopeResolver
from maple.worker_audit_history import WorkerAuditHistoryRelay
from test_mediation import CheckBox, Executor, Loader
from test_session_audit_history import numbered_note


def encoded(value): return json.dumps(value,ensure_ascii=True,separators=(',',':')).encode()


@unittest.skipUnless(os.environ.get('MAPLE_TEST_PG_ADMIN'),'Set a disposable loopback PostgreSQL fixture administrator')
class PostgresSessionAuditHistoryTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import asyncpg
        uri=os.environ['MAPLE_TEST_PG_ADMIN']; parsed=urlsplit(uri)
        _dsn(uri,allow_insecure_loopback_fixture=True)
        if (parsed.hostname!='127.0.0.1' or parsed.username!='postgres' or parsed.path!='/maple_audit_fixture'
                or parsed.query!='sslmode=disable' or parsed.port is None):
            raise ValueError('A dedicated loopback PostgreSQL fixture administrator is required')
        self.admin=await asyncpg.connect(uri)
        self.owner=self.journal=self.server=self.note_server=None
        self.created_db=self.created_writer=self.created_reader=False; self.extra_roles=[]
        self.admin_port=parsed.port
        suffix=uuid.uuid4().hex
        self.database='maple_context_fixture_'+suffix
        self.writer_role='maple_context_writer_'+suffix; self.reader_role='maple_context_reader_'+suffix
        self.addAsyncCleanup(self.cleanup_postgres)
        await self.admin.execute(f'CREATE ROLE "{self.writer_role}" LOGIN PASSWORD \'fixture-password\'')
        self.created_writer=True
        await self.admin.execute(f'CREATE ROLE "{self.reader_role}" LOGIN PASSWORD \'fixture-password\'')
        self.created_reader=True
        await self.admin.execute(f'CREATE DATABASE "{self.database}"')
        self.created_db=True
        self.owner=await asyncpg.connect(uri,database=self.database)
        migration=(Path(__file__).resolve().parents[1]/'config'/'checkbox-postgres.sql').read_text()
        await self.owner.execute(migration)
        for name in ('checkbox-history-key.sql','checkbox-history-not-applied-key.sql','checkbox-history-indexes.sql'):
            await self.owner.execute((Path(__file__).resolve().parents[1]/'config'/name).read_text())
        await self.owner.execute(f'''
            GRANT USAGE ON SCHEMA maple_checkbox_audit TO "{self.writer_role}", "{self.reader_role}";
            GRANT INSERT ON maple_checkbox_audit.observations TO "{self.writer_role}";
            GRANT SELECT(sequence) ON maple_checkbox_audit.observations TO "{self.writer_role}";
            GRANT USAGE ON SEQUENCE maple_checkbox_audit.observations_sequence_seq TO "{self.writer_role}";
            GRANT SELECT ON maple_checkbox_audit.observations TO "{self.reader_role}";
        ''')
        root=Path(self.enterContext(tempfile.TemporaryDirectory())); self.root=root
        def secret(name,role):
            path=root/name
            path.write_text(f'postgresql://{role}:fixture-password@127.0.0.1:{parsed.port}/'
                            f'{self.database}?sslmode=disable',encoding='ascii')
            path.chmod(0o600)
            return path
        self.writer_secret=secret('writer',self.writer_role); self.reader_secret=secret('reader',self.reader_role)
        self.admin_secret=root/'admin'; self.admin_secret.write_text(uri.replace('/maple_audit_fixture?',
            '/'+self.database+'?'),encoding='ascii'); self.admin_secret.chmod(0o600)
        self.journal=await CheckBoxPostgresAudit.open(self.writer_secret,allow_insecure_loopback_fixture=True)
        sink=AuditLatch(self.journal); audit_path=root/'audit.sock'
        self.server=await CheckBoxAuditServer(sink,peer_uid=os.getuid()).listen(audit_path)
        self.audit=AuditLatch(CheckBoxAuditClient(audit_path,peer_uid=os.getuid()))
        self.gate=CheckBox(); self.gate.raw=b'{"decision":true,"explaination":"","mutating":true}'
        relay=DecisionNoteRelay(self.audit,Loader(self.audit),self.gate,principal='owner@example.org',
                                session_id='session-1',peer_uid=os.getuid())
        path=root/'note.sock'; self.note_server=await relay.listen(path)
        self.notes=DecisionNoteClient(path,peer_uid=os.getuid())

    async def cleanup_postgres(self):
        if self.note_server is not None:
            self.note_server.close(); await self.note_server.wait_closed()
        if self.server is not None:
            self.server.close(); await self.server.wait_closed()
        if self.journal is not None: await self.journal.close()
        if self.owner is not None: await self.owner.close()
        try:
            if self.created_db: await self.admin.execute(f'DROP DATABASE "{self.database}"')
            if self.created_writer: await self.admin.execute(f'DROP ROLE "{self.writer_role}"')
            if self.created_reader: await self.admin.execute(f'DROP ROLE "{self.reader_role}"')
            for role in self.extra_roles: await self.admin.execute(f'DROP ROLE "{role}"')
        finally: await self.admin.close()

    async def write(self,kind,**values):
        return await self.audit.record(kind,encoded({'version':1,'principal':'owner@example.org',
            'session_id':'session-1','recorded_ns':time.time_ns(),**values}))

    async def start(self):
        await self.write('session_context_started',source='session_coordinator')

    async def chat(self,index):
        await self.write('session_chat_message',source='trusted_ingress',role='user',message_id=f'message-{index}',
                         text_base64=base64.b64encode(f'chat {index}'.encode()).decode())

    async def capture(self,**options):
        return await PostgresSessionAuditReader.capture(self.reader_secret,self.audit,principal='owner@example.org',
            session_id='session-1',allow_insecure_loopback_fixture=True,**options)

    async def page(self,thread,query):
        from maple.review_scope_postgres import ReviewScope
        from maple.session_audit_paging import query_page
        rows=await self.owner.fetch("SELECT sequence,raw FROM maple_checkbox_audit.observations "
            "WHERE kind='checkbox_observation' AND maple_checkbox_audit.history_key_v1(raw)='scope' "
            "ORDER BY sequence")
        for row in rows:
            envelope=json.loads(bytes(row['raw']))
            if envelope['kind']!='session_context_started': continue
            marker=base64.b64decode(envelope['raw_base64'])
            value=json.loads(marker)
            if (value['principal'],value['session_id'])==('owner@example.org','session-1'):
                break
        else: self.fail('Session coverage marker was not recorded')
        scope=ReviewScope('owner@example.org',thread,'session-1',row['sequence'],marker)
        return (await query_page(self.reader_secret,self.audit,scope,query,checkbox_uid=os.getuid(),
            inkbox_uid=os.getuid(),allow_insecure_loopback_fixture=True))[1]

    async def test_uncited_retrospective_refusal_reaches_the_trusted_audit(self):
        value={'kind':'retrospective','summary':'Prepared a brief',
               'decisions':[{'action':'Publish','reason':'Requested','evidence':[]}],
               'outcome':'Prepared','uncertainties':[],'status':'complete'}
        with self.assertRaises(NoteInvalid): await self.notes.record('f'*32,encoded(value))
        rows=await self.owner.fetch("SELECT raw FROM maple_checkbox_audit.observations "
                                    "WHERE kind='checkbox_observation'")
        kinds=[json.loads(bytes(row['raw']))['kind'] for row in rows]
        self.assertIn('agent_note_validation_refused',kinds)
        self.assertNotIn('agent_session_note',kinds)
        self.assertEqual(self.gate.material,[])

    async def test_notes_chat_and_activity_are_scoped_at_a_stable_watermark(self):
        marker=encoded({'version':1,'source':'session_coordinator','principal':'owner@example.org',
                        'session_id':'session-1','recorded_ns':time.time_ns()})
        await self.audit.record('session_context_started',marker)
        for index in range(7):
            self.assertTrue((await self.notes.record(f'{index:032x}',numbered_note(index)))['decision'])
        for index in range(27): await self.chat(index)
        # An unconfirmed append can be replayed after later session activity.
        await self.audit.record('session_context_started',marker)
        activity=await self.write('session_activity',source='trusted_observer',event_id='tool-1',category='tool',
                                  raw_base64=base64.b64encode(b'read report').decode())
        await self.audit.record('session_chat_message',encoded({'version':1,'source':'trusted_ingress',
            'principal':'other@example.org','session_id':'other-session','recorded_ns':time.time_ns(),
            'role':'user','message_id':'secret','text_base64':base64.b64encode(b'other user secret').decode()}))
        snapshot=await self.capture()
        await self.chat(27)
        context=await snapshot.initial_context()
        self.assertEqual([item['event_id'] for item in context['notes']],[f'{i:032x}' for i in range(2,7)])
        self.assertEqual([item['event_id'] for item in context['chat']],[f'message-{i}' for i in range(3,27)])
        self.assertNotIn('other user secret',repr(context))
        result=await snapshot.query(categories=['tool','chat'],limit=1)
        self.assertEqual(result['records'][0]['sequence'],activity)
        self.assertEqual(base64.b64decode(result['records'][0]['content_base64']),b'read report')
        self.assertNotIn('message-27',repr(await snapshot.query(categories=['chat'])))
        newer=await self.capture()
        self.assertEqual((await newer.initial_context())['chat'][-1]['event_id'],'message-27')

    async def test_large_chat_history_can_page_to_an_older_scoped_record(self):
        await self.start()
        fact=b'The fictional release owner is Violet Harbor.'
        old_sequence=await self.write('session_chat_message',source='trusted_ingress',role='user',
            message_id='old-fact',text_base64=base64.b64encode(fact).decode())
        for index in range(14):
            await self.write('session_chat_message',source='trusted_ingress',role='user',
                message_id=f'newer-{index}',text_base64=base64.b64encode(b'x'*40000).decode())
        await self.audit.record('session_context_started',encoded({'version':1,'source':'session_coordinator',
            'principal':'other@example.org','session_id':'other-session','recorded_ns':time.time_ns()}))
        other=await self.audit.record('session_chat_message',encoded({'version':1,'source':'trusted_ingress',
            'principal':'other@example.org','session_id':'other-session','recorded_ns':time.time_ns(),
            'role':'user','message_id':'other-fact','text_base64':base64.b64encode(b'private').decode()}))
        snapshot=await self.capture()
        path=self.root/'long-chat-history.sock'
        server=await GovernanceHistoryServer(snapshot,peer_uid=os.getuid(),request_id='long-chat').listen(path)
        try:
            client=GovernanceHistoryClient(path,peer_uid=os.getuid())
            before=None; records=[]
            while True:
                page=await client.call({'operation':'query','categories':['chat'],'before':before,'limit':4})
                records.extend(page['records']); before=page['next_before']
                if before is None: break
            self.assertEqual(len(records),15)
            self.assertGreater(sum(item['bytes'] for item in records),512*1024)
            self.assertEqual(records[-1]['sequence'],old_sequence)
            self.assertNotIn(other,[item['sequence'] for item in records])
            saved=await client.call({'operation':'read','sequence':old_sequence,'offset':0,'length':32768})
            self.assertEqual(base64.b64decode(saved['data_base64']),fact)
            with self.assertRaises(OSError):
                await client.call({'operation':'read','sequence':other,'offset':0,'length':32768})
        finally:
            server.close(); await server.wait_closed()

    async def test_worker_relay_reads_older_chat_beyond_routing_budget(self):
        """Page a long, two-user session through the worker-facing history relay."""
        role='maple_session_'+uuid.uuid4().hex
        await self.admin.execute(f"CREATE ROLE \"{role}\" LOGIN PASSWORD 'fixture-password'")
        self.extra_roles.append(role)
        root=Path(__file__).resolve().parents[1]
        await self.owner.execute((root/'config'/'session-ledger-postgres.sql').read_text())
        await self.owner.execute((root/'config'/'native-user-sessions-postgres.sql').read_text())
        await self.owner.execute(f'''
            GRANT USAGE ON SCHEMA maple_session_ledger TO "{role}", "{self.reader_role}";
            GRANT SELECT,INSERT ON ALL TABLES IN SCHEMA maple_session_ledger TO "{role}";
            GRANT SELECT ON ALL TABLES IN SCHEMA maple_session_ledger TO "{self.reader_role}";
            GRANT UPDATE(state,audit_sequence) ON maple_session_ledger.events TO "{role}";
            GRANT UPDATE(thread_id) ON maple_session_ledger.native_user_sessions TO "{role}";
            GRANT USAGE ON ALL SEQUENCES IN SCHEMA maple_session_ledger TO "{role}";
        ''')
        secret=self.root/'long-history-session-writer'
        secret.write_text(f'postgresql://{role}:fixture-password@127.0.0.1:{self.admin_port}/'
                          f'{self.database}?sslmode=disable',encoding='ascii')
        secret.chmod(0o600)
        native=await PostgresNativeUserSessions.open(secret,allow_insecure_loopback_fixture=True)
        ledgers=[]; servers=[]
        try:
            threads={}
            for index,name in enumerate(('alice@example.org','bob@example.org'),1):
                threads[name]=str(uuid.uuid4())
                await native.bind(email=name,team_id='T1',user_id=f'U{index}',thread_id=threads[name])
                ledger=await PostgresSessionLedger.open(secret,self.audit,principal=name,native_sessions=native,
                    team_id='T1',allow_insecure_loopback_fixture=True)
                ledgers.append(ledger)
                await ledger.record_user_message(f'old-{index}',f'private fixture fact {index}')
            for index in range(14):
                await ledgers[0].record_user_message(f'new-{index}','x'*40000)
            await ledgers[0].record_user_message('current','What was my earlier fact?')
            await ledgers[0].record_note(threads['alice@example.org'], 'a'*32,
                                         numbered_note(1), 'fixture-note-review')
            retrospective=encoded({'kind':'retrospective','summary':'Completed the fixture task',
                'decisions':[{'action':'Save the note','reason':'Keep the evidence','evidence':['old-1']}],
                'outcome':'Complete','uncertainties':[],'status':'complete'})
            await ledgers[0].record_note(threads['alice@example.org'], 'b'*32,
                                         retrospective, 'fixture-retrospective-review')
            action=await Mediator(self.audit,DevelopmentRules(self.audit),DevelopmentReviewer(self.audit),Executor(),
                native_session_id=threads['alice@example.org']).handle(
                    principal='alice@example.org',request=b'fixture governed action')
            self.assertTrue(action.decision)
            # Exceed the former 64 MiB whole-snapshot limit with valid scoped
            # activity. These are synthetic audit bytes, not model context.
            padding=base64.b64encode(b'x'*700000).decode('ascii')
            for index in range(60):
                await self.audit.record('session_activity',encoded({'version':1,'source':'trusted_observer',
                    'principal':'alice@example.org','session_id':threads['alice@example.org'],
                    'event_id':f'padding-{index}','category':'outcome','recorded_ns':time.time_ns(),
                    'raw_base64':padding}))
            scoped_bytes=await self.owner.fetchval("SELECT COALESCE(sum(octet_length(raw)),0) "
                "FROM maple_checkbox_audit.observations WHERE kind='checkbox_observation' "
                "AND maple_checkbox_audit.history_key_v1(raw)='scope'")
            self.assertGreater(scoped_bytes,64*1024*1024)
            foreign=await self.owner.fetchval('SELECT audit_sequence FROM maple_session_ledger.events '
                "WHERE principal='bob@example.org' AND event_key='user:old-2'")
            resolver=PostgresReviewScopeResolver(self.reader_secret,team_id='T1',allow_insecure_loopback_fixture=True)
            binder=SharedSessionReviewBinder(self.audit,resolver,self.reader_secret,checkbox_uid=os.getuid(),
                inkbox_uid=os.getuid(),allow_insecure_loopback_fixture=True)
            loader=Loader(self.audit); path=self.root/'long-history-review.sock'
            servers.append(await CheckBoxServer(self.gate,loader,self.audit,peer_uid=os.getuid(),
                                               history_binder=binder).listen(path))
            checkbox=CheckBoxClient(path,self.audit,peer_uid=os.getuid())
            async def current(): return threads['alice@example.org']
            relay=WorkerAuditHistoryRelay(self.audit,loader,checkbox,principal='alice@example.org',
                                          session_resolver=current,peer_uid=os.getuid())
            path=self.root/'long-history-worker.sock'; servers.append(await relay.listen(path))
            client=GovernanceHistoryClient(path,peer_uid=os.getuid())
            before=None; records=[]
            while True:
                result=await client.call({'operation':'query','categories':['chat'],'before':before,'limit':2})
                self.assertEqual(result['session_id'],threads['alice@example.org'])
                records.extend(result['history']['records']); before=result['history']['next_before']
                if before is None: break
            self.assertGreater(sum(item['bytes'] for item in records),512*1024)
            self.assertEqual(base64.b64decode(records[-1]['content_base64']),b'private fixture fact 1')
            self.assertNotIn(foreign,[item['sequence'] for item in records])
            environment={**os.environ,'MAPLE_HISTORY_SOCKET':str(path),'MAPLE_INKBOX_UID':str(os.getuid())}
            process=await asyncio.create_subprocess_exec(sys.executable,str(root/'scripts'/'governance_history.py'),
                'read','--sequence',str(records[-1]['sequence']),env=environment,
                stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
            output,error=await asyncio.wait_for(process.communicate(),30)
            self.assertEqual(process.returncode,0,error.decode())
            self.assertEqual(base64.b64decode(json.loads(output)['history']['data_base64']),
                             b'private fixture fact 1')
            with self.assertRaises(OSError):
                await client.call({'operation':'read','sequence':foreign,'offset':0,'length':32768})
            async def bob_current(): return threads['bob@example.org']
            bob_relay=WorkerAuditHistoryRelay(self.audit,loader,checkbox,principal='bob@example.org',
                                              session_resolver=bob_current,peer_uid=os.getuid())
            bob_path=self.root/'long-history-bob.sock'; servers.append(await bob_relay.listen(bob_path))
            bob=GovernanceHistoryClient(bob_path,peer_uid=os.getuid())
            bob_result=await bob.call({'operation':'query','categories':['chat'],'before':None,'limit':25})
            bob_records=bob_result['history']['records']
            self.assertEqual([item['sequence'] for item in bob_records],[foreign])
            self.assertEqual(base64.b64decode(bob_records[0]['content_base64']),b'private fixture fact 2')
            before=None; mixed=[]
            while True:
                result=await client.call({'operation':'query',
                    'categories':['note','chat','tool','governance','outcome'],'before':before,'limit':25})
                mixed.extend(result['history']['records']); before=result['history']['next_before']
                if before is None: break
            self.assertEqual({item['category'] for item in mixed},
                             {'note','chat','tool','governance','outcome'})
            self.assertIn(retrospective,[base64.b64decode(item['content_base64'])
                                         for item in mixed if item['category']=='note'])
            self.assertEqual(len([item for item in mixed if item['event_id'].startswith('padding-')]),60)
            self.assertEqual({item['event_id'] for item in mixed if action.request_id in item['event_id']},
                {f'mediation:agent_request:{action.request_id}',f'mediation:checkbox_decision:{action.request_id}',
                 f'mediation:effect_result:{action.request_id}'})
            action_events={item['event_id'].split(':',2)[1]:json.loads(base64.b64decode(item['content_base64']))
                           for item in mixed if action.request_id in item['event_id']}
            self.assertEqual(base64.b64decode(action_events['agent_request']['request_base64']),
                             b'fixture governed action')
            self.assertTrue(action_events['checkbox_decision']['decision'])
            self.assertEqual(base64.b64decode(action_events['effect_result']['raw_base64']),b'raw result\0\xff')
            self.assertNotIn(foreign,[item['sequence'] for item in mixed])
            decision=next(item for item in mixed if item['event_id']==f'mediation:checkbox_decision:{action.request_id}')
            provenance=decision['reviewer_provenance']
            self.assertEqual(provenance['mode'],'development_allow_all')
            self.assertEqual(provenance['mutation_classification'],'conservative_unknown')
            lookup=(await client.call({'operation':'mediation','request_id':action.request_id}))['history']
            self.assertEqual({item['event_id'] for item in lookup['records']},
                             {item['event_id'] for item in mixed if action.request_id in item['event_id']})
            linked=next(item for item in lookup['records'] if item['category']=='governance')
            self.assertEqual(linked['reviewer_provenance'],provenance)
            self.assertEqual((await bob.call({'operation':'mediation','request_id':action.request_id}))
                             ['history']['records'],[])
            process=await asyncio.create_subprocess_exec(sys.executable,str(root/'scripts'/'governance_history.py'),
                'mediation','--request-id',action.request_id,env=environment,
                stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
            output,error=await asyncio.wait_for(process.communicate(),30)
            self.assertEqual(process.returncode,0,error.decode())
            self.assertEqual(json.loads(output)['history'],lookup)
            direct=(await client.call({'operation':'read','sequence':decision['sequence'],
                                       'offset':0,'length':32768}))['history']
            self.assertEqual(direct['reviewer_provenance'],provenance)
            mode=(await client.call({'operation':'read','sequence':provenance['sequence'],
                                     'offset':0,'length':32768}))['history']
            raw=base64.b64decode(mode['data_base64'])
            self.assertEqual(hashlib.sha256(raw).hexdigest(),provenance['sha256'])
            self.assertEqual(json.loads(raw)['request_id'],action.request_id)
            with self.assertRaises(OSError):
                await bob.call({'operation':'read','sequence':provenance['sequence'],'offset':0,'length':32768})
        finally:
            for server in reversed(servers): server.close(); await server.wait_closed()
            for ledger in ledgers: await ledger.close()
            await native.close()

    async def test_missing_scope_marker_or_privileged_reader_fails_closed(self):
        with self.assertRaises(SessionHistoryUnavailable): await self.capture()
        await self.start()
        with self.assertRaises(SessionHistoryUnavailable):
            await PostgresSessionAuditReader.capture(self.admin_secret,self.audit,principal='owner@example.org',
                session_id='session-1',allow_insecure_loopback_fixture=True)
        async with self.owner.transaction():
            with self.assertRaises(Exception):
                import asyncpg
                connection=await asyncpg.connect(self.reader_secret.read_text())
                try: await connection.execute("INSERT INTO maple_checkbox_audit.observations(observed_ns,kind,raw) VALUES(1,'bad','')")
                finally: await connection.close()

    async def test_mediated_actions_are_scoped_linked_and_come_from_trusted_inkbox(self):
        await self.start()
        thread=str(uuid.uuid4()); other_thread=str(uuid.uuid4())
        await self.audit.record('session_context_started',encoded({'version':1,'source':'session_coordinator',
            'principal':'other@example.org','session_id':'other-session','recorded_ns':time.time_ns()}))
        gate=CheckBox(); loader=Loader(self.audit)
        own=await Mediator(self.audit,loader,gate,Executor(),native_session_id=thread).handle(
            principal='owner@example.org',request=b'owner private GitHub request')
        other=await Mediator(self.audit,loader,gate,Executor(),native_session_id=other_thread).handle(
            principal='other@example.org',request=b'other private GitHub request')
        self.assertTrue(own.decision and other.decision)
        # A different process cannot forge scoped history by naming the same thread.
        forged={'request_id':str(uuid.uuid4()),'principal':'owner@example.org','native_session_id':thread,
                'request_base64':base64.b64encode(b'forged').decode(),'justification_base64':'','files':[]}
        envelope={'id':uuid.uuid4().hex,'uid':os.getuid()+1,'kind':'agent_request',
                  'raw_base64':base64.b64encode(encoded(forged)).decode()}
        await self.owner.execute("INSERT INTO maple_checkbox_audit.observations(observed_ns,kind,raw) "
                                 "VALUES($1,'checkbox_observation',$2)",time.time_ns(),encoded(envelope))
        snapshot=await self.capture(native_session_id=thread,inkbox_uid=os.getuid())
        records=(await snapshot.query(categories=['tool','governance','outcome']))['records']
        self.assertEqual(len(records),3)
        values=[json.loads(base64.b64decode(item['content_base64'])) for item in records]
        self.assertEqual({item['request_id'] for item in values},{own.request_id})
        self.assertEqual({item['native_session_id'] for item in values},{thread})
        request=next(item for item in values if 'request_base64' in item)
        self.assertEqual(base64.b64decode(request['request_base64']),b'owner private GitHub request')
        self.assertTrue(next(item for item in values if 'decision' in item)['decision'])
        other_snapshot=await PostgresSessionAuditReader.capture(self.reader_secret,self.audit,
            principal='other@example.org',session_id='other-session',native_session_id=other_thread,
            inkbox_uid=os.getuid(),allow_insecure_loopback_fixture=True)
        other_records=(await other_snapshot.query(categories=['tool','governance','outcome']))['records']
        self.assertEqual({json.loads(base64.b64decode(item['content_base64']))['request_id']
                          for item in other_records},{other.request_id})
        with self.assertRaises(SessionHistoryUnavailable):
            await self.capture(native_session_id=other_thread,inkbox_uid=os.getuid())

    async def test_mediation_lookup_validates_ids_decisions_and_missing_records(self):
        await self.start(); thread=str(uuid.uuid4())
        gate=DevelopmentReviewer(self.audit); rules=DevelopmentRules(self.audit)
        allowed=await Mediator(self.audit,rules,gate,Executor(),native_session_id=thread).handle(
            principal='owner@example.org',request=b'targeted fixture action')
        query={'operation':'mediation','request_id':allowed.request_id}
        records=(await self.page(thread,query))['records']
        self.assertEqual([item['category'] for item in records],['tool','governance','outcome'])
        self.assertEqual(records[1]['reviewer_provenance']['mode'],'development_allow_all')
        self.assertEqual(base64.b64decode(json.loads(base64.b64decode(records[0]['content_base64']))
                                          ['request_base64']),b'targeted fixture action')
        snapshot=await self.capture(native_session_id=thread,inkbox_uid=os.getuid())
        snapshot_records=(await snapshot.mediation(request_id=allowed.request_id))['records']
        self.assertEqual([item['event_id'] for item in snapshot_records],
                         [item['event_id'] for item in records])
        self.assertIsNone(snapshot_records[1]['reviewer_provenance'])
        self.assertEqual((await self.page(thread,{'operation':'mediation','request_id':str(uuid.uuid4())}))
                         ['records'],[])
        with self.assertRaises(SessionHistoryUnavailable):
            await self.page(thread,{'operation':'mediation','request_id':'not-a-uuid'})
        denial_gate=CheckBox()
        denial_gate.raw=b'{"decision":false,"explaination":"fixture denial","mutating":false}'
        denied=await Mediator(self.audit,rules,denial_gate,Executor(),native_session_id=thread).handle(
            principal='owner@example.org',request=b'denied action')
        denial=(await self.page(thread,{'operation':'mediation','request_id':denied.request_id}))['records']
        self.assertEqual([item['event_id'].split(':')[1] for item in denial],
                         ['agent_request','checkbox_decision','mediation_denial'])
        self.assertFalse(json.loads(base64.b64decode(denial[1]['content_base64']))['decision'])
        pending_id=str(uuid.uuid4())
        await self.audit.record('agent_request',encoded({'request_id':pending_id,'principal':'owner@example.org',
            'native_session_id':thread,'request_base64':base64.b64encode(b'pending').decode(),
            'justification_base64':'','files':[]}))
        pending=(await self.page(thread,{'operation':'mediation','request_id':pending_id}))['records']
        self.assertEqual([item['event_id'].split(':')[1] for item in pending],['agent_request'])
        class UncertainExecutor:
            async def execute(self,material): raise OSError('fixture result lost')
        with self.assertRaises(EffectUncertain):
            await Mediator(self.audit,rules,gate,UncertainExecutor(),native_session_id=thread).handle(
                principal='owner@example.org',request=b'uncertain action')
        raw=await self.owner.fetchval("SELECT raw FROM maple_checkbox_audit.observations "
            "WHERE kind='checkbox_observation' AND (convert_from(raw,'UTF8')::json)->>'kind'="
            "'effect_uncertain' ORDER BY sequence DESC LIMIT 1")
        uncertain_id=json.loads(base64.b64decode(json.loads(bytes(raw))['raw_base64']))['request_id']
        uncertain=(await self.page(thread,{'operation':'mediation','request_id':uncertain_id}))['records']
        self.assertEqual([item['event_id'].split(':')[1] for item in uncertain],
                         ['agent_request','checkbox_decision','effect_uncertain'])
        # A corrupted decision cannot be returned as an authentic link.
        sequence=records[1]['sequence']
        raw=bytes(await self.owner.fetchval('SELECT raw FROM maple_checkbox_audit.observations WHERE sequence=$1',sequence))
        envelope=json.loads(raw); decision=json.loads(base64.b64decode(envelope['raw_base64']))
        decision['digest']='0'*64
        envelope['raw_base64']=base64.b64encode(encoded(decision)).decode()
        await self.owner.execute('UPDATE maple_checkbox_audit.observations SET raw=$1 WHERE sequence=$2',
                                 encoded(envelope),sequence)
        with self.assertRaises(SessionHistoryUnavailable): await self.page(thread,query)

    async def test_worker_github_lookup_joins_retained_attempt_to_scoped_audit(self):
        from maple.review_scope_postgres import ReviewScope
        from maple.session_audit_paging import query_page
        await self.start(); thread=str(uuid.uuid4()); principal='owner@example.org'
        tx_role='maple_github_history_'+uuid.uuid4().hex
        await self.admin.execute(f'CREATE ROLE "{tx_role}" LOGIN PASSWORD \'fixture-password\'')
        self.extra_roles.append(tx_role)
        tx_secret=self.root/'github-history-writer'
        tx_secret.write_text(f'postgresql://{tx_role}:fixture-password@127.0.0.1:{self.admin_port}/'
                             f'{self.database}?sslmode=disable',encoding='ascii')
        tx_secret.chmod(0o600)
        await self.owner.execute((Path(__file__).resolve().parents[1]/'config'/'github-outbox-postgres.sql').read_text())
        await self.owner.execute(f'''
            GRANT USAGE ON SCHEMA maple_github_outbox TO "{tx_role}";
            GRANT SELECT,INSERT ON ALL TABLES IN SCHEMA maple_github_outbox TO "{tx_role}";
            GRANT UPDATE(state,attempt,session,retry_after_ns,not_before_epoch_ns,updated_at)
                ON maple_github_outbox.jobs TO "{tx_role}";
            GRANT USAGE ON ALL SEQUENCES IN SCHEMA maple_github_outbox TO "{tx_role}";
        ''')
        marker=await self.owner.fetchrow("SELECT sequence,raw FROM maple_checkbox_audit.observations "
            "WHERE kind='checkbox_observation' AND maple_checkbox_audit.history_key_v1(raw)='scope' "
            "ORDER BY sequence LIMIT 1")
        raw_marker=base64.b64decode(json.loads(bytes(marker['raw']))['raw_base64'])
        scope=ReviewScope(principal,thread,'session-1',marker['sequence'],raw_marker)
        outer=self
        class Binder:
            audit=outer.audit
            async def capture(self,*args,**kwargs): raise AssertionError('paged reader required')
            async def confirm_scope(self,value):
                if value!=scope: raise ValueError('scope changed')
            async def query_page(self,request_principal,query,*,native_thread):
                if request_principal!=principal or native_thread!=thread: raise ValueError('scope changed')
                watermark,result=await query_page(outer.reader_secret,outer.audit,scope,query,
                    checkbox_uid=os.getuid(),inkbox_uid=os.getuid(),allow_insecure_loopback_fixture=True)
                return scope,watermark,result
        app=web.Application(); endpoint_state={'disconnect':False,'calls':0}
        async def endpoint(request):
            self.assertEqual(await request.read(),b'{"title":"synthetic"}')
            endpoint_state['calls']+=1
            if endpoint_state['disconnect']:
                request.transport.abort(); return web.Response()
            return web.json_response({'number':1})
        app.router.add_patch('/repos/owner/workspace/issues/1',endpoint)
        runner=web.AppRunner(app); await runner.setup()
        site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
        origin='http://127.0.0.1:'+str(site._server.sockets[0].getsockname()[1])
        loader=Loader(self.audit)
        repository=GitHubRepository(self.audit,loader,self.gate,owner='owner',repository='workspace',
                                    token='fixture-secret',origin=origin,allow_loopback_fixture=True)
        async def session(): return thread
        outbox=await PostgresGitHubOutbox.open(tx_secret,repository,self.audit,principal=principal,
            queue='workspace',session_resolver=session,retry_delay=0,allow_insecure_loopback_fixture=True)
        servers=[]
        try:
            await outbox.enqueue(request_id='outer-fixture',method='PATCH',path='issues/1',
                                 body=b'{"title":"synthetic"}')
            attempt=await outbox.attempt_one(); await outbox.acknowledge('outer-fixture',attempt['attempt'])
            checkbox_path=self.root/'github-history-checkbox.sock'
            servers.append(await CheckBoxServer(self.gate,loader,self.audit,peer_uid=os.getuid(),
                                                history_binder=Binder()).listen(checkbox_path))
            checkbox=CheckBoxClient(checkbox_path,self.audit,peer_uid=os.getuid())
            relay=WorkerAuditHistoryRelay(self.audit,loader,checkbox,principal=principal,
                session_resolver=session,peer_uid=os.getuid(),github_outboxes=(outbox,))
            path=self.root/'github-history-worker.sock'; servers.append(await relay.listen(path))
            client=GovernanceHistoryClient(path,peer_uid=os.getuid())
            history=(await client.call({'operation':'github','request_id':'outer-fixture'}))['history']
            linked=history['attempts'][0]
            self.assertEqual(linked['status'],'linked')
            self.assertEqual(linked['mediation_request_id'],attempt['result']['request_id'])
            self.assertEqual([item['event_id'].split(':')[1] for item in linked['records']],
                             ['agent_request','checkbox_decision','effect_result'])
            decision=next(item for item in linked['records'] if item['category']=='governance')
            content=(await client.call({'operation':'read','sequence':decision['sequence'],
                                       'offset':0,'length':32768}))['history']
            self.assertTrue(json.loads(base64.b64decode(content['data_base64']))['decision'])
            self.assertEqual(history['attempts_without_retained_result'],0)
            environment={**os.environ,'MAPLE_HISTORY_SOCKET':str(path),'MAPLE_INKBOX_UID':str(os.getuid())}
            process=await asyncio.create_subprocess_exec(sys.executable,
                str(Path(__file__).resolve().parents[1]/'scripts'/'governance_history.py'),
                'github','--request-id','outer-fixture',env=environment,
                stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
            output,error=await asyncio.wait_for(process.communicate(),30)
            self.assertEqual(process.returncode,0,error.decode())
            self.assertEqual(json.loads(output)['history']['attempts'][0]['mediation_request_id'],
                             attempt['result']['request_id'])

            # A rejected request retains its original review even though no
            # successful HTTP result was stored in the outbox.
            await outbox.enqueue(request_id='denied-fixture',method='PATCH',path='issues/1',
                                 body=b'{"title":"synthetic"}')
            self.gate.raw=b'{"decision":false,"explaination":"denied fixture","mutating":true}'
            denied=await outbox.attempt_one(); await outbox.acknowledge('denied-fixture',denied['attempt'])
            self.gate.raw=b'{"decision":true,"explaination":"","mutating":true}'
            denied_history=(await client.call({'operation':'github','request_id':'denied-fixture'}))['history']
            denied_link=denied_history['attempts'][0]
            self.assertEqual((denied_link['status'],denied_link['outbox_decision']),('linked',False))
            self.assertEqual([item['event_id'].split(':')[1] for item in denied_link['records']],
                             ['agent_request','checkbox_decision','mediation_denial'])
            self.assertEqual(endpoint_state['calls'],1)

            # Rejection by a local guard is not a CheckBox decision.
            await outbox.enqueue(request_id='guard-fixture',method='TRACE',path='issues/1',body=b'')
            guard=await outbox.attempt_one(); await outbox.acknowledge('guard-fixture',guard['attempt'])
            guard_link=(await client.call({'operation':'github','request_id':'guard-fixture'}))['history']['attempts'][0]
            self.assertEqual((guard_link['status'],guard_link['outbox_decision']),('unverified',False))
            self.assertNotIn('mediation_request_id',guard_link)
            self.assertEqual(guard_link['records'],[])
            self.assertEqual(endpoint_state['calls'],1)

            # The effect can be uncertain before the outbox stores an outcome;
            # a retry gets a distinct review and never replaces that evidence.
            await outbox.enqueue(request_id='uncertain-fixture',method='PATCH',path='issues/1',
                                 body=b'{"title":"synthetic"}')
            endpoint_state['disconnect']=True
            with self.assertRaises(EffectUncertain): await outbox.attempt_one()
            uncertain=(await client.call({'operation':'github','request_id':'uncertain-fixture'}))['history']
            first=uncertain['attempts'][0]
            self.assertEqual((first['status'],uncertain['attempts_without_retained_result']),('linked',1))
            self.assertEqual([item['event_id'].split(':')[1] for item in first['records']],
                             ['agent_request','checkbox_decision','effect_uncertain'])
            self.assertNotIn('outbox_decision',first)
            endpoint_state['disconnect']=False
            retry=await outbox.attempt_one(); await outbox.acknowledge('uncertain-fixture',retry['attempt'])
            retried=(await client.call({'operation':'github','request_id':'uncertain-fixture'}))['history']
            self.assertEqual([item['status'] for item in retried['attempts']],['linked','linked'])
            self.assertNotEqual(retried['attempts'][0]['mediation_request_id'],
                                retried['attempts'][1]['mediation_request_id'])
            self.assertEqual(retried['attempts'][1]['mediation_request_id'],retry['result']['request_id'])
        finally:
            for server in reversed(servers): server.close(); await server.wait_closed()
            await outbox.close(); await runner.cleanup()

    async def test_foreign_pending_then_denied_request_does_not_block_or_leak(self):
        await self.start(); thread=str(uuid.uuid4()); request_id=str(uuid.uuid4())
        request={'request_id':request_id,'principal':'other@example.org','native_session_id':thread,
                 'request_base64':base64.b64encode(b'foreign private request').decode(),
                 'justification_base64':'','files':[]}
        await self.audit.record('agent_request',encoded(request))
        with self.assertRaises(SessionHistoryUnavailable):
            await self.capture(native_session_id=thread,inkbox_uid=os.getuid())
        query={'operation':'query','categories':['tool','outcome'],'before':None,'limit':50}
        with self.assertRaises(SessionHistoryUnavailable): await self.page(thread,query)
        await self.audit.record('mediation_denial',encoded({'request_id':request_id,'native_session_id':thread,
            'reason':'Scope does not match','retryable':False}))
        snapshot=await self.capture(native_session_id=thread,inkbox_uid=os.getuid())
        history=await snapshot.query(categories=['tool','governance','outcome'])
        self.assertNotIn(request_id,repr(history))
        self.assertNotIn('foreign private request',repr(history))
        page=await self.page(thread,query)
        self.assertNotIn(request_id,repr(page))
        self.assertNotIn('foreign private request',repr(page))
        rows=await self.owner.fetch("SELECT raw FROM maple_checkbox_audit.observations WHERE kind='checkbox_observation'")
        retained=[json.loads(base64.b64decode(envelope['raw_base64'])) for row in rows
                  if (envelope:=json.loads(bytes(row['raw'])))['kind'] in ('agent_request','mediation_denial')]
        self.assertEqual([item['request_id'] for item in retained],[request_id,request_id])

    async def test_foreign_denied_decision_is_validated_without_exposing_it(self):
        await self.start(); thread=str(uuid.uuid4()); gate=CheckBox()
        gate.raw=b'{"decision":false,"explaination":"Fixture policy denies","mutating":false}'
        executor=Executor()
        denied=await Mediator(self.audit,Loader(self.audit),gate,executor,native_session_id=thread).handle(
            principal='other@example.org',request=b'foreign denied request')
        self.assertFalse(denied.decision)
        self.assertEqual(executor.material,[])
        snapshot=await self.capture(native_session_id=thread,inkbox_uid=os.getuid())
        result=await snapshot.query(categories=['tool','governance','outcome'])
        self.assertNotIn(denied.request_id,repr(result))
        self.assertNotIn('foreign denied request',repr(result))

    async def test_foreign_denial_with_conflicting_request_fails_closed(self):
        await self.start(); thread=str(uuid.uuid4()); request_id=str(uuid.uuid4())
        request={'request_id':request_id,'principal':'other@example.org','native_session_id':thread,
                 'request_base64':base64.b64encode(b'foreign').decode(),'justification_base64':'','files':[]}
        await self.audit.record('agent_request',encoded(request))
        await self.audit.record('mediation_denial',encoded({'request_id':request_id,'native_session_id':thread,
            'reason':'Scope does not match','retryable':False}))
        await self.audit.record('agent_request',encoded({**request,'request_base64':base64.b64encode(b'changed').decode()}))
        with self.assertRaises(SessionHistoryUnavailable):
            await self.capture(native_session_id=thread,inkbox_uid=os.getuid())

    async def test_foreign_denial_with_corrupt_file_evidence_fails_closed(self):
        await self.start(); thread=str(uuid.uuid4()); request_id=str(uuid.uuid4())
        request={'request_id':request_id,'principal':'other@example.org','native_session_id':thread,
                 'request_base64':base64.b64encode(b'foreign').decode(),'justification_base64':'',
                 'files':[{'path':'/fixture','content_base64':'not-valid-base64!'}]}
        await self.audit.record('agent_request',encoded(request))
        await self.audit.record('mediation_denial',encoded({'request_id':request_id,'native_session_id':thread,
            'reason':'Scope does not match','retryable':False}))
        with self.assertRaises(SessionHistoryUnavailable):
            await self.capture(native_session_id=thread,inkbox_uid=os.getuid())

    async def test_foreign_denial_with_an_effect_fails_closed(self):
        await self.start(); thread=str(uuid.uuid4()); request_id=str(uuid.uuid4())
        request={'request_id':request_id,'principal':'other@example.org','native_session_id':thread,
                 'request_base64':base64.b64encode(b'foreign').decode(),'justification_base64':'','files':[]}
        await self.audit.record('agent_request',encoded(request))
        await self.audit.record('mediation_denial',encoded({'request_id':request_id,'native_session_id':thread,
            'reason':'Scope does not match','retryable':False}))
        await self.audit.record('effect_result',encoded({'request_id':request_id,'native_session_id':thread,
            'raw_base64':base64.b64encode(b'unexpected effect').decode()}))
        with self.assertRaises(SessionHistoryUnavailable):
            await self.capture(native_session_id=thread,inkbox_uid=os.getuid())

    async def test_mediation_outcome_without_scoped_request_fails_closed(self):
        await self.start(); thread=str(uuid.uuid4())
        await self.audit.record('effect_result',encoded({'request_id':str(uuid.uuid4()),'native_session_id':thread,
            'raw_base64':base64.b64encode(b'unknown result').decode()}))
        with self.assertRaises(SessionHistoryUnavailable):
            await self.capture(native_session_id=thread,inkbox_uid=os.getuid())

    async def test_mediation_decision_must_match_exact_request_and_files(self):
        await self.start(); thread=str(uuid.uuid4())
        result=await Mediator(self.audit,Loader(self.audit),CheckBox(),Executor(),native_session_id=thread).handle(
            principal='owner@example.org',request=b'original request',files=(CapturedFile('/fixture.txt',b'original'),))
        rows=await self.owner.fetch("SELECT sequence,raw FROM maple_checkbox_audit.observations "
                                    "WHERE kind='checkbox_observation' ORDER BY sequence")
        for row in rows:
            envelope=json.loads(bytes(row['raw']))
            if envelope['kind']!='agent_request': continue
            value=json.loads(base64.b64decode(envelope['raw_base64']))
            if value['request_id']!=result.request_id: continue
            value['files'][0]['content_base64']=base64.b64encode(b'changed').decode()
            envelope['raw_base64']=base64.b64encode(encoded(value)).decode()
            await self.owner.execute('UPDATE maple_checkbox_audit.observations SET raw=$1 WHERE sequence=$2',
                                     encoded(envelope),row['sequence'])
            break
        else: self.fail('Mediated request was not recorded')
        with self.assertRaises(SessionHistoryUnavailable):
            await self.capture(native_session_id=thread,inkbox_uid=os.getuid())
        query={'operation':'query','categories':['outcome'],'before':None,'limit':10}
        with self.assertRaises(SessionHistoryUnavailable): await self.page(thread,query)

    async def test_paged_reviewer_provenance_is_unknown_when_untrusted_or_ambiguous(self):
        await self.start(); thread=str(uuid.uuid4())
        action=await Mediator(self.audit,DevelopmentRules(self.audit),DevelopmentReviewer(self.audit),Executor(),
            native_session_id=thread).handle(principal='owner@example.org',request=b'fixture action')
        query={'operation':'query','categories':['governance'],'before':None,'limit':10}
        result=await self.page(thread,query)
        self.assertEqual(len(result['records']),1)
        decision=result['records'][0]; provenance=decision['reviewer_provenance']
        self.assertEqual(provenance['mode'],'development_allow_all')
        mode_sequence=provenance['sequence']
        row=await self.owner.fetchrow('SELECT raw FROM maple_checkbox_audit.observations WHERE sequence=$1',mode_sequence)
        original=bytes(row['raw']); envelope=json.loads(original)
        body=json.loads(base64.b64decode(envelope['raw_base64']))
        self.assertEqual(body['request_id'],action.request_id)
        for change in ('untrusted','digest','classification','missing'):
            modified=dict(envelope)
            if change=='untrusted': modified['uid']=os.getuid()+1
            elif change in ('digest','classification'):
                value=({**body,'digest':'0'*64} if change=='digest' else
                       {**body,'mutation_classification':'confirmed'})
                modified['raw_base64']=base64.b64encode(encoded(value)).decode()
            else: modified['kind']='unrelated_observation'
            await self.owner.execute('UPDATE maple_checkbox_audit.observations SET raw=$1 WHERE sequence=$2',
                                     encoded(modified),mode_sequence)
            page=await self.page(thread,query)
            self.assertIsNone(page['records'][0]['reviewer_provenance'])
            with self.assertRaises(SessionHistoryUnavailable):
                await self.page(thread,{'operation':'read','sequence':mode_sequence,'offset':0,'length':32768})
            await self.owner.execute('UPDATE maple_checkbox_audit.observations SET raw=$1 WHERE sequence=$2',
                                     original,mode_sequence)
        class ReplayedReviewer(DevelopmentReviewer):
            async def review(self,material):
                await super().review(material)
                return await super().review(material)
        second=await Mediator(self.audit,DevelopmentRules(self.audit),ReplayedReviewer(self.audit),Executor(),
            native_session_id=thread).handle(principal='owner@example.org',request=b'another fixture action')
        page=await self.page(thread,query)
        replayed=next(item for item in page['records'] if item['event_id'].endswith(second.request_id))
        self.assertIsNone(replayed['reviewer_provenance'])
        class InconsistentReviewer(DevelopmentReviewer):
            async def review(self,material):
                await super().review(material)
                return b'{"decision":false,"explaination":"fixture denial","mutating":true}'
        denied=await Mediator(self.audit,DevelopmentRules(self.audit),InconsistentReviewer(self.audit),Executor(),
            native_session_id=thread).handle(principal='owner@example.org',request=b'denied fixture action')
        page=await self.page(thread,query)
        inconsistent=next(item for item in page['records'] if item['event_id'].endswith(denied.request_id))
        self.assertIsNone(inconsistent['reviewer_provenance'])

    async def test_paged_worker_tool_requires_all_chunks_and_the_source_message(self):
        from maple.worker_events import _project
        await self.start(); await self.chat(1); thread=str(uuid.uuid4())
        worker={'id':'worker-large','event':_project('item/commandExecution/outputDelta',{
            'threadId':'thread','turnId':'turn','itemId':'item','delta':'x'*40000})}
        raw=json.dumps(worker,ensure_ascii=True,allow_nan=False,sort_keys=True,separators=(',',':')).encode()
        key=hashlib.sha256(b'worker-large').hexdigest()
        async def write_chunk(index,data):
            chunk={'version':1,'worker_event_id':'worker-large','turn_id':'turn',
                'sha256':hashlib.sha256(raw).hexdigest(),'total_bytes':len(raw),'offset':index*32768,
                'chunks':2,'source_message_ids':['message-1'],'data_base64':base64.b64encode(data).decode()}
            await self.write('session_activity',source='trusted_observer',category='tool',
                event_id=f'worker-tool:{key}:{index}',raw_base64=base64.b64encode(encoded(chunk)).decode())
        query={'operation':'query','categories':['tool'],'before':None,'limit':1}
        await write_chunk(0,raw[:32768])
        with self.assertRaises(SessionHistoryUnavailable): await self.page(thread,query)
        await write_chunk(1,raw[32768:])
        page=await self.page(thread,query)
        self.assertEqual([item['event_id'] for item in page['records']],[f'worker-tool:{key}:1'])
        await write_chunk(1,b'z'+raw[32769:])
        with self.assertRaises(SessionHistoryUnavailable): await self.page(thread,query)

    async def test_mediated_history_paginates_and_rejects_conflicting_replays(self):
        await self.start(); thread=str(uuid.uuid4()); gate=CheckBox(); loader=Loader(self.audit)
        # Each request records three candidates; the replay must follow the
        # first page so the reader has to reconcile across the boundary.
        self.assertGreater(12*3,_MEDIATION_PAGE)
        for index in range(12):
            await Mediator(self.audit,loader,gate,Executor(),native_session_id=thread).handle(
                principal='owner@example.org',request=f'fixture {index}'.encode())
        rows=await self.owner.fetch("SELECT raw FROM maple_checkbox_audit.observations "
                                    "WHERE kind='checkbox_observation' ORDER BY sequence")
        envelope=next(json.loads(bytes(row['raw'])) for row in rows
                      if json.loads(bytes(row['raw']))['kind']=='effect_result')
        envelope['id']=uuid.uuid4().hex
        await self.owner.execute("INSERT INTO maple_checkbox_audit.observations(observed_ns,kind,raw) "
                                 "VALUES($1,'checkbox_observation',$2)",time.time_ns(),encoded(envelope))
        snapshot=await self.capture(native_session_id=thread,inkbox_uid=os.getuid())
        expected=(await snapshot.query(categories=['tool','governance','outcome']))['records']
        self.assertEqual(len(expected),36)
        paged=await self.page(thread,{'operation':'query','categories':['tool','governance','outcome'],
                                      'before':None,'limit':100})
        self.assertEqual([(item['sequence'],item['event_id'],item['sha256']) for item in paged['records']],
                         [(item['sequence'],item['event_id'],item['sha256']) for item in expected])
        value=json.loads(base64.b64decode(envelope['raw_base64']))
        value['raw_base64']=base64.b64encode(b'conflicting result').decode()
        envelope['id']=uuid.uuid4().hex; envelope['raw_base64']=base64.b64encode(encoded(value)).decode()
        await self.owner.execute("INSERT INTO maple_checkbox_audit.observations(observed_ns,kind,raw) "
                                 "VALUES($1,'checkbox_observation',$2)",time.time_ns(),encoded(envelope))
        with self.assertRaises(SessionHistoryUnavailable):
            await self.capture(native_session_id=thread,inkbox_uid=os.getuid())
        with self.assertRaises(SessionHistoryUnavailable):
            await self.page(thread,{'operation':'query','categories':['outcome'],'before':None,'limit':100})

    async def test_indexed_scans_keep_interleaved_branches_across_pages(self):
        thread=str(uuid.uuid4()); other=str(uuid.uuid4()); uid=os.getuid()
        scoped=[]; mediated=[]
        async def insert(kind,raw):
            return await self.owner.fetchval('INSERT INTO maple_checkbox_audit.observations '
                '(observed_ns,kind,raw) VALUES($1,$2,$3) RETURNING sequence',time.time_ns(),kind,raw)
        def envelope(kind,raw,producer=uid):
            return encoded({'id':uuid.uuid4().hex,'uid':producer,'kind':kind,
                            'raw_base64':base64.b64encode(raw).decode()})
        # Direct scoped observations, wrapped scope, malformed envelopes, both
        # mediation indexes and irrelevant threads are deliberately interleaved.
        for index in range(45):
            direct=await insert('session_activity',encoded({'index':index}))
            scoped.append((direct,False))
            wrapped=await insert('checkbox_observation',envelope('session_activity',encoded({'index':index})))
            scoped.append((wrapped,False))
            if index%7==0:
                invalid=await insert('checkbox_observation',b'invalid envelope')
                scoped.append((invalid,True))
            kind='agent_request' if index%2==0 else 'effect_not_applied'
            body=encoded({'native_session_id':thread,'index':index})
            mediated.append(await insert('checkbox_observation',envelope(kind,body)))
            await insert('checkbox_observation',envelope(kind,encoded({'native_session_id':other})))
            await insert('checkbox_observation',envelope(kind,body,producer=uid+1))
        watermark=await self.owner.fetchval('SELECT MAX(sequence) FROM maple_checkbox_audit.observations')
        for limit in (1,2,7,32):
            cursor=0; actual=[]
            while True:
                page=await self.owner.fetch(_SCOPED_SCAN,cursor,watermark,['session_activity'],limit,
                                            'owner@example.org','session-1')
                if not page: break
                actual.extend((row['sequence'],row['invalid']) for row in page)
                cursor=page[-1]['sequence']
            self.assertEqual(actual,scoped)
            cursor=0; actual=[]
            while True:
                page=await self.owner.fetch(_MEDIATION_SCAN,cursor,watermark,sorted(_MEDIATION_TYPES),
                                            str(uid),thread,limit)
                if not page: break
                actual.extend(row['sequence'] for row in page)
                cursor=page[-1]['sequence']
            self.assertEqual(actual,mediated)
        # Limits must also apply at the original snapshot watermark.
        cutoff=mediated[17]
        page=await self.owner.fetch(_MEDIATION_SCAN,0,cutoff,sorted(_MEDIATION_TYPES),str(uid),thread,32)
        self.assertEqual([row['sequence'] for row in page],[seq for seq in mediated if seq<=cutoff])

    async def test_page_and_group_queries_keep_related_scoped_observations(self):
        await self.start()
        first=await self.write('session_chat_message',source='trusted_ingress',role='user',message_id='first',
                               text_base64=base64.b64encode(b'first').decode())
        second=await self.write('session_chat_message',source='trusted_ingress',role='user',message_id='second',
                                text_base64=base64.b64encode(b'second').decode())
        key='a'*64; chunks=[]
        for index in range(2):
            chunks.append(await self.write('session_activity',source='trusted_observer',category='tool',
                event_id=f'worker-tool:{key}:{index}',raw_base64=base64.b64encode(b'fixture').decode()))
        binding=await self.audit.record('checkbox_session_context_bound',encoded({
            'principal':'owner@example.org','session_id':'session-1','request_id':'fixture-review'}))
        thread=str(uuid.uuid4()); gate=CheckBox(); loader=Loader(self.audit)
        action=await Mediator(self.audit,loader,gate,Executor(),native_session_id=thread).handle(
            principal='owner@example.org',request=b'first action')
        other=await Mediator(self.audit,loader,gate,Executor(),native_session_id=thread).handle(
            principal='owner@example.org',request=b'second action')
        watermark=await self.owner.fetchval('SELECT MAX(sequence) FROM maple_checkbox_audit.observations')
        kinds=['session_context_started','session_chat_message','session_activity','checkbox_session_context_bound']
        groups=['start','chat:first',f'activity:worker-tool:{key}','binding:fixture-review']
        rows=await self.owner.fetch(_SCOPED_GROUP_SCAN,0,watermark,kinds,128,
                                    'owner@example.org','session-1',groups)
        self.assertEqual(len(rows),5)
        self.assertLess(rows[0]['sequence'],first)
        self.assertEqual({row['sequence'] for row in rows},{rows[0]['sequence'],first,*chunks,binding})
        self.assertNotIn(second,{row['sequence'] for row in rows})
        page=await self.owner.fetch(_SCOPED_PAGE,watermark+1,watermark,['session_chat_message'],2,
                                    'owner@example.org','session-1')
        self.assertEqual([row['sequence'] for row in page],[second,first])
        rows=await self.owner.fetch(_MEDIATION_GROUP_SCAN,0,watermark,sorted(_MEDIATION_TYPES),
                                    str(os.getuid()),thread,32,[action.request_id])
        self.assertEqual(len(rows),3)
        for row in rows:
            envelope=json.loads(bytes(row['raw']))
            self.assertEqual(json.loads(base64.b64decode(envelope['raw_base64']))['request_id'],action.request_id)
        rows=await self.owner.fetch(_MEDIATION_GROUP_SCAN,0,watermark,sorted(_MEDIATION_TYPES),
                                    str(os.getuid()),thread,32,[action.request_id,other.request_id])
        self.assertEqual(len(rows),6)
        self.assertEqual({json.loads(base64.b64decode(json.loads(bytes(row['raw']))['raw_base64']))['request_id']
                          for row in rows},{action.request_id,other.request_id})
        page=await self.owner.fetch(_MEDIATION_PAGE_SCAN,watermark+1,watermark,sorted(_MEDIATION_TYPES),
                                    str(os.getuid()),thread,1)
        envelope=json.loads(bytes(page[0]['raw']))
        self.assertEqual(json.loads(base64.b64decode(envelope['raw_base64']))['request_id'],other.request_id)

    async def test_github_action_is_retrievable_from_scoped_audit(self):
        await self.start(); thread=str(uuid.uuid4())
        async def issue(request):
            self.assertEqual(await request.json(),{'title':'Fixture issue'})
            return web.json_response({'number':7,'html_url':'https://github.com/owner/workspace/issues/7'},status=201)
        app=web.Application(); app.router.add_post('/repos/owner/workspace/issues',issue)
        runner=web.AppRunner(app); await runner.setup()
        site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
        origin='http://127.0.0.1:'+str(site._server.sockets[0].getsockname()[1])
        try:
            repo=GitHubRepository(self.audit,Loader(self.audit),self.gate,owner='owner',repository='workspace',
                                  token='fixture-secret',origin=origin,allow_loopback_fixture=True)
            response=await repo.request(principal='owner@example.org',method='POST',path='issues',
                body=encoded({'title':'Fixture issue'}),native_session_id=thread)
            self.assertTrue(response['decision']); self.assertEqual(response['response']['status'],201)
            snapshot=await self.capture(native_session_id=thread,inkbox_uid=os.getuid())
            records=(await snapshot.query(categories=['tool','governance','outcome']))['records']
            self.assertEqual(len(records),3)
            values=[json.loads(base64.b64decode(item['content_base64'])) for item in records]
            self.assertEqual(len({item['request_id'] for item in values}),1)
            request=next(item for item in values if 'request_base64' in item)
            operation=json.loads(base64.b64decode(request['request_base64']))
            self.assertEqual((operation['method'],operation['destination']),('POST',origin+'/repos/owner/workspace/issues'))
            outcome=next(item for item in values if 'raw_base64' in item)
            self.assertEqual(json.loads(base64.b64decode(outcome['raw_base64']))['status'],201)
        finally:
            await runner.cleanup()

    async def test_mediated_denial_and_uncertain_effect_remain_distinct(self):
        await self.start(); thread=str(uuid.uuid4()); gate=CheckBox(); loader=Loader(self.audit)
        gate.raw=b'{"decision":false,"explaination":"Denied fixture","mutating":true}'
        denied=await Mediator(self.audit,loader,gate,Executor(),native_session_id=thread).handle(
            principal='owner@example.org',request=b'denied request')
        self.assertFalse(denied.decision)
        gate.raw=b'{"decision":true,"explaination":"","mutating":true}'
        executor=Executor(); executor.error=OSError('fixture effect uncertainty')
        with self.assertRaises(EffectUncertain):
            await Mediator(self.audit,loader,gate,executor,native_session_id=thread).handle(
                principal='owner@example.org',request=b'uncertain request')
        snapshot=await self.capture(native_session_id=thread,inkbox_uid=os.getuid())
        outcomes=(await snapshot.query(categories=['outcome']))['records']
        self.assertEqual({item['event_id'].split(':')[1] for item in outcomes},
                         {'effect_uncertain','mediation_denial'})
        self.assertEqual(len({json.loads(base64.b64decode(item['content_base64']))['request_id']
                              for item in outcomes}),2)

    async def test_unapplied_effect_is_available_after_online_index_install(self):
        await self.owner.execute('DROP INDEX maple_checkbox_audit.maple_audit_history_not_applied_v1')
        await self.owner.execute('DROP FUNCTION maple_checkbox_audit.history_not_applied_key_v1(bytea)')
        await self.start(); thread=str(uuid.uuid4()); executor=Executor()
        executor.error=EffectNotApplied('Session changed before delivery')
        with self.assertRaises(EffectNotApplied):
            await Mediator(self.audit,Loader(self.audit),self.gate,executor,native_session_id=thread).handle(
                principal='owner@example.org',request=b'fixture delivery')
        created=await install_history_indexes(self.admin_secret,allow_insecure_loopback_fixture=True)
        self.assertEqual(created,('maple_audit_history_not_applied_v1',))
        await self.owner.execute('SET enable_seqscan=off')
        plan=await self.owner.fetch('EXPLAIN '+_MEDIATION_SCAN,0,2**63-1,sorted(_MEDIATION_TYPES),
                                    str(os.getuid()),thread,8)
        self.assertIn('maple_audit_history_not_applied_v1',' '.join(row[0] for row in plan))
        await self.owner.execute('RESET enable_seqscan')
        snapshot=await self.capture(native_session_id=thread,inkbox_uid=os.getuid())
        records=(await snapshot.query(categories=['tool','governance','outcome']))['records']
        self.assertEqual([item['event_id'].split(':')[1] for item in records],
                         ['effect_not_applied','checkbox_decision','agent_request'])
        outcome=json.loads(base64.b64decode(records[0]['content_base64']))
        self.assertEqual((outcome['type'],outcome['message']),('EffectNotApplied','Session changed before delivery'))
        other=await self.capture(native_session_id=str(uuid.uuid4()),inkbox_uid=os.getuid())
        self.assertEqual((await other.query(categories=['tool','governance','outcome']))['records'],[])
        await self.audit.record('effect_result',encoded({'request_id':outcome['request_id'],
            'native_session_id':thread,'raw_base64':base64.b64encode(b'conflict').decode()}))
        with self.assertRaises(SessionHistoryUnavailable):
            await self.capture(native_session_id=thread,inkbox_uid=os.getuid())

    async def test_unapplied_effect_without_approved_request_fails_closed(self):
        await self.start(); thread=str(uuid.uuid4())
        await self.audit.record('effect_not_applied',encoded({'request_id':str(uuid.uuid4()),
            'native_session_id':thread,'type':'EffectNotApplied','message':'fixture'}))
        with self.assertRaises(SessionHistoryUnavailable):
            await self.capture(native_session_id=thread,inkbox_uid=os.getuid())

    async def test_unrelated_valid_observations_do_not_consume_scope_scan_budget(self):
        await self.start(); await self.chat(1)
        values=[]
        for _ in range(3000):
            envelope={'id':uuid.uuid4().hex,'uid':1000,'kind':'worker_transport_request',
                      'raw_base64':base64.b64encode(b'irrelevant event').decode('ascii')}
            values.append((1,'checkbox_observation',encoded(envelope)))
        await self.owner.executemany('INSERT INTO maple_checkbox_audit.observations '
                                     '(observed_ns,kind,raw) VALUES($1,$2,$3)',values)
        await self.owner.execute('INSERT INTO maple_checkbox_audit.observations(observed_ns,kind,raw) '
                                 'VALUES($1,$2,$3)',1,'unrelated_binary',b'\xff\x00')
        snapshot=await self.capture(max_rows=2)
        context=await snapshot.initial_context()
        self.assertEqual([item['event_id'] for item in context['chat']],['message-1'])
        scoped=await self.capture(max_rows=2,native_session_id=str(uuid.uuid4()),inkbox_uid=os.getuid())
        self.assertEqual([item['event_id'] for item in (await scoped.initial_context())['chat']],['message-1'])
        with self.assertRaises(SessionHistoryUnavailable): await self.capture(max_rows=1)

    async def test_malformed_unrelated_envelope_is_not_filtered_out(self):
        await self.start()
        raw=(b'{"id":"'+b'a'*32+b'","id":"'+b'b'*32+
             b'","uid":1000,"kind":"worker_transport_request","raw_base64":"eA=="}')
        await self.owner.execute('INSERT INTO maple_checkbox_audit.observations(observed_ns,kind,raw) '
                                 "VALUES(1,'checkbox_observation',$1)",raw)
        with self.assertRaises(SessionHistoryUnavailable): await self.capture()

    async def test_other_users_scoped_events_do_not_consume_this_users_budget(self):
        await self.start(); await self.chat(1)
        # The reader validates identity before excluding foreign records. The
        # remaining fields are deliberately incomplete, as in the decoder's
        # existing foreign-scope behavior.
        foreign=encoded({'version':1,'principal':'other@example.org','session_id':'other-session'})
        for _ in range(5):
            await self.audit.record('session_chat_message',foreign)
            await self.owner.execute('INSERT INTO maple_checkbox_audit.observations(observed_ns,kind,raw) '
                                     "VALUES(1,'session_chat_message',$1)",foreign)
        padding=base64.b64encode(b'x'*700000).decode('ascii')
        for index in range(60):
            await self.audit.record('session_activity',encoded({'version':1,'source':'trusted_observer',
                'principal':'other@example.org','session_id':'other-session','event_id':f'foreign-{index}',
                'category':'outcome','recorded_ns':time.time_ns(),'raw_base64':padding}))
        foreign_bytes=await self.owner.fetchval("SELECT COALESCE(sum(octet_length(raw)),0) "
            "FROM maple_checkbox_audit.observations WHERE kind='checkbox_observation' "
            "AND maple_checkbox_audit.history_key_v1(raw)='scope'")
        self.assertGreater(foreign_bytes,64*1024*1024)
        snapshot=await self.capture(max_rows=2)
        self.assertEqual([item['event_id'] for item in (await snapshot.query(categories=['chat']))['records']],
                         ['message-1'])

    async def test_scoped_filter_does_not_hide_duplicate_identity_keys(self):
        await self.start()
        raw=(b'{"version":1,"principal":"owner@example.org","principal":"other@example.org",'
             b'"session_id":"other-session"}')
        await self.audit.record('session_chat_message',raw)
        with self.assertRaises(SessionHistoryUnavailable): await self.capture()

    async def test_scoped_filter_does_not_hide_invalid_base64(self):
        await self.start()
        envelope=encoded({'id':uuid.uuid4().hex,'uid':os.getuid(),
                          'kind':'session_chat_message','raw_base64':'eA===='})
        await self.owner.execute('INSERT INTO maple_checkbox_audit.observations(observed_ns,kind,raw) '
                                 "VALUES(1,'checkbox_observation',$1)",envelope)
        with self.assertRaises(SessionHistoryUnavailable): await self.capture()

    async def test_malformed_envelope_after_first_page_still_fails_closed(self):
        await self.start()
        for index in range(130): await self.chat(index)
        await self.owner.execute('INSERT INTO maple_checkbox_audit.observations(observed_ns,kind,raw) '
                                 "VALUES(1,'checkbox_observation',$1)",b'not-json')
        with self.assertRaises(SessionHistoryUnavailable): await self.capture()

    async def test_index_keeps_invalid_envelopes_as_fail_closed_candidates(self):
        await self.start()
        cases = [b'\xff', b'not-json', b'[]', b'{}',
                 b'{"id":"'+b'a'*32+b'","uid":1000,"kind":"\\ud800","raw_base64":"eA=="}',
                 encoded({'id':'a'*32,'uid':-1,'kind':'unrelated','raw_base64':'eA=='}),
                 encoded({'id':'a'*32,'uid':True,'kind':'unrelated','raw_base64':'eA=='}),
                 encoded({'id':'a'*32,'uid':1000,'kind':'unrelated','raw_base64':'eA==','extra':1})]
        for raw in cases:
            sequence=await self.owner.fetchval('INSERT INTO maple_checkbox_audit.observations '
                "(observed_ns,kind,raw) VALUES(1,'checkbox_observation',$1) RETURNING sequence",raw)
            with self.subTest(raw=raw), self.assertRaises(SessionHistoryUnavailable):
                await self.capture()
            # Each malformed observation belongs only to this disposable fixture.
            await self.owner.execute('DELETE FROM maple_checkbox_audit.observations WHERE sequence=$1',sequence)
        await self.capture()

    async def test_index_keeps_bad_mediation_payload_for_its_trusted_producer(self):
        await self.start()
        thread=str(uuid.uuid4())
        for kind in ('agent_request','effect_not_applied'):
            invalid=('!!',base64.b64encode(b'not-json').decode(),base64.b64encode(b'\xff').decode())
            if kind=='effect_not_applied': invalid+=(base64.b64encode(b'[]').decode(),)
            for bad in invalid:
                envelope=encoded({'id':uuid.uuid4().hex,'uid':os.getuid(),'kind':kind,'raw_base64':bad})
                sequence=await self.owner.fetchval('INSERT INTO maple_checkbox_audit.observations '
                    "(observed_ns,kind,raw) VALUES(1,'checkbox_observation',$1) RETURNING sequence",envelope)
                # Another producer's malformed payload is outside this scan.
                await self.capture(native_session_id=thread,inkbox_uid=os.getuid()+1)
                with self.subTest(kind=kind,bad=bad), self.assertRaises(SessionHistoryUnavailable):
                    await self.capture(native_session_id=thread,inkbox_uid=os.getuid())
                await self.owner.execute('DELETE FROM maple_checkbox_audit.observations WHERE sequence=$1',sequence)

    async def test_indexed_history_retains_a_large_mediated_request(self):
        await self.start()
        thread=str(uuid.uuid4())
        request=b'x'*900000
        payload=encoded({'request_id':str(uuid.uuid4()),'principal':'owner@example.org',
            'request_base64':base64.b64encode(request).decode(),'justification_base64':'',
            'files':[],'native_session_id':thread})
        sequence=await self.audit.record('agent_request',payload)
        snapshot=await self.capture(native_session_id=thread,inkbox_uid=os.getuid())
        records=(await snapshot.query(categories=['tool']))['records']
        self.assertEqual(len(records),1)
        self.assertEqual((records[0]['sequence'],records[0]['bytes'],records[0]['sha256']),
                         (sequence,len(payload),hashlib.sha256(payload).hexdigest()))
        chunk=await snapshot.read_record(sequence=sequence,length=32768)
        self.assertEqual(base64.b64decode(chunk['data_base64']),payload[:32768])

    async def test_paged_large_mediation_envelope_can_be_read_in_full(self):
        await self.start(); thread=str(uuid.uuid4())
        payload=encoded({'request_id':str(uuid.uuid4()),'principal':'owner@example.org',
            'request_base64':base64.b64encode(b'x'*1200000).decode(),'justification_base64':'',
            'files':[],'native_session_id':thread})
        envelope=encoded({'id':uuid.uuid4().hex,'uid':os.getuid(),'kind':'agent_request',
                          'raw_base64':base64.b64encode(payload).decode()})+b' '*(2*1024*1024)
        self.assertGreater(len(envelope),4*1024*1024)
        sequence=await self.owner.fetchval('INSERT INTO maple_checkbox_audit.observations '
            "(observed_ns,kind,raw) VALUES($1,'checkbox_observation',$2) RETURNING sequence",time.time_ns(),envelope)
        result=await self.page(thread,{'operation':'query','categories':['tool'],'before':None,'limit':10})
        self.assertEqual([item['sequence'] for item in result['records']],[sequence])
        self.assertEqual(result['records'][0]['sha256'],hashlib.sha256(payload).hexdigest())
        chunks=[]; offset=0
        while True:
            part=await self.page(thread,{'operation':'read','sequence':sequence,'offset':offset,'length':32768})
            chunk=base64.b64decode(part['data_base64']); chunks.append(chunk); offset+=len(chunk)
            if part['eof']: break
        self.assertEqual(b''.join(chunks),payload)

    async def test_online_index_install_is_resumable_and_preserves_audit_writes(self):
        await self.owner.execute('DROP INDEX maple_checkbox_audit.maple_audit_history_envelope_v1')
        await self.owner.execute('DROP INDEX maple_checkbox_audit.maple_audit_history_direct_v1')
        await self.owner.execute('DROP FUNCTION maple_checkbox_audit.history_key_v1(bytea)')
        await self.start()
        task=asyncio.create_task(install_history_indexes(self.admin_secret,allow_insecure_loopback_fixture=True))
        for index in range(20):
            await asyncio.wait_for(self.audit.record('unrelated',str(index).encode()),timeout=5)
        created=await task
        self.assertEqual(set(created),{'maple_audit_history_envelope_v1','maple_audit_history_direct_v1'})
        self.assertEqual(await install_history_indexes(self.admin_secret,allow_insecure_loopback_fixture=True),())
        await self.capture()
        self.assertEqual(await self.owner.fetchval("SELECT count(*) FROM maple_checkbox_audit.observations "
            "WHERE kind='checkbox_observation' AND (convert_from(raw,'UTF8')::json)->>'kind'='unrelated'"),20)

    async def test_audit_writer_needs_index_function_execution(self):
        import asyncpg
        await self.owner.execute('REVOKE EXECUTE ON FUNCTION maple_checkbox_audit.history_key_v1(bytea) FROM PUBLIC')
        writer=await asyncpg.connect(self.writer_secret.read_text())
        try:
            raw=encoded({'id':uuid.uuid4().hex,'uid':1000,'kind':'unrelated','raw_base64':'eA=='})
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await writer.fetchval("INSERT INTO maple_checkbox_audit.observations(observed_ns,kind,raw) "
                                      "VALUES(1,'checkbox_observation',$1) RETURNING sequence",raw)
            self.assertEqual(await install_history_indexes(self.admin_secret,allow_insecure_loopback_fixture=True),())
            self.assertIsInstance(await writer.fetchval("INSERT INTO maple_checkbox_audit.observations "
                "(observed_ns,kind,raw) VALUES(1,'checkbox_observation',$1) RETURNING sequence",raw),int)
        finally:
            await writer.close()

    async def test_online_index_install_refuses_interrupted_build_without_removing_it(self):
        import asyncpg
        await self.owner.execute('DROP INDEX maple_checkbox_audit.maple_audit_history_envelope_v1')
        await self.owner.execute("INSERT INTO maple_checkbox_audit.observations(observed_ns,kind,raw) "
                                 "VALUES (1,'unrelated','x'),(2,'unrelated','x')")
        with self.assertRaises(asyncpg.UniqueViolationError):
            await self.owner.execute('CREATE UNIQUE INDEX CONCURRENTLY maple_audit_history_envelope_v1 '
                                     'ON maple_checkbox_audit.observations(kind)')
        with self.assertRaises(HistoryIndexSetupError):
            await install_history_indexes(self.admin_secret,allow_insecure_loopback_fixture=True)
        self.assertFalse(await self.owner.fetchval("SELECT indisvalid FROM pg_index WHERE indexrelid="
            "'maple_checkbox_audit.maple_audit_history_envelope_v1'::regclass"))
        # This index was created by this fixture and its failed build has ended.
        await self.owner.execute('DROP INDEX CONCURRENTLY maple_checkbox_audit.maple_audit_history_envelope_v1')
        self.assertEqual(await install_history_indexes(self.admin_secret,allow_insecure_loopback_fixture=True),
                         ('maple_audit_history_envelope_v1',))

    async def test_online_index_install_refuses_a_valid_index_with_the_wrong_definition(self):
        await self.owner.execute('DROP INDEX maple_checkbox_audit.maple_audit_history_envelope_v1')
        await self.owner.execute('CREATE INDEX maple_audit_history_envelope_v1 '
                                 'ON maple_checkbox_audit.observations(sequence)')
        with self.assertRaises(HistoryIndexSetupError):
            await install_history_indexes(self.admin_secret,allow_insecure_loopback_fixture=True)
        self.assertTrue(await self.owner.fetchval("SELECT indisvalid FROM pg_index WHERE indexrelid="
            "'maple_checkbox_audit.maple_audit_history_envelope_v1'::regclass"))

    async def test_online_index_install_ignores_the_database_search_path(self):
        await self.owner.execute(f'ALTER DATABASE "{self.database}" SET search_path = maple_checkbox_audit, public')
        self.assertEqual(await install_history_indexes(self.admin_secret,allow_insecure_loopback_fixture=True),())

    async def test_cancelled_concurrent_build_is_detected_and_can_be_repaired(self):
        import asyncpg
        await self.owner.execute('DROP INDEX maple_checkbox_audit.maple_audit_history_envelope_v1')
        await self.owner.execute('DROP INDEX maple_checkbox_audit.maple_audit_history_direct_v1')
        await self.owner.execute('DROP FUNCTION maple_checkbox_audit.history_key_v1(bytea)')
        writer=await asyncpg.connect(self.writer_secret.read_text())
        transaction=writer.transaction()
        await transaction.start()
        task=None
        try:
            await writer.fetchval("INSERT INTO maple_checkbox_audit.observations(observed_ns,kind,raw) "
                                  "VALUES(1,'unrelated',$1) RETURNING sequence",b'fixture')
            task=asyncio.create_task(install_history_indexes(self.admin_secret,allow_insecure_loopback_fixture=True))
            async with asyncio.timeout(10):
                while not await self.owner.fetchval('''
                    SELECT EXISTS(SELECT 1 FROM pg_stat_progress_create_index p
                        JOIN pg_class c ON c.oid=p.index_relid
                        WHERE p.datname=current_database() AND c.relname='maple_audit_history_envelope_v1')
                '''):
                    if task.done(): await task
                    await asyncio.sleep(.02)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError): await task
        finally:
            if task is not None and not task.done():
                task.cancel()
                await asyncio.gather(task,return_exceptions=True)
            await transaction.rollback()
            await writer.close()
        self.assertFalse(await self.owner.fetchval("SELECT indisvalid FROM pg_index WHERE indexrelid="
            "'maple_checkbox_audit.maple_audit_history_envelope_v1'::regclass"))
        await self.start()
        with self.assertRaises(HistoryIndexSetupError):
            await install_history_indexes(self.admin_secret,allow_insecure_loopback_fixture=True)
        await self.owner.execute('DROP INDEX CONCURRENTLY maple_checkbox_audit.maple_audit_history_envelope_v1')
        self.assertEqual(set(await install_history_indexes(self.admin_secret,allow_insecure_loopback_fixture=True)),
                         {'maple_audit_history_envelope_v1','maple_audit_history_direct_v1'})
        await self.capture()

    async def test_online_index_install_refuses_a_changed_function_or_an_active_installer(self):
        await self.owner.execute('SELECT pg_advisory_lock($1::bigint)',0x4D41504C48495354)
        try:
            with self.assertRaises(HistoryIndexSetupError):
                await install_history_indexes(self.admin_secret,allow_insecure_loopback_fixture=True)
        finally:
            await self.owner.execute('SELECT pg_advisory_unlock($1::bigint)',0x4D41504C48495354)
        await self.owner.execute('DROP INDEX maple_checkbox_audit.maple_audit_history_envelope_v1')
        await self.owner.execute('DROP INDEX maple_checkbox_audit.maple_audit_history_direct_v1')
        await self.owner.execute('DROP FUNCTION maple_checkbox_audit.history_key_v1(bytea)')
        await self.owner.execute('CREATE FUNCTION maple_checkbox_audit.history_key_v1(bytea) '
                                 "RETURNS text LANGUAGE sql IMMUTABLE AS 'SELECT NULL::text'")
        with self.assertRaises(HistoryIndexSetupError):
            await install_history_indexes(self.admin_secret,allow_insecure_loopback_fixture=True)
        self.assertIsNone(await self.owner.fetchval("SELECT to_regclass("
            "'maple_checkbox_audit.maple_audit_history_envelope_v1')"))

    async def test_mixed_direct_and_wrapped_events_paginate_at_snapshot_watermark(self):
        await self.start()
        values=[]
        for index in range(140):
            chat={'version':1,'principal':'owner@example.org','session_id':'session-1',
                  'recorded_ns':index+1,'source':'trusted_ingress','role':'user',
                  'message_id':f'bulk-{index}','text_base64':base64.b64encode(str(index).encode()).decode()}
            raw=encoded(chat)
            if index%2:
                raw=encoded({'id':uuid.uuid4().hex,'uid':1000,'kind':'session_chat_message',
                             'raw_base64':base64.b64encode(raw).decode()})
                kind='checkbox_observation'
            else: kind='session_chat_message'
            values.append((index+1,kind,raw))
            noise=encoded({'id':uuid.uuid4().hex,'uid':1000,'kind':'model_response',
                           'raw_base64':base64.b64encode(b'irrelevant').decode()})
            values.append((index+1,'checkbox_observation',noise))
        await self.owner.executemany('INSERT INTO maple_checkbox_audit.observations '
                                     '(observed_ns,kind,raw) VALUES($1,$2,$3)',values)
        snapshot=await self.capture(max_rows=141)
        self.assertEqual([item['event_id'] for item in (await snapshot.initial_context())['chat']],
                         [f'bulk-{index}' for index in range(116,140)])
        self.assertEqual(len([event for event in snapshot.events if event.category=='chat']),140)

    async def test_review_context_and_history_response_are_recoverable_with_the_decision(self):
        await self.start(); await self.chat(1)
        await self.notes.record('a'*32,numbered_note(1))
        binder=SessionReviewBinder(self.audit,self.capture,principal='owner@example.org',session_id='session-1')
        path=self.root/'review.sock'; history_path=self.root/'history.sock'; audit=self.audit
        class Reviewer:
            def __init__(self): self.audit=audit
            async def review(self,material):
                self.context=material.files[-1].content
                server=await GovernanceHistoryServer(material.session_history,peer_uid=os.getuid(),
                    request_id=material.request_id).listen(history_path)
                try:
                    self.result=await GovernanceHistoryClient(history_path,peer_uid=os.getuid()).call(
                        {'operation':'query','categories':['chat'],'before':None,'limit':10})
                finally:
                    server.close(); await server.wait_closed()
                return b'{"decision":true,"explaination":"","mutating":true}'
        reviewer=Reviewer(); loader=Loader(self.audit)
        server=await CheckBoxServer(reviewer,loader,self.audit,peer_uid=os.getuid(),context_binder=binder).listen(path)
        try:
            mediator=Mediator(self.audit,loader,CheckBoxClient(path,self.audit,peer_uid=os.getuid()),Executor())
            result=await mediator.handle(principal='owner@example.org',request=b'actual request')
            self.assertTrue(result.decision)
        finally:
            server.close(); await server.wait_closed()
        rows=await self.owner.fetch("SELECT raw FROM maple_checkbox_audit.observations "
                                    "WHERE kind='checkbox_observation' ORDER BY sequence")
        events=[]
        for row in rows:
            envelope=json.loads(bytes(row['raw']))
            events.append((envelope['kind'],json.loads(base64.b64decode(envelope['raw_base64']))))
        binding=next(v for kind,v in events if kind=='checkbox_session_context_bound' and v['request_id']==result.request_id)
        chunks=[v for kind,v in events if kind=='checkbox_session_context_chunk'
                and v['capture_id']==binding['capture_id']]
        self.assertEqual(b''.join(base64.b64decode(v['data_base64']) for v in chunks),reviewer.context)
        response=next(v for kind,v in events if kind=='governance_history_tool_send_intent'
                      and v['request_id']==result.request_id)
        self.assertEqual(json.loads(base64.b64decode(response['raw_base64']))['result'],reviewer.result)
        decision=next(v for kind,v in events if kind=='checkbox_decision' and v['request_id']==result.request_id)
        self.assertTrue(decision['decision']); self.assertTrue(decision['mutating'])
        outcome=next(v for kind,v in events if kind=='effect_result' and v['request_id']==result.request_id)
        self.assertEqual(base64.b64decode(outcome['raw_base64']),b'raw result\0\xff')
        later=await self.capture()
        found=await later.query(categories=['governance'])
        self.assertEqual(len(found['records']),1)
        prepared=json.loads(base64.b64decode(found['records'][0]['content_base64']))
        self.assertEqual((prepared['request_id'],prepared['delivery']),(result.request_id,'unconfirmed'))
        self.assertTrue(prepared['decision']); self.assertTrue(prepared['mutating'])
        self.assertEqual(prepared['context_sha256'],binding['context_sha256'])
        self.assertEqual(prepared['review_digest'],binding['review_digest'])
        stored=await self.owner.fetchrow('SELECT kind,raw FROM maple_checkbox_audit.observations WHERE sequence=$1',
                                         prepared['response_sequence'])
        envelope=json.loads(bytes(stored['raw']))
        self.assertEqual((stored['kind'],envelope['kind']),('checkbox_observation','checkbox_server_response'))
        wrapper=json.loads(base64.b64decode(envelope['raw_base64']))
        self.assertEqual(base64.b64decode(wrapper['raw_base64']),base64.b64decode(prepared['response_base64']))
        marker={'version':1,'source':'session_coordinator','principal':'other@example.org',
                'session_id':'session-2','recorded_ns':time.time_ns()}
        await self.audit.record('session_context_started',encoded(marker))
        other=await PostgresSessionAuditReader.capture(self.reader_secret,self.audit,principal='other@example.org',
            session_id='session-2',allow_insecure_loopback_fixture=True)
        self.assertEqual((await other.query(categories=['governance']))['records'],[])

    async def make_large_decision(self):
        await self.start(); await self.chat(1)
        binder=SessionReviewBinder(self.audit,self.capture,principal='owner@example.org',session_id='session-1')
        response=json.dumps({'decision':False,'explaination':'fixture '+('x'*40000),'mutating':True}).encode()
        audit=self.audit
        class Reviewer:
            def __init__(self): self.audit=audit
            async def review(self,material): return response
        path=self.root/'large-review.sock'; loader=Loader(self.audit)
        server=await CheckBoxServer(Reviewer(),loader,self.audit,peer_uid=os.getuid(),context_binder=binder).listen(path)
        executor=Executor()
        try:
            result=await Mediator(self.audit,loader,CheckBoxClient(path,self.audit,peer_uid=os.getuid()),executor).handle(
                principal='owner@example.org',request=b'large denial fixture')
            self.assertFalse(result.decision); self.assertEqual(executor.material,[])
        finally:
            server.close(); await server.wait_closed()
        legacy=await self.capture()
        activity=(await legacy.query(categories=['governance']))['records'][0]
        detail=json.loads(base64.b64decode(activity['content_base64']))
        self.assertEqual(detail['response_omitted'],'size_limit')
        return response,detail,legacy

    async def test_large_decision_response_is_retrievable_only_in_its_bound_scope(self):
        response,detail,legacy=await self.make_large_decision()
        with self.assertRaises(SessionHistoryUnavailable):
            await legacy.read_record(sequence=detail['response_sequence'])
        snapshot=await self.capture(checkbox_uid=os.getuid())
        # The production paging reader must preserve the same verified link,
        # including when the exact response is read in several chunks.
        from maple.review_scope_postgres import ReviewScope
        from maple.session_audit_paging import query_page
        marker=legacy.events[0]
        scope=ReviewScope('owner@example.org','session-1','session-1',marker.sequence,marker.content)
        options={'checkbox_uid':os.getuid(),'inkbox_uid':None,'allow_insecure_loopback_fixture':True}
        _,page=await query_page(self.reader_secret,self.audit,scope,
            {'operation':'query','categories':['governance'],'before':None,'limit':10},**options)
        self.assertEqual(len(page['records']),1)
        chunks=[]; offset=0
        while True:
            _,part=await query_page(self.reader_secret,self.audit,scope,
                {'operation':'read','sequence':detail['response_sequence'],'offset':offset,'length':32768},**options)
            chunk=base64.b64decode(part['data_base64']); chunks.append(chunk); offset+=len(chunk)
            if part['eof']: break
        self.assertEqual(b''.join(chunks),response)
        history_path=self.root/'large-history.sock'
        history_server=await GovernanceHistoryServer(snapshot,peer_uid=os.getuid(),request_id='later-review').listen(history_path)
        try:
            client=GovernanceHistoryClient(history_path,peer_uid=os.getuid()); chunks=[]; offset=0
            while True:
                value=await client.call({'operation':'read','sequence':detail['response_sequence'],
                                         'offset':offset,'length':32768})
                chunk=base64.b64decode(value['data_base64']); chunks.append(chunk); offset+=len(chunk)
                if value['eof']: break
            self.assertEqual(b''.join(chunks),response)
            self.assertEqual(value['sha256'],detail['response_sha256'])
        finally:
            history_server.close(); await history_server.wait_closed()
        with self.assertRaises(SessionHistoryUnavailable): await self.capture(checkbox_uid=os.getuid(),max_rows=4)
        marker={'version':1,'source':'session_coordinator','principal':'other@example.org',
                'session_id':'session-2','recorded_ns':time.time_ns()}
        await self.audit.record('session_context_started',encoded(marker))
        other=await PostgresSessionAuditReader.capture(self.reader_secret,self.audit,principal='other@example.org',
            session_id='session-2',checkbox_uid=os.getuid(),allow_insecure_loopback_fixture=True)
        with self.assertRaises(SessionHistoryUnavailable):
            await other.read_record(sequence=detail['response_sequence'])
        marker={**marker,'principal':'owner@example.org','session_id':'session-3'}
        await self.audit.record('session_context_started',encoded(marker))
        other_session=await PostgresSessionAuditReader.capture(self.reader_secret,self.audit,
            principal='owner@example.org',session_id='session-3',checkbox_uid=os.getuid(),
            allow_insecure_loopback_fixture=True)
        with self.assertRaises(SessionHistoryUnavailable):
            await other_session.read_record(sequence=detail['response_sequence'])
        with self.assertRaises(SessionHistoryUnavailable): await self.capture(checkbox_uid=os.getuid()+1)

    async def assert_invalid_reference_refused(self,field,value):
        _,detail,_=await self.make_large_decision()
        forged={**detail,field:value}
        rows=await self.owner.fetch("SELECT sequence,raw FROM maple_checkbox_audit.observations "
                                    "WHERE kind='checkbox_observation' ORDER BY sequence")
        for row in rows:
            envelope=json.loads(bytes(row['raw']))
            if envelope['kind']!='session_activity': continue
            event=json.loads(base64.b64decode(envelope['raw_base64']))
            if not event['event_id'].startswith('checkbox-review:'): continue
            event['raw_base64']=base64.b64encode(encoded(forged)).decode()
            envelope['raw_base64']=base64.b64encode(encoded(event)).decode()
            await self.owner.execute('UPDATE maple_checkbox_audit.observations SET raw=$1 WHERE sequence=$2',
                                     encoded(envelope),row['sequence'])
            break
        else: self.fail('Synthetic prepared decision was not found')
        with self.assertRaises(SessionHistoryUnavailable): await self.capture(checkbox_uid=os.getuid())

    async def test_mismatched_response_reference_fails_closed(self):
        await self.assert_invalid_reference_refused('response_sha256','0'*64)

    async def test_unbound_response_reference_fails_closed(self):
        await self.assert_invalid_reference_refused('request_id','unbound-request')

    async def test_decision_context_predating_session_fails_closed(self):
        await self.assert_invalid_reference_refused('context_watermark',0)

    async def test_untrusted_binding_and_prepared_decision_fail_closed(self):
        await self.make_large_decision()
        rows=await self.owner.fetch("SELECT sequence,raw FROM maple_checkbox_audit.observations "
                                    "WHERE kind='checkbox_observation' ORDER BY sequence")
        for kind in ('checkbox_session_context_bound','session_activity'):
            row=next(row for row in rows if json.loads(bytes(row['raw']))['kind']==kind)
            envelope=json.loads(bytes(row['raw'])); envelope['uid']=os.getuid()+1
            await self.owner.execute('UPDATE maple_checkbox_audit.observations SET raw=$1 WHERE sequence=$2',
                                     encoded(envelope),row['sequence'])
            with self.assertRaises(SessionHistoryUnavailable): await self.capture(checkbox_uid=os.getuid())
            await self.owner.execute('UPDATE maple_checkbox_audit.observations SET raw=$1 WHERE sequence=$2',
                                     bytes(row['raw']),row['sequence'])

    async def test_untrusted_response_source_and_missing_response_fail_closed(self):
        _,detail,_=await self.make_large_decision()
        row=await self.owner.fetchrow('SELECT raw FROM maple_checkbox_audit.observations WHERE sequence=$1',
                                      detail['response_sequence'])
        envelope=json.loads(bytes(row['raw'])); envelope['uid']=os.getuid()+1
        await self.owner.execute('UPDATE maple_checkbox_audit.observations SET raw=$1 WHERE sequence=$2',
                                 encoded(envelope),detail['response_sequence'])
        with self.assertRaises(SessionHistoryUnavailable): await self.capture(checkbox_uid=os.getuid())
        await self.owner.execute('DELETE FROM maple_checkbox_audit.observations WHERE sequence=$1',
                                 detail['response_sequence'])
        with self.assertRaises(SessionHistoryUnavailable): await self.capture(checkbox_uid=os.getuid())

    async def test_session_ledger_chat_is_read_from_checkbox_postgres(self):
        role='maple_session_'+uuid.uuid4().hex
        await self.admin.execute(f'CREATE ROLE "{role}" LOGIN PASSWORD \'fixture-password\'')
        self.extra_roles.append(role)
        migration=(Path(__file__).resolve().parents[1]/'config'/'session-ledger-postgres.sql').read_text()
        await self.owner.execute(migration)
        native=(Path(__file__).resolve().parents[1]/'config'/'native-user-sessions-postgres.sql').read_text()
        await self.owner.execute(native)
        await self.owner.execute(f'''
            GRANT USAGE ON SCHEMA maple_session_ledger TO "{role}";
            GRANT SELECT,INSERT ON ALL TABLES IN SCHEMA maple_session_ledger TO "{role}";
            GRANT UPDATE(state,audit_sequence) ON maple_session_ledger.events TO "{role}";
            GRANT UPDATE(thread_id) ON maple_session_ledger.native_user_sessions TO "{role}";
            GRANT USAGE ON ALL SEQUENCES IN SCHEMA maple_session_ledger TO "{role}";
        ''')
        secret=self.root/'session-writer'
        secret.write_text(f'postgresql://{role}:fixture-password@127.0.0.1:{self.admin_port}/'
                          f'{self.database}?sslmode=disable',encoding='ascii')
        secret.chmod(0o600)
        native_sessions=await PostgresNativeUserSessions.open(secret,allow_insecure_loopback_fixture=True)
        thread=str(uuid.uuid4())
        await native_sessions.bind(email='owner@example.org',team_id='T1',user_id='U1',thread_id=thread)
        ledger=await PostgresSessionLedger.open(secret,self.audit,principal='owner@example.org',
                                               native_sessions=native_sessions,team_id='T1',
                                               allow_insecure_loopback_fixture=True)
        try:
            session=await ledger.record_user_message('event:Ev1','verified conversation')
            from maple.worker_events import _project
            event={'id':'observed-tool','event':_project('item/commandExecution/outputDelta',{
                'threadId':thread,'turnId':'turn','itemId':'item','delta':'tool result'})}
            await ledger.record_tool_activity(['event:Ev1'],event)
            snapshot=await PostgresSessionAuditReader.capture(self.reader_secret,self.audit,principal='owner@example.org',
                session_id=session,allow_insecure_loopback_fixture=True)
            context=await snapshot.initial_context()
            self.assertEqual(context['chat'][0]['event_id'],'event:Ev1')
            self.assertEqual(base64.b64decode(context['chat'][0]['content_base64']),b'verified conversation')
            tool=(await snapshot.query(categories=['tool']))['records'][0]
            chunk=json.loads(base64.b64decode(tool['content_base64']))
            self.assertEqual(json.loads(base64.b64decode(chunk['data_base64'])),event)
            self.assertEqual(chunk['source_message_ids'],['event:Ev1'])
        finally:
            await ledger.close()
            await native_sessions.close()

    async def test_migrated_legacy_chat_remains_in_the_native_sessions_audit_context(self):
        role='maple_session_'+uuid.uuid4().hex
        await self.admin.execute(f'CREATE ROLE "{role}" LOGIN PASSWORD \'fixture-password\'')
        self.extra_roles.append(role)
        root=Path(__file__).resolve().parents[1]
        await self.owner.execute((root/'tests'/'fixtures'/'session-ledger-legacy-postgres.sql').read_text())
        await self.owner.execute((root/'config'/'native-user-sessions-postgres.sql').read_text())
        await self.owner.execute(f'''
            GRANT USAGE ON SCHEMA maple_session_ledger TO "{role}";
            GRANT SELECT,INSERT ON ALL TABLES IN SCHEMA maple_session_ledger TO "{role}";
            GRANT UPDATE(state,audit_sequence) ON maple_session_ledger.events TO "{role}";
            GRANT UPDATE(thread_id) ON maple_session_ledger.native_user_sessions TO "{role}";
            GRANT USAGE ON ALL SEQUENCES IN SCHEMA maple_session_ledger TO "{role}";
        ''')
        await self.owner.execute(f'GRANT USAGE ON SCHEMA maple_session_ledger TO "{self.reader_role}";'
                                 f'GRANT SELECT ON ALL TABLES IN SCHEMA maple_session_ledger TO "{self.reader_role}"')
        secret=self.root/'legacy-session-writer'
        secret.write_text(f'postgresql://{role}:fixture-password@127.0.0.1:{self.admin_port}/'
                          f'{self.database}?sslmode=disable',encoding='ascii'); secret.chmod(0o600)
        native=await PostgresNativeUserSessions.open(secret,allow_insecure_loopback_fixture=True)
        thread=str(uuid.uuid4()); alias=uuid.uuid4().hex
        await native.bind(email='owner@example.org',team_id='T1',user_id='U1',thread_id=thread)
        start=encoded({'version':1,'source':'session_coordinator','principal':'owner@example.org',
                       'session_id':alias,'recorded_ns':time.time_ns()})
        old=encoded({'version':1,'source':'trusted_ingress','principal':'owner@example.org','session_id':alias,
                     'message_id':'legacy-message','role':'user','recorded_ns':time.time_ns(),
                     'text_base64':base64.b64encode(b'earlier context').decode()})
        start_sequence=await self.audit.record('session_context_started',start)
        chat_sequence=await self.audit.record('session_chat_message',old)
        await self.owner.execute("INSERT INTO maple_session_ledger.identity(principal) VALUES('owner@example.org')")
        await self.owner.execute('INSERT INTO maple_session_ledger.sessions(session_id,started_ns) VALUES($1,1)',alias)
        await self.owner.execute('INSERT INTO maple_session_ledger.current_session(session_id) VALUES($1)',alias)
        await self.owner.execute("INSERT INTO maple_session_ledger.events(event_key,session_id,kind,raw,state,audit_sequence) "
            "VALUES($1,$2,'session_context_started',$3,'delivered',$4)",'start:'+alias,alias,start,start_sequence)
        await self.owner.execute("INSERT INTO maple_session_ledger.events(event_key,session_id,kind,raw,state,audit_sequence) "
            "VALUES('user:legacy-message',$1,'session_chat_message',$2,'delivered',$3)",alias,old,chat_sequence)
        await self.owner.execute("SELECT set_config('maple.legacy_scope_confirmation',$1,false)",
                                 json.dumps(['owner@example.org',alias,thread]))
        await self.owner.execute("SELECT set_config('maple.legacy_scope_evidence',$1,false)",'fixture:audit-bindings')
        await self.owner.execute((root/'config'/'session-ledger-native-scope-postgres.sql').read_text())
        ledger=await PostgresSessionLedger.open(secret,self.audit,principal='owner@example.org',
            native_sessions=native,team_id='T1',allow_insecure_loopback_fixture=True)
        try:
            self.assertEqual(await ledger.record_user_message('new-message','new context'),alias)
            snapshot=await PostgresSessionAuditReader.capture(self.reader_secret,self.audit,
                principal='owner@example.org',session_id=await ledger.current_session(),allow_insecure_loopback_fixture=True)
            context=await snapshot.initial_context()
            self.assertEqual([base64.b64decode(item['content_base64']) for item in context['chat']],
                             [b'earlier context',b'new context'])
            link=(await snapshot.query(categories=['outcome']))['records'][0]
            self.assertEqual(json.loads(base64.b64decode(link['content_base64']))['native_thread'],thread)
            self.assertEqual(json.loads(base64.b64decode(link['content_base64']))['evidence_reference'],
                             'fixture:audit-bindings')
            resolver=PostgresReviewScopeResolver(self.reader_secret,team_id='T1',allow_insecure_loopback_fixture=True)
            scope=await resolver.resolve('owner@example.org')
            self.assertEqual((scope.thread,scope.session),(thread,alias)); scope.verify(snapshot)
            await self.owner.execute("UPDATE maple_session_ledger.events SET audit_sequence=99999999 "
                                     "WHERE principal='owner@example.org' AND event_key=$1",'native-session:'+thread)
            invalid=await resolver.resolve('owner@example.org')
            with self.assertRaises(ValueError): invalid.verify(snapshot)
            with self.assertRaises(SessionHistoryUnavailable):
                await PostgresSessionAuditReader.capture(self.reader_secret,self.audit,principal='other@example.org',
                    session_id=alias,allow_insecure_loopback_fixture=True)
        finally:
            await ledger.close()
            await native.close()


    async def test_shared_review_resolves_each_active_ledger_and_refuses_changed_scope(self):
        role='maple_session_'+uuid.uuid4().hex
        await self.admin.execute(f"CREATE ROLE \"{role}\" LOGIN PASSWORD 'fixture-password'")
        self.extra_roles.append(role)
        root=Path(__file__).resolve().parents[1]
        await self.owner.execute((root/'config'/'session-ledger-postgres.sql').read_text())
        await self.owner.execute((root/'config'/'native-user-sessions-postgres.sql').read_text())
        await self.owner.execute(f'''
            GRANT USAGE ON SCHEMA maple_session_ledger TO "{role}", "{self.reader_role}";
            GRANT SELECT,INSERT ON ALL TABLES IN SCHEMA maple_session_ledger TO "{role}";
            GRANT SELECT ON ALL TABLES IN SCHEMA maple_session_ledger TO "{self.reader_role}";
            GRANT UPDATE(state,audit_sequence) ON maple_session_ledger.events TO "{role}";
            GRANT UPDATE(thread_id) ON maple_session_ledger.native_user_sessions TO "{role}";
            GRANT USAGE ON ALL SEQUENCES IN SCHEMA maple_session_ledger TO "{role}";
        ''')
        secret=self.root/'session-writer'
        secret.write_text(f'postgresql://{role}:fixture-password@127.0.0.1:{self.admin_port}/'
                          f'{self.database}?sslmode=disable',encoding='ascii'); secret.chmod(0o600)
        native=await PostgresNativeUserSessions.open(secret,allow_insecure_loopback_fixture=True)
        ledgers=[]; server=None
        try:
            threads={}; prior_actions={}
            for index,name in enumerate(('alice@example.org','bob@example.org'),1):
                threads[name]=str(uuid.uuid4())
                await native.bind(email=name,team_id='T1',user_id=f'U{index}',thread_id=threads[name])
                ledger=await PostgresSessionLedger.open(secret,self.audit,principal=name,native_sessions=native,
                    team_id='T1',allow_insecure_loopback_fixture=True)
                ledgers.append(ledger)
                await ledger.record_user_message(f'Ev{index}',f'private message {index}')
                for note_index in range(7 if index==1 else 1):
                    await ledger.record_note(threads[name],f'{note_index:032x}',
                                             numbered_note(note_index,reason=f'{name} note {note_index}'),
                                             'fixture-reviewed-note')
                prior_actions[name]=await Mediator(self.audit,Loader(self.audit),CheckBox(),Executor(),
                    native_session_id=threads[name]).handle(principal=name,request=(name+' action').encode())
            resolver=PostgresReviewScopeResolver(self.reader_secret,team_id='T1',allow_insecure_loopback_fixture=True)
            binder=SharedSessionReviewBinder(self.audit,resolver,self.reader_secret,checkbox_uid=os.getuid(),
                                             inkbox_uid=os.getuid(),
                                             allow_insecure_loopback_fixture=True)
            reviewer=CheckBox(); loader=Loader(self.audit); path=self.root/'shared-review.sock'
            # History-only mode must not bind context to every stage-one review.
            history_path=self.root/'history-only-review.sock'
            history_server=await CheckBoxServer(reviewer,loader,self.audit,peer_uid=os.getuid(),
                                                history_binder=binder).listen(history_path)
            try:
                history_client=CheckBoxClient(history_path,self.audit,peer_uid=os.getuid())
                query={'operation':'query','categories':['chat'],'before':None,'limit':10}
                for name in threads:
                    response=await history_client.history(principal=name,native_thread=threads[name],query=query)
                    texts=[base64.b64decode(item['content_base64']).decode()
                           for item in response['result']['records']]
                    self.assertEqual(texts,['private message 1' if name.startswith('alice') else 'private message 2'])
                with self.assertRaises(CheckBoxTransportError):
                    await history_client.history(principal='alice@example.org',
                        native_thread=threads['bob@example.org'],query=query)
                plain=await Mediator(self.audit,loader,history_client,Executor()).handle(
                    principal='alice@example.org',request=b'unbound stage-one action')
                self.assertTrue(plain.decision)
                self.assertIsNone(reviewer.material[-1].session_history)
                reviewer.material.clear()
            finally:
                history_server.close(); await history_server.wait_closed()
            # The assembled stage-one service must offer the same scoped read
            # without attaching session context to unrelated reviews.
            from maple.checkbox_service import serve
            scope_secret=self.reader_secret; allow_loopback=True
            if os.environ.get('MAPLE_TEST_PG_SOCKET'):
                scope_secret=self.root/'history-only-socket-reader'
                host=quote(os.environ['MAPLE_TEST_PG_SOCKET'],safe='')
                scope_secret.write_text(f'postgresql://{self.reader_role}:fixture-password@{host}:5432/'
                                        f'{self.database}?sslmode=disable',encoding='ascii')
                scope_secret.chmod(0o600)
                allow_loopback=False
            stop=asyncio.Event(); ready=asyncio.Event(); service_path=self.root/'history-only-service.sock'
            service=asyncio.create_task(serve(state_directory=self.root/'history-only-state',
                review_socket=service_path,audit_socket=self.root/'audit.sock',repository_id=None,branch=None,
                human_reviewers=frozenset(),inkbox_uid=os.getuid(),stop=stop,ready=ready,
                github_rules_socket=None,requirements_git_socket=None,requirements_repository=None,
                session_scope_secret_file=scope_secret,session_history_secret_file=scope_secret,
                session_scope_team_id='T1',allow_insecure_loopback_fixture=allow_loopback,
                development_allow_all=True,worker_history_only=True))
            try:
                async with asyncio.timeout(10):
                    ready_wait=asyncio.create_task(ready.wait())
                    done,_=await asyncio.wait((service,ready_wait),return_when=asyncio.FIRST_COMPLETED)
                    if service in done: await service
                    await ready_wait
                service_client=CheckBoxClient(service_path,self.audit,peer_uid=os.getuid())
                with self.assertRaises(CheckBoxTransportError):
                    await service_client.history(principal='alice@example.org',
                        native_thread=threads['alice@example.org'],query=query)
                await self.owner.execute((root/'config'/'native-session-immutable-postgres.sql').read_text())
                for name in threads:
                    response=await service_client.history(principal=name,native_thread=threads[name],query=query)
                    self.assertEqual(len(response['result']['records']),1)
                with self.assertRaises(CheckBoxTransportError):
                    await service_client.history(principal='alice@example.org',
                        native_thread=threads['bob@example.org'],query=query)
                await self.owner.execute('ALTER TABLE maple_session_ledger.native_user_sessions '
                                         'DISABLE TRIGGER prevent_native_session_rebind')
                with self.assertRaises(CheckBoxTransportError):
                    await service_client.history(principal='alice@example.org',
                        native_thread=threads['alice@example.org'],query=query)
                await self.owner.execute('ALTER TABLE maple_session_ledger.native_user_sessions '
                                         'ENABLE TRIGGER prevent_native_session_rebind')
                await self.owner.execute('DROP TRIGGER prevent_native_session_rebind '
                                         'ON maple_session_ledger.native_user_sessions')
                await self.owner.execute('''CREATE TRIGGER prevent_native_session_rebind
                    BEFORE UPDATE OF thread_id ON maple_session_ledger.native_user_sessions
                    FOR EACH ROW WHEN (OLD.thread_id IS NULL)
                    EXECUTE FUNCTION maple_session_ledger.prevent_native_session_rebind()''')
                with self.assertRaises(CheckBoxTransportError):
                    await service_client.history(principal='alice@example.org',
                        native_thread=threads['alice@example.org'],query=query)
                await self.owner.execute('DROP TRIGGER prevent_native_session_rebind '
                                         'ON maple_session_ledger.native_user_sessions')
                await self.owner.execute('''CREATE TRIGGER prevent_native_session_rebind
                    BEFORE UPDATE OF thread_id, team_id ON maple_session_ledger.native_user_sessions
                    FOR EACH ROW EXECUTE FUNCTION maple_session_ledger.prevent_native_session_rebind()''')
                with self.assertRaises(CheckBoxTransportError):
                    await service_client.history(principal='alice@example.org',
                        native_thread=threads['alice@example.org'],query=query)
                await self.owner.execute((root/'config'/'native-session-immutable-postgres.sql').read_text())
                await self.owner.execute('''CREATE OR REPLACE FUNCTION maple_session_ledger.prevent_native_session_rebind()
                    RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$''')
                with self.assertRaises(CheckBoxTransportError):
                    await service_client.history(principal='alice@example.org',
                        native_thread=threads['alice@example.org'],query=query)
                await self.owner.execute((root/'config'/'native-session-immutable-postgres.sql').read_text())
                plain=await Mediator(self.audit,service_client,service_client,Executor()).handle(
                    principal='alice@example.org',request=b'stage-one service action')
                self.assertTrue(plain.decision)
            finally:
                stop.set(); await service
                await self.owner.execute('DROP TRIGGER IF EXISTS prevent_native_session_rebind '
                                         'ON maple_session_ledger.native_user_sessions')
            server=await CheckBoxServer(reviewer,loader,self.audit,peer_uid=os.getuid(),context_binder=binder).listen(path)
            client=CheckBoxClient(path,self.audit,peer_uid=os.getuid()); executor=Executor()
            mediator=Mediator(self.audit,loader,client,executor)
            result=await asyncio.gather(*(mediator.handle(principal=name,request=b'action') for name in threads))
            self.assertTrue(all(item.decision for item in result))
            self.assertEqual(len(reviewer.material),2)
            for material in reviewer.material:
                name=material.bound.principal
                self.assertEqual(material.review_scope.thread,threads[name])
                context=json.loads(material.files[-1].content)
                actual=base64.b64decode(context['chat'][0]['content_base64']).decode()
                self.assertEqual(actual,'private message 1' if name.startswith('alice') else 'private message 2')
                self.assertEqual(len(context['chat']),1)
                notes=[json.loads(base64.b64decode(item['content_base64']))['reason'] for item in context['notes']]
                self.assertEqual(notes,[f'{name} note {i}' for i in (range(2,7) if name.startswith('alice') else range(1))])
                history=await material.session_history.query(categories=['tool','governance','outcome'])
                actions=[json.loads(base64.b64decode(item['content_base64'])) for item in history['records']
                         if item['event_id'].startswith('mediation:')]
                self.assertEqual({item['request_id'] for item in actions},{prior_actions[name].request_id})
            # A Slack reply carries its source's trusted native thread through
            # the actual CheckBox transport and scoped context binder.
            from aiohttp import web
            from maple.slack_ingress import SlackRequest
            from maple.slack_reply import SlackReply
            from maple.mediation import ReviewUnavailable
            calls=[]
            async def slack(http_request):
                body=await http_request.json(); calls.append(body)
                return web.json_response({'ok':True,'channel':'D1','ts':'456.78',
                    'message':{'thread_ts':'123.45','text':body['text']}})
            app=web.Application(); app.router.add_post('/api/chat.postMessage',slack)
            runner=web.AppRunner(app); await runner.setup()
            site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
            port=site._server.sockets[0].getsockname()[1]
            try:
                reply=SlackReply(self.audit,loader,client,team_id='T1',token='xoxb-fixture',
                    endpoint=f'http://127.0.0.1:{port}/api/chat.postMessage',allow_loopback_fixture=True)
                request=SlackRequest('E1','event:1','T1','U1','D1','synthetic',b'frame',thread_ts='123.45')
                alice='alice@example.org'; bob='bob@example.org'
                result=await reply.post(request=request,principal=alice,text='fixture reply',
                                        review_native_session_id=threads[alice])
                self.assertTrue(result['decision']); self.assertEqual(len(calls),1)
                self.assertEqual(reviewer.material[-1].review_scope.thread,threads[alice])
                with self.assertRaises(ReviewUnavailable):
                    await reply.post(request=request,principal=alice,text='wrong session',
                                     review_native_session_id=threads[bob])
                self.assertEqual(len(calls),1)
            finally: await runner.cleanup()
            query={'operation':'query','categories':['tool','governance','outcome'],'before':None,'limit':50}
            returned={}
            for name,thread in threads.items():
                response=await client.history(principal=name,native_thread=thread,query=query)
                self.assertEqual(response['native_thread'],thread)
                actions=[item for item in response['result']['records'] if item['event_id'].startswith('mediation:')]
                self.assertEqual({json.loads(base64.b64decode(item['content_base64']))['request_id']
                                  for item in actions},{prior_actions[name].request_id})
                returned[name]=actions
            alice='alice@example.org'; bob='bob@example.org'
            with self.assertRaises(CheckBoxTransportError):
                await client.history(principal=alice,native_thread=threads[bob],query=query)
            foreign_sequence=returned[bob][0]['sequence']
            with self.assertRaises(CheckBoxTransportError):
                await client.history(principal=alice,native_thread=threads[alice],query={
                    'operation':'read','sequence':foreign_sequence,'offset':0,'length':32768})
            own_sequence=returned[alice][0]['sequence']
            own=await client.history(principal=alice,native_thread=threads[alice],query={
                'operation':'read','sequence':own_sequence,'offset':0,'length':32768})
            self.assertEqual(own['result']['sequence'],own_sequence)
            confirm_scope=binder.confirm_scope
            async def change_before_delivery(scope):
                await self.owner.execute("UPDATE maple_session_ledger.native_user_sessions SET thread_id=NULL WHERE email=$1",alice)
                await confirm_scope(scope)
            binder.confirm_scope=change_before_delivery
            try:
                with self.assertRaises(CheckBoxTransportError):
                    await client.history(principal=alice,native_thread=threads[alice],query=query)
            finally:
                binder.confirm_scope=confirm_scope
                await self.owner.execute("UPDATE maple_session_ledger.native_user_sessions SET thread_id=$1 WHERE email=$2",
                                         threads[alice],alice)
            relay_servers=[]
            try:
                for index,name in enumerate((alice,bob),1):
                    async def current(thread=threads[name]): return thread
                    relay=WorkerAuditHistoryRelay(self.audit,client,client,principal=name,
                                                  session_resolver=current,peer_uid=os.getuid())
                    relay_path=self.root/f'worker-history-{index}.sock'
                    relay_servers.append(await relay.listen(relay_path))
                    environment={**os.environ,'MAPLE_HISTORY_SOCKET':str(relay_path),
                                 'MAPLE_INKBOX_UID':str(os.getuid())}
                    process=await asyncio.create_subprocess_exec(sys.executable,
                        str(Path(__file__).resolve().parents[1]/'scripts'/'governance_history.py'),
                        'query','--category','tool','--category','governance','--category','outcome',
                        env=environment,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
                    output,error=await asyncio.wait_for(process.communicate(),30)
                    self.assertEqual(process.returncode,0,error.decode())
                    result=json.loads(output)
                    actions=[item for item in result['history']['records'] if item['event_id'].startswith('mediation:')]
                    self.assertEqual({json.loads(base64.b64decode(item['content_base64']))['request_id']
                                      for item in actions},{prior_actions[name].request_id})
            finally:
                for item in relay_servers: item.close()
                for item in relay_servers: await item.wait_closed()
            # Run the configured CheckBox service with the same real audit and session stores.
            server.close(); await server.wait_closed(); server=None
            from test_checkbox_whole_service import CheckBoxWholeServiceTest
            fixture=CheckBoxWholeServiceTest('test_factory_builder_receives_service_audit')
            fixture.enterContext=self.enterContext
            await fixture.asyncSetUp()
            stop=asyncio.Event(); ready=asyncio.Event(); service_path=self.root/'service-review.sock'
            args={**fixture.args,'state_directory':self.root/'service-state','review_socket':service_path,
                  'audit_socket':self.root/'audit.sock','stop':stop,'ready':ready,
                  'session_scope_secret_file':self.reader_secret,'session_history_secret_file':self.reader_secret,
                  'session_scope_team_id':'T1','allow_insecure_loopback_fixture':True}
            service=asyncio.create_task(serve(**args))
            try:
                async with asyncio.timeout(10):
                    ready_wait=asyncio.create_task(ready.wait())
                    done,_=await asyncio.wait((service,ready_wait),return_when=asyncio.FIRST_COMPLETED)
                    if service in done: await service
                    await ready_wait
                service_client=CheckBoxClient(service_path,self.audit,peer_uid=os.getuid())
                service_effect=Executor()
                outcome=await Mediator(self.audit,service_client,service_client,service_effect,
                    native_session_id=threads['bob@example.org']).handle(
                    principal='bob@example.org',request=b'service action')
                self.assertTrue(outcome.decision); self.assertEqual(len(service_effect.material),1)
                rows=await self.owner.fetch("SELECT raw FROM maple_checkbox_audit.observations WHERE kind='checkbox_observation'")
                bindings=[json.loads(base64.b64decode(item['raw_base64'])) for row in rows
                          if (item:=json.loads(bytes(row['raw'])))['kind']=='checkbox_session_context_bound']
                self.assertTrue(any(item['request_id']==outcome.request_id and item['principal']=='bob@example.org'
                                    and item['session_id']==threads['bob@example.org'] for item in bindings))
            finally:
                stop.set(); await service
                await fixture.asyncTearDown()
            path.unlink()
            server=await CheckBoxServer(reviewer,loader,self.audit,peer_uid=os.getuid(),context_binder=binder).listen(path)
            # A missing or changed mapping must refuse the review, not fall back to another user's history.
            await self.owner.execute("UPDATE maple_session_ledger.native_user_sessions SET thread_id=NULL WHERE email='alice@example.org'")
            refused=await mediator.handle(principal='alice@example.org',request=b'action')
            self.assertFalse(refused.decision); self.assertEqual(len(executor.material),2)
            await self.owner.execute("UPDATE maple_session_ledger.native_user_sessions SET thread_id=$1 WHERE email='alice@example.org'",threads['alice@example.org'])
            original=reviewer.review
            async def change_during_review(material):
                await self.owner.execute("UPDATE maple_session_ledger.native_user_sessions SET thread_id=NULL WHERE email='alice@example.org'")
                return await original(material)
            reviewer.review=change_during_review
            refused=await mediator.handle(principal='alice@example.org',request=b'action')
            self.assertFalse(refused.decision); self.assertEqual(len(executor.material),2)
            await self.owner.execute("UPDATE maple_session_ledger.native_user_sessions SET thread_id=$1 WHERE email='alice@example.org'",threads['alice@example.org'])
            reviewer.review=original
            seq=await self.owner.fetchval("SELECT audit_sequence FROM maple_session_ledger.events WHERE principal='bob@example.org' AND event_key=$1",'start:'+threads['bob@example.org'])
            await self.owner.execute("UPDATE maple_session_ledger.events SET audit_sequence=99999999 WHERE principal='bob@example.org' AND event_key=$1",'start:'+threads['bob@example.org'])
            refused=await mediator.handle(principal='bob@example.org',request=b'action')
            self.assertFalse(refused.decision); self.assertEqual(len(executor.material),2)
            await self.owner.execute("UPDATE maple_session_ledger.events SET audit_sequence=$1 WHERE principal='bob@example.org' AND event_key=$2",seq,'start:'+threads['bob@example.org'])
            with self.assertRaises(ValueError): await resolver.resolve('slack:T2:U1')
            # A writer credential is never accepted for the read-only lookup.
            with self.assertRaises(ValueError):
                await PostgresReviewScopeResolver(secret,team_id='T1',allow_insecure_loopback_fixture=True).resolve('bob@example.org')
            # Slack reactions use the same per-source session through the real
            # CheckBox transport, including when two users share the service.
            from maple.slack_reaction import SlackReaction
            reaction_calls=[]
            async def reaction(http_request):
                reaction_calls.append(await http_request.json())
                return web.json_response({'ok':True})
            app=web.Application(); app.router.add_post('/api/reactions.add',reaction)
            runner=web.AppRunner(app); await runner.setup(); site=web.TCPSite(runner,'127.0.0.1',0)
            await site.start(); port=site._server.sockets[0].getsockname()[1]
            try:
                for index,name in enumerate((alice,bob),1):
                    sender=SlackReaction(self.audit,loader,client,team_id='T1',token='xoxb-fixture',
                        reply_endpoint=f'http://127.0.0.1:{port}/api/chat.postMessage',
                        allow_loopback_fixture=True,session_ledger=ledgers[index-1])
                    request=SlackRequest(f'E{index}',f'Ev{index}','T1',f'U{index}',f'D{index}',
                                         'synthetic',b'frame',thread_ts='123.45',message_ts='123.45')
                    self.assertTrue(await sender.apply(request=request,principal=name,
                        worker_event_id=f'worker-{index}',turn_id=f'turn-{index}',action='add',name='eyes'))
                    reviewed=reviewer.material[-1]
                    self.assertEqual((reviewed.native_session_id,reviewed.review_scope.thread),
                                     (threads[name],threads[name]))
                    context=json.loads(reviewed.files[-1].content)
                    self.assertEqual(base64.b64decode(context['chat'][0]['content_base64']).decode(),
                                     f'private message {index}')
                self.assertEqual([call['channel'] for call in reaction_calls],['D1','D2'])
            finally:
                await runner.cleanup()
            # The authenticated ingress thread must match the resolved principal's scope.
            count=len(reviewer.material); effects=len(executor.material)
            stale=await Mediator(self.audit,loader,client,executor,native_session_id=threads[bob]).handle(
                principal=alice,request=b'stale action')
            self.assertFalse(stale.decision)
            self.assertEqual(len(reviewer.material),count)
            self.assertEqual(len(executor.material),effects)
            # A rejected foreign binding must neither expose Alice's request
            # nor make Bob's correctly bound history or later action unavailable.
            bob_scope,bob_snapshot=await binder.capture(bob,native_thread=threads[bob])
            self.assertEqual(bob_scope.thread,threads[bob])
            bob_history=await bob_snapshot.query(categories=['tool','governance','outcome'])
            self.assertNotIn('stale action',repr(bob_history))
            later=await Mediator(self.audit,loader,client,executor,native_session_id=threads[bob]).handle(
                principal=bob,request=b'bob after stale binding')
            self.assertTrue(later.decision)
            effects+=1
            accepted=await Mediator(self.audit,loader,client,executor,native_session_id=threads[alice]).handle(
                principal=alice,request=b'current action')
            self.assertTrue(accepted.decision)
            self.assertEqual(reviewer.material[-1].native_session_id,threads[alice])
            self.assertEqual(reviewer.material[-1].review_scope.thread,threads[alice])
            self.assertEqual(len(executor.material),effects+1)
            model=await Mediator(self.audit,loader,client,executor,model_context=True,model_ingress_id='fixture',
                review_native_session_id=threads[alice]).handle(principal=alice,request=b'model request')
            self.assertTrue(model.decision)
            self.assertEqual(reviewer.material[-1].native_session_id,threads[alice])
            self.assertEqual(reviewer.material[-1].review_scope.thread,threads[alice])
            # Model audit uses a different record format and must not poison later snapshots.
            scope,snapshot=await binder.capture(alice,native_thread=threads[alice])
            self.assertEqual(scope.thread,threads[alice])
            self.assertIsNotNone(snapshot)
            # Notes use the native thread, which can differ from the audit session ID.
            current=[threads[bob]]
            async def note_thread(): return current[0]
            notes_path=self.root/'scoped-notes.sock'
            notes_relay=DecisionNoteRelay(self.audit,loader,client,principal=alice,session_id=None,
                peer_uid=os.getuid(),session_ledger=ledgers[0],session_resolver=note_thread)
            notes_server=await notes_relay.listen(notes_path)
            notes_client=DecisionNoteClient(notes_path,peer_uid=os.getuid())
            try:
                count=len(reviewer.material)
                rejected=await notes_client.record('f'*32,numbered_note(50,reason='Scoped note'))
                self.assertFalse(rejected['decision'])
                self.assertEqual(len(reviewer.material),count)
                current[0]=threads[alice]
                recorded=await notes_client.record('e'*32,numbered_note(51,reason='Scoped note'))
                self.assertTrue(recorded['decision'])
                self.assertEqual(reviewer.material[-1].native_session_id,threads[alice])
                scope,snapshot=await binder.capture(alice,native_thread=threads[alice])
                history=await snapshot.query(categories=['note'])
                self.assertTrue(any(item['event_id']=='e'*32 for item in history['records']))
            finally:
                notes_server.close(); await notes_server.wait_closed()
            history_path=self.root/'scoped-worker-history.sock'
            history_relay=WorkerAuditHistoryRelay(self.audit,loader,client,principal=alice,
                session_resolver=note_thread,peer_uid=os.getuid())
            history_server=await history_relay.listen(history_path)
            history_client=GovernanceHistoryClient(history_path,peer_uid=os.getuid())
            try:
                current[0]=threads[bob]; count=len(reviewer.material)
                with self.assertRaises(OSError):
                    await history_client.call({'operation':'query','categories':['note'],'before':None,'limit':10})
                self.assertEqual(len(reviewer.material),count)
                current[0]=threads[alice]
                result=await history_client.call({'operation':'query','categories':['note'],'before':None,'limit':10})
                self.assertEqual(reviewer.material[-1].native_session_id,threads[alice])
                self.assertTrue(any(item['event_id']=='e'*32 for item in result['history']['records']))
            finally:
                history_server.close(); await history_server.wait_closed()
            # A worker's pinned submodule fetch carries its trusted session to
            # the real CheckBox transport and its mediated audit history.
            from types import SimpleNamespace
            from maple.github_relay import GitHubRelay, GitHubRelayUncertain, PinnedBundleClient
            from maple.workspace_git_fetch import WorkspaceFetchUnavailable, WorkspaceGitFetch
            from test_workspace_git_fetch import git
            source=self.root/'pinned-source'; source.mkdir(); git(source,'init','-qb','main')
            (source/'rules.md').write_text('synthetic requirements\n')
            git(source,'add','rules.md')
            git(source,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','fixture')
            revision=git(source,'rev-parse','HEAD')
            repository=GitHubRepository(self.audit,loader,client,owner='owner',repository='rules',
                token='fixture-secret',origin='http://127.0.0.1:1',allow_loopback_fixture=True)
            fetcher=WorkspaceGitFetch(repository,self.audit,principal=alice,directory=self.root/'pinned-private',
                fixture_remote=source.as_uri(),allow_file_fixture=True)
            relay=GitHubRelay(repository,self.audit,principal=alice,allow_unretained_fixture=True,pinned_fetcher=fetcher)
            from maple.native_session_binding import NativeSessionBinding
            current=[threads[alice]]
            class Worker:
                async def session_identity(worker,correlation): return current[0]
            binding=NativeSessionBinding(native,Worker(),principal=alice,team_id='T1',user_id='U1')
            relay.outbox=SimpleNamespace(session_resolver=binding)
            pinned_path=self.root/'pinned-github.sock'; pinned_server=await relay.listen(pinned_path)
            try:
                pinned=PinnedBundleClient(pinned_path,peer_uid=os.getuid())
                owner,repo,bundle=await pinned.fetch(revision)
                self.assertEqual((owner,repo),('owner','rules')); self.assertTrue(bundle)
                reviewed=reviewer.material[-1]
                self.assertEqual((reviewed.native_session_id,reviewed.review_scope.thread),
                                 (threads[alice],threads[alice]))
                _,snapshot=await binder.capture(alice,native_thread=threads[alice])
                history=await snapshot.query(categories=['tool','governance','outcome'])
                actions=[json.loads(base64.b64decode(item['content_base64'])) for item in history['records']
                         if item['event_id'].startswith('mediation:')]
                self.assertIn(reviewed.request_id,{item['request_id'] for item in actions})
                count=len(reviewer.material); current[0]=threads[bob]
                with self.assertRaises(GitHubRelayUncertain): await pinned.fetch(revision)
                self.assertEqual(len(reviewer.material),count)
                # Even a stale thread reaching CheckBox is refused before review.
                async def stale(): return threads[bob]
                relay.outbox=SimpleNamespace(session_resolver=stale)
                with self.assertRaises(GitHubRelayUncertain): await pinned.fetch(revision)
                self.assertEqual(len(reviewer.material),count)
            finally:
                pinned_server.close(); await pinned_server.wait_closed()
            # Background workspace refresh binds both main observations and
            # the intervening Git fetch to the same resolved native session.
            (source/'rules.md').write_text('updated synthetic requirements\n')
            git(source,'add','rules.md')
            git(source,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','update')
            target=git(source,'rev-parse','HEAD'); current[0]=threads[alice]
            async def main_ref(request):
                return web.json_response({'ref':'refs/heads/main','object':{'type':'commit','sha':target},
                    'url':f'http://127.0.0.1:{port}/repos/owner/rules/git/refs/heads/main'})
            app=web.Application(); app.router.add_get('/repos/owner/rules/git/ref/heads/main',main_ref)
            runner=web.AppRunner(app); await runner.setup(); site=web.TCPSite(runner,'127.0.0.1',0)
            await site.start(); port=site._server.sockets[0].getsockname()[1]
            try:
                repository=GitHubRepository(self.audit,loader,client,owner='owner',repository='rules',
                    token='fixture-secret',origin=f'http://127.0.0.1:{port}',allow_loopback_fixture=True)
                fetcher=WorkspaceGitFetch(repository,self.audit,principal=alice,directory=self.root/'workspace-private',
                    fixture_remote=source.as_uri(),allow_file_fixture=True,session_resolver=binding)
                count=len(reviewer.material)
                bundle=await fetcher.fetch(revision)
                self.assertEqual((bundle.target,bundle.native_session_id),(target,threads[alice]))
                self.assertEqual(len(reviewer.material),count+3)
                self.assertTrue(all(item.native_session_id==threads[alice]
                                    and item.review_scope.thread==threads[alice]
                                    for item in reviewer.material[count:]))
                _,snapshot=await binder.capture(alice,native_thread=threads[alice])
                history=await snapshot.query(categories=['tool','governance','outcome'])
                actions=[json.loads(base64.b64decode(item['content_base64'])) for item in history['records']
                         if item['event_id'].startswith('mediation:')]
                self.assertIn(bundle.fetch_id,{item['request_id'] for item in actions})
                current[0]=threads[bob]
                with self.assertRaises(WorkspaceFetchUnavailable): await fetcher.fetch(revision)
                self.assertEqual(len(reviewer.material),count+3)
            finally:
                await runner.cleanup()
        finally:
            if server is not None: server.close(); await server.wait_closed()
            for ledger in ledgers: await ledger.close()
            await native.close()


if __name__=='__main__': unittest.main()
