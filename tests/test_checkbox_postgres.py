"""Check exact, append-only CheckBox storage against a disposable local PostgreSQL."""

import asyncio
import base64
import hashlib
import json
import os
import struct
from pathlib import Path
import tempfile
import unittest
from urllib.parse import urlsplit
import uuid

from maple.audit_journal import AuditUnavailable
from maple.checkbox_postgres import CheckBoxPostgresAudit, _dsn
from maple.checkbox_postgres_service import serve
from maple.checkbox_audit import CheckBoxAuditClient, CheckBoxAuditUnavailable


class PostgresURIValidationTest(unittest.TestCase):
    def test_tls_required_except_explicit_loopback_fixture(self):
        secure='postgresql://writer:fixture@database.example:5432/maple?sslmode=verify-full'
        self.assertEqual(_dsn(secure,allow_insecure_loopback_fixture=False),secure)
        fixture='postgresql://writer:fixture@127.0.0.1:15499/maple?sslmode=disable'
        self.assertEqual(_dsn(fixture,allow_insecure_loopback_fixture=True),fixture)
        for value in (fixture,fixture.replace('127.0.0.1','example.org'),
                      secure.replace('verify-full','require'),secure+'&host=attacker',
                      secure+'&sslmode=disable',secure.replace(':5432','')):
            with self.subTest(value=value),self.assertRaises(ValueError):
                _dsn(value,allow_insecure_loopback_fixture=False)

    def test_explicit_unix_socket_is_distinct_from_plaintext_tcp(self):
        socket='postgresql://writer:fixture@%2Frun%2Fmaple-pg:5432/maple?sslmode=disable'
        self.assertEqual(_dsn(socket,allow_insecure_loopback_fixture=False),socket)
        invalid=(socket.replace('%2Frun%2Fmaple-pg','localhost'),
                 socket.replace('%2Frun%2Fmaple-pg','%2Frun%2F..%2Fother'),
                 socket.replace('%2Frun%2Fmaple-pg','%2Frun%2F%2Fother'),
                 socket.replace('%2Frun%2Fmaple-pg','%2Frun%2Fother%2F'),
                 socket.replace('%2Frun%2Fmaple-pg','%2Frun%2Cother'),
                 socket.replace('%2Frun%2Fmaple-pg','%2Frun%00other'),
                 socket.replace('%2Frun%2Fmaple-pg','%252Frun'),
                 socket.replace('%2Frun%2Fmaple-pg','%2Frun%3Aother'),
                 socket.replace('%2Frun%2Fmaple-pg','%2F'+('a'*100)),
                 socket.replace(':5432/',':0/'), socket.replace(':5432/','/'),
                 socket.replace('sslmode=disable','sslmode=verify-full'),
                 socket+'&host=example.org', socket+'&sslmode=disable')
        for value in invalid:
            with self.subTest(value=value),self.assertRaises(ValueError):
                _dsn(value,allow_insecure_loopback_fixture=False)


@unittest.skipUnless(os.environ.get('MAPLE_TEST_PG_WRITER') and os.environ.get('MAPLE_TEST_PG_ADMIN'),
                     'Set disposable loopback PostgreSQL fixture URIs')
class PostgresAuditTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import asyncpg
        writer=os.environ['MAPLE_TEST_PG_WRITER']; admin=os.environ['MAPLE_TEST_PG_ADMIN']
        _dsn(writer,allow_insecure_loopback_fixture=True)
        _dsn(admin,allow_insecure_loopback_fixture=True)
        urls=[urlsplit(value) for value in (writer,admin)]
        if (any(url.hostname!='127.0.0.1' or url.path!='/maple_audit_fixture' or url.query!='sslmode=disable'
                for url in urls) or urls[0].port!=urls[1].port
                or urls[0].username!='maple_audit_writer' or urls[1].username!='postgres'):
            raise ValueError('A dedicated loopback fixture database and fixture roles are required')
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.secret=self.root/'dsn'; self.secret.write_text(writer,encoding='ascii')
        self.secret.chmod(0o600)
        self.admin=await asyncpg.connect(admin)
        self.journal=await CheckBoxPostgresAudit.open(self.secret,allow_insecure_loopback_fixture=True)

    async def asyncTearDown(self):
        await self.journal.close(); await self.admin.close()

    async def test_model_request_evidence_links_to_the_provider_attempt(self):
        from aiohttp import web
        from maple.audit_latch import AuditLatch
        from maple.checkbox_audit import CheckBoxAuditServer
        from maple.checkbox_transport import CheckBoxClient, CheckBoxServer
        from maple.governed_model import GovernedModel
        from maple.model_relay import ModelRelay, ModelRelayClient
        from maple.rules_snapshot import RulesSnapshot

        calls=[]
        async def provider(request):
            calls.append(await request.read())
            return web.json_response({'id':'fixture','object':'response','status':'completed','output':[]})
        app=web.Application(client_max_size=2*1024*1024); app.router.add_post('/v1/responses',provider)
        runner=web.AppRunner(app); await runner.setup()
        site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
        port=site._server.sockets[0].getsockname()[1]
        before=await self.admin.fetchval('SELECT COALESCE(MAX(sequence),0) FROM maple_checkbox_audit.observations')
        servers=[]
        try:
            audit_path=self.root/'model-audit.sock'
            servers.append(await CheckBoxAuditServer(AuditLatch(self.journal),peer_uid=os.getuid()).listen(audit_path))
            audit=AuditLatch(CheckBoxAuditClient(audit_path,peer_uid=os.getuid()))
            class Policy:
                def __init__(self):
                    self.audit=audit; content=b'fixture policy'
                    self.snapshot=RulesSnapshot('a'*40,'b'*40,hashlib.sha256(content).hexdigest(),content)
                async def load_current(self): return self.snapshot
            class Reviewer:
                allow=True
                def __init__(self): self.requests=[]
                async def review(self,material):
                    self.requests.append(material.bound.request)
                    return (b'{"decision":true,"explaination":"","mutating":false}' if self.allow else
                            b'{"decision":false,"explaination":"fixture denial","mutating":false}')
            policy=Policy(); reviewer=Reviewer(); check_path=self.root/'model-check.sock'
            servers.append(await CheckBoxServer(reviewer,policy,audit,peer_uid=os.getuid()).listen(check_path))
            checkbox=CheckBoxClient(check_path,audit,peer_uid=os.getuid())
            model=GovernedModel(audit,checkbox,checkbox,endpoint=f'http://127.0.0.1:{port}/v1/responses',
                                allow_loopback_fixture=True)
            relay_path=self.root/'model-relay.sock'
            servers.append(await ModelRelay(model,audit,principal='fixture@example.org').listen(relay_path))
            client=ModelRelayClient(relay_path,peer_uid=os.getuid())
            request=b'{"input":"'+'\U0001f600'.encode()*262141+b'"}'
            self.assertEqual(len(request),1024*1024)
            for justification, headers in ((b'x' * 600000, ()), (b'', (('X-Fixture', 'x' * 900000),))):
                rejected=[item async for item in client.stream(request,justification,headers=headers)]
                self.assertIs(rejected[0]['decision'],False)
                self.assertFalse(audit.failed)
                self.assertEqual(calls,[])
            allowed=[item async for item in client.stream(request,b'fixture justification')]
            self.assertEqual(allowed[-1]['type'],'done'); self.assertEqual(calls,[request])
            reviewer.allow=False
            denied=[item async for item in client.stream(request,b'fixture justification')]
            self.assertEqual(denied,[{'decision':False,'reason':'fixture denial'}])
            self.assertEqual(calls,[request])
            rows=await self.admin.fetch('SELECT raw FROM maple_checkbox_audit.observations '
                                        'WHERE sequence>$1 AND kind=$2 ORDER BY sequence',
                                        before,'checkbox_observation')
            events=[]
            for row in rows:
                envelope=json.loads(bytes(row['raw']))
                events.append((envelope['kind'],json.loads(base64.b64decode(envelope['raw_base64']))))
            ingress=[row for kind,row in events if kind=='model_ingress']
            self.assertEqual(len(ingress),4)
            for rejected in ingress[:2]:
                self.assertEqual(rejected['content'],'omitted')
                self.assertEqual(rejected['justification_content'],'omitted')
                self.assertEqual(rejected['headers'],'omitted')
            sent_reviews=[row for kind,row in events if kind=='checkbox_transport_request']
            received_reviews=[row for kind,row in events if kind=='checkbox_server_request'
                              and row.get('request_class')=='model']
            self.assertEqual(len(sent_reviews),2); self.assertEqual(len(received_reviews),2)
            for sent_review,received_review in zip(sent_reviews,received_reviews):
                self.assertEqual(sent_review['sha256'],received_review['sha256'])
                self.assertEqual(sent_review['bytes'],received_review['bytes'])
                self.assertEqual(received_review['content'],'omitted')
                self.assertEqual(sent_review['content'],'omitted')
                self.assertNotIn('raw_base64',sent_review)
            requests=[row for kind,row in events if kind=='agent_request']
            self.assertEqual(len(requests),2)
            for saved,reviewed in zip(requests,reviewer.requests):
                operation=json.loads(reviewed)
                self.assertEqual(operation['body'].encode(),request)
                self.assertEqual(saved['request_sha256'],hashlib.sha256(reviewed).hexdigest())
                self.assertEqual(saved['request_content'],'omitted')
                self.assertEqual(base64.b64decode(saved['justification_base64']),b'fixture justification')
            sent=next(row for kind,row in events if kind=='model_http_request')
            self.assertEqual(sent['request_id'],requests[0]['request_id'])
            self.assertEqual(sent['body_sha256'],hashlib.sha256(request).hexdigest())
            self.assertEqual(sent['body_bytes'],len(request))
            self.assertEqual(sent['body_record'],'omitted_from_agent_request')
            self.assertNotIn('raw_base64',sent)
            self.assertEqual(sum(kind=='model_http_request' for kind,_ in events),1)
        finally:
            for server in servers:
                server.close(); await server.wait_closed()
            await runner.cleanup()

    async def test_opted_in_model_disclosure_survives_postgres_restart_for_allow_and_deny(self):
        from aiohttp import web
        from maple.audit_latch import AuditLatch
        from maple.checkbox_audit import CheckBoxAuditServer
        from maple.checkbox_transport import CheckBoxClient, CheckBoxServer
        from maple.governed_model import GovernedModel
        from maple.model_limits import MAX_REQUEST_BYTES
        from maple.model_relay import ModelRelay, ModelRelayClient
        from maple.rules_snapshot import RulesSnapshot

        calls=[]
        async def provider(request):
            calls.append(await request.read())
            return web.json_response({'id':'fixture','object':'response','status':'completed','output':[]})
        app=web.Application(client_max_size=MAX_REQUEST_BYTES+1); app.router.add_post('/v1/responses',provider)
        runner=web.AppRunner(app); await runner.setup()
        site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
        port=site._server.sockets[0].getsockname()[1]
        before=await self.admin.fetchval('SELECT COALESCE(MAX(sequence),0) FROM maple_checkbox_audit.observations')
        servers=[]
        try:
            audit_path=self.root/'raw-audit.sock'
            servers.append(await CheckBoxAuditServer(AuditLatch(self.journal),peer_uid=os.getuid()).listen(audit_path))
            audit=AuditLatch(CheckBoxAuditClient(audit_path,peer_uid=os.getuid()))
            content=b'fixture policy'
            class Policy:
                def __init__(self): self.audit=audit
                async def load_current(self):
                    return RulesSnapshot('a'*40,'b'*40,hashlib.sha256(content).hexdigest(),content)
            class Reviewer:
                def __init__(self): self.audit=audit; self.requests=[]
                async def review(self,material):
                    self.requests.append(material)
                    return (b'{"decision":true,"explaination":"","mutating":false}'
                            if material.bound.principal=='alice@example.org' else
                            b'{"decision":false,"explaination":"fixture denial","mutating":false}')
            reviewer=Reviewer(); path=self.root/'raw-check.sock'
            servers.append(await CheckBoxServer(reviewer,Policy(),audit,peer_uid=os.getuid()).listen(path))
            checkbox=CheckBoxClient(path,audit,peer_uid=os.getuid())
            model=GovernedModel(audit,checkbox,checkbox,endpoint=f'http://127.0.0.1:{port}/v1/responses',
                                allow_loopback_fixture=True,model_audit_capture='raw-v1')
            body=b'{"input":"'+'\U0001f600'.encode()*((MAX_REQUEST_BYTES-12)//4)+b'"}'
            self.assertEqual(len(body),MAX_REQUEST_BYTES)
            for principal,allowed in (('alice@example.org',True),('bob@example.org',False)):
                path=self.root/(principal.split('@')[0]+'.sock')
                servers.append(await ModelRelay(model,audit,principal=principal).listen(path))
                result=[item async for item in ModelRelayClient(path,peer_uid=os.getuid()).stream(body)]
                self.assertEqual(result[-1]['type'] if allowed else result[-1]['decision'], 'done' if allowed else False)
            self.assertEqual(calls,[body]); self.assertFalse(audit.failed)
        finally:
            for server in servers: server.close(); await server.wait_closed()
            await runner.cleanup()
        await self.journal.close()
        self.journal=await CheckBoxPostgresAudit.open(self.secret,allow_insecure_loopback_fixture=True)
        rows=await self.admin.fetch('SELECT sequence,raw FROM maple_checkbox_audit.observations '
                                    'WHERE sequence>$1 AND kind=$2 ORDER BY sequence',before,'checkbox_observation')
        events=[]
        for row in rows:
            envelope=json.loads(bytes(row['raw']))
            events.append((row['sequence'],envelope['kind'],json.loads(base64.b64decode(envelope['raw_base64']))))
        for material in reviewer.requests:
            request_id=material.request_id
            header=next(row for _,kind,row in events if kind=='agent_request' and row['request_id']==request_id)
            chunks=[row for _,kind,row in events if kind=='model_disclosure_chunk' and row['request_id']==request_id]
            sequence,_,complete=next(item for item in events if item[1]=='model_disclosure_complete'
                                      and item[2]['request_id']==request_id)
            decision_sequence=next(number for number,kind,row in events
                                   if kind=='checkbox_decision' and row['request_id']==request_id)
            reconstructed=b''.join(base64.b64decode(row['data_base64'],validate=True) for row in chunks)
            self.assertEqual(reconstructed,material.bound.request)
            self.assertEqual(json.loads(reconstructed)['body'].encode(),body)
            self.assertEqual((header['principal'],header['capture_policy'],header['request_content']),
                             (material.bound.principal,'raw-v1','chunked_pending'))
            self.assertEqual([row['offset'] for row in chunks],list(range(0,len(reconstructed),32*1024)))
            self.assertEqual((complete['bytes'],complete['sha256'],complete['chunks']),
                             (len(reconstructed),hashlib.sha256(reconstructed).hexdigest(),len(chunks)))
            self.assertLess(sequence,decision_sequence)

    async def test_partial_model_frame_omits_context_without_losing_partial_action(self):
        from maple.audit_latch import AuditLatch
        from maple.checkbox_audit import CheckBoxAuditServer
        from maple.checkbox_transport import CheckBoxClient, CheckBoxServer, _payload
        from maple.mediation import ReviewMaterial
        from maple.request_binding import BoundRequest
        from maple.rules_snapshot import RulesSnapshot
        before=await self.admin.fetchval('SELECT COALESCE(MAX(sequence),0) FROM maple_checkbox_audit.observations')
        servers=[]; audit_path=self.root/'partial-audit.sock'; check_path=self.root/'partial-check.sock'
        class Reviewer:
            def __init__(self): self.calls=0
            async def review(self,material):
                self.calls+=1
                return b'{"decision":true,"explaination":"","mutating":false}'
        reviewer=Reviewer(); content=b'fixture policy'
        snapshot=RulesSnapshot('a'*40,'b'*40,hashlib.sha256(content).hexdigest(),content)
        try:
            servers.append(await CheckBoxAuditServer(AuditLatch(self.journal),peer_uid=os.getuid()).listen(audit_path))
            audit=AuditLatch(CheckBoxAuditClient(audit_path,peer_uid=os.getuid()))
            class Policy:
                def __init__(self): self.audit=audit
                async def load_current(self): return snapshot
            servers.append(await CheckBoxServer(reviewer,Policy(),audit,peer_uid=os.getuid()).listen(check_path))
            model=ReviewMaterial('partial-model',BoundRequest(b'PRIVATE-CONTEXT-'*500,b'',
                'alice@example.org',snapshot.revision,()),snapshot,(),model_context=True)
            action=ReviewMaterial('partial-action',BoundRequest(b'EXTERNAL-ACTION-FIXTURE',b'',
                'alice@example.org',snapshot.revision,()),snapshot,())
            partials=[]
            for index,material in enumerate((model,action),1):
                payload=_payload(material); raw=struct.pack('!I',len(payload))+payload[:-1]
                partials.append(raw)
                _,writer=await asyncio.open_unix_connection(check_path)
                writer.write(raw); await writer.drain(); writer.close(); await writer.wait_closed()
                async with asyncio.timeout(5):
                    while True:
                        rows=await self.admin.fetch('SELECT raw FROM maple_checkbox_audit.observations '
                            'WHERE sequence>$1 AND kind=$2 ORDER BY sequence',before,'checkbox_observation')
                        found=[item for row in rows if (item:=json.loads(bytes(row['raw'])))['kind']
                               =='checkbox_server_request_partial']
                        if len(found)>=index: break
                        await asyncio.sleep(.01)
            model_row,action_row=[json.loads(base64.b64decode(item['raw_base64'])) for item in found]
            self.assertEqual((model_row['content'],model_row['reason']),('omitted','model_context'))
            self.assertEqual((model_row['bytes'],model_row['sha256']),
                             (len(partials[0]),hashlib.sha256(partials[0]).hexdigest()))
            self.assertNotIn('raw_base64',model_row)
            self.assertEqual(base64.b64decode(action_row['raw_base64']),partials[1])
            self.assertEqual(reviewer.calls,0); self.assertFalse(audit.failed)
            self.assertEqual(await CheckBoxClient(check_path,audit,peer_uid=os.getuid()).review(model),
                             b'{"decision":true,"explaination":"","mutating":false}')
        finally:
            for server in servers: server.close(); await server.wait_closed()

    async def test_raw_bytes_survive_reopen_and_concurrent_writes(self):
        raw=[b'original\0\xff',b'justification: synthetic reason',b'{"decision":true}']
        ids=await asyncio.gather(*(self.journal.record('fixture_event',value) for value in raw))
        self.assertEqual(ids,sorted(ids)); self.assertEqual(len(set(ids)),len(raw))
        await self.journal.close()
        self.journal=await CheckBoxPostgresAudit.open(self.secret,allow_insecure_loopback_fixture=True)
        rows=await self.admin.fetch('SELECT sequence,kind,raw FROM maple_checkbox_audit.observations '
                                    'WHERE sequence=ANY($1::bigint[]) ORDER BY sequence',ids)
        self.assertEqual([(row['kind'],bytes(row['raw'])) for row in rows],[('fixture_event',value) for value in raw])
        with self.assertRaises(Exception):
            await self.journal.connection.execute('DELETE FROM maple_checkbox_audit.observations')

    async def test_append_forces_synchronous_commit_for_each_statement(self):
        # The production writer owns its connection, but the per-append
        # durability guarantee must survive a changed session default.
        function='maple_fixture_commit_'+uuid.uuid4().hex
        trigger='maple_fixture_trigger_'+uuid.uuid4().hex
        await self.admin.execute(f'''CREATE FUNCTION {function}() RETURNS trigger AS $$
            BEGIN
                IF current_setting('synchronous_commit') != 'on' THEN
                    RAISE EXCEPTION 'audit insert was not synchronous';
                END IF;
                RETURN NEW;
            END; $$ LANGUAGE plpgsql''')
        try:
            await self.admin.execute(f'CREATE TRIGGER {trigger} BEFORE INSERT ON '
                f'maple_checkbox_audit.observations FOR EACH ROW EXECUTE FUNCTION {function}()')
            await self.journal.connection.execute("SET synchronous_commit = 'off'")
            sequence=await self.journal.record('fixture_durable',b'exact bytes')
            self.assertEqual(await self.journal.connection.fetchval("SHOW synchronous_commit"),'off')
            row=await self.admin.fetchrow('SELECT kind,raw FROM maple_checkbox_audit.observations '
                                          'WHERE sequence=$1',sequence)
            self.assertEqual((row['kind'],bytes(row['raw'])),('fixture_durable',b'exact bytes'))
        finally:
            await self.admin.execute(f'DROP TRIGGER IF EXISTS {trigger} ON maple_checkbox_audit.observations')
            await self.admin.execute(f'DROP FUNCTION {function}()')

    async def test_append_refuses_an_existing_transaction(self):
        # A savepoint or an insert in someone else's transaction could return
        # before the outer transaction commits and falsely acknowledge the audit.
        async with self.journal.connection.transaction():
            with self.assertRaises(AuditUnavailable):
                await self.journal.record('fixture_durable',b'not committed')
        with self.assertRaises(AuditUnavailable):
            await self.journal.record('fixture_durable',b'writer is latched')

    async def test_large_direct_action_evidence_survives_postgres_reopen(self):
        from maple.audit_latch import AuditLatch
        from maple.checkbox_audit import CheckBoxAuditServer
        from maple.checkbox_transport import CheckBoxClient, CheckBoxServer, _payload
        from maple.mediation import ReviewMaterial
        from maple.request_binding import BoundRequest
        from maple.rules_snapshot import RulesSnapshot

        before=await self.admin.fetchval('SELECT COALESCE(MAX(sequence),0) FROM maple_checkbox_audit.observations')
        audit_path=self.root/'action-audit.sock'; check_path=self.root/'action-check.sock'; servers=[]
        try:
            servers.append(await CheckBoxAuditServer(AuditLatch(self.journal),peer_uid=os.getuid()).listen(audit_path))
            audit=AuditLatch(CheckBoxAuditClient(audit_path,peer_uid=os.getuid()))
            content=b'fixture policy'
            rules=RulesSnapshot('a'*40,'b'*40,hashlib.sha256(content).hexdigest(),content)
            class Policy:
                def __init__(self): self.audit=audit
                async def load_current(self): return rules
            class Reviewer:
                def __init__(self): self.audit=audit; self.requests=[]
                async def review(self,material):
                    self.requests.append(material.bound.request)
                    return b'{"decision":false,"explaination":"fixture denial","mutating":true}'
            reviewer=Reviewer()
            servers.append(await CheckBoxServer(reviewer,Policy(),audit,peer_uid=os.getuid()).listen(check_path))
            client=CheckBoxClient(check_path,audit,peer_uid=os.getuid())
            bound=BoundRequest(b'x'*786000,b'fixture reason','fixture@example.org',rules.revision,())
            material=ReviewMaterial('large-action',bound,rules,())
            result=await client.review(material)
            self.assertFalse(json.loads(result)['decision'])
            self.assertEqual(reviewer.requests,[bound.request])
            self.assertFalse(audit.failed)
        finally:
            for server in servers: server.close(); await server.wait_closed()
        await self.journal.close()
        self.journal=await CheckBoxPostgresAudit.open(self.secret,allow_insecure_loopback_fixture=True)
        rows=await self.admin.fetch('SELECT raw FROM maple_checkbox_audit.observations '
                                    'WHERE sequence>$1 AND kind=$2 ORDER BY sequence',before,'checkbox_observation')
        records=[]
        for row in rows:
            envelope=json.loads(bytes(row['raw']))
            records.append((envelope['kind'],json.loads(base64.b64decode(envelope['raw_base64']))))
        summary=next(value for kind,value in records if kind=='checkbox_server_request')
        raw=base64.b64decode(summary['raw_base64'])
        self.assertEqual(raw,_payload(material))

    async def test_write_failure_latches_and_never_falls_back(self):
        await self.admin.execute('REVOKE INSERT ON maple_checkbox_audit.observations FROM maple_audit_writer')
        try:
            with self.assertRaises(AuditUnavailable): await self.journal.record('fixture',b'not confirmed')
        finally:
            await self.admin.execute('GRANT INSERT ON maple_checkbox_audit.observations TO maple_audit_writer')
        with self.assertRaises(AuditUnavailable): await self.journal.record('fixture',b'cannot resume')

    async def test_privileged_role_is_refused(self):
        self.secret.write_text(os.environ['MAPLE_TEST_PG_ADMIN'],encoding='ascii')
        with self.assertRaises(ValueError):
            await CheckBoxPostgresAudit.open(self.secret,allow_insecure_loopback_fixture=True)

    async def test_column_update_privilege_is_refused(self):
        await self.admin.execute('GRANT UPDATE(kind) ON maple_checkbox_audit.observations TO maple_audit_writer')
        try:
            with self.assertRaises(ValueError):
                await CheckBoxPostgresAudit.open(self.secret,allow_insecure_loopback_fixture=True)
        finally:
            await self.admin.execute('REVOKE UPDATE(kind) ON maple_checkbox_audit.observations FROM maple_audit_writer')

    async def test_cancelled_unconfirmed_write_latches(self):
        async with self.admin.transaction():
            await self.admin.execute('LOCK TABLE maple_checkbox_audit.observations IN ACCESS EXCLUSIVE MODE')
            task=asyncio.create_task(self.journal.record('fixture',b'cancelled write'))
            try:
                async with asyncio.timeout(5):
                    while not await self.admin.fetchval("SELECT EXISTS (SELECT 1 FROM pg_stat_activity "
                            "WHERE application_name='maple-checkbox-audit' AND wait_event_type='Lock')"):
                        await asyncio.sleep(.01)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError): await task
            finally:
                if not task.done():
                    task.cancel()
                    await asyncio.gather(task,return_exceptions=True)
        with self.assertRaises(AuditUnavailable): await self.journal.record('fixture',b'cannot resume')

    async def test_schema_migration_requires_a_clean_schema(self):
        import asyncpg
        name='maple_migration_fixture_'+uuid.uuid4().hex
        created=False; database=None
        try:
            await self.admin.execute(f'CREATE DATABASE "{name}"')
            created=True
            database=await asyncpg.connect(os.environ['MAPLE_TEST_PG_ADMIN'],database=name)
            migration=(Path(__file__).resolve().parents[1]/'config'/'checkbox-postgres.sql').read_text()
            await database.execute(migration)
            self.assertTrue(await database.fetchval("SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_tables "
                "WHERE schemaname='maple_checkbox_audit' AND tablename='observations')"))
            with self.assertRaises(asyncpg.DuplicateSchemaError): await database.execute(migration)
        finally:
            if database is not None: await database.close()
            if created: await self.admin.execute(f'DROP DATABASE "{name}"')

    async def _start_service(self, *, inkbox_uid=None):
        stop=asyncio.Event(); ready=asyncio.Event(); uid=os.getuid()
        inkbox=self.root/'inkbox.sock'; checkbox=self.root/'checkbox.sock'
        task=asyncio.create_task(serve(secret_path=self.secret,state_directory=self.root/'service',
            inkbox_socket=inkbox,checkbox_socket=checkbox,inkbox_uid=uid if inkbox_uid is None else inkbox_uid,
            checkbox_uid=uid,sandbox_uid=uid,socket_gid=os.getgid(),sandbox_gid=os.getgid(),
            stop=stop,ready=ready,allow_insecure_loopback_fixture=True,allow_same_uid_fixture=True))
        try:
            ready_task=asyncio.create_task(ready.wait())
            done,_=await asyncio.wait((task,ready_task),timeout=5,return_when=asyncio.FIRST_COMPLETED)
            if task in done: await task
            if ready_task not in done: raise TimeoutError('PostgreSQL audit service did not start')
        except BaseException:
            task.cancel(); await asyncio.gather(task,return_exceptions=True)
            raise
        finally:
            ready_task.cancel(); await asyncio.gather(ready_task,return_exceptions=True)
        return task,stop,inkbox,checkbox

    async def test_trusted_sockets_preserve_observations_in_postgresql(self):
        task,stop,inkbox,checkbox=await self._start_service()
        try:
            for path,kind,raw in ((inkbox,'inkbox_fixture',b'original\0\xff'),
                                  (checkbox,'checkbox_fixture',b'{"decision":true}')):
                sequence=await CheckBoxAuditClient(path,peer_uid=os.getuid()).record(kind,raw)
                row=await self.admin.fetchrow('SELECT xmin,kind,raw FROM maple_checkbox_audit.observations WHERE sequence=$1',
                                              sequence)
                self.assertEqual(row['kind'],'checkbox_observation')
                value=json.loads(bytes(row['raw']))
                self.assertEqual((value['kind'],base64.b64decode(value['raw_base64'])),(kind,raw))
                result=await self.admin.fetchrow(
                    "SELECT xmin,raw FROM maple_checkbox_audit.observations "
                    "WHERE kind='checkbox_audit_result' AND sequence>$1 ORDER BY sequence LIMIT 1",sequence)
                self.assertEqual(json.loads(result['raw']), {'id':value['id'],'sequence':sequence})
                self.assertEqual(row['xmin'],result['xmin'])
        finally:
            stop.set(); await asyncio.wait_for(task,5)
        self.assertFalse(inkbox.exists()); self.assertFalse(checkbox.exists())

    async def test_socket_refuses_an_untrusted_peer(self):
        task,stop,inkbox,_=await self._start_service(inkbox_uid=os.getuid()+1)
        try:
            before=await self.admin.fetchval("SELECT count(*) FROM maple_checkbox_audit.observations "
                                              "WHERE kind='checkbox_audit_peer_refused'")
            with self.assertRaises(CheckBoxAuditUnavailable):
                await CheckBoxAuditClient(inkbox,peer_uid=os.getuid()).record('fixture',b'refused')
            after=await self.admin.fetchval("SELECT count(*) FROM maple_checkbox_audit.observations "
                                             "WHERE kind='checkbox_audit_peer_refused'")
            self.assertEqual(after,before+1)
        finally:
            stop.set(); await asyncio.wait_for(task,5)

    async def test_socket_service_stops_after_unconfirmed_database_write(self):
        task,stop,inkbox,_=await self._start_service()
        try:
            await self.admin.execute('REVOKE INSERT ON maple_checkbox_audit.observations FROM maple_audit_writer')
            with self.assertRaises(CheckBoxAuditUnavailable):
                await CheckBoxAuditClient(inkbox,peer_uid=os.getuid()).record('fixture',b'not confirmed')
            with self.assertRaises(OSError): await asyncio.wait_for(task,5)
        finally:
            await self.admin.execute('GRANT INSERT ON maple_checkbox_audit.observations TO maple_audit_writer')
            if not task.done():
                stop.set(); await asyncio.gather(task,return_exceptions=True)

    async def test_socket_service_preserves_unowned_path_on_startup(self):
        uid=os.getuid(); inkbox=self.root/'inkbox.sock'; checkbox=self.root/'checkbox.sock'
        checkbox.write_text('preserve')
        with self.assertRaises(ValueError):
            await serve(secret_path=self.secret,state_directory=self.root/'service',inkbox_socket=inkbox,
                checkbox_socket=checkbox,inkbox_uid=uid,checkbox_uid=uid,sandbox_uid=uid,
                socket_gid=os.getgid(),sandbox_gid=os.getgid(),stop=asyncio.Event(),
                allow_insecure_loopback_fixture=True,allow_same_uid_fixture=True)
        self.assertEqual(checkbox.read_text(),'preserve')
        self.assertFalse(inkbox.exists())

    async def test_checkbox_service_records_review_in_postgresql(self):
        from test_checkbox_service import MemoryAudit
        from test_checkbox_whole_service import CheckBoxWholeServiceTest
        from maple.audit_latch import AuditLatch
        from maple.checkbox_service import serve as serve_checkbox
        from maple.checkbox_transport import CheckBoxClient
        from maple.mediation import ReviewMaterial
        from maple.request_binding import BoundRequest

        audit_task,audit_stop,_,audit_socket=await self._start_service()
        fixture=CheckBoxWholeServiceTest('test_factory_builder_receives_service_audit')
        fixture.enterContext=self.enterContext
        await fixture.asyncSetUp()
        task=None; stop=asyncio.Event(); ready=asyncio.Event()
        try:
            memory=AuditLatch(MemoryAudit()); review_socket=self.root/'review.sock'
            args={**fixture.args,'state_directory':self.root/'checkbox-state','review_socket':review_socket,
                  'audit_socket':audit_socket,'audit_peer_uid':os.getuid(),'stop':stop,'ready':ready}
            task=asyncio.create_task(serve_checkbox(**args))
            await asyncio.wait_for(ready.wait(),10)
            client=CheckBoxClient(review_socket,memory,peer_uid=os.getuid())
            reference=await client.load_current()
            bound=BoundRequest(b'fixture request',b'fixture justification','fixture@example.org',
                               reference.revision,(),reference.digest())
            previous=await self.admin.fetchval('SELECT COALESCE(MAX(sequence),0) FROM maple_checkbox_audit.observations')
            result=await client.review(ReviewMaterial('postgres-fixture',bound,reference,()))
            self.assertTrue(json.loads(result)['decision'])
            rows=await self.admin.fetch("SELECT raw FROM maple_checkbox_audit.observations "
                "WHERE kind='checkbox_observation' AND sequence>$1",previous)
            observations=[json.loads(bytes(row['raw'])) for row in rows]
            requests=[json.loads(base64.b64decode(json.loads(base64.b64decode(item['raw_base64']))['raw_base64']))
                      for item in observations if item['kind']=='checkbox_server_request']
            self.assertTrue(any(value.get('request_id')=='postgres-fixture'
                and base64.b64decode(value['request_base64'])==b'fixture request'
                and base64.b64decode(value['justification_base64'])==b'fixture justification' for value in requests))
            self.assertTrue(any(item['kind']=='checkbox_server_response' for item in observations))
        finally:
            stop.set()
            if task is not None: await asyncio.wait_for(task,10)
            await fixture.asyncTearDown()
            audit_stop.set(); await asyncio.wait_for(audit_task,10)

    async def test_inkbox_service_records_observations_in_postgresql(self):
        import sys
        from unittest.mock import patch
        from test_inkbox_service import InkBoxServiceTest
        from maple.inkbox_runtime import InkBoxRuntime
        from scripts.run_inkbox_service import run as run_inkbox

        audit_task,audit_stop,inkbox_socket,_=await self._start_service()
        fixture=InkBoxServiceTest('test_configured_service_publishes_before_connecting_and_shuts_down')
        fixture_temp=tempfile.TemporaryDirectory()
        fixture_ready=False; inkbox_task=None; stop=asyncio.Event(); captured=[]; revoked=False
        try:
            with patch('test_inkbox_service.tempfile.TemporaryDirectory',return_value=fixture_temp):
                await fixture.asyncSetUp()
            fixture_ready=True
            fixture.args.audit_directory=None; fixture.args.audit_socket=None
            fixture.args.postgres_audit_socket=str(inkbox_socket)
            fixture.args.checkbox_uid=os.getuid()
            def build(*args,**kwargs):
                runtime=InkBoxRuntime(*args,allow_same_uid_fixture=True,**kwargs)
                captured.append(runtime)
                return runtime
            with patch.dict(sys.modules,fixture.modules), patch('scripts.run_inkbox_service.version',return_value='3.45.0'), \
                    patch('scripts.run_inkbox_service.InkBoxRuntime',side_effect=build):
                inkbox_task=asyncio.create_task(run_inkbox(fixture.args,stop))
                async with asyncio.timeout(10):
                    while not fixture.clients or not fixture.clients[0].connected.is_set():
                        if inkbox_task.done(): await inkbox_task
                        await asyncio.sleep(.02)
                sequence=await captured[0].audit.record('inkbox_fixture',b'original\0\xff')
                row=await self.admin.fetchrow('SELECT kind,raw FROM maple_checkbox_audit.observations WHERE sequence=$1',
                                              sequence)
                value=json.loads(bytes(row['raw']))
                self.assertEqual((row['kind'],value['kind'],base64.b64decode(value['raw_base64'])),
                                 ('checkbox_observation','inkbox_fixture',b'original\0\xff'))
                self.assertFalse((fixture.root/'audit').exists())
                await self.admin.execute('REVOKE INSERT ON maple_checkbox_audit.observations FROM maple_audit_writer')
                revoked=True
                with self.assertRaises((CheckBoxAuditUnavailable,OSError)):
                    await captured[0].audit.record('inkbox_fixture',b'not confirmed')
                with self.assertRaises((CheckBoxAuditUnavailable,OSError)): await asyncio.wait_for(inkbox_task,10)
                with self.assertRaises(OSError): await asyncio.wait_for(audit_task,5)
                self.assertTrue(fixture.clients[0].closed)
        finally:
            if revoked: await self.admin.execute('GRANT INSERT ON maple_checkbox_audit.observations TO maple_audit_writer')
            stop.set()
            if inkbox_task is not None:
                await asyncio.wait_for(asyncio.gather(inkbox_task,return_exceptions=True),10)
            if fixture_ready: await fixture.asyncTearDown()
            fixture_temp.cleanup()
            audit_stop.set()
            await asyncio.wait_for(asyncio.gather(audit_task,return_exceptions=True),5)


if __name__=='__main__': unittest.main()
