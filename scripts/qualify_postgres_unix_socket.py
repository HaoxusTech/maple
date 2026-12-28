"""Exercise the PostgreSQL audit outbox over a local Unix socket.

Creates labeled disposable Docker resources with synthetic credentials and
data. This does not provision or authenticate a production PostgreSQL server.
"""

import argparse
import json
from pathlib import Path
import subprocess
import time
import uuid

from scripts.qualify_role_journey import cleanup


CLIENT = r'''
import asyncio, base64, json, os, socket, sys
from contextlib import ExitStack
from pathlib import Path
import asyncpg
from aiohttp import web
from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditClient, CheckBoxAuditServer, CheckBoxAuditUnavailable
from maple.checkbox_audit_outbox_postgres import PostgresAuditOutbox
from maple.checkbox_postgres import CheckBoxPostgresAudit
from maple.checkbox_transport import CheckBoxClient
from maple.checkbox_service import serve
from maple.mediation import ReviewMaterial
from maple import postgres_config
from maple.request_binding import BoundRequest
from test_checkbox_whole_service import CheckBoxWholeServiceTest

async def observations(dsn):
    connection=await asyncpg.connect(dsn)
    try:
        rows=await connection.fetch("SELECT raw FROM maple_checkbox_audit.observations "
                                    "WHERE kind='checkbox_observation' ORDER BY sequence")
        return [json.loads(bytes(row['raw'])) for row in rows]
    finally: await connection.close()

async def exercise_service(audit,secret,dsn):
    fixture=CheckBoxWholeServiceTest('test_factory_builder_receives_service_audit')
    cleanup=ExitStack(); fixture.enterContext=cleanup.enter_context
    await fixture.asyncSetUp()
    root=Path('/tmp/checkbox-fixture'); root.mkdir(mode=0o700)
    review=root/'review.sock'; state=root/'service-state'; stop=asyncio.Event(); ready=asyncio.Event()
    task=None
    try:
        args={**fixture.args,'state_directory':state,'review_socket':review,'audit_socket':'/tmp/audit.sock',
              'audit_peer_uid':os.getuid(),'audit_outbox_postgres_secret_file':secret,'stop':stop,'ready':ready}
        task=asyncio.create_task(serve(**args))
        async with asyncio.timeout(15):
            while not ready.is_set():
                if task.done(): await task
                await asyncio.sleep(.05)
        client=CheckBoxClient(review,audit,peer_uid=os.getuid())
        reference=await client.load_current()
        bound=BoundRequest(b'fixture request',b'','fixture@example.org',reference.revision,(),reference.digest())
        result=await client.review(ReviewMaterial('unix-socket-fixture',bound,reference,()))
        assert json.loads(result)['decision'] is True
        stop.set(); await asyncio.wait_for(task,15)
        assert not (state/'audit-outbox').exists()
        connection=await asyncpg.connect(dsn)
        try:
            rows=await connection.fetch('SELECT kind,state FROM maple_audit_outbox.observations')
            delivered={(row['kind'],row['state']) for row in rows}
            assert {('checkbox_server_request','delivered'),('checkbox_server_response','delivered')} <= delivered
        finally: await connection.close()
    finally:
        stop.set()
        if task is not None and not task.done():
            task.cancel(); await asyncio.gather(task,return_exceptions=True)
        await fixture.asyncTearDown(); cleanup.close()

async def main():
    assert os.getuid()==10002 and {name for _,name in socket.if_nameindex()}=={'lo'}
    assert Path(postgres_config.__file__).resolve().is_relative_to('/opt/maple')
    dsn='postgresql://maple_socket_writer:fixture-writer@%2Fpg:5432/maple_socket_fixture?sslmode=disable'
    audit_dsn='postgresql://maple_socket_audit:fixture-audit@%2Fpg:5432/maple_socket_fixture?sslmode=disable'
    reader_dsn='postgresql://maple_socket_reader:fixture-reader@%2Fpg:5432/maple_socket_fixture?sslmode=disable'
    secret=Path('/tmp/postgres-uri'); secret.write_text(dsn); secret.chmod(0o600)
    audit_secret=Path('/tmp/audit-postgres-uri'); audit_secret.write_text(audit_dsn); audit_secret.chmod(0o600)
    # The database runs in another network namespace; it is reachable only
    # through the explicitly mounted Unix socket.
    try: await asyncpg.connect(dsn.replace('%2Fpg','127.0.0.1'),timeout=2)
    except (OSError,TimeoutError): pass
    else: raise AssertionError('PostgreSQL unexpectedly reached over loopback TCP')
    try: await asyncpg.connect(dsn.replace('fixture-writer','incorrect-password'),timeout=5)
    except asyncpg.InvalidPasswordError: pass
    else: raise AssertionError('PostgreSQL accepted an invalid socket password')
    journal=await CheckBoxPostgresAudit.open(audit_secret)
    audit=AuditLatch(journal); path=Path('/tmp/audit.sock')
    server=await CheckBoxAuditServer(audit,peer_uid=os.getuid()).listen(path)
    client=CheckBoxAuditClient(path,peer_uid=os.getuid())
    outbox=await PostgresAuditOutbox.open(secret,client)
    try:
        first=b'fixture original\x00\xff'
        assert await outbox.record('fixture_observation',first)>0
        captured=await observations(reader_dsn)
        assert base64.b64decode(captured[-1]['raw_base64'])==first
        server.close(); await server.wait_closed(); path.unlink()
        try: await outbox.record('fixture_retry',b'pending fixture')
        except CheckBoxAuditUnavailable: pass
        else: raise AssertionError('Unavailable audit unexpectedly confirmed an observation')
        await outbox.close()
        server=await CheckBoxAuditServer(audit,peer_uid=os.getuid()).listen(path)
        outbox=await PostgresAuditOutbox.open(secret,client)
        assert await outbox.flush()==1
        rows=await outbox.connection.fetch('SELECT kind,raw,state FROM maple_audit_outbox.observations ORDER BY sequence')
        assert [(row['kind'],bytes(row['raw']),row['state']) for row in rows]==[
            ('fixture_observation',first,'delivered'),('fixture_retry',b'pending fixture','delivered')]
        captured=await observations(reader_dsn)
        assert base64.b64decode(captured[-1]['raw_base64'])==b'pending fixture'
        await outbox.close()
        await exercise_service(audit,secret,dsn)
        print('Network-disabled CheckBox agent service reviewed a fixture request using PostgreSQL audit and outbox sockets.',flush=True)
        print('The outbox recovered a pending audit after its fixture audit endpoint returned.',flush=True)
    finally:
        await outbox.close(); server.close(); await server.wait_closed(); await journal.close()
asyncio.run(main())
'''


SANDBOX = r'''
import asyncio, socket
from pathlib import Path
import asyncpg

async def main():
    assert {name for _,name in socket.if_nameindex()}=={'lo'}
    assert not Path('/pg/.s.PGSQL.5432').exists()
    try:
        await asyncpg.connect('postgresql://maple_socket_writer:fixture-writer@%2Fpg:5432/'
                              'maple_socket_fixture?sslmode=disable',timeout=2)
    except (OSError,TimeoutError): pass
    else: raise AssertionError('Sandbox reached the trusted PostgreSQL socket')
    print('Sandbox fixture had no PostgreSQL socket mount.',flush=True)
asyncio.run(main())
'''


def run(command, *, input=None, timeout=60):
    result=subprocess.run(command,input=input,capture_output=True,text=True,timeout=timeout)
    if result.returncode:
        raise RuntimeError('Fixture command failed: '+result.stderr.strip())
    return result.stdout.strip()


def qualify(image, postgres_image):
    suffix=uuid.uuid4().hex
    volume='maple-pg-socket-'+suffix
    database='maple-pg-server-'+suffix
    client='maple-pg-client-'+suffix
    sandbox='maple-pg-sandbox-'+suffix
    created=[]
    source=Path(__file__).resolve().parents[1]
    try:
        if subprocess.run(['docker','volume','inspect',volume],capture_output=True).returncode==0:
            raise RuntimeError('Fixture volume name already exists')
        if run(['docker','volume','create','--label','maple.test.owner='+suffix,volume])!=volume:
            raise RuntimeError('Fixture volume creation was not confirmed')
        created.append(volume)
        info=json.loads(run(['docker','volume','inspect',volume]))[0]
        if (info.get('Labels') or {}).get('maple.test.owner')!=suffix:
            raise RuntimeError('Fixture volume ownership was not confirmed')
        run(['docker','run','-d','--name',database,'--label','maple.test.owner='+suffix,
             '--network','none','--tmpfs','/var/lib/postgresql/data:rw,uid=70,gid=70,mode=0700,size=512m',
             '--mount',f'type=volume,source={volume},target=/var/run/postgresql,volume-nocopy',
             '--env','POSTGRES_PASSWORD=fixture-password','--env','POSTGRES_DB=maple_socket_fixture',
             '--env','POSTGRES_INITDB_ARGS=--auth-local=scram-sha-256',postgres_image])
        deadline=time.monotonic()+60
        while time.monotonic()<deadline:
            # The entrypoint starts a temporary server during initialization;
            # wait for the final server after its initialization message.
            logs=subprocess.run(['docker','logs',database],capture_output=True,text=True,timeout=10)
            if 'PostgreSQL init process complete' in logs.stdout+logs.stderr: break
            if subprocess.run(['docker','inspect','--format','{{.State.Running}}',database],
                              capture_output=True,text=True,timeout=10).stdout.strip()!='true':
                raise RuntimeError('Fixture PostgreSQL stopped during startup')
            time.sleep(.2)
        else: raise RuntimeError('Fixture PostgreSQL did not become ready')
        schema=(source/'config'/'audit-outbox-postgres.sql').read_text(encoding='utf-8')
        schema+=(source/'config'/'checkbox-postgres.sql').read_text(encoding='utf-8')
        sql="""CREATE ROLE maple_socket_writer LOGIN PASSWORD 'fixture-writer';
            CREATE ROLE maple_socket_audit LOGIN PASSWORD 'fixture-audit';
            CREATE ROLE maple_socket_reader LOGIN PASSWORD 'fixture-reader';\n"""+schema+'''
            GRANT USAGE ON SCHEMA maple_audit_outbox TO maple_socket_writer;
            GRANT SELECT,INSERT ON ALL TABLES IN SCHEMA maple_audit_outbox TO maple_socket_writer;
            GRANT UPDATE(state,remote_sequence) ON maple_audit_outbox.observations TO maple_socket_writer;
            GRANT USAGE ON ALL SEQUENCES IN SCHEMA maple_audit_outbox TO maple_socket_writer;
            GRANT USAGE ON SCHEMA maple_checkbox_audit TO maple_socket_audit,maple_socket_reader;
            GRANT INSERT ON maple_checkbox_audit.observations TO maple_socket_audit;
            GRANT SELECT(sequence) ON maple_checkbox_audit.observations TO maple_socket_audit;
            GRANT USAGE ON SEQUENCE maple_checkbox_audit.observations_sequence_seq TO maple_socket_audit;
            GRANT SELECT ON maple_checkbox_audit.observations TO maple_socket_reader;
        '''
        run(['docker','exec','-i','--env','PGPASSWORD=fixture-password',database,'psql','-U','postgres',
             '-d','maple_socket_fixture','-v','ON_ERROR_STOP=1'],input=sql)
        output=run(['docker','run','--rm','--name',client,'--label','maple.test.owner='+suffix,
            '--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
            '--user','10002:10010','--tmpfs','/tmp:rw,nosuid,nodev,uid=10002,gid=10010,mode=0700',
            '--mount',f'type=volume,source={volume},target=/pg,readonly,volume-nocopy',
            '--mount',f'type=bind,source={source},target=/source,readonly',
            '--workdir','/opt/maple','--env','PYTHONPATH=/source/tests',image,'python3','-c',CLIENT],timeout=90)
        print(output)
        print(run(['docker','run','--rm','--name',sandbox,'--label','maple.test.owner='+suffix,
            '--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
            '--user','10000:10000',image,'python3','-c',SANDBOX],timeout=30))
        print('Synthetic local fixture only; production mount protection and recovery remain unverified.')
    finally:
        cleanup((sandbox,client,database),created,suffix)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image'); parser.add_argument('--postgres-image',default='postgres:17-alpine')
    args=parser.parse_args(); qualify(args.image,args.postgres_image)
