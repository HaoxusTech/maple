"""Exercise the packaged bootstrap and persistence over a private Unix socket.

Creates disposable labeled Docker resources and synthetic credentials only.
This is not a live-service deployment or a test of the deployment's mounts.
"""

import argparse
import json
import subprocess
import time
import uuid

from scripts.qualify_role_journey import cleanup


INITIAL = r'''
import asyncio, json, os, socket, subprocess, sys
from pathlib import Path
from maple.checkbox_audit import CheckBoxAuditClient, CheckBoxAuditServer
from maple.checkbox_audit_outbox_postgres import PostgresAuditOutbox
from maple.checkbox_postgres import CheckBoxPostgresAudit
from maple.audit_latch import AuditLatch
from maple.slack_receipts_postgres import PostgresSlackReceipts

assert {name for _,name in socket.if_nameindex()}=={'lo'}
root=Path('/secrets'); root.chmod(0o700)
admin=root/'admin.uri'
admin.write_text('postgresql://postgres:fixture-password@%2Fpg:5432/postgres?sslmode=disable')
admin.chmod(0o600)
command=[sys.executable,'-m','scripts.bootstrap_postgres','--admin-secret-file',str(admin),
         '--name','fixture','--output-directory',str(root/'services')]
result=subprocess.run(command,capture_output=True,text=True,timeout=60)
if result.returncode: raise RuntimeError('Bootstrap CLI failed: '+result.stderr)

async def main():
    secret=root/'services'
    journal=await CheckBoxPostgresAudit.open(secret/'audit_writer.uri')
    server=await CheckBoxAuditServer(AuditLatch(journal),peer_uid=os.getuid()).listen('/tmp/audit.sock')
    client=CheckBoxAuditClient('/tmp/audit.sock',peer_uid=os.getuid())
    ink=await PostgresAuditOutbox.open(secret/'inkbox.uri',client)
    review=await PostgresAuditOutbox.open(secret/'review.uri',client)
    receipts=await PostgresSlackReceipts.open(secret/'inkbox.uri',team_id='T1',bot_id='B1',
                                              principal='owner@example.org')
    try:
        await journal.record('fixture_persistence',b'original audit bytes')
        await ink.record('fixture_inkbox',b'inkbox bytes')
        await review.record('fixture_review',b'review bytes')
        raw=json.dumps({'type':'events_api','envelope_id':'E1','payload':{'team_id':'T1','event_id':'Ev1',
            'event':{'type':'message','channel_type':'im','user':'U1','channel':'D1','ts':'123.45',
                     'text':'socket fixture'}}}).encode()
        await receipts.ingest(raw,team_id='T1',bot_id='B1')
    finally:
        await receipts.close(); await review.close(); await ink.close()
        server.close(); await server.wait_closed(); await journal.close()
asyncio.run(main())
assert subprocess.run(command,capture_output=True,timeout=30).returncode!=0
print('Packaged bootstrap created distinct socket-only stores and refused an existing deployment.')
'''


RESTART = r'''
import asyncio, os, socket
from pathlib import Path
import asyncpg
from maple.checkbox_audit import CheckBoxAuditClient, CheckBoxAuditServer
from maple.checkbox_audit_outbox_postgres import PostgresAuditOutbox
from maple.checkbox_postgres import CheckBoxPostgresAudit
from maple.audit_latch import AuditLatch
from maple.slack_receipts_postgres import PostgresSlackReceipts

assert {name for _,name in socket.if_nameindex()}=={'lo'}
async def main():
    secret=Path('/secrets/services')
    reader=await asyncpg.connect((secret/'audit_reader.uri').read_text().strip())
    try:
        raw=await reader.fetchval("SELECT raw FROM maple_checkbox_audit.observations WHERE kind='fixture_persistence'")
        assert bytes(raw)==b'original audit bytes'
    finally: await reader.close()
    journal=await CheckBoxPostgresAudit.open(secret/'audit_writer.uri')
    server=await CheckBoxAuditServer(AuditLatch(journal),peer_uid=os.getuid()).listen('/tmp/audit.sock')
    client=CheckBoxAuditClient('/tmp/audit.sock',peer_uid=os.getuid())
    ink=await PostgresAuditOutbox.open(secret/'inkbox.uri',client)
    review=await PostgresAuditOutbox.open(secret/'review.uri',client)
    receipts=await PostgresSlackReceipts.open(secret/'inkbox.uri',team_id='T1',bot_id='B1',
                                              principal='owner@example.org')
    try:
        pending=await receipts.pending()
        assert len(pending)==1 and b'socket fixture' in pending[0][1]
        await ink.record('fixture_after_restart',b'inkbox resumed')
        await review.record('fixture_after_restart',b'review resumed')
    finally:
        await receipts.close(); await review.close(); await ink.close()
        server.close(); await server.wait_closed(); await journal.close()
asyncio.run(main())
print('Audit, receipt and both actor outboxes survived the PostgreSQL restart.')
'''


def run(command, *, timeout=60):
    result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError('Fixture command failed: ' + result.stderr.strip())
    return result.stdout.strip()


def ready(database, *, initial=False):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        logs = subprocess.run(['docker', 'logs', database], capture_output=True, text=True, timeout=10)
        if not initial or 'PostgreSQL init process complete' in logs.stdout + logs.stderr:
            probe = subprocess.run(['docker', 'exec', database, 'pg_isready', '-h', '/var/run/postgresql'],
                                   capture_output=True, text=True, timeout=10)
            if probe.returncode == 0:
                return
        time.sleep(.2)
    raise RuntimeError('Fixture PostgreSQL did not become ready')


def qualify(image, postgres_image):
    suffix = uuid.uuid4().hex
    database = 'maple-bootstrap-db-' + suffix
    client = 'maple-bootstrap-client-' + suffix
    volumes = ['maple-bootstrap-' + kind + '-' + suffix for kind in ('socket', 'data', 'secrets')]
    created = []
    try:
        for volume in volumes:
            if subprocess.run(['docker', 'volume', 'inspect', volume], capture_output=True).returncode == 0:
                raise RuntimeError('Fixture volume name already exists')
            if run(['docker', 'volume', 'create', '--label', 'maple.test.owner=' + suffix, volume]) != volume:
                raise RuntimeError('Fixture volume creation was not confirmed')
            created.append(volume)
            info = json.loads(run(['docker', 'volume', 'inspect', volume]))[0]
            if (info.get('Labels') or {}).get('maple.test.owner') != suffix:
                raise RuntimeError('Fixture volume ownership was not confirmed')
        run(['docker', 'run', '-d', '--name', database, '--label', 'maple.test.owner=' + suffix,
             '--network', 'none', '--mount', f'type=volume,source={volumes[0]},target=/var/run/postgresql,volume-nocopy',
             '--mount', f'type=volume,source={volumes[1]},target=/var/lib/postgresql/data,volume-nocopy',
             '--env', 'POSTGRES_PASSWORD=fixture-password', '--env', 'POSTGRES_INITDB_ARGS=--auth-local=scram-sha-256',
             postgres_image])
        ready(database, initial=True)
        def client_run(program):
            return run(['docker', 'run', '--rm', '--name', client, '--label', 'maple.test.owner=' + suffix,
                '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
                '--user', '0:0', '--tmpfs', '/tmp:rw,nosuid,nodev,mode=0700',
                '--mount', f'type=volume,source={volumes[0]},target=/pg,readonly,volume-nocopy',
                '--mount', f'type=volume,source={volumes[2]},target=/secrets,volume-nocopy',
                image, 'python3', '-c', program], timeout=90)
        print(client_run(INITIAL))
        run(['docker', 'restart', database], timeout=60)
        ready(database)
        print(client_run(RESTART))
        print('Synthetic local fixture only; live service mounts and supervision remain unverified.')
    finally:
        cleanup((client, database), created, suffix)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image')
    parser.add_argument('--postgres-image', default='postgres:17-alpine')
    args = parser.parse_args()
    qualify(args.image, args.postgres_image)
