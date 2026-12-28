"""Measure indexed audit history on a dedicated, disposable PostgreSQL fixture."""

import argparse
import ast
import asyncio
import base64
import json
import os
from pathlib import Path
import tempfile
import time
from urllib.parse import urlsplit
import uuid

import asyncpg

from maple.checkbox_history_indexes import install
from maple.postgres_config import postgres_dsn
from maple.session_audit_history import _MEDIATION_SCAN, _SCOPED_SCAN


def baseline_queries(path):
    if path is None:
        return {}
    module = ast.parse(Path(path).read_text(encoding='utf-8-sig'))
    queries = {node.targets[0].id: ast.literal_eval(node.value)
        for node in module.body if isinstance(node, ast.Assign) and len(node.targets) == 1
        and isinstance(node.targets[0], ast.Name)
        and node.targets[0].id in ('_SCOPED_SCAN', '_MEDIATION_SCAN')}
    if set(queries) != {'_SCOPED_SCAN', '_MEDIATION_SCAN'} or any(not isinstance(q, str) for q in queries.values()):
        raise ValueError('The baseline source must contain both literal audit queries.')
    return queries


async def qualify(rows, baseline):
    uri = os.environ.get('MAPLE_TEST_PG_ADMIN', '')
    parsed = urlsplit(postgres_dsn(uri, allow_insecure_loopback_fixture=True))
    if (parsed.hostname != '127.0.0.1' or parsed.username != 'postgres'
            or parsed.path != '/maple_audit_fixture' or parsed.query != 'sslmode=disable'):
        raise ValueError('A dedicated loopback PostgreSQL fixture administrator is required.')
    source = Path(__file__).resolve().parents[1]
    database = 'maple_history_bench_' + uuid.uuid4().hex
    admin = await asyncpg.connect(uri)
    owner = writer = None
    created = False
    try:
        await admin.execute(f'CREATE DATABASE "{database}"')
        created = True
        owner = await asyncpg.connect(uri, database=database, command_timeout=300)
        writer = await asyncpg.connect(uri, database=database, command_timeout=300)
        await owner.execute((source/'config'/'checkbox-postgres.sql').read_text())
        noise = json.dumps({'id':'a'*32, 'uid':1000, 'kind':'worker_transport_request',
            'raw_base64':base64.b64encode(b'x'*128).decode()}, separators=(',',':')).encode()
        started = time.monotonic()
        await owner.execute('''INSERT INTO maple_checkbox_audit.observations(observed_ns,kind,raw)
            SELECT g,CASE g%3 WHEN 0 THEN 'checkbox_observation' WHEN 1 THEN 'checkbox_audit_request'
                   ELSE 'checkbox_audit_result' END,$2::bytea FROM generate_series(1,$1::integer) AS g''', rows, noise)
        print('Inserted', rows, 'synthetic noise rows in', round(time.monotonic()-started, 2), 'seconds.', flush=True)
        thread, other = str(uuid.uuid4()), str(uuid.uuid4())
        def envelope(index, target):
            payload = json.dumps({'native_session_id':target, 'request_id':str(uuid.uuid4())},
                                 separators=(',',':')).encode()
            return json.dumps({'id':f'{index:032x}', 'uid':1000, 'kind':'agent_request',
                'raw_base64':base64.b64encode(payload).decode()}, separators=(',',':')).encode()
        await owner.executemany('INSERT INTO maple_checkbox_audit.observations(observed_ns,kind,raw) VALUES($1,$2,$3)',
            [(i+1, 'checkbox_observation', envelope(i, thread if i%101 == 0 else other)) for i in range(10000)])
        await owner.execute("INSERT INTO maple_checkbox_audit.observations(observed_ns,kind,raw) "
                            "VALUES(1,'session_context_started',$1)", b'{}')
        watermark = await owner.fetchval('SELECT max(sequence) FROM maple_checkbox_audit.observations')
        size = await owner.fetchval("SELECT pg_total_relation_size('maple_checkbox_audit.observations')")
        print('Fixture table and initial index bytes:', size, flush=True)
        await owner.execute('ANALYZE maple_checkbox_audit.observations')
        kinds = ['agent_session_note','session_activity','session_chat_message','session_context_started']
        mediated = ['agent_request','checkbox_decision','effect_result','effect_uncertain','mediation_denial']
        scope_args = (0, watermark, kinds, 128, 'fixture@example.org', 'fixture-session')
        mediation_args = (0, watermark, mediated, '1000', thread, 8)

        async def query(sql, args):
            start = time.monotonic()
            try:
                result = await owner.fetch(sql, *args)
                return round(time.monotonic()-start, 4), [row['sequence'] for row in result]
            except asyncpg.QueryCanceledError:
                return 'timeout', None

        before = {}
        if baseline:
            await owner.execute("SET statement_timeout='15s'")
            for name, args in (('_SCOPED_SCAN',scope_args), ('_MEDIATION_SCAN',mediation_args)):
                before[name] = await query(baseline[name], args[:4] if name=='_SCOPED_SCAN' else args)
            print('Baseline first-page seconds:', before['_SCOPED_SCAN'][0], before['_MEDIATION_SCAN'][0], flush=True)
            await owner.execute('SET statement_timeout=0')

        writes = 0
        slowest = 0.0
        stop = asyncio.Event()
        async def append_during_build():
            nonlocal writes, slowest
            while not stop.is_set():
                start = time.monotonic()
                await writer.execute("INSERT INTO maple_checkbox_audit.observations(observed_ns,kind,raw) "
                                     "VALUES(1,'checkbox_observation',$1)", noise)
                slowest = max(slowest, time.monotonic()-start)
                writes += 1
                await asyncio.sleep(.05)
        task = asyncio.create_task(append_during_build())
        try:
            with tempfile.TemporaryDirectory(prefix='maple-history-index-') as temporary:
                secret = Path(temporary)/'owner.uri'
                secret.write_text(parsed._replace(path='/'+database).geturl(), encoding='ascii')
                secret.chmod(0o600)
                start = time.monotonic()
                await install(secret, allow_insecure_loopback_fixture=True)
                build_time = round(time.monotonic()-start, 2)
        finally:
            stop.set()
            await task
        print('Concurrent build seconds:', build_time, '; confirmed writes:', writes,
              '; slowest write seconds:', round(slowest,4), flush=True)
        await owner.execute('ANALYZE maple_checkbox_audit.observations')
        expected = ([watermark], [rows+1+i for i in range(10000) if i%101 == 0][:8])
        for index, (name, sql, args) in enumerate((('_SCOPED_SCAN',_SCOPED_SCAN,scope_args),
                                                    ('_MEDIATION_SCAN',_MEDIATION_SCAN,mediation_args))):
            duration, sequences = await query(sql, args)
            comparison = before.get(name, (None, None))[1]
            if sequences != (comparison if comparison is not None else expected[index]):
                raise AssertionError('Indexed candidates differ from the baseline fixture.')
            plan = json.loads(await owner.fetchval('EXPLAIN (ANALYZE, FORMAT JSON) '+sql, *args))[0]
            def index_names(node):
                own = [node['Index Name']] if 'Index Name' in node else []
                return own + sum((index_names(child) for child in node.get('Plans', [])), [])
            used = index_names(plan['Plan'])
            if 'maple_audit_history_envelope_v1' not in used:
                raise AssertionError('The envelope index was not used by the fixture query.')
            if name == '_SCOPED_SCAN' and 'maple_audit_history_direct_v1' not in used:
                raise AssertionError('The direct-event index was not used by the fixture query.')
            print(name, 'first-page seconds:', duration, '; indexes:', ', '.join(used), flush=True)
        print('Synthetic candidate sequences matched.', flush=True)
    finally:
        if writer is not None:
            await writer.close()
        if owner is not None:
            await owner.close()
        if created:
            await admin.execute(f'DROP DATABASE "{database}"')
            print('Removed the dedicated fixture database.', flush=True)
        await admin.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rows', type=int, default=100000)
    parser.add_argument('--baseline-source', help='Previous session_audit_history.py, for a baseline comparison')
    args = parser.parse_args()
    if not 1000 <= args.rows <= 15000000:
        parser.error('rows must be between 1,000 and 15,000,000')
    asyncio.run(qualify(args.rows, baseline_queries(args.baseline_source)))


if __name__ == '__main__':
    main()
