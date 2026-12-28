"""Copy a legacy GitHub queue without dispatching or acknowledging its requests."""

from types import SimpleNamespace

from .github_outbox_contract import _binding
from .github_outbox_postgres import _owner_lock
from .sqlite_snapshot import open_snapshot


_SCHEMA = 'maple_github_outbox'
_LEGACY_QUEUES = {'workspace','requirements'}
_COLUMNS = {
    'binding': 'id value',
    'jobs': 'sequence request_id payload state attempt session retry_after_ns not_before_epoch_ns',
    'outcomes': 'request_id attempt result',
}


def _check_snapshot(source, binding):
    tables = {name for name, in source.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if tables != {*_COLUMNS, 'sqlite_sequence'}:
        raise ValueError('GitHub queue backup has an unsupported schema')
    if source.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
        raise ValueError('GitHub queue backup failed its integrity check')
    for table, columns in _COLUMNS.items():
        actual = {name for name, in source.execute('SELECT name FROM pragma_table_info(?)', (table,))}
        if actual != set(columns.split()):
            raise ValueError('GitHub queue backup has unsupported table columns')
    if source.execute('SELECT id,value FROM binding').fetchall() != [(1,binding)]:
        raise ValueError('GitHub queue backup belongs to another repository or principal')
    if source.execute("SELECT 1 FROM jobs j WHERE j.state IN ('awaiting_ack','confirmed') "
                      'AND NOT EXISTS(SELECT 1 FROM outcomes o WHERE o.request_id=j.request_id '
                      'AND o.attempt=j.attempt) LIMIT 1').fetchone():
        raise ValueError('A retained GitHub result is missing its original attempt evidence')


async def import_snapshot(destination,snapshot,*,queue,principal,origin,owner,repository):
    """Preserve relative queue order within an explicitly bound destination."""
    if queue not in _LEGACY_QUEUES or not all(isinstance(value,str) and value.strip()
                                               for value in (principal,origin,owner,repository)):
        raise ValueError('Specify an existing legacy GitHub queue and its exact repository binding')
    binding = _binding(principal,SimpleNamespace(origin=origin,owner=owner,repository=repository))
    with open_snapshot(snapshot) as source:
        _check_snapshot(source,binding)
        async with destination.transaction():
            if not await destination.fetchval('SELECT pg_try_advisory_xact_lock($1::bigint)',_owner_lock(queue,principal)):
                raise BlockingIOError('Stop the PostgreSQL GitHub queue owner before importing')
            if await destination.fetchval(f'SELECT EXISTS(SELECT 1 FROM {_SCHEMA}.principal_bindings '
                                          'WHERE queue=$1 AND principal=$2)',queue,principal):
                raise ValueError('PostgreSQL GitHub destination already contains this queue and principal')
            await destination.execute(f'INSERT INTO {_SCHEMA}.principal_bindings(queue,principal,value) VALUES($1,$2,$3)',
                                      queue,principal,binding)
            counts = {}
            for table in ('jobs','outcomes'):
                columns = _COLUMNS[table].split()
                if table == 'jobs':
                    columns = columns[1:]
                order = 'sequence' if table == 'jobs' else 'request_id,attempt'
                rows = source.execute(f'SELECT {",".join(columns)} FROM {table} ORDER BY {order}')
                while batch := rows.fetchmany(512):
                    await destination.copy_records_to_table(table,schema_name=_SCHEMA,
                        columns=['queue','principal',*columns],records=[(queue,principal,*row) for row in batch])
                counts[table] = await destination.fetchval(f'SELECT count(*) FROM {_SCHEMA}.{table} '
                                                          'WHERE queue=$1 AND principal=$2',queue,principal)
                if counts[table] != source.execute(f'SELECT count(*) FROM {table}').fetchone()[0]:
                    raise ValueError('Imported GitHub queue count did not match its backup')
    return counts
