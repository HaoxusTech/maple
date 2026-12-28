"""Import a stopped worker's SQLite event inbox into an empty PostgreSQL inbox."""

import json

from .slack_ingress import canonical_principal
from .sqlite_snapshot import open_snapshot
from .worker_event_inbox_postgres import _delta_identity, _final_turn, _id, _owner_lock


_SCHEMA = 'maple_worker_events'
_COLUMNS = {
    'events': 'sequence principal event_id payload processed',
    'output_batches': 'principal anchor',
    'output_batch_members': 'principal anchor ordinal event_id',
}


def _check_snapshot(source, principal):
    tables = {name for name, in source.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if tables != {*_COLUMNS, 'sqlite_sequence'}:
        raise ValueError('Worker inbox backup has an unsupported schema')
    if source.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
        raise ValueError('Worker inbox backup failed its integrity check')
    for table, columns in _COLUMNS.items():
        actual = [name for name, in source.execute('SELECT name FROM pragma_table_info(?) ORDER BY cid', (table,))]
        if actual != columns.split():
            raise ValueError('Worker inbox backup has unsupported table columns')
        if source.execute(f'SELECT 1 FROM {table} WHERE principal IS NOT ? LIMIT 1', (principal,)).fetchone():
            raise ValueError('The snapshot contains a different worker principal')


def _event_row(sequence, principal, event_id, payload, processed):
    observation = json.loads(payload)
    if (not isinstance(observation, dict) or set(observation) != {'id', 'event'}
            or observation['id'] != event_id or not isinstance(observation['event'], dict)):
        raise ValueError('A worker event does not match its retained identifier')
    key, raw = _id(event_id)
    final_key, final_turn = _final_turn(observation['event'])
    command_key, command_identity = _delta_identity(observation['event'])
    return (sequence, principal, key, raw, payload, bool(processed), final_key, final_turn,
            command_key, command_identity)


def _batch_row(principal, anchor):
    return principal, *_id(anchor)


def _member_row(principal, anchor, ordinal, event_id):
    return principal, *_id(event_id), _id(anchor)[0], ordinal


async def import_snapshot(destination, snapshot, *, principal):
    """Preserve event bytes, processed flags, positions and output batches as one commit."""
    principal = canonical_principal(principal)
    with open_snapshot(snapshot) as source:
        _check_snapshot(source, principal)
        async with destination.transaction():
            if not await destination.fetchval('SELECT pg_try_advisory_xact_lock($1::bigint)', _owner_lock(principal)):
                raise BlockingIOError('Stop the PostgreSQL worker inbox owner before importing')
            await destination.execute(f'LOCK TABLE {_SCHEMA}.identity IN ACCESS EXCLUSIVE MODE NOWAIT')
            if await destination.fetchval(f'SELECT EXISTS(SELECT 1 FROM {_SCHEMA}.identity)'):
                raise ValueError('PostgreSQL worker inbox destination is not empty')
            await destination.execute(f'INSERT INTO {_SCHEMA}.identity VALUES($1)', principal)
            counts = {}
            for table, target, convert in (
                ('events', 'sequence principal event_key event_id payload processed final_turn_key final_turn '
                 'command_key command_identity', _event_row),
                ('output_batches', 'principal anchor_key anchor', _batch_row),
                ('output_batch_members', 'principal event_key event_id anchor_key ordinal', _member_row),
            ):
                columns = ','.join(_COLUMNS[table].split())
                rows = source.execute(f'SELECT {columns} FROM {table}')
                while batch := rows.fetchmany(512):
                    await destination.copy_records_to_table(table, schema_name=_SCHEMA, columns=target.split(),
                                                            records=[convert(*row) for row in batch])
                counts[table] = await destination.fetchval(f'SELECT count(*) FROM {_SCHEMA}.{table}')
                if counts[table] != source.execute(f'SELECT count(*) FROM {table}').fetchone()[0]:
                    raise ValueError('Imported worker inbox count did not match the backup')
            (highest,) = source.execute('SELECT COALESCE(MAX(sequence),0) FROM events').fetchone()
            sequence = source.execute("SELECT seq FROM sqlite_sequence WHERE name='events'").fetchone()
            start = max(highest, sequence[0] if sequence else 0) + 1
            await destination.execute(f'ALTER SEQUENCE {_SCHEMA}.events_sequence_seq RESTART WITH {start:d}')
    return counts
