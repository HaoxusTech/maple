"""Import a stopped Slack reply outbox without replaying retained work."""

import base64
import json

from .slack_ingress import canonical_principal, extract, identifier, principal_matches_slack
from .slack_reply_contract import chat_turn
from .slack_reply_outbox_postgres import _LOCK
from .sqlite_snapshot import open_snapshot


_SCHEMA = 'maple_slack_replies'
_COLUMNS = {
    'replies': 'sequence job_id principal worker_event_id channel thread_ts payload state attempt retry_after_ns '
               'rotation outcome stream_turn stream_position stream_kind effect_uncertain',
    'superseded_jobs': 'job_id',
    'associations': 'principal worker_event_id payload',
    'method_rate_limit': 'team_id not_before_ns',
    'channel_pacing': 'team_id channel not_before_ns',
}


def _check_snapshot(source, *, principal, team_id):
    tables = {name for name, in source.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if tables != {*_COLUMNS, 'sqlite_sequence'}:
        raise ValueError('Slack reply backup has an unsupported schema')
    if source.execute('PRAGMA quick_check').fetchall() != [('ok',)] or source.execute('PRAGMA foreign_key_check').fetchone():
        raise ValueError('Slack reply backup failed its integrity check')
    for table, columns in _COLUMNS.items():
        actual = {name for name, in source.execute('SELECT name FROM pragma_table_info(?)', (table,))}
        if actual != set(columns.split()):
            raise ValueError('Slack reply backup has unsupported table columns')
        for column, expected in (('principal', principal), ('team_id', team_id)):
            if column in actual and source.execute(
                    f'SELECT 1 FROM {table} WHERE {column} IS NOT ? LIMIT 1', (expected,)).fetchone():
                raise ValueError('Slack reply backup contains another principal or workspace')


def _reply_row(row, *, principal, team_id, bot_id):
    _sequence, _job_id, _principal, worker_event_id, channel, thread_ts, raw, *_state, uncertain = row
    payload = json.loads(raw)
    if not isinstance(payload, dict) or not isinstance(payload.get('raw_envelope_base64'), str):
        raise ValueError('A retained Slack reply has no verified request envelope')
    request = extract(base64.b64decode(payload['raw_envelope_base64'], validate=True), team_id=team_id, bot_id=bot_id)
    target = (team_id, channel, thread_ts)
    if (request is None or (request.team_id, request.channel_id, request.thread_ts) != target
            or (payload.get('team_id'), payload.get('channel'), payload.get('thread_ts')) != target
            or payload.get('event_id') != request.event_id
            or not principal_matches_slack(principal, team_id, request.user_id)):
        raise ValueError('A retained Slack reply does not match its bound request and destination')
    source_kind = payload.get('source_kind')
    if source_kind == 'chat':
        same_source = (payload.get('source_id') == worker_event_id
                       and worker_event_id.startswith(chat_turn(request.event_id)+':'))
    else:
        same_source = source_kind is None and payload.get('worker_event_id') == worker_event_id
    if not same_source:
        raise ValueError('A retained Slack reply does not match its stored source identifier')
    if uncertain not in (0, 1):
        raise ValueError('A retained Slack reply has an invalid uncertainty flag')
    return (*row[:-1], bool(uncertain))


async def import_snapshot(destination, snapshot, *, principal, team_id, bot_id):
    """Preserve routes, immutable jobs, uncertainty, ordering and pacing in one transaction."""
    principal = canonical_principal(principal)
    team_id, bot_id = map(identifier, (team_id, bot_id))
    with open_snapshot(snapshot) as source:
        _check_snapshot(source, principal=principal, team_id=team_id)
        async with destination.transaction():
            if not await destination.fetchval('SELECT pg_try_advisory_xact_lock($1::bigint)', _LOCK):
                raise BlockingIOError('Stop all PostgreSQL Slack reply owners before importing')
            for table in (*_COLUMNS, 'identity', 'chat_reaction_steps'):
                if await destination.fetchval(f'SELECT EXISTS(SELECT 1 FROM {_SCHEMA}.{table})'):
                    raise ValueError('PostgreSQL Slack reply destination is not empty')
            await destination.execute(f'INSERT INTO {_SCHEMA}.identity(team_id,bot_id,principal) VALUES($1,$2,$3)',
                                      team_id, bot_id, principal)
            counts = {}
            for table, specification in _COLUMNS.items():
                columns = specification.split()
                rows = source.execute(f'SELECT {",".join(columns)} FROM {table}')
                while batch := rows.fetchmany(512):
                    if table == 'replies':
                        batch = [_reply_row(row, principal=principal, team_id=team_id, bot_id=bot_id) for row in batch]
                    await destination.copy_records_to_table(table,schema_name=_SCHEMA,columns=columns,records=batch)
                counts[table] = await destination.fetchval(f'SELECT count(*) FROM {_SCHEMA}.{table}')
                if counts[table] != source.execute(f'SELECT count(*) FROM {table}').fetchone()[0]:
                    raise ValueError('Imported Slack reply count did not match the backup')
            (highest,) = source.execute('SELECT COALESCE(MAX(sequence),0) FROM replies').fetchone()
            sequence = source.execute("SELECT seq FROM sqlite_sequence WHERE name='replies'").fetchone()
            start = max(highest, sequence[0] if sequence else 0) + 1
            await destination.execute(f'ALTER SEQUENCE {_SCHEMA}.replies_sequence_seq RESTART WITH {start:d}')
    return counts
