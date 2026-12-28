"""Import a stopped, single-user SQLite receipt snapshot into empty PostgreSQL state."""

from .receipt_storage import payload_digest
from .slack_ingress import canonical_principal, extract, identifier, principal_matches_slack
from .slack_interaction import extract_interaction
from .slack_receipts_postgres import _LOCK, _TABLES
from .sqlite_snapshot import open_snapshot


_SCHEMA = 'maple_slack_receipts'
_COLUMNS = {
    'observations': 'sequence event_id raw_frame',
    'requests': 'sequence event_id payload_sha256 first_observation state attempt',
    'message_ids': 'event_id user_id user_sequence legacy',
    'interactions': 'sequence event_id payload_sha256 first_observation state attempt',
    'question_views': 'view_id interaction_id worker_event_id principal user_id channel thread_ts message_ts request_id view_sha256',
    'question_outcomes': 'interaction_id attempt status reason',
    'question_notice_delivery': 'interaction_id state attempt retry_after_ns outcome',
    'turn_bindings': 'sequence event_id attempt correlation principal turn_id',
    'sandbox_inputs': 'sequence observation_id origin_event_id principal turn_id thread_id payload_sha256',
    'followup_attempts': 'event_id attempt principal correlation',
    'control_outcomes': 'sequence event_id attempt principal operation correlation status result_raw',
    'control_reply_delivery': 'event_id state attempt retry_after_ns outcome',
    'conversation_activity': 'singleton revision boot_id last_ns goal_id armed',
    'preservation_goals': 'goal_id',
}
_SEQUENCED = tuple(table for table, columns in _COLUMNS.items() if columns.startswith('sequence '))


def _check_snapshot(source, *, team_id, bot_id, user_id, principal):
    tables = {name for name, in source.execute('SELECT name FROM sqlite_master WHERE type=\'table\'')}
    if tables != {*_COLUMNS, 'delivery_pause', 'sqlite_sequence'}:
        raise ValueError('Receipt snapshot is missing tables or has an unsupported schema')
    for table, columns in {**_COLUMNS, 'delivery_pause': 'singleton paused'}.items():
        actual = [name for name, in source.execute('SELECT name FROM pragma_table_info(?) ORDER BY cid', (table,))]
        if actual != columns.split():
            raise ValueError('Receipt snapshot has unsupported table columns')
    if source.execute('PRAGMA quick_check').fetchall() != [('ok',)] or source.execute('PRAGMA foreign_key_check').fetchone():
        raise ValueError('Receipt snapshot failed its integrity check')
    expected = (user_id,)
    for table, column in (('message_ids', 'user_id'), ('question_views', 'user_id')):
        if source.execute(f'SELECT 1 FROM {table} WHERE {column} IS NOT ? LIMIT 1', expected).fetchone():
            raise ValueError('Receipt snapshot contains a different Slack user')
    for table, columns in _COLUMNS.items():
        if 'principal' in columns.split() and source.execute(
                f'SELECT 1 FROM {table} WHERE principal IS NOT ? LIMIT 1', (principal,)).fetchone():
            raise ValueError('Receipt snapshot contains a different principal')
    for table, parser in (('requests', extract), ('interactions', extract_interaction)):
        rows = source.execute(f'SELECT r.event_id,r.payload_sha256,o.raw_frame FROM {table} r '
                              'JOIN observations o ON o.sequence=r.first_observation')
        for event_id, digest, raw in rows:
            event = parser(raw, team_id=team_id, bot_id=bot_id)
            if (event is None or (event.event_id, event.user_id) != (event_id, user_id)
                    or payload_digest(raw) != digest):
                raise ValueError('A retained Slack frame does not match the verified receipt owner or payload')
    if source.execute('SELECT count(*) FROM requests').fetchone() != source.execute(
            'SELECT count(*) FROM message_ids').fetchone():
        raise ValueError('A retained Slack receipt is missing its message ID')
    if (source.execute('SELECT singleton FROM delivery_pause').fetchall() != [(1,)]
            or source.execute('SELECT singleton FROM conversation_activity').fetchall() != [(1,)]):
        raise ValueError('Receipt snapshot has invalid pause or activity state')


def _convert_row(table, row):
    if table in {'message_ids', 'conversation_activity'}:
        row = (*row[:-1], bool(row[-1]))
    if table == 'conversation_activity':
        row = (bool(row[0]), *row[1:])
    if table == 'question_outcomes':
        row = (*row[:-1], row[-1].encode('utf-8'))
    return row


async def _import_snapshot(destination, source, *, team_id, bot_id, user_id, principal):
    _check_snapshot(source, team_id=team_id, bot_id=bot_id, user_id=user_id, principal=principal)
    async with destination.transaction():
        if not await destination.fetchval('SELECT pg_try_advisory_xact_lock($1::bigint)', _LOCK):
            raise BlockingIOError('Stop the PostgreSQL Slack receipt owner before importing')
        for table in sorted(_TABLES - {'delivery_pause'}):
            if await destination.fetchval(f'SELECT EXISTS(SELECT 1 FROM {_SCHEMA}.{table})'):
                raise ValueError('PostgreSQL Slack receipt destination is not empty')
        pause = await destination.fetchval(
            f'UPDATE {_SCHEMA}.delivery_pause SET paused=true WHERE singleton=true RETURNING paused')
        if pause is not True:
            raise ValueError('Provision the PostgreSQL Slack receipt schema before importing')
        await destination.execute(f'INSERT INTO {_SCHEMA}.identity(team_id,bot_id,principal) VALUES($1,$2,$3)',
                                  team_id, bot_id, principal)
        counts = {}
        for table, specification in _COLUMNS.items():
            columns = specification.split()
            rows = source.execute(f'SELECT {",".join(columns)} FROM {table}')
            if table == 'question_outcomes':
                columns[-1] = 'reason_raw'
            while batch := rows.fetchmany(512):
                await destination.copy_records_to_table(table, schema_name=_SCHEMA, columns=columns,
                    records=[_convert_row(table, row) for row in batch])
            counts[table] = await destination.fetchval(f'SELECT count(*) FROM {_SCHEMA}.{table}')
            if counts[table] != source.execute(f'SELECT count(*) FROM {table}').fetchone()[0]:
                raise ValueError('Imported receipt count did not match the source')
        for table in _SEQUENCED:
            highwater = source.execute('SELECT seq FROM sqlite_sequence WHERE name=?', (table,)).fetchone()
            observed = source.execute(f'SELECT COALESCE(MAX(sequence),0) FROM {table}').fetchone()[0]
            start = max(0 if highwater is None else highwater[0], observed) + 1
            await destination.execute(f'ALTER SEQUENCE {_SCHEMA}.{table}_sequence_seq RESTART WITH {start:d}')
        await destination.execute(f'INSERT INTO {_SCHEMA}.user_conversation_activity '
            '(user_id,revision,boot_id,last_ns,goal_id,armed) '
            f'SELECT $1,revision,boot_id,last_ns,goal_id,armed FROM {_SCHEMA}.conversation_activity', user_id)
        await destination.execute(f'INSERT INTO {_SCHEMA}.user_preservation_goals(user_id,goal_id) '
                                  f'SELECT $1,goal_id FROM {_SCHEMA}.preservation_goals', user_id)
    return counts


async def import_snapshot(destination, snapshot, *, team_id, bot_id, user_id, principal):
    """Copy a protected, standalone SQLite backup without altering its bytes."""
    team_id, bot_id, user_id = map(identifier, (team_id, bot_id, user_id))
    principal = canonical_principal(principal)
    if not principal_matches_slack(principal, team_id, user_id):
        raise ValueError('Slack principal does not match the verified user')
    with open_snapshot(snapshot) as source:
        return await _import_snapshot(destination, source, team_id=team_id, bot_id=bot_id,
                                      user_id=user_id, principal=principal)
