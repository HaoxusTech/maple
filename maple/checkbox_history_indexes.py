"""Install the versioned audit-history indexes without blocking audit writes."""

from pathlib import Path
import re

from .postgres_config import postgres_dsn
from .trusted_secret import read_secret


_CONFIG = Path(__file__).resolve().parents[1] / 'config'
_LOCK = 0x4D41504C48495354
_EXPECTED = {
    'maple_audit_history_envelope_v1': '''CREATE INDEX maple_audit_history_envelope_v1
        ON maple_checkbox_audit.observations USING btree (maple_checkbox_audit.history_key_v1(raw), sequence)
        WHERE ((kind = 'checkbox_observation'::text) AND (maple_checkbox_audit.history_key_v1(raw) IS NOT NULL))''',
    'maple_audit_history_not_applied_v1': '''CREATE INDEX maple_audit_history_not_applied_v1
        ON maple_checkbox_audit.observations USING btree (maple_checkbox_audit.history_not_applied_key_v1(raw), sequence)
        WHERE ((kind = 'checkbox_observation'::text) AND (maple_checkbox_audit.history_not_applied_key_v1(raw) IS NOT NULL))''',
    'maple_audit_history_direct_v1': '''CREATE INDEX maple_audit_history_direct_v1
        ON maple_checkbox_audit.observations USING btree (sequence)
        WHERE (kind = ANY (ARRAY['session_context_started'::text, 'agent_session_note'::text,
          'session_chat_message'::text, 'session_activity'::text, 'checkbox_session_context_bound'::text]))''',
}


class HistoryIndexSetupError(RuntimeError):
    """The versioned index cannot be safely installed or resumed."""


def _normalized(sql):
    return re.sub(r'\s+', '', sql or '')


def _statements():
    keys=[]
    for name,file,marker in (('history_key_v1','checkbox-history-key.sql','$maple_history_key$'),
                             ('history_not_applied_key_v1','checkbox-history-not-applied-key.sql',
                              '$maple_not_applied_key$')):
        sql=(_CONFIG/file).read_text(encoding='utf-8'); parts=sql.split(marker)
        if len(parts)!=3: raise HistoryIndexSetupError('The checked-in history key is invalid.')
        keys.append((name,sql,parts[1].strip()))
    indexes = [item.strip() for item in (_CONFIG / 'checkbox-history-indexes.sql').read_text(
        encoding='utf-8').split(';') if item.strip()]
    if len(indexes) != len(_EXPECTED):
        raise HistoryIndexSetupError('The checked-in history indexes are invalid.')
    statements = {}
    for sql in indexes:
        match = re.match(r'CREATE INDEX ([a-z0-9_]+)\s+ON ', sql)
        if match is None or match[1] not in _EXPECTED or match[1] in statements:
            raise HistoryIndexSetupError('The checked-in history indexes are invalid.')
        statements[match[1]] = sql.replace('CREATE INDEX ', 'CREATE INDEX CONCURRENTLY ', 1)
    return keys, statements


async def _check_key(connection, name, source):
    row = await connection.fetchrow('''
        SELECT p.prosrc,p.provolatile::text AS volatility,p.proparallel::text AS parallel,
               p.proisstrict,p.prosecdef,p.proconfig,p.proowner=c.relowner AS same_owner
        FROM pg_catalog.pg_proc p
        JOIN pg_catalog.pg_class c ON c.oid='maple_checkbox_audit.observations'::regclass
        WHERE p.oid=to_regprocedure($1)
    ''','maple_checkbox_audit.'+name+'(bytea)')
    if row is None:
        return False
    if (row['prosrc'].strip() != source or row['volatility'] != 'i' or row['parallel'] != 's'
            or not row['proisstrict'] or row['prosecdef']
            or row['proconfig'] != ['search_path=pg_catalog'] or not row['same_owner']):
        raise HistoryIndexSetupError('The existing history key differs from the checked-in version.')
    return True


async def _check_index(connection, name):
    row = await connection.fetchrow('''
        SELECT c.relkind::text AS kind,i.indisvalid,i.indisready,i.indislive,
               i.indrelid='maple_checkbox_audit.observations'::regclass AS target,
               pg_get_indexdef(c.oid) AS definition
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        LEFT JOIN pg_catalog.pg_index i ON i.indexrelid=c.oid
        WHERE n.nspname='maple_checkbox_audit' AND c.relname=$1
    ''', name)
    if row is None:
        return False
    if (row['kind'] != 'i' or not row['indisvalid'] or not row['indisready'] or not row['indislive']
            or not row['target'] or _normalized(row['definition']) != _normalized(_EXPECTED[name])):
        raise HistoryIndexSetupError(
            'History index ' + name + ' is invalid, still building, or has an unexpected definition. '
            'Inspect the index and active builds before repairing it; no index was removed.')
    return True


async def install(secret_path, *, allow_insecure_loopback_fixture=False):
    """Resume a versioned concurrent build as the trusted audit-table owner.

    PostgreSQL can retain an invalid index when a concurrent build is interrupted.
    Refuse it instead of dropping an index that another operator may be building.
    """
    import asyncpg

    keys, indexes = _statements()
    dsn = postgres_dsn(read_secret(secret_path), allow_insecure_loopback_fixture=allow_insecure_loopback_fixture)
    connection = await asyncpg.connect(dsn, timeout=10,
        server_settings={'application_name': 'maple-audit-history-index'})
    try:
        # Keep catalog-rendered definitions stable and avoid resolving names
        # through an operator's or database's writable search path.
        await connection.execute('SET search_path = pg_catalog')
        owner = await connection.fetchval('''
            SELECT c.relowner=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user)
            FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
            WHERE n.nspname='maple_checkbox_audit' AND c.relname='observations' AND c.relkind='r'
        ''')
        if not owner:
            raise HistoryIndexSetupError('Connect as the trusted audit-table owner.')
        if not await connection.fetchval('SELECT pg_try_advisory_lock($1::bigint)', _LOCK):
            raise HistoryIndexSetupError('Another history-index setup is running.')
        for name,key_sql,key_source in keys:
            if not await _check_key(connection,name,key_source):
                await connection.execute(key_sql)
                await _check_key(connection,name,key_source)
            # Index maintenance runs with the writer's permissions.
            await connection.execute('GRANT EXECUTE ON FUNCTION maple_checkbox_audit.'+name+'(bytea) TO PUBLIC')
        missing = [name for name in indexes if not await _check_index(connection, name)]
        created = []
        for name in missing:
            await connection.execute(indexes[name])
            if not await _check_index(connection, name):
                raise HistoryIndexSetupError('History index creation was not confirmed.')
            created.append(name)
        return tuple(created)
    finally:
        # Closing the session releases the advisory lock, including on error or
        # cancellation. Terminate it if a graceful close cannot be confirmed.
        try:
            await connection.close(timeout=10)
        except BaseException:
            connection.terminate()
            raise
