"""Create a fresh, single-principal PostgreSQL layout for trusted Maple services.

This is a one-time bootstrap, not a migration or a server lifecycle manager.
It never changes or deletes an existing Maple database or role.
"""

import os
from pathlib import Path
import re
import secrets
from urllib.parse import urlsplit

from .postgres_config import postgres_dsn
from .private_storage import private_directory
from .trusted_secret import read_secret


_NAME = re.compile(r'[a-z][a-z0-9_]{0,23}\Z')
_LOCK = 0x4D41504C45424F4F
_CONFIG = Path(__file__).resolve().parents[1] / 'config'
_SCHEMAS = {
    'audit': ('checkbox-postgres.sql', 'checkbox-history-key.sql', 'checkbox-history-not-applied-key.sql',
              'checkbox-history-indexes.sql'),
    'inkbox': ('audit-outbox-postgres.sql', 'slack-receipts-postgres.sql', 'action-log-postgres.sql', 'task-queue-postgres.sql',
               'worker-events-postgres.sql', 'slack-replies-postgres.sql',
               'github-outbox-postgres.sql', 'session-ledger-postgres.sql', 'native-user-sessions-postgres.sql',
               'native-session-immutable-postgres.sql', 'native-slack-thread-sessions-postgres.sql',
               'native-slack-thread-origins-postgres.sql', 'plugins-postgres.sql',
               'managed-schedule-occurrences-postgres.sql'),
    'review': ('audit-outbox-postgres.sql',),
}


def names(name):
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        raise ValueError('A lowercase deployment name of at most 24 characters is required')
    prefix = 'maple_' + name
    return {
        'databases': {key: prefix + '_' + key for key in _SCHEMAS},
        'roles': {key: prefix + '_' + key for key in ('audit_writer', 'audit_reader', 'inkbox', 'review', 'scope_reader')},
    }


def _write_secret(directory, name, value):
    descriptor = os.open(directory / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        data = value.encode('ascii')
        while data:
            written = os.write(descriptor, data)
            if written <= 0:
                raise OSError('Secret write was not confirmed')
            data = data[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _runtime_uri(admin_uri, role, password, database):
    parsed = urlsplit(admin_uri)
    host = parsed.netloc.rsplit('@', 1)[1]
    return f'{parsed.scheme}://{role}:{password}@{host}/{database}?{parsed.query}'


def _outbox_grants(role):
    return f'''
        GRANT USAGE ON SCHEMA maple_audit_outbox TO "{role}";
        GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA maple_audit_outbox TO "{role}";
        GRANT UPDATE(state,remote_sequence) ON maple_audit_outbox.observations TO "{role}";
        GRANT USAGE ON ALL SEQUENCES IN SCHEMA maple_audit_outbox TO "{role}";
    '''


def plugin_grants(quoted_role):
    return f"""
        GRANT USAGE ON SCHEMA maple_plugins TO {quoted_role};
        GRANT SELECT, INSERT, UPDATE(enabled) ON maple_plugins.installations TO {quoted_role};
    """


def queue_grants(quoted_role):
    sql = (_CONFIG / 'task-queue-grants-postgres.sql').read_text(encoding='utf-8')
    return sql.replace(':"inkbox_role"', quoted_role)


def reminder_grants(quoted_role):
    sql = (_CONFIG / 'reminder-grants-postgres.sql').read_text(encoding='utf-8')
    return sql.replace(':"inkbox_role"', quoted_role)


def _state_grants(role):
    return queue_grants(f'"{role}"') + plugin_grants(f'"{role}"') + reminder_grants(f'"{role}"') + _outbox_grants(role) + f'''
        GRANT USAGE ON SCHEMA maple_slack_receipts,maple_worker_events,maple_slack_replies,
            maple_github_outbox,maple_session_ledger TO "{role}";
        GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA maple_slack_receipts,maple_worker_events,
            maple_slack_replies,maple_github_outbox,maple_session_ledger TO "{role}";
        GRANT USAGE ON ALL SEQUENCES IN SCHEMA maple_slack_receipts,maple_worker_events,
            maple_slack_replies,maple_github_outbox,maple_session_ledger TO "{role}";
        GRANT UPDATE(state,attempt,lease_until,failure_due) ON maple_slack_receipts.requests TO "{role}";
        GRANT UPDATE(refused) ON maple_slack_receipts.native_queue_inputs TO "{role}";
        GRANT UPDATE(state,attempt) ON maple_slack_receipts.interactions TO "{role}";
        GRANT UPDATE(state,attempt,retry_after_ns,outcome) ON maple_slack_receipts.control_reply_delivery TO "{role}";
        GRANT UPDATE(state,attempt,retry_after_ns,outcome) ON maple_slack_receipts.question_notice_delivery TO "{role}";
        GRANT UPDATE(revision,boot_id,last_ns,last_wall_ns,goal_id,armed)
            ON maple_slack_receipts.conversation_activity TO "{role}";
        GRANT DELETE ON maple_slack_receipts.preservation_goals TO "{role}";
        GRANT UPDATE(revision,boot_id,last_ns,last_wall_ns,goal_id,armed) ON maple_slack_receipts.user_conversation_activity TO "{role}";
        GRANT DELETE ON maple_slack_receipts.user_preservation_goals TO "{role}";
        GRANT UPDATE(paused) ON maple_slack_receipts.delivery_pause TO "{role}";
        GRANT UPDATE(paused) ON maple_slack_receipts.user_delivery_pause TO "{role}";
        GRANT UPDATE(processed) ON maple_worker_events.events TO "{role}";
        GRANT UPDATE(state,attempt,retry_after_ns,rotation,outcome) ON maple_slack_replies.replies TO "{role}";
        GRANT UPDATE(not_before_ns) ON maple_slack_replies.method_rate_limit TO "{role}";
        GRANT UPDATE(not_before_ns) ON maple_slack_replies.channel_pacing TO "{role}";
        GRANT UPDATE(state,attempt,session,retry_after_ns,not_before_epoch_ns,updated_at)
            ON maple_github_outbox.jobs TO "{role}";
        GRANT UPDATE(state,audit_sequence) ON maple_session_ledger.events TO "{role}";
        GRANT UPDATE(thread_id) ON maple_session_ledger.native_user_sessions TO "{role}";
        GRANT UPDATE(thread_id,bound_at), DELETE ON maple_session_ledger.native_slack_thread_sessions TO "{role}";
    '''


def _audit_grants(writer, reader):
    return f'''
        GRANT USAGE ON SCHEMA maple_checkbox_audit TO "{writer}", "{reader}";
        GRANT INSERT ON maple_checkbox_audit.observations TO "{writer}";
        GRANT SELECT(sequence) ON maple_checkbox_audit.observations TO "{writer}";
        GRANT USAGE ON SEQUENCE maple_checkbox_audit.observations_sequence_seq TO "{writer}";
        GRANT SELECT ON maple_checkbox_audit.observations TO "{reader}";
    '''


def _scope_reader_grants(role):
    return f'''
        GRANT USAGE ON SCHEMA maple_session_ledger TO "{role}";
        GRANT SELECT ON maple_session_ledger.native_user_sessions,
            maple_session_ledger.native_slack_thread_sessions,
            maple_session_ledger.audit_scopes, maple_session_ledger.events TO "{role}";
    '''


async def bootstrap(admin_secret, *, name, output_directory, allow_insecure_loopback_fixture=False):
    """Provision new databases, roles and owner-only URI files; never repair existing state.

    PostgreSQL cannot create databases in a transaction. On any interrupted or
    failed attempt, keep the URI files and partial resources for reconciliation;
    a later invocation refuses their names rather than changing or deleting them.
    """
    import asyncpg

    layout = names(name)
    if type(allow_insecure_loopback_fixture) is not bool:
        raise ValueError('Invalid fixture setting')
    admin_uri = postgres_dsn(read_secret(admin_secret),
                             allow_insecure_loopback_fixture=allow_insecure_loopback_fixture)
    output = Path(output_directory)
    if not output.is_absolute() or '..' in output.parts or not output.name:
        raise ValueError('An absolute new secret directory is required')
    private_directory(output.parent, require_absolute=True)
    # Read every migration before creating any credentials or database objects.
    schema_sql = {key: [(_CONFIG / filename).read_text(encoding='utf-8') for filename in files]
                  for key, files in _SCHEMAS.items()}
    admin = await asyncpg.connect(admin_uri, timeout=10, command_timeout=30)
    try:
        if not await admin.fetchval('SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname=current_user'):
            raise ValueError('A trusted PostgreSQL administrator is required')
        if not await admin.fetchval('SELECT pg_try_advisory_lock($1::bigint)', _LOCK):
            raise BlockingIOError('Another Maple bootstrap is active')
        occupied_db = await admin.fetchval('SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname=ANY($1::text[]))',
                                           list(layout['databases'].values()))
        occupied_role = await admin.fetchval('SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=ANY($1::text[]))',
                                             list(layout['roles'].values()))
        if occupied_db or occupied_role:
            raise FileExistsError('A requested PostgreSQL database or role already exists')
        os.mkdir(output, 0o700)
        os.chmod(output, 0o700, follow_symlinks=False)
        passwords = {key: secrets.token_urlsafe(32) for key in layout['roles']}
        role_database = {'audit_writer': 'audit', 'audit_reader': 'audit', 'inkbox': 'inkbox',
                         'review': 'review', 'scope_reader': 'inkbox'}
        for key, role in layout['roles'].items():
            uri = _runtime_uri(admin_uri, role, passwords[key], layout['databases'][role_database[key]])
            postgres_dsn(uri, allow_insecure_loopback_fixture=allow_insecure_loopback_fixture)
            _write_secret(output, key + '.uri', uri + '\n')
        directory_fd = os.open(output, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try: os.fsync(directory_fd)
        finally: os.close(directory_fd)
        parent_fd = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try: os.fsync(parent_fd)
        finally: os.close(parent_fd)

        await admin.execute("SET password_encryption='scram-sha-256'")
        async with admin.transaction():
            # Avoid putting passwords in SQL text or normal PostgreSQL logs.
            # The administrator must also restrict any external audit/logging
            # extensions that capture bound parameters during provisioning.
            await admin.execute("SET LOCAL log_statement='none'")
            await admin.execute("SET LOCAL log_min_duration_statement=-1")
            await admin.execute("SET LOCAL log_min_error_statement='panic'")
            await admin.execute('SET LOCAL log_parameter_max_length=0')
            await admin.execute('SET LOCAL log_parameter_max_length_on_error=0')
            for key, role in layout['roles'].items():
                await admin.execute("SELECT set_config('maple.bootstrap_password',$1,true)", passwords[key])
                # Role names have a bounded SQL-safe alphabet. The password is
                # a bound value and is never part of the client query text.
                await admin.execute(f'''DO $maple$ BEGIN
                    EXECUTE format('CREATE ROLE "{role}" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
                        NOREPLICATION NOBYPASSRLS PASSWORD %L', current_setting('maple.bootstrap_password'));
                    END $maple$''')
        for key, database in layout['databases'].items():
            # Do not expose the default PUBLIC CONNECT grant between creation
            # and assignment of the restricted service roles.
            await admin.execute(f'CREATE DATABASE "{database}" TEMPLATE template0 ALLOW_CONNECTIONS false')
            permitted = ([layout['roles']['audit_writer'], layout['roles']['audit_reader']] if key == 'audit' else
                         [layout['roles']['inkbox'], layout['roles']['scope_reader']] if key == 'inkbox' else
                         [layout['roles'][key]])
            async with admin.transaction():
                await admin.execute(f'REVOKE ALL ON DATABASE "{database}" FROM PUBLIC')
                await admin.execute(f'GRANT CONNECT ON DATABASE "{database}" TO ' +
                                    ', '.join(f'"{role}"' for role in permitted))
                await admin.execute(f'ALTER DATABASE "{database}" ALLOW_CONNECTIONS true')
            connection = await asyncpg.connect(admin_uri, database=database, timeout=10, command_timeout=30)
            try:
                async with connection.transaction():
                    await connection.execute('REVOKE CREATE ON SCHEMA public FROM PUBLIC')
                    for sql in schema_sql[key]:
                        await connection.execute(sql)
                    if key == 'audit':
                        grants = _audit_grants(layout['roles']['audit_writer'], layout['roles']['audit_reader'])
                    elif key == 'inkbox':
                        grants = _state_grants(layout['roles']['inkbox']) + _scope_reader_grants(layout['roles']['scope_reader'])
                    else:
                        grants = _outbox_grants(layout['roles']['review'])
                    await connection.execute(grants)
            finally:
                await connection.close()
        return layout
    finally:
        await admin.close()
