"""CheckBox-owned PostgreSQL journal of exact observed audit bytes.

This is an append sink, not a complete observation plane. The deployment must
protect the DB, provision its schema and append-only role, and arrange backup,
retention, access control and the audit of database administration separately.
"""

import asyncio
import re
import time

from .audit_journal import AuditUnavailable
from .postgres_config import postgres_dsn as _dsn
from .trusted_secret import read_secret


_KIND = re.compile(r'[a-z][a-z0-9_]{0,63}\Z')
_CHECK = '''
SELECT has_schema_privilege(current_user, n.oid, 'USAGE') AS schema_usage,
       has_schema_privilege(current_user, n.oid, 'CREATE') AS schema_create,
       has_table_privilege(current_user, c.oid, 'INSERT') AS can_insert,
       has_column_privilege(current_user, c.oid, 'sequence', 'SELECT') AS can_return,
       has_table_privilege(current_user, c.oid, 'UPDATE') AS can_update,
       has_any_column_privilege(current_user, c.oid, 'UPDATE') AS can_update_column,
       has_table_privilege(current_user, c.oid, 'DELETE') AS can_delete,
       has_table_privilege(current_user, c.oid, 'TRUNCATE') AS can_truncate,
       has_table_privilege(current_user, c.oid, 'TRIGGER') AS can_trigger,
       pg_has_role(current_user, c.relowner, 'MEMBER') AS owns_table,
       r.rolsuper AS superuser, r.rolbypassrls AS bypass_rls
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
JOIN pg_catalog.pg_roles r ON r.rolname=current_user
WHERE n.nspname='maple_checkbox_audit' AND c.relname='observations' AND c.relkind='r'
'''


class CheckBoxPostgresAudit:
    """Append observations before acknowledgment; an uncertain write latches."""

    def __init__(self, connection):
        self.connection=connection; self.lock=asyncio.Lock(); self.failed=False

    @classmethod
    async def open(cls, secret_path, *, allow_insecure_loopback_fixture=False):
        import asyncpg
        dsn=_dsn(read_secret(secret_path),allow_insecure_loopback_fixture=allow_insecure_loopback_fixture)
        connection=await asyncpg.connect(dsn,timeout=10,command_timeout=15,
            server_settings={'application_name':'maple-checkbox-audit','synchronous_commit':'on'})
        try:
            role=await connection.fetchrow(_CHECK)
            if (role is None or not role['schema_usage'] or not role['can_insert'] or not role['can_return']
                    or any(role[key] for key in ('schema_create','can_update','can_update_column','can_delete',
                                                  'can_truncate','can_trigger','owns_table','superuser','bypass_rls'))):
                raise ValueError('PostgreSQL audit role must be append-only')
            return cls(connection)
        except BaseException:
            await connection.close()
            raise

    async def _insert(self, kind, raw):
        sequence=await self.connection.fetchval(
            "WITH durable AS MATERIALIZED (SELECT set_config('synchronous_commit','on',true)) "
            'INSERT INTO maple_checkbox_audit.observations(observed_ns,kind,raw) '
            'SELECT $1,$2,$3 FROM durable RETURNING sequence',time.time_ns(),kind,raw)
        if type(sequence) is not int or sequence<=0: raise ValueError('Invalid audit sequence')
        return sequence

    async def record(self, kind, raw):
        return await self.record_pair(kind, raw, None)

    async def record_pair(self, kind, raw, receipt):
        """Commit the observation and its sequence-dependent receipt together."""
        if not isinstance(kind,str) or not _KIND.fullmatch(kind) or not isinstance(raw,bytes):
            raise ValueError('Audit kind and exact raw bytes are required')
        async with self.lock:
            if self.failed or self.connection is None: raise AuditUnavailable('CheckBox audit is unavailable')
            try:
                if self.connection.is_in_transaction():
                    raise ValueError('Audit append requires its own transaction')
                if receipt is None:
                    return await self._insert(kind, raw)
                async with self.connection.transaction():
                    sequence = await self._insert(kind, raw)
                    await self._insert(*receipt(sequence))
                return sequence
            except asyncio.CancelledError:
                self.failed=True
                raise
            except Exception:
                self.failed=True
                raise AuditUnavailable('PostgreSQL audit append could not be confirmed') from None
            except BaseException:
                self.failed=True
                raise

    async def close(self):
        async with self.lock:
            if self.connection is not None:
                connection,self.connection=self.connection,None
                await connection.close(timeout=10)
