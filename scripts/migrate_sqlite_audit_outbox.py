"""Import a stopped CheckBox audit outbox without sending its observations."""

import argparse
import asyncio
import sys

from maple.checkbox_audit import CheckBoxAuditClient
from maple.checkbox_audit_outbox_postgres import _LOCK
from maple.postgres_config import postgres_dsn
from maple.sqlite_snapshot import open_snapshot
from maple.trusted_secret import read_secret


_COLUMNS = ('sequence', 'kind', 'raw', 'state', 'remote_sequence')


async def import_snapshot(destination, snapshot, *, socket_path, peer_uid):
    """Copy one actor's exact source sequence, payloads and acknowledgements."""
    client = CheckBoxAuditClient(socket_path, peer_uid=peer_uid)
    binding = (client.path, client.peer_uid)
    with open_snapshot(snapshot) as source:
        tables = {name for name, in source.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if tables != {'binding', 'observations', 'sqlite_sequence'}:
            raise ValueError('Unsupported CheckBox audit outbox backup schema')
        if source.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
            raise ValueError('CheckBox audit outbox backup failed its integrity check')
        columns = {name for name, in source.execute("SELECT name FROM pragma_table_info('observations')")}
        if columns != set(_COLUMNS):
            raise ValueError('Unsupported CheckBox audit observation columns')
        if source.execute('SELECT singleton,path,peer_uid FROM binding').fetchall() != [(1, *binding)]:
            raise ValueError('CheckBox audit outbox backup belongs to another trusted endpoint')
        count, last = source.execute('SELECT count(*),coalesce(max(sequence),0) FROM observations').fetchone()
        sequence = source.execute("SELECT seq FROM sqlite_sequence WHERE name='observations'").fetchone()
        high_water = sequence[0] if sequence is not None else 0
        if type(high_water) is not int or not 0 <= last <= high_water < 2**63 - 1:
            raise ValueError('Invalid CheckBox audit outbox sequence')
        if source.execute('SELECT 1 FROM observations WHERE sequence<=0 LIMIT 1').fetchone():
            raise ValueError('Invalid CheckBox audit observation sequence')
        pending = source.execute("SELECT count(*) FROM observations WHERE state='pending'").fetchone()[0]

        async with destination.transaction():
            await destination.execute("SET LOCAL synchronous_commit = 'on'")
            if not await destination.fetchval('SELECT pg_try_advisory_xact_lock($1::bigint)', _LOCK):
                raise BlockingIOError('Stop the PostgreSQL audit outbox owner before importing')
            if await destination.fetchval(
                'SELECT EXISTS(SELECT 1 FROM maple_audit_outbox.binding) OR '
                'EXISTS(SELECT 1 FROM maple_audit_outbox.observations)'
            ):
                raise ValueError('PostgreSQL audit outbox destination must be empty and unbound')
            await destination.execute(
                'INSERT INTO maple_audit_outbox.binding(socket_path,peer_uid) VALUES($1,$2)', *binding
            )
            rows = source.execute(f'SELECT {",".join(_COLUMNS)} FROM observations ORDER BY sequence')
            while batch := rows.fetchmany(512):
                await destination.copy_records_to_table(
                    'observations', schema_name='maple_audit_outbox', columns=_COLUMNS, records=batch
                )
            if await destination.fetchval('SELECT count(*) FROM maple_audit_outbox.observations') != count:
                raise ValueError('Imported audit outbox count did not match its backup')
            await destination.execute(
                f'ALTER TABLE maple_audit_outbox.observations ALTER COLUMN sequence RESTART WITH {high_water + 1}'
            )
    return {'pending': pending, 'delivered': count - pending}


async def run(args):
    import asyncpg

    dsn = postgres_dsn(read_secret(args.database_secret_file),
                       allow_insecure_loopback_fixture=args.allow_loopback_fixture)
    destination = await asyncpg.connect(dsn, timeout=10, command_timeout=60,
                                       server_settings={'application_name': 'maple-audit-outbox-migration'})
    try:
        return await import_snapshot(destination, args.snapshot, socket_path=args.socket, peer_uid=args.peer_uid)
    finally:
        await destination.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('database-secret-file', 'snapshot', 'socket'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--peer-uid', type=int, required=True)
    parser.add_argument('--allow-loopback-fixture', action='store_true', help=argparse.SUPPRESS)
    try:
        counts = asyncio.run(run(parser.parse_args()))
    except (ValueError, BlockingIOError) as error:
        print('Audit outbox import failed:', error, file=sys.stderr)
        return 1
    except Exception as error:
        print('Audit outbox import failed:', type(error).__name__, file=sys.stderr)
        return 1
    print(f"Imported {counts['pending']} pending and {counts['delivered']} delivered audit observations.")
    print('Reconcile acknowledgements with the existing sink before starting the PostgreSQL owner.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
