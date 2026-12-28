"""Import a stopped worker's legacy event inbox into an empty PostgreSQL inbox."""

import argparse
import asyncio
import sys

from maple.postgres_config import postgres_dsn
from maple.trusted_secret import read_secret
from maple.worker_inbox_migration import import_snapshot


async def run(args):
    import asyncpg

    dsn = postgres_dsn(read_secret(args.database_secret_file),
                       allow_insecure_loopback_fixture=args.allow_loopback_fixture)
    connection = await asyncpg.connect(dsn, timeout=10, command_timeout=60,
                                      server_settings={'application_name': 'maple-inbox-migration',
                                                       'synchronous_commit': 'on'})
    try:
        return await import_snapshot(connection,args.snapshot,principal=args.principal)
    finally:
        await connection.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('database-secret-file','snapshot','principal'):
        parser.add_argument('--'+name, required=True)
    parser.add_argument('--allow-loopback-fixture', action='store_true', help=argparse.SUPPRESS)
    try:
        counts = asyncio.run(run(parser.parse_args()))
    except (ValueError, BlockingIOError) as error:
        print('Worker inbox import failed:',error,file=sys.stderr)
        return 1
    except Exception as error:
        print('Worker inbox import failed:',type(error).__name__,file=sys.stderr)
        return 1
    print(f'Imported {counts["events"]} worker observations. Verify the inbox before starting its owner.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
