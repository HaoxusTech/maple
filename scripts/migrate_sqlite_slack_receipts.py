"""Import a stopped legacy Slack receipt snapshot into an empty PostgreSQL receipt schema."""

import argparse
import asyncio
import sys

from maple.postgres_config import postgres_dsn
from maple.slack_receipt_migration import import_snapshot
from maple.trusted_secret import read_secret


async def run(args):
    import asyncpg

    dsn = postgres_dsn(read_secret(args.database_secret_file),
                       allow_insecure_loopback_fixture=args.allow_loopback_fixture)
    connection = await asyncpg.connect(dsn, timeout=10, command_timeout=60,
                                      server_settings={'application_name': 'maple-receipt-migration',
                                                       'synchronous_commit': 'on'})
    try:
        return await import_snapshot(connection, args.snapshot, team_id=args.team_id,
                                     bot_id=args.bot_id, user_id=args.user_id, principal=args.principal)
    finally:
        await connection.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('database-secret-file', 'snapshot', 'team-id', 'bot-id', 'user-id', 'principal'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--allow-loopback-fixture', action='store_true', help=argparse.SUPPRESS)
    try:
        counts = asyncio.run(run(parser.parse_args()))
    except (ValueError, BlockingIOError) as error:
        print('Slack receipt import failed:', error, file=sys.stderr)
        return 1
    except Exception as error:
        print('Slack receipt import failed:', type(error).__name__, file=sys.stderr)
        return 1
    print(f'Imported {counts["requests"]} Slack requests. Delivery remains paused.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
