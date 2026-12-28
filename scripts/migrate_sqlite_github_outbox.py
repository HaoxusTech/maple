"""Import a stopped GitHub queue snapshot without executing retained requests."""

import argparse
import asyncio
import sys

from maple.github_outbox_migration import import_snapshot
from maple.postgres_config import postgres_dsn
from maple.trusted_secret import read_secret


async def run(args):
    import asyncpg

    dsn=postgres_dsn(read_secret(args.database_secret_file),
                     allow_insecure_loopback_fixture=args.allow_loopback_fixture)
    connection=await asyncpg.connect(dsn,timeout=10,command_timeout=60,
                                    server_settings={'application_name':'maple-github-queue-migration',
                                                     'synchronous_commit':'on'})
    try:
        return await import_snapshot(connection,args.snapshot,queue=args.queue,principal=args.principal,
                                     origin=args.origin,owner=args.owner,repository=args.repository)
    finally:
        await connection.close()


def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    for name in ('database-secret-file','snapshot','principal','origin','owner','repository'):
        parser.add_argument('--'+name,required=True)
    parser.add_argument('--queue',choices=('workspace','requirements'),required=True)
    parser.add_argument('--allow-loopback-fixture',action='store_true',help=argparse.SUPPRESS)
    try:
        counts=asyncio.run(run(parser.parse_args()))
    except (ValueError,BlockingIOError) as error:
        print('GitHub queue import failed:',error,file=sys.stderr)
        return 1
    except Exception as error:
        print('GitHub queue import failed:',type(error).__name__,file=sys.stderr)
        return 1
    print(f'Imported {counts["jobs"]} requests and {counts["outcomes"]} outcomes. Reconcile prior effects before starting the queue.')
    return 0


if __name__=='__main__':
    raise SystemExit(main())
