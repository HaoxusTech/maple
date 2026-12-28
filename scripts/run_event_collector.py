"""Run one trusted worker-event collector in a provisioned InkBox."""

import argparse
import asyncio
import signal
import sys

from maple.event_collector_service import serve


async def run(args):
    stop=asyncio.Event(); loop=asyncio.get_running_loop()
    for item in (signal.SIGINT,signal.SIGTERM): loop.add_signal_handler(item,stop.set)
    try:
        await serve(event_socket=args.event_socket,audit_directory=args.audit_directory,
                    postgres_audit_socket=args.postgres_audit_socket,audit_peer_uid=args.audit_peer_uid,
                    audit_outbox_postgres_secret_file=args.audit_outbox_postgres_secret_file,
                    inbox_postgres_secret_file=args.inbox_postgres_secret_file,inbox_directory=args.inbox_directory,
                    allow_loopback_fixture=args.allow_loopback_fixture,principal=args.principal,stop=stop,
                    health_socket=args.health_socket,health_state_directory=args.health_state_directory,
                    sandbox_uid=args.sandbox_uid,sandbox_gid=args.sandbox_gid)
    finally:
        for item in (signal.SIGINT,signal.SIGTERM): loop.remove_signal_handler(item)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('event-socket','principal'):
        parser.add_argument('--'+name,required=True)
    parser.add_argument('--audit-directory',help=argparse.SUPPRESS)
    parser.add_argument('--postgres-audit-socket')
    parser.add_argument('--audit-peer-uid',type=int)
    parser.add_argument('--audit-outbox-postgres-secret-file')
    parser.add_argument('--inbox-postgres-secret-file')
    parser.add_argument('--inbox-directory',help=argparse.SUPPRESS)
    parser.add_argument('--allow-loopback-fixture',action='store_true',help=argparse.SUPPRESS)
    parser.add_argument('--health-socket'); parser.add_argument('--health-state-directory')
    parser.add_argument('--sandbox-uid',type=int); parser.add_argument('--sandbox-gid',type=int)
    try: asyncio.run(run(parser.parse_args()))
    except KeyboardInterrupt: return 130
    except ValueError as error:
        print(f'Event collector configuration rejected: {error}',file=sys.stderr); return 1
    except Exception as error:
        print(f'Event collector stopped: {type(error).__name__}',file=sys.stderr); return 1
    return 0


if __name__=='__main__': raise SystemExit(main())
