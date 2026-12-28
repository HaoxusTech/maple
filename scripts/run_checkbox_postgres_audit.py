"""Run the CheckBox-owned PostgreSQL audit socket service."""

import argparse
import asyncio
import signal
import sys

from maple.checkbox_postgres_service import serve


async def run(args):
    stop=asyncio.Event(); loop=asyncio.get_running_loop()
    for item in (signal.SIGINT,signal.SIGTERM): loop.add_signal_handler(item,stop.set)
    try:
        await serve(secret_path=args.secret_file,state_directory=args.state_directory,
                    inkbox_socket=args.inkbox_socket,checkbox_socket=args.checkbox_socket,
                    inkbox_uid=args.inkbox_uid,checkbox_uid=args.checkbox_uid,sandbox_uid=args.sandbox_uid,
                    socket_gid=args.socket_gid,sandbox_gid=args.sandbox_gid,stop=stop)
    finally:
        for item in (signal.SIGINT,signal.SIGTERM): loop.remove_signal_handler(item)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('secret-file','state-directory','inkbox-socket','checkbox-socket'):
        parser.add_argument('--'+name,required=True)
    for name in ('inkbox-uid','checkbox-uid','sandbox-uid','socket-gid','sandbox-gid'):
        parser.add_argument('--'+name,type=int,required=True)
    try: asyncio.run(run(parser.parse_args()))
    except KeyboardInterrupt: return 130
    except Exception as error:
        print(f'PostgreSQL audit service stopped: {type(error).__name__}',file=sys.stderr)
        return 1
    return 0


if __name__=='__main__': raise SystemExit(main())
