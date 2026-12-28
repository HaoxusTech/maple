"""Run the isolated native gh executor with a supervised command socket."""

import argparse
import asyncio
import signal
import sys

from maple.gh_executor_service import serve


async def run(args):
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for item in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(item, stop.set)
    try:
        await serve(binary=args.binary, binary_sha256=args.binary_sha256, relay_socket=args.relay_socket,
                    command_socket=args.command_socket, state_directory=args.state_directory,
                    inkbox_uid=args.inkbox_uid, socket_gid=args.socket_gid, owner=args.owner,
                    repository=args.repository, stop=stop)
    finally:
        for item in (signal.SIGINT, signal.SIGTERM):
            loop.remove_signal_handler(item)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('binary','binary-sha256','relay-socket','command-socket','state-directory','owner','repository'):
        parser.add_argument('--' + name, required=True)
    for name in ('inkbox-uid','socket-gid'):
        parser.add_argument('--' + name, type=int, required=True)
    try:
        asyncio.run(run(parser.parse_args()))
    except KeyboardInterrupt:
        return 130
    except Exception as error:
        print('gh executor stopped: ' + type(error).__name__, file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
