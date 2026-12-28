"""Run a Sandbox loopback model bridge backed by one governed InkBox socket.

The host must enforce Sandbox network isolation and mount the principal's
correct relay socket. A separate caller justification is not required.
"""

import argparse
import asyncio
import signal
import sys

from maple.model_bridge_service import run


async def _main(args):
    stop = asyncio.Event(); loop = asyncio.get_running_loop()
    for item in (signal.SIGINT, signal.SIGTERM): loop.add_signal_handler(item, stop.set)
    try: await run(args.model_socket, args.port, stop, peer_uid=args.inkbox_uid)
    finally:
        for item in (signal.SIGINT, signal.SIGTERM): loop.remove_signal_handler(item)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--model-socket', required=True)
    parser.add_argument('--port', type=int, required=True)
    parser.add_argument('--inkbox-uid', type=int, required=True)
    try: asyncio.run(_main(parser.parse_args()))
    except KeyboardInterrupt: return 130
    except Exception as error:
        print(f'Model bridge stopped: {type(error).__name__}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__': raise SystemExit(main())
