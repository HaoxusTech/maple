"""Send a sandbox event to the current coding-agent session."""

import argparse
import asyncio
import json
import os
import sys
import uuid

from maple.agent import InputDeferred, UncertainDelivery
from maple.session_event import MAX_BYTES, LEVELS, SessionEventClient


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--socket', default=os.environ.get('MAPLE_WORKER_SOCKET','/worker/worker.sock'))
    parser.add_argument('--origin', required=True, help='Private original user-message ID')
    parser.add_argument('--level', required=True, choices=sorted(LEVELS))
    parser.add_argument('--context', required=True, help='Why this event was produced')
    parser.add_argument('--correlation', default=None, help='Stable identifier for this input attempt')
    args = parser.parse_args()
    correlation = args.correlation or uuid.uuid4().hex
    raw = sys.stdin.buffer.read(MAX_BYTES + 1)
    try:
        if len(raw) > MAX_BYTES: raise ValueError('Input is too large')
        output = raw.decode('utf-8')
        asyncio.run(SessionEventClient(args.socket).send(origin=args.origin, level=args.level,
            context=args.context, output=output, correlation=correlation))
    except InputDeferred:
        print('The event was not submitted; the worker is not ready.', file=sys.stderr)
        return 2
    except (ValueError, UnicodeError):
        print('The event must contain bounded UTF-8 and valid arguments.', file=sys.stderr)
        return 2
    except UncertainDelivery:
        print('The event may have reached the agent. Do not blindly retry it.', file=sys.stderr)
        return 3
    print(json.dumps({'state':'accepted','correlation':correlation}, separators=(',',':')))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
