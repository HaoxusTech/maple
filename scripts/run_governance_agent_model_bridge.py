"""Run the internal model bridge inside an isolated governance agent."""

import argparse
import asyncio
import signal
import sys

from maple.governance_agent_model import GovernanceAgentModelHTTP
from maple.model_relay import ModelRelayClient


async def run(args):
    bridge=GovernanceAgentModelHTTP(ModelRelayClient(args.socket,peer_uid=args.inkbox_uid))
    runner,site=await bridge.listen(port=args.port)
    stop=asyncio.Event(); loop=asyncio.get_running_loop()
    for item in (signal.SIGINT,signal.SIGTERM): loop.add_signal_handler(item,stop.set)
    try:
        port=site._server.sockets[0].getsockname()[1]
        print(f'Governance agent model bridge ready on 127.0.0.1:{port}',flush=True)
        await stop.wait()
    finally:
        for item in (signal.SIGINT,signal.SIGTERM): loop.remove_signal_handler(item)
        await runner.cleanup()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--socket',required=True)
    parser.add_argument('--inkbox-uid',required=True,type=int)
    parser.add_argument('--port',required=True,type=int)
    try: asyncio.run(run(parser.parse_args()))
    except KeyboardInterrupt: return 130
    except Exception as error:
        print(f'Governance model bridge stopped: {type(error).__name__}',file=sys.stderr); return 1
    return 0


if __name__=='__main__': raise SystemExit(main())
