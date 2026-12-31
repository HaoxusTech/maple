"""Run the ChatGPT-plan provider on trusted loopback, behind LiteLLM."""

import argparse
import asyncio
from pathlib import Path
import signal
import sys

from maple.chatgpt_plan_gateway import Credentials, PlanGateway
from maple.trusted_secret import read_secret


async def run(args):
    key = read_secret(args.key_file)
    credentials = Credentials(args.credentials_directory)
    runner = None
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for item in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(item, stop.set)
    try:
        images = None
        if args.codex_image_home:
            from maple.codex_images import CodexImages
            images = CodexImages(args.codex_image_home)
        runner, site = await PlanGateway(credentials, key, images=images).listen(args.port)
        if site._server is None:
            raise RuntimeError('Provider listener is unavailable')
        serving = asyncio.create_task(site._server.serve_forever())
        stopping = asyncio.create_task(stop.wait())
        try:
            done, _ = await asyncio.wait((serving, stopping), return_when=asyncio.FIRST_COMPLETED)
            if serving in done:
                serving.result()
                raise RuntimeError('Provider listener stopped')
        finally:
            serving.cancel()
            stopping.cancel()
            await asyncio.gather(serving, stopping, return_exceptions=True)
    finally:
        if runner:
            await runner.cleanup()
        credentials.close()
        for item in (signal.SIGINT, signal.SIGTERM):
            loop.remove_signal_handler(item)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--credentials-directory', required=True, type=Path)
    parser.add_argument('--key-file', required=True, type=Path)
    parser.add_argument('--codex-image-home', type=Path, help='Dedicated signed-in Codex home for images only')
    parser.add_argument('--port', required=True, type=int)
    try:
        asyncio.run(run(parser.parse_args()))
    except Exception as error:
        print(f'ChatGPT plan gateway stopped: {type(error).__name__}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
