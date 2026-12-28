"""Supervise the Sandbox loopback bridge to a governed InkBox model socket."""

import asyncio

from .model_http import ModelHTTP
from .model_relay import ModelRelayClient


async def run(path, port, stop, *, ready=None, peer_uid=None):
    if (type(port) is not int or not 1 <= port <= 65535 or not isinstance(stop, asyncio.Event)
            or (ready is not None and (not isinstance(ready,asyncio.Event) or ready.is_set() or ready is stop))):
        raise ValueError('An explicit loopback port and lifecycle events are required')
    bridge = ModelHTTP(ModelRelayClient(path,peer_uid=peer_uid))
    runner, site = await bridge.listen(port=port)
    tasks = []
    try:
        if site._server is None: raise RuntimeError('Model bridge listener is unavailable')
        serving = asyncio.create_task(site._server.serve_forever())
        stopping = asyncio.create_task(stop.wait())
        tasks = [serving, stopping]
        if ready is not None: ready.set()
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        if serving in done:
            if serving.cancelled(): raise RuntimeError('Model bridge listener stopped unexpectedly')
            serving.result()
            raise RuntimeError('Model bridge listener stopped unexpectedly')
    finally:
        for task in tasks: task.cancel()
        try: await runner.cleanup()
        finally: await asyncio.gather(*tasks, return_exceptions=True)
