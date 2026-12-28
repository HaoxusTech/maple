"""Observe the real Codex TUI's app-server connection.

Adapted from maple-ref's NativeSession.proxy. This transport does not authorize
model requests, deliver user input, or establish an isolation boundary.
"""

import asyncio
import json
from pathlib import Path
import uuid

import aiohttp
from aiohttp import web


NATIVE_MESSAGE_LIMIT = 128 << 20


class UncertainDelivery(RuntimeError):
    """The native server may have received a request without returning a reply."""


class CodexProxy:
    """Relay one native TUI connection and report its root thread response."""

    def __init__(self, upstream_socket, listen_socket):
        self.upstream_socket = Path(upstream_socket)
        self.listen_socket = Path(listen_socket)
        self.connected = False
        self.roots = asyncio.Queue()
        self.runner = None
        self.session = None
        self.closed = asyncio.Event()
        self.upstream = None
        self.calls = {}
        self.call_prefix = "maple:" + uuid.uuid4().hex + ":"

    async def start(self):
        if self.listen_socket.exists():
            raise FileExistsError(self.listen_socket)
        connector = aiohttp.UnixConnector(path=str(self.upstream_socket))
        self.session = aiohttp.ClientSession(connector=connector)
        app = web.Application()
        # The native Unix-socket client uses its own WebSocket path.
        app.router.add_get("/{path:.*}", self._proxy)
        self.runner = web.AppRunner(app, access_log=None, shutdown_timeout=1)
        try:
            await self.runner.setup()
            await web.UnixSite(self.runner, str(self.listen_socket)).start()
            self.listen_socket.chmod(0o600)
        except BaseException:
            await self.close()
            raise

    async def _proxy(self, request):
        if self.connected:
            raise web.HTTPConflict(text="A native TUI is already attached")
        self.connected = True
        client = web.WebSocketResponse(max_msg_size=NATIVE_MESSAGE_LIMIT)
        lifecycle = {}
        try:
            await client.prepare(request)
            async with self.session.ws_connect("http://localhost/", max_msg_size=NATIVE_MESSAGE_LIMIT) as upstream:
                self.upstream = upstream
                self.closed.clear()
                async def from_tui():
                    async for frame in client:
                        if frame.type != aiohttp.WSMsgType.TEXT:
                            continue
                        item = json.loads(frame.data)
                        method, params = item.get("method"), item.get("params", {})
                        if isinstance(item.get("id"), str) and item["id"].startswith(self.call_prefix):
                            raise RuntimeError("Native TUI used a reserved internal request ID")
                        if method in {"thread/start", "thread/resume"} and not params.get("ephemeral", False):
                            if method == "thread/start":
                                # Codex 0.163.0's paginated history path fails
                                # list_turns; the reference selects legacy history.
                                params["historyMode"] = "legacy"
                            lifecycle[item["id"]] = method
                        await upstream.send_json(item)

                async def from_native():
                    async for frame in upstream:
                        if frame.type == aiohttp.WSMsgType.ERROR:
                            raise RuntimeError("Native app-server WebSocket failed")
                        if frame.type != aiohttp.WSMsgType.TEXT:
                            continue
                        item = json.loads(frame.data)
                        identifier = item.get("id")
                        if ("method" not in item and isinstance(identifier, str)
                                and identifier.startswith(self.call_prefix)):
                            future = self.calls.get(identifier)
                            if future is not None and not future.done():
                                future.set_result(item)
                            # A late response after a timeout belongs to Maple,
                            # never to the TUI's unrelated pending requests.
                            continue
                        method = lifecycle.pop(item.get("id"), None) if "method" not in item else None
                        await client.send_str(frame.data)
                        if method:
                            await self.roots.put((method, item))

                tasks = [asyncio.create_task(from_tui()), asyncio.create_task(from_native())]
                try:
                    done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                    for task in done:
                        task.result()
                finally:
                    for task in tasks:
                        task.cancel()
                    await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            self.upstream = None
            for future in self.calls.values():
                if not future.done():
                    future.set_exception(UncertainDelivery("Native connection closed before its reply"))
            self.connected = False
            self.closed.set()
        return client

    async def call(self, method, params, *, timeout=20):
        """Call on the attached TUI connection; never infer that a timeout means no effect."""
        upstream = self.upstream
        if upstream is None or upstream.closed:
            raise RuntimeError("Native TUI is not attached")
        identifier = self.call_prefix + uuid.uuid4().hex
        future = asyncio.get_running_loop().create_future()
        self.calls[identifier] = future
        try:
            async with asyncio.timeout(timeout):
                await upstream.send_json({"id": identifier, "method": method, "params": params})
                return await asyncio.shield(future)
        except (TimeoutError, aiohttp.ClientError, ConnectionError) as error:
            raise UncertainDelivery("Native receipt is uncertain") from error
        finally:
            self.calls.pop(identifier, None)
            if not future.done():
                future.cancel()

    async def close(self):
        if self.runner:
            await self.runner.cleanup()
            self.runner = None
        if self.session:
            await self.session.close()
            self.session = None
