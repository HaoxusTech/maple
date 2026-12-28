"""Contract checks for the reference-derived native TUI relay."""

import asyncio
from pathlib import Path
import tempfile
import unittest

import aiohttp
from aiohttp import web

from scripts.qualification_codex_proxy import CodexProxy, UncertainDelivery


class ProxyTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name)
        self.upstream, self.observed = root / "upstream.sock", root / "observed.sock"
        self.received = asyncio.Queue()

        async def native(request):
            ws = web.WebSocketResponse()
            await ws.prepare(request)
            async for message in ws:
                item = message.json()
                await self.received.put(item)
                if item["method"] == "late-reply":
                    await asyncio.sleep(.1)
                if item["method"] != "never-reply":
                    await ws.send_json({"id": item["id"], "result": {"thread": {"id": "thread-1"}}})
            return ws

        app = web.Application()
        app.router.add_get("/", native)
        self.runner = web.AppRunner(app)
        await self.runner.setup()
        await web.UnixSite(self.runner, str(self.upstream)).start()
        self.proxy = CodexProxy(self.upstream, self.observed)
        await self.proxy.start()
        self.session = aiohttp.ClientSession(connector=aiohttp.UnixConnector(path=str(self.observed)))

    async def asyncTearDown(self):
        await self.session.close()
        await self.proxy.close()
        await self.runner.cleanup()
        self.temporary.cleanup()

    async def test_forwards_the_tui_root_and_rejects_a_second_tui(self):
        async with self.session.ws_connect("http://localhost/codex") as ws:
            await ws.send_json({"id": 42, "method": "thread/start", "params": {"cwd": "/work"}})
            forwarded = await asyncio.wait_for(self.received.get(), 3)
            self.assertEqual(forwarded["params"], {"cwd": "/work", "historyMode": "legacy"})
            response = await asyncio.wait_for(ws.receive_json(), 3)
            self.assertEqual(response, {"id": 42, "result": {"thread": {"id": "thread-1"}}})
            self.assertEqual(await asyncio.wait_for(self.proxy.roots.get(), 3), ("thread/start", response))
            with self.assertRaises(aiohttp.WSServerHandshakeError) as error:
                await self.session.ws_connect("http://localhost/codex")
            self.assertEqual(error.exception.status, 409)

    async def test_existing_socket_is_not_replaced(self):
        other = CodexProxy(self.upstream, self.observed)
        with self.assertRaises(FileExistsError):
            await other.start()

    async def test_internal_calls_share_the_attached_connection(self):
        with self.assertRaisesRegex(RuntimeError, "not attached"):
            await self.proxy.call("thread/read", {})
        async with self.session.ws_connect("http://localhost/codex") as ws:
            await ws.send_json({"id": 5, "method": "thread/start", "params": {}})
            await ws.receive_json()
            await self.received.get()
            result = await self.proxy.call("thread/read", {"threadId": "thread-1"})
            forwarded = await asyncio.wait_for(self.received.get(), 3)
            self.assertEqual(forwarded["method"], "thread/read")
            self.assertEqual(result["id"], forwarded["id"])
            self.assertEqual(result["result"]["thread"]["id"], "thread-1")

    async def test_missing_reply_is_uncertain_and_does_not_replay(self):
        async with self.session.ws_connect("http://localhost/codex") as ws:
            await ws.send_json({"id": 5, "method": "thread/start", "params": {}})
            await ws.receive_json()
            await self.received.get()
            with self.assertRaises(UncertainDelivery):
                await self.proxy.call("never-reply", {"value": "one"}, timeout=.05)
            self.assertEqual((await self.received.get())["params"], {"value": "one"})
            self.assertTrue(self.received.empty())

    async def test_late_internal_response_is_not_forwarded_to_tui(self):
        async with self.session.ws_connect("http://localhost/codex") as ws:
            await ws.send_json({"id": 5, "method": "thread/start", "params": {}})
            await ws.receive_json()
            await self.received.get()
            with self.assertRaises(UncertainDelivery):
                await self.proxy.call("late-reply", {}, timeout=.02)
            await ws.send_json({"id": 6, "method": "thread/read", "params": {}})
            result = await asyncio.wait_for(ws.receive_json(), 3)
            self.assertEqual(result["id"], 6)

    async def test_disconnect_marks_outstanding_call_uncertain(self):
        ws = await self.session.ws_connect("http://localhost/codex")
        await ws.send_json({"id": 5, "method": "thread/start", "params": {}})
        await ws.receive_json()
        await self.received.get()
        call = asyncio.create_task(self.proxy.call("never-reply", {}, timeout=10))
        await asyncio.wait_for(self.received.get(), 3)
        await ws.close()
        with self.assertRaises(UncertainDelivery):
            await asyncio.wait_for(call, 3)

    async def test_blocked_send_is_covered_by_the_same_deadline(self):
        class BlockedConnection:
            closed = False

            async def send_json(self, item):
                await asyncio.Event().wait()

        self.proxy.upstream = BlockedConnection()
        try:
            with self.assertRaises(UncertainDelivery):
                await asyncio.wait_for(self.proxy.call("thread/read", {}, timeout=.05), 1)
            self.assertFalse(self.proxy.calls)
        finally:
            self.proxy.upstream = None


if __name__ == "__main__":
    unittest.main()
