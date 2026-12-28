"""A failed intake stops the SDK rather than relying on callback exceptions."""

import asyncio
import unittest

from maple.slack_socket import IntakeFailed
from maple.slack_supervision import SocketSupervisor


class Client:
    def __init__(self):
        self.on_message_listeners = []
        self.message_listeners = []
        self.socket_mode_request_listeners = []
        self.receiver = None
        self.closed = False

    async def connect(self):
        pass

    async def close(self):
        self.closed = True
        if self.receiver:
            self.receiver.cancel()
            await asyncio.gather(self.receiver, return_exceptions=True)

    def receive(self, message):
        self.receiver = asyncio.create_task(self.on_message_listeners[0](message))
        return self.receiver


class Intake:
    def __init__(self, client):
        self.client = client
        self.messages = []

    async def on_message(self, message, *, received_ns):
        self.messages.append(message)
        if message == "failure":
            raise IntakeFailed("audit unavailable")


class SocketSupervisorTest(unittest.IsolatedAsyncioTestCase):
    async def test_sdk_reconnect_during_audit_keeps_order_and_acknowledges_after_storage(self):
        import json
        from aiohttp import web
        from slack_sdk.socket_mode.aiohttp import SocketModeClient
        from slack_sdk.web.async_client import AsyncWebClient
        from maple.slack_socket import SocketIntake

        sockets = asyncio.Queue()
        replies = asyncio.Queue()
        stored = []
        entered, release = asyncio.Event(), asyncio.Event()

        async def peer(request):
            socket = web.WebSocketResponse()
            await socket.prepare(request)
            sockets.put_nowait(socket)
            async for msg in socket:
                replies.put_nowait((msg.json()["envelope_id"], list(stored)))
            return socket

        class Audit:
            async def record(self, kind, raw):
                if kind == "slack_frame":
                    entered.set()
                    await release.wait()

        class Receipts:
            async def ingest(self, raw, **kwargs):
                stored.append(json.loads(raw)["envelope_id"])

        app = web.Application()
        app.router.add_get("/socket", peer)
        runner = web.AppRunner(app)
        await runner.setup()
        self.addAsyncCleanup(runner.cleanup)
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        client = SocketModeClient(app_token="fixture", web_client=AsyncWebClient(token="fixture"),
                                  auto_reconnect_enabled=False)
        client.proxy = None
        client.wss_uri = f"http://127.0.0.1:{runner.addresses[0][1]}/socket"
        guard = SocketSupervisor(client, SocketIntake(client, Receipts(), Audit(), team_id="T1", bot_id="B1"))
        service = asyncio.create_task(guard.run())
        try:
            async with asyncio.timeout(10):
                first = await sockets.get()
                await guard.connected.wait()
                await first.send_json({"type": "events_api", "envelope_id": "E1", "payload": {}})
                await entered.wait()
                await client.connect()  # The real SDK cancels its old message receiver.
                second = await sockets.get()
                await second.send_json({"type": "events_api", "envelope_id": "E2", "payload": {}})
                self.assertTrue(replies.empty())
                release.set()
                self.assertEqual(await replies.get(), ("E1", ["E1"]))
                self.assertEqual(await replies.get(), ("E2", ["E1", "E2"]))
                self.assertFalse(service.done())
        finally:
            release.set()
            service.cancel()
            await asyncio.gather(service, return_exceptions=True)

    async def test_failure_blocks_reader_and_closes_client(self):
        client = Client()
        intake = Intake(client)
        guard = SocketSupervisor(client, intake)
        task = asyncio.create_task(guard.run())
        await guard.connected.wait()
        await client.receive("ok")
        client.receive("failure")
        with self.assertRaises(IntakeFailed):
            await asyncio.wait_for(task, 3)
        self.assertTrue(client.closed)
        self.assertTrue(guard.failed.is_set())
        self.assertEqual(intake.messages, ["ok", "failure"])
        self.assertEqual(client.on_message_listeners, [])
        with self.assertRaises(RuntimeError):
            await guard.run()

    async def test_cancellation_closes_client_and_existing_listeners_are_refused(self):
        client = Client()
        guard = SocketSupervisor(client, Intake(client))
        client.message_listeners.append(object())
        with self.assertRaises(ValueError):
            await guard.run()
        client.message_listeners.clear()
        task = asyncio.create_task(guard.run())
        await guard.connected.wait()
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertTrue(client.closed)

    async def test_intake_must_use_the_same_client(self):
        with self.assertRaises(ValueError):
            SocketSupervisor(Client(), Intake(Client()))

    async def test_failed_close_keeps_the_listener_latched(self):
        class BrokenClose(Client):
            async def close(self):
                raise OSError("close failed")

        client = BrokenClose()
        guard = SocketSupervisor(client, Intake(client))
        task = asyncio.create_task(guard.run())
        await guard.connected.wait()
        task.cancel()
        with self.assertRaises(OSError):
            await task
        self.assertTrue(guard.failed.is_set())
        self.assertEqual(len(client.on_message_listeners), 1)
        blocked = client.receive("must not be handled")
        await asyncio.sleep(0)
        self.assertFalse(blocked.done())
        blocked.cancel()
        await asyncio.gather(blocked, return_exceptions=True)


if __name__ == "__main__":
    unittest.main()
