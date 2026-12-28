"""Check SDK shutdown on an intake outage using a loopback WebSocket peer."""

import asyncio
from importlib.metadata import version
import json

from aiohttp import WSMsgType, web
from slack_sdk.socket_mode.aiohttp import SocketModeClient
from slack_sdk.web.async_client import AsyncWebClient

from maple.slack_socket import IntakeFailed, SocketIntake
from maple.slack_supervision import SocketSupervisor


async def qualify():
    if version("slack-sdk") != "3.45.0":
        raise RuntimeError("Socket Mode qualification requires Slack SDK 3.45.0")
    peer_result = asyncio.get_running_loop().create_future()
    frame = json.dumps({"type": "events_api", "envelope_id": "E1", "payload": {
        "team_id": "T1", "event_id": "Ev1", "event": {"type": "message", "channel_type": "im",
        "user": "U1", "channel": "D1", "ts": "1.0", "text": "fixture"}}})

    async def peer(request):
        socket = web.WebSocketResponse()
        await socket.prepare(request)
        try:
            await socket.send_str(frame)
            result = await asyncio.wait_for(socket.receive(), 10)
            if not peer_result.done():
                peer_result.set_result(result.type)
        except Exception as error:
            if not peer_result.done():
                peer_result.set_exception(error)
        finally:
            await socket.close()
        return socket

    class BrokenAudit:
        async def record(self, *_):
            raise OSError("fixture audit outage")

    app = web.Application()
    app.router.add_get("/socket", peer)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    client = SocketModeClient(app_token="fixture", web_client=AsyncWebClient(token="fixture"),
                              auto_reconnect_enabled=False)
    client.proxy = None
    client.wss_uri = f"http://127.0.0.1:{port}/socket"
    intake = SocketIntake(client, object(), BrokenAudit(), team_id="T1", bot_id="B1")
    supervisor = SocketSupervisor(client, intake)
    try:
        try:
            await asyncio.wait_for(supervisor.run(), 10)
        except IntakeFailed:
            pass
        else:
            raise RuntimeError("Supervisor did not report the intake failure")
        result = await asyncio.wait_for(peer_result, 10)
        if result not in {WSMsgType.CLOSE, WSMsgType.CLOSED, WSMsgType.CLOSING}:
            raise RuntimeError("The SDK sent an unexpected response instead of stopping")
        if not client.closed or intake.failure is None:
            raise RuntimeError("The SDK did not close after the intake outage")
        print("Slack SDK 3.45.0 closed without an ACK after the fixture audit failed.")
        print("No real Slack connection, credential, or hosted service was used.")
    finally:
        await runner.cleanup()


if __name__ == "__main__":
    asyncio.run(qualify())
