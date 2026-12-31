"""A trusted caller opens one local connection for a verified conversation turn."""

import asyncio
import json
import os
from pathlib import Path
import socket
import struct

from .action_session import LIMIT
from .conversation import SubscriptionLimit


MAX_FRAME = 4 * 1024 * 1024


def verify_peer(writer, uid):
    sock = writer.get_extra_info("socket")
    _, peer, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    if uid is None or peer != uid:
        raise PermissionError("Unexpected turn socket peer")


async def send(writer, frame):
    data = json.dumps(frame, ensure_ascii=False, allow_nan=False).encode()
    if len(data) > MAX_FRAME:
        raise ValueError("Turn frame is too large")
    writer.write(struct.pack("!I", len(data)) + data)
    await writer.drain()


async def receive(reader):
    size, = struct.unpack("!I", await reader.readexactly(4))
    if size > MAX_FRAME:
        raise ValueError("Invalid turn frame")
    return json.loads(await reader.readexactly(size))


class RemoteLog:
    """Sandbox side. Only the host can grant a slot or deliver an effect."""
    def __init__(self, reader, writer, remaining):
        self.reader, self.writer, self.remaining = reader, writer, remaining
        self.lock = asyncio.Lock()

    async def request(self, *args):
        async with self.lock:
            await send(self.writer, args)
            self.remaining, result = await receive(self.reader)
            return result

    async def reserve(self, call):
        return await self.request("reserve", call)

    async def effect(self, key, name, args):
        return await self.request("effect", key)

    async def finish(self, key, result):
        feedback = await self.request("finish", key, result)
        if feedback:
            if "error" in feedback:
                result.clear()
            result.update(feedback)


async def run_turn(path, uid, event, log, effect, *, relay=None):
    """InkBox binds each external action to the original request and its reservation."""
    from .action_session import conversation_actions
    from jsonschema import Draft202012Validator

    definitions = conversation_actions(event.get("plugin_access"), event.get("releases", False),
                                     outgoing=event.get("outgoing", False),
                                     web=event.get("web", False), images=event.get("images", False),
                                     live_view=event.get("live_view", False), source="running_build" in event)
    effects = set()
    reader, writer = await asyncio.open_unix_connection(path)
    try:
        verify_peer(writer, uid)
        await send(writer, [event, log.remaining] if relay is None else [event, log.remaining, relay])
        for _ in range(4 * LIMIT + 1):
            frame = await receive(reader)
            match frame:
                case ["subscription_limit"]:
                    raise SubscriptionLimit()
                case ["done"]:
                    if log.active:
                        raise RuntimeError("Unfinished action")
                    return
                case ["reserve", dict() as call]:
                    result = await log.reserve(call)
                case ["effect", str() as key] if key in log.active and key not in effects:
                    call = log.active[key]
                    name, args = call["name"], json.loads(call["arguments"])
                    if name == "note" or name not in definitions:
                        raise ValueError("Not an InkBox action")
                    Draft202012Validator(definitions[name].parameters).validate(args)
                    result = await effect(key, name, args)
                    effects.add(key)
                    # Record the result before replying. Only the active turn
                    # receives the body of a page audited by the web relay.
                    receipt = result
                    if name in ("web_search", "web_read"):
                        receipt = {k: v for k, v in result.items() if k in ("status", "error")}
                        # Only a completed transfer supplies a body. A 200
                        # header alone can precede an interrupted download.
                        receipt["applied"] = "body" in result
                    if name == "inspect_maple":
                        receipt = {k: v for k, v in result.items() if k != "excerpts"}
                    await log.finish(key, receipt)
                case ["finish", str() as key, dict() as report]:
                    if log.active.get(key, {}).get("name") == "read_skill":
                        report = {"read": "instructions" in report}
                    result = None if key in effects else await log.finish(key, report)
                case _:
                    raise ValueError("Unexpected turn operation")
            await send(writer, [log.remaining, result])
        raise ValueError("Turn exceeded its protocol limit")
    finally:
        writer.close()
        await writer.wait_closed()


async def _query(path, uid, event, relay=None):
    """One read-only request with no access to the action interface."""
    reader, writer = await asyncio.open_unix_connection(path)
    try:
        verify_peer(writer, uid)
        await send(writer, [event, 0] if relay is None else [event, 0, relay])
        return await receive(reader)
    finally:
        writer.close()
        await writer.wait_closed()


async def check_job(path, uid, job):
    async with asyncio.timeout(25):
        result = await _query(path, uid, {"verify_job": job})
        if isinstance(result, dict) and result.get("status") in ("verified", "partial", "unverified"):
            return result
        return {"status": "unverified"}


async def view_label(path, uid, source, model, brief, original, *, relay=None):
    async with asyncio.timeout(8):
        label = await _query(path, uid, {"view_label": [source, model, brief, original]}, relay)
        if isinstance(label, str) and 0 < len(label) <= 180:
            return " ".join(label.split())


async def serve(path, uid, gid, model, plugins, records, *, route_model=None):
    from .conversation import converse

    async def connected(reader, writer):
        try:
            verify_peer(writer, uid)
            frame = await receive(reader)
            event, remaining = frame[:2]
            # Only InkBox supplies the route. Never consult the user's message.
            if "verify_job" in event:
                await send(writer, await records.verify(**event["verify_job"]))
                return
            if route_model is None:
                if len(frame) != 2:
                    raise ValueError("Unexpected chat relay")
                selected = model
            else:
                if len(frame) != 3:
                    raise ValueError("Missing chat relay")
                selected = route_model(frame[2])
            if "view_label" in event:
                async with asyncio.timeout(8):
                    await send(writer, await selected.view_label(*event["view_label"]))
                return
            result = "done"
            try:
                async with asyncio.timeout(180):
                    await converse(event, RemoteLog(reader, writer, remaining), selected,
                                   home=Path.home(), plugins=plugins, records=records)
            except* SubscriptionLimit:
                # MCP task groups can wrap the exception. Never forward provider text.
                result = "subscription_limit"
            await send(writer, [result])
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_unix_server(connected, path=path, start_serving=False)
    os.chown(path, -1, gid)
    os.chmod(path, 0o660)
    async with server:
        await server.serve_forever()
