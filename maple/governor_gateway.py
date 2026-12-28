"""Narrow CheckBox-to-InkBox model path; requires isolated socket mounts.

This is not a deployment or a complete audit plane. The socket's peer UID and
private mount must identify CheckBox in the actual runtime; a UID shared with
Sandbox or a socket exposed there defeats the boundary.
"""

import asyncio
import base64
import json
import os
import socket
import struct
import uuid
from urllib.parse import urlsplit

import aiohttp

from .checkbox_model import _INSTRUCTION, _SCHEMA, _invalid_constant, _unique_object
from .checkbox_response import is_classified_response, reasoning_response_span
from .checkbox_transport import _peer

_MAX = 1024 * 1024
_TIMEOUT = 60


class GatewayError(RuntimeError):
    """The restricted model gateway rejected or could not complete a call."""


def _validate(payload, model):
    try:
        data = json.loads(payload.decode("utf-8"), object_pairs_hook=_unique_object,
                          parse_constant=_invalid_constant)
        messages = data["messages"]
        expected = {"type": "json_schema", "json_schema": {"name": "maple_governor",
                    "strict": True, "schema": _SCHEMA}}
        if (set(data) != {"model", "stream", "messages", "response_format"}
                or data["model"] != model or data["stream"] is not False
                or json.dumps(data["response_format"], sort_keys=True) != json.dumps(expected, sort_keys=True)
                or not isinstance(messages, list)
                or len(messages) != 2 or set(messages[0]) != {"role", "content"}
                or set(messages[1]) != {"role", "content"}
                or messages[0]["role"] != "system" or messages[1]["role"] != "user"
                or not isinstance(messages[0]["content"], str)
                or not messages[0]["content"].startswith(_INSTRUCTION + "\n\nApproved rules:\n")
                or not isinstance(messages[1]["content"], str)):
            raise ValueError
    except (ValueError, TypeError, KeyError, UnicodeError, RecursionError):
        raise GatewayError("Invalid governor model request") from None


async def _read_frame(reader):
    size = struct.unpack("!I", await reader.readexactly(4))[0]
    if not 0 < size <= _MAX:
        raise GatewayError("Invalid gateway frame size")
    return await reader.readexactly(size)


async def _write_frame(writer, payload):
    if not 0 < len(payload) <= _MAX:
        raise GatewayError("Invalid gateway frame size")
    writer.write(struct.pack("!I", len(payload)) + payload)
    await writer.drain()


class GovernorGatewayClient:
    def __init__(self, path, *, peer_uid=None):
        if peer_uid is not None and (type(peer_uid) is not int or peer_uid < 0):
            raise ValueError('Invalid trusted gateway UID')
        self.path = os.fspath(path)
        self.peer_uid = peer_uid

    async def complete(self, payload):
        writer = None
        try:
            async with asyncio.timeout(_TIMEOUT):
                reader, writer = await asyncio.open_unix_connection(self.path)
                if self.peer_uid is not None and _peer(writer) != self.peer_uid:
                    raise GatewayError('Untrusted governor gateway peer')
                await _write_frame(writer, payload)
                result = await _read_frame(reader)
                if result[:1] != b"\x01":
                    raise GatewayError("Governor gateway refused or failed")
                return result[1:]
        except (OSError, asyncio.IncompleteReadError, TimeoutError):
            raise GatewayError("Governor gateway unavailable") from None
        finally:
            if writer is not None:
                writer.close()
                await writer.wait_closed()


class GovernorGateway:
    def __init__(self, audit, *, model, endpoint, peer_uid, token=None, allow_loopback_fixture=False):
        url = urlsplit(endpoint)
        loopback = url.scheme == "http" and url.hostname in ("127.0.0.1", "::1")
        if (not callable(getattr(audit, "record", None)) or not model or not isinstance(model, str)
                or type(peer_uid) is not int or peer_uid < 0 or url.username is not None
                or url.password is not None or not url.hostname or url.query or url.fragment
                or url.path != "/v1/chat/completions" or not (url.scheme == "https" or
                    (allow_loopback_fixture and loopback)) or (token is not None and
                    (not isinstance(token, str) or not token or "\n" in token or "\r" in token))):
            raise ValueError("Invalid trusted governor gateway configuration")
        self.audit, self.model, self.endpoint = audit, model, endpoint
        self.peer_uid, self.token = peer_uid, token

    async def _record(self, kind, **fields):
        await self.audit.record(kind, json.dumps(fields, separators=(",", ":"), allow_nan=False).encode())

    async def handle(self, reader, writer):
        call_id = str(uuid.uuid4())
        try:
            async with asyncio.timeout(_TIMEOUT):
                sock = writer.get_extra_info("socket")
                credentials = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                _, uid, _ = struct.unpack("3i", credentials)
                if uid != self.peer_uid:
                    raise GatewayError("Untrusted gateway peer")
                payload = await _read_frame(reader)
                await self._record("gateway_model_request", call_id=call_id,
                                   raw_base64=base64.b64encode(payload).decode())
                _validate(payload, self.model)
                headers = {"Content-Type": "application/json"}
                if self.token:
                    headers["Authorization"] = "Bearer " + self.token
                async with aiohttp.ClientSession(trust_env=False, timeout=aiohttp.ClientTimeout(total=_TIMEOUT)) as session:
                    async with session.post(self.endpoint, data=payload, headers=headers,
                                            allow_redirects=False) as response:
                        chunks, size = [], 0
                        try:
                            async for chunk in response.content.iter_chunked(65536):
                                chunks.append(chunk)
                                size += len(chunk)
                                if size >= _MAX:
                                    raise GatewayError("Model response exceeds gateway limit")
                        except BaseException:
                            # An incomplete response cannot be classified safely.
                            await self._record("gateway_model_response_partial", call_id=call_id,
                                               status=response.status, bytes=size)
                            raise
                        raw = b"".join(chunks)
                        if response.status != 200 or not is_classified_response(raw):
                            span=reasoning_response_span(raw) if response.status==200 else None
                            if span is None:
                                await self._record("gateway_model_response_unclassified", call_id=call_id,
                                                   status=response.status, bytes=size)
                            else:
                                start,end=span
                                await self._record("gateway_model_response_excluded",call_id=call_id,
                                    status=response.status,bytes=size,excluded_start=start,excluded_end=end,
                                    prefix_base64=base64.b64encode(raw[:start]).decode(),
                                    suffix_base64=base64.b64encode(raw[end:]).decode())
                            raise GatewayError("Model response was not classified for audit")
                        await self._record("gateway_model_response", call_id=call_id, status=response.status,
                                           raw_base64=base64.b64encode(raw).decode())
                await _write_frame(writer, b"\x01" + raw)
                return
        except asyncio.CancelledError:
            try:
                await self._record("gateway_model_failure", call_id=call_id, type="CancelledError")
            except Exception:
                pass
            raise
        except Exception as error:
            # Do not record exception text: client errors may contain credentials.
            try:
                await self._record("gateway_model_failure", call_id=call_id, type=type(error).__name__)
                await _write_frame(writer, b"\x00")
            except Exception:
                pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    async def listen(self, path):
        """Bind a new socket; parent directory and mount are operator controlled."""
        path = os.fspath(path)
        if os.path.lexists(path):
            raise FileExistsError("Gateway socket already exists")
        server = await asyncio.start_unix_server(self.handle, path=path)
        os.chmod(path, 0o660)
        return server
