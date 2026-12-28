"""Principal-scoped Unix transport for governed worker model calls.

The host must give each Sandbox only its own InkBox-owned socket, mounted
read-only. This module does not itself establish that isolation or implement
Codex's HTTP protocol, durable retry, or a complete audit plane.
"""

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import struct
import uuid

from .audit_latch import AuditLatch
from .checkbox_transport import _peer
from .deadlines import MODEL_RELAY_IDLE_SECONDS
from .mediation import EffectUncertain
from .slack_ingress import valid_chat_source
from .worker_transport import _close

_FRAME_LIMIT = 8 * 1024 * 1024
_READ_TIMEOUT = 30
_WRITE_TIMEOUT = 10
_IDLE_TIMEOUT = MODEL_RELAY_IDLE_SECONDS


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result: raise ValueError('duplicate JSON key')
        result[key] = value
    return result


def _invalid(_): raise ValueError('invalid JSON constant')


def _parse(raw):
    return json.loads(raw.decode('utf-8'), object_pairs_hook=_unique, parse_constant=_invalid)


def _encode(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(',', ':')).encode()


async def _read(reader, observed=None):
    async def take(size):
        value = bytearray()
        while len(value) < size:
            chunk = await reader.read(size - len(value))
            if not chunk: raise EOFError('model relay frame ended early')
            value.extend(chunk)
            if observed is not None: observed.extend(chunk)
        return bytes(value)
    size = struct.unpack('!I', await take(4))[0]
    if not 0 < size <= _FRAME_LIMIT: raise ValueError('invalid model relay frame size')
    return await take(size)


async def _write(writer, raw):
    if not 0 < len(raw) <= _FRAME_LIMIT: raise ValueError('invalid model relay frame size')
    async with asyncio.timeout(_WRITE_TIMEOUT):
        writer.write(struct.pack('!I', len(raw)) + raw)
        await writer.drain()


class ModelRelay:
    """InkBox server bound to one host-selected authenticated principal."""

    def __init__(self, model, audit, *, principal, chat_source=None):
        if (not isinstance(audit, AuditLatch) or getattr(model, 'audit', None) is not audit
                or not callable(getattr(model, 'call', None)) or not isinstance(principal, str) or not principal
                or (chat_source is not None and not callable(chat_source))):
            raise ValueError('A shared audit writer, governed model and principal are required')
        self.model, self.audit, self.principal = model, audit, principal
        self.chat_source = chat_source

    @property
    def failed(self):
        return self.audit.failed

    async def _record(self, kind, relay_id, **fields):
        await self.audit.record(kind, _encode({'relay_id':relay_id, **fields}))

    async def _record_request(self, kind, relay_id, observed):
        # The relay frame can contain a whole model conversation. It is not an
        # external effect; record its identity without duplicating the content.
        await self._record(kind, relay_id, bytes=len(observed),
                           sha256=hashlib.sha256(observed).hexdigest(), content='omitted')

    async def handle(self, reader, writer):
        relay_id, observed, complete = str(uuid.uuid4()), bytearray(), False
        chunks=written=0
        async def emit(event):
            nonlocal chunks,written
            event=dict(event)
            if event.get('type')=='chunk':
                # GovernedModel durably audits each input chunk before calling
                # emit. Keep one transport total instead of two more rows per chunk.
                if self.failed: raise OSError('Model relay audit is unavailable')
                data=event.pop('data')
                event['data_base64']=base64.b64encode(data).decode('ascii')
                await _write(writer,_encode(event))
                chunks+=1
                written+=len(data)
                return
            raw=_encode(event)
            await self._record('model_relay_send_intent',relay_id,
                               raw_base64=base64.b64encode(raw).decode(),
                               chunks_written=chunks,bytes_written=written)
            await _write(writer,raw)
            if event.get('type')=='start':
                await self._record('model_relay_send_outcome',relay_id,outcome='written_to_transport')
        try:
            if self.failed: raise OSError('Model relay audit is unavailable')
            async with asyncio.timeout(_READ_TIMEOUT):
                raw = await _read(reader, observed)
            complete = True
            await self._record_request('model_relay_request', relay_id, observed)
            try:
                value = _parse(raw)
                required={'body','headers'}
                if (not isinstance(value, dict) or not required<=set(value)
                        or set(value)-required-{'justification','source_event_id'}
                        or ('source_event_id' in value and not valid_chat_source(value['source_event_id']))
                        or not isinstance(value['body'], str) or not isinstance(value.get('justification', ''), str)
                        or not isinstance(value['headers'], list)
                        or any(not isinstance(pair, list) or len(pair) != 2 for pair in value['headers'])):
                    raise ValueError('invalid model request')
                body, justification = value['body'].encode('utf-8'), value.get('justification', '').encode('utf-8')
                headers = tuple(tuple(pair) for pair in value['headers'])
            except (ValueError, TypeError, UnicodeError, RecursionError):
                await self._record('model_relay_refused', relay_id, reason='Invalid model request')
                await emit({'type':'denied','decision':False,'reason':'Invalid model request'})
                return
            options = {}
            if self.chat_source is not None and 'source_event_id' in value:
                source_event_id = value['source_event_id']
                if not await self.chat_source(source_event_id,body):
                    await self._record('model_relay_refused',relay_id,reason='Chat receipt did not match')
                    await emit({'type':'denied','decision':False,'reason':'Chat receipt did not match'})
                    return
                await self._record('model_relay_chat_source',relay_id,principal=self.principal,
                                   source_event_id=source_event_id)
                options['verified_chat_event_id'] = source_event_id
            work = asyncio.create_task(self.model.call(
                principal=self.principal, request=body, justification=justification,
                emit=emit, correlation=relay_id, headers=headers, **options))
            # The one-request protocol keeps the read side open until the
            # client receives its result. EOF can arrive before HTTP headers.
            peer = asyncio.create_task(reader.read(1))
            try:
                done, _ = await asyncio.wait((work, peer), return_when=asyncio.FIRST_COMPLETED)
                if work in done:
                    await work
                    return
                if peer.result():
                    raise ValueError('Unexpected data after model relay request')
            finally:
                for task in (work, peer):
                    if not task.done():
                        task.cancel()
                await asyncio.gather(work, peer, return_exceptions=True)
            await self._record('model_relay_failure', relay_id, type='PeerDisconnected',
                               chunks_written=chunks, bytes_written=written)
        except asyncio.CancelledError:
            try:
                if not complete and observed:
                    await self._record_request('model_relay_request_partial', relay_id, observed)
                await self._record('model_relay_failure', relay_id, type='CancelledError',
                                   chunks_written=chunks, bytes_written=written)
            except Exception:
                # AuditLatch records the loss of audit availability. The
                # request task must still report cancellation to its caller.
                pass
            raise
        except Exception as error:
            try:
                if not complete and observed:
                    await self._record_request('model_relay_request_partial', relay_id, observed)
                await self._record('model_relay_failure',relay_id,type=type(error).__name__,
                                   chunks_written=chunks,bytes_written=written)
                await emit({'type':'error','reason':'Model request was not confirmed'})
            except Exception:
                pass
        finally:
            await _close(writer)

    async def listen(self, path):
        path = Path(path)
        if not path.is_absolute() or '..' in path.parts: raise ValueError('Absolute model socket path required')
        if os.path.lexists(path): raise FileExistsError('Model relay socket already exists')
        server = await asyncio.start_unix_server(self.handle, path=str(path))
        os.chmod(path, 0o600)
        return server


class ModelRelayClient:
    """Sandbox-side stream; no model or service credential is required."""

    def __init__(self, path, *, peer_uid=None):
        path = Path(path)
        if (not path.is_absolute() or '..' in path.parts or
                (peer_uid is not None and (type(peer_uid) is not int or peer_uid<0))):
            raise ValueError('Absolute model socket path and valid peer UID required')
        self.path = str(path)
        self.peer_uid=peer_uid

    async def stream(self, request, justification=b'', *, headers=(),source_event_id=None):
        if not isinstance(request, bytes) or not isinstance(justification, bytes) or not isinstance(headers, tuple):
            raise ValueError('Request and justification must be bytes')
        try:
            frame={'body':request.decode('utf-8'),'justification':justification.decode('utf-8'),'headers':headers}
            if source_event_id is not None:
                if not valid_chat_source(source_event_id): raise ValueError('Invalid chat source')
                frame['source_event_id']=source_event_id
            raw = _encode(frame)
        except UnicodeError:
            raise ValueError('Request and justification must be UTF-8') from None
        if len(raw) > _FRAME_LIMIT: raise ValueError('Model relay request exceeds frame limit')
        writer, started = None, False
        try:
            async with asyncio.timeout(_WRITE_TIMEOUT):
                reader, writer = await asyncio.open_unix_connection(self.path)
                if self.peer_uid is not None and _peer(writer)!=self.peer_uid:
                    raise ValueError('Untrusted model relay peer')
                await _write(writer, raw)
            while True:
                async with asyncio.timeout(_IDLE_TIMEOUT):
                    event = _parse(await _read(reader))
                if not isinstance(event, dict): raise ValueError('Invalid model relay response')
                kind = event.get('type')
                if (kind == 'start' and not started and set(event) == {'type','status','content_type'}
                        and type(event['status']) is int and 100 <= event['status'] <= 599
                        and isinstance(event['content_type'], str)):
                    started = True
                elif kind == 'chunk' and started and set(event) == {'type','data_base64'}:
                    event = {'type':'chunk','data':base64.b64decode(event['data_base64'],validate=True)}
                elif (kind == 'done' and started and set(event) == {'type','request_id'}
                      and isinstance(event['request_id'], str) and event['request_id']):
                    yield event
                    return
                elif (kind == 'denied' and not started and set(event) in
                      ({'type','decision','reason'}, {'type','decision','reason','request_id'})
                      and event['decision'] is False and isinstance(event.get('reason'), str) and event['reason']
                      and ('request_id' not in event or isinstance(event['request_id'], str) and event['request_id'])):
                    yield {'decision':False,'reason':event['reason']}
                    return
                elif kind == 'error' and set(event) == {'type','reason'} and isinstance(event['reason'], str):
                    raise EffectUncertain('Model relay did not confirm the request')
                else:
                    raise ValueError('Invalid model relay response sequence')
                yield event
        except asyncio.CancelledError:
            raise
        except EffectUncertain:
            raise
        except Exception:
            raise EffectUncertain('Model relay did not confirm the request') from None
        finally:
            if writer is not None: await _close(writer)
