"""Carry audit observations between authenticated trusted local roles.

The host must isolate the socket mount, authenticate role UIDs and supervise
both sides. The sink can be the interim InkBox journal or the CheckBox-owned
PostgreSQL service. This does not solve audit-write recursion or retention.
"""

import asyncio
import base64
import json
import os
import re
import struct
import uuid

from .audit_latch import AuditLatch
from .checkbox_transport import _path, _peer
from .worker_transport import _LIMIT, _close, _json, _read_observed, _write


_TIMEOUT = 30
# One 1 MiB review frame becomes at most about 1.78 MiB when its raw
# observation is base64-wrapped twice. Keep this bound local to audit IPC.
_AUDIT_LIMIT = 2 * _LIMIT
_KIND = re.compile(r'[a-z][a-z0-9_]{0,63}\Z')
_ID = re.compile(r'[0-9a-f]{32}\Z')


class CheckBoxAuditUnavailable(RuntimeError):
    """An audit append was not confirmed and may already have happened."""

    def __init__(self, message, *, partial=b''):
        super().__init__(message)
        self.partial = partial


def _encode(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(',', ':')).encode()


def _b64(raw): return base64.b64encode(raw).decode('ascii')


class CheckBoxAuditClient:
    """Trusted local audit writer; wrap in AuditLatch before use."""

    def __init__(self, path, *, peer_uid):
        if type(peer_uid) is not int or peer_uid < 0: raise ValueError('InkBox UID required')
        self.path, self.peer_uid = str(_path(path)), peer_uid

    async def record(self, kind, raw):
        if not isinstance(kind, str) or not _KIND.fullmatch(kind) or not isinstance(raw, bytes):
            raise ValueError('Audit kind and original bytes are required')
        identifier = uuid.uuid4().hex
        request = _encode({'id':identifier, 'kind':kind, 'raw_base64':_b64(raw)})
        if len(request) > _AUDIT_LIMIT: raise ValueError('CheckBox audit observation exceeds transport limit')
        writer, partial = None, bytearray()
        try:
            async with asyncio.timeout(_TIMEOUT):
                reader, writer = await asyncio.open_unix_connection(self.path)
                if _peer(writer) != self.peer_uid: raise CheckBoxAuditUnavailable('Untrusted InkBox peer')
                await _write(writer, request, limit=_AUDIT_LIMIT)
                async def capture_partial(raw): partial.extend(raw)
                response = await _read_observed(reader, capture_partial)
                partial[:] = struct.pack('!I',len(response)) + response
                if response[:1] != b'\x01': raise CheckBoxAuditUnavailable('Audit append was not confirmed')
                value = _json(response[1:])
                if (not isinstance(value, dict) or set(value) != {'id','sequence'} or value['id'] != identifier
                        or type(value['sequence']) is not int or value['sequence'] <= 0):
                    raise ValueError('Invalid audit acknowledgement')
                return value['sequence']
        except asyncio.CancelledError as error:
            error.partial = bytes(partial)
            raise
        except Exception:
            raise CheckBoxAuditUnavailable('CheckBox audit append was not confirmed', partial=bytes(partial)) from None
        finally:
            if writer is not None:
                try: await _close(writer)
                except asyncio.CancelledError as error:
                    error.partial = bytes(partial)
                    raise


class CheckBoxAuditServer:
    """Trusted audit endpoint, restricted to one configured sender UID."""

    def __init__(self, audit, *, peer_uid):
        if not isinstance(audit, AuditLatch) or type(peer_uid) is not int or peer_uid < 0:
            raise ValueError('Latched audit and CheckBox UID are required')
        self.audit, self.peer_uid = audit, peer_uid

    async def handle(self, reader, writer):
        async def partial(raw):
            await self.audit.record('checkbox_audit_partial', _encode({'raw_base64':_b64(raw)}))
        try:
            async with asyncio.timeout(_TIMEOUT):
                uid = _peer(writer)
                if uid != self.peer_uid:
                    await self.audit.record('checkbox_audit_peer_refused', _encode({'uid':uid}))
                    raise CheckBoxAuditUnavailable('Untrusted CheckBox peer')
                request = await _read_observed(reader, partial, limit=_AUDIT_LIMIT)
                try:
                    value = _json(request)
                    if (not isinstance(value, dict) or set(value) != {'id','kind','raw_base64'}
                            or not isinstance(value['id'], str) or not _ID.fullmatch(value['id'])
                            or not isinstance(value['kind'], str) or not _KIND.fullmatch(value['kind'])
                            or not isinstance(value['raw_base64'], str)):
                        raise ValueError('Invalid CheckBox audit request')
                    raw = base64.b64decode(value['raw_base64'], validate=True)
                except Exception:
                    # A malformed request has no canonical observation; retain
                    # its bytes for reconciliation until capture is classified.
                    await self.audit.record('checkbox_audit_invalid_request',
                                            _encode({'uid':uid, 'raw_base64':_b64(request)}))
                    raise
                observation = _encode({'id':value['id'], 'uid':uid, 'kind':value['kind'], 'raw_base64':_b64(raw)})
                def receipt(sequence):
                    if type(sequence) is not int or sequence <= 0:
                        raise ValueError('Audit sequence unavailable')
                    return 'checkbox_audit_result', _encode({'id':value['id'], 'sequence':sequence})

                sequence = await self.audit.record('checkbox_observation', observation, receipt=receipt)
                await _write(writer, b'\x01'+receipt(sequence)[1])
        except asyncio.CancelledError:
            await self.audit.record('checkbox_audit_failure', _encode({'type':'CancelledError'}))
            raise
        except Exception as error:
            try:
                await self.audit.record('checkbox_audit_failure', _encode({'type':type(error).__name__}))
                async with asyncio.timeout(1): await _write(writer, b'\x00')
            except Exception:
                pass
        finally:
            await _close(writer)

    async def listen(self, path):
        path = _path(path)
        if os.path.lexists(path): raise FileExistsError('CheckBox audit socket already exists')
        server = await asyncio.start_unix_server(self.handle, path=str(path))
        try:
            os.chmod(path, 0o660)
            return server
        except BaseException:
            server.close(); await server.wait_closed()
            raise
