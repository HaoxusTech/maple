"""A restricted, audited CheckBox-to-InkBox GitHub rules read gateway."""

import asyncio
import base64
import json
import os
from pathlib import Path
import re
import struct
import uuid
from urllib.parse import urlsplit

import aiohttp

from .checkbox_transport import _peer
from .worker_transport import _close


_LIMIT = 384 * 1024
_TIMEOUT = 30
# This evidence contract requires merge_commit_sha, removed in the 2026 API.
_API_VERSION = '2022-11-28'
_NAME = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}\Z')
_SHA = r'[0-9a-f]{40}'
_PAGE = r'\?per_page=100&page=(?:[1-9]|[1-9][0-9]|10[01])'


def _allowed(path, branch):
    if not isinstance(path, str) or len(path) > 512: return False
    return (path in ('branches/' + branch, 'branches/' + branch + '/protection')
            or re.fullmatch(r'commits/' + _SHA + r'/pulls' + _PAGE, path) is not None
            or re.fullmatch(r'pulls/[1-9][0-9]{0,18}', path) is not None
            or re.fullmatch(r'pulls/[1-9][0-9]{0,18}/reviews' + _PAGE, path) is not None
            or re.fullmatch(r'git/(?:commits|trees|blobs)/' + _SHA, path) is not None)


async def _read(reader):
    size = struct.unpack('!I', await reader.readexactly(4))[0]
    if not 0 < size <= _LIMIT + 1: raise ValueError('Invalid rules frame size')
    return await reader.readexactly(size)


async def _write(writer, data):
    if not isinstance(data, bytes) or not 0 < len(data) <= _LIMIT + 1:
        raise ValueError('Invalid rules frame size')
    writer.write(struct.pack('!I', len(data)) + data)
    await writer.drain()


class GitHubRulesGateway:
    """Fetch only configured repository evidence for the CheckBox UID."""

    def __init__(self, audit, *, owner, repository, branch, token, peer_uid,
                 origin='https://api.github.com', allow_loopback_fixture=False, signal=None):
        parsed = urlsplit(origin)
        fixture = parsed.scheme == 'http' and parsed.hostname in ('127.0.0.1', '::1')
        if (not callable(getattr(audit, 'record', None))
                or any(not isinstance(value, str) or not _NAME.fullmatch(value)
                       for value in (owner, repository, branch))
                or not isinstance(token, str) or not token or any(ord(c) < 33 or ord(c) > 126 for c in token)
                or type(peer_uid) is not int or peer_uid < 0 or parsed.username is not None
                or parsed.password is not None or not parsed.hostname or parsed.path not in ('', '/')
                or parsed.query or parsed.fragment or not (origin == 'https://api.github.com' or
                    allow_loopback_fixture is True and fixture)):
            raise ValueError('Invalid trusted GitHub rules gateway configuration')
        self.audit, self.owner, self.repository, self.branch = audit, owner, repository, branch
        self._token, self.peer_uid, self.origin = token, peer_uid, origin.rstrip('/')
        self.signal = signal

    async def handle(self, reader, writer):
        try:
            async with asyncio.timeout(_TIMEOUT):
                uid = _peer(writer)
                if uid != self.peer_uid:
                    await self.audit.record('github_rules_gateway_peer_refused', json.dumps({'uid':uid}).encode())
                    raise ValueError('Untrusted rules peer')
                raw = await _read(reader)
                path = raw.decode('ascii')
                if path == '!generation' and self.signal is not None:
                    await _write(writer, b'\x01' + str(self.signal.generation).encode('ascii'))
                    return
                if not _allowed(path, self.branch): raise ValueError('Unsupported rules request')
                url = self.origin + '/repos/' + self.owner + '/' + self.repository + '/' + path
                request_id = str(uuid.uuid4())
                await self.audit.record('github_rules_http_request', json.dumps({'id':request_id,
                    'method':'GET','url':url}).encode())
                async with aiohttp.ClientSession(trust_env=False, auto_decompress=False,
                        timeout=aiohttp.ClientTimeout(total=_TIMEOUT)) as session:
                    async with session.get(url, headers={'Authorization':'Bearer '+self._token,
                            'Accept':'application/vnd.github+json', 'User-Agent':'Maple-CheckBox',
                            'X-GitHub-Api-Version':_API_VERSION,
                            'Accept-Encoding':'identity'}, allow_redirects=False) as response:
                        captured = bytearray()
                        try:
                            async for chunk in response.content.iter_chunked(65536):
                                captured.extend(chunk)
                                if len(captured) > _LIMIT: break
                        except BaseException:
                            if self._token.encode() not in captured:
                                await self.audit.record('github_rules_http_partial', json.dumps({'id':request_id,
                                    'status':response.status,
                                    'body_base64':base64.b64encode(captured).decode('ascii')}).encode())
                            raise
                        content = bytes(captured)
                        if self._token.encode() in content:
                            raise ValueError('Rules response includes a credential')
                        await self.audit.record('github_rules_http_response', json.dumps({'id':request_id,'status':response.status,
                            'body_base64':base64.b64encode(content).decode('ascii')}).encode())
                        if (response.status != 200 or len(content) > _LIMIT
                                or response.headers.get('Content-Encoding','identity').lower() != 'identity'):
                            raise ValueError('GitHub rules response unavailable')
                await _write(writer, b'\x01' + content)
        except asyncio.CancelledError:
            raise
        except Exception as error:
            try:
                await self.audit.record('github_rules_gateway_failure', json.dumps({'type':type(error).__name__}).encode())
                await _write(writer, b'\x00')
            except Exception: pass
        finally:
            await _close(writer)

    async def listen(self, path):
        path = Path(path)
        if not path.is_absolute() or '..' in path.parts or os.path.lexists(path):
            raise ValueError('A fresh absolute rules socket is required')
        server = await asyncio.start_unix_server(self.handle, path=str(path))
        os.chmod(path, 0o660)
        return server


class GitHubRulesClient:
    """CheckBox-side API source which authenticates the InkBox socket peer."""

    def __init__(self, path, *, peer_uid):
        path = Path(path)
        if not path.is_absolute() or '..' in path.parts or type(peer_uid) is not int or peer_uid < 0:
            raise ValueError('A trusted rules socket and peer UID are required')
        self.path, self.peer_uid = str(path), peer_uid

    async def get(self, path):
        writer = None
        try:
            async with asyncio.timeout(_TIMEOUT):
                reader, writer = await asyncio.open_unix_connection(self.path)
                if _peer(writer) != self.peer_uid: raise ValueError('Untrusted InkBox peer')
                await _write(writer, path.encode('ascii'))
                response = await _read(reader)
                if response[:1] != b'\x01': raise ValueError('Rules gateway refused request')
                return response[1:]
        finally:
            if writer is not None: await _close(writer)

    async def generation(self):
        value = await self.get('!generation')
        if not value.isdigit() or len(value) > 20:
            raise ValueError('Invalid rules wake generation')
        return int(value)
