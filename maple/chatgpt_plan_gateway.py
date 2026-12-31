"""Trusted local Responses transport for a registered ChatGPT plan.

This service is downstream of the governed LiteLLM gateway. It holds OpenAI
credentials outside the Sandbox; it does not approve or audit requests itself.
"""

import asyncio
import fcntl
import hmac
import io
import json
import os
import time

import aiohttp
from aiohttp import web

from .model_limits import MAX_REQUEST_BYTES
from .private_storage import private_directory, write_private_json

TOKEN_URL = 'https://auth.openai.com/api/accounts/oauth/token'
RESPONSES_URL = 'https://api.openai.com/v1/responses'
RESOURCE = 'https://api.openai.com/v1'
# The trusted proxy may re-encode the worker's request before forwarding.
MAX_GATEWAY_REQUEST_BYTES = 4 * MAX_REQUEST_BYTES


class Credentials:
    """Single-process owner of one registration's rotating refresh token."""

    def __init__(self, directory, *, token_url=TOKEN_URL):
        directory = private_directory(directory, require_absolute=True)
        self.path = directory / 'credentials.json'
        self.token_url = token_url
        self.lock_file = (directory / 'login.lock').open('a', encoding='utf-8')
        os.chmod(directory / 'login.lock', 0o600)
        try:
            fcntl.flock(self.lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BaseException:
            self.lock_file.close()
            raise
        self.lock = asyncio.Lock()
        try:
            self.record = json.loads(self.path.read_text(encoding='utf-8'))
            if (not isinstance(self.record, dict)
                    or not all(isinstance(self.record.get(key), str) and self.record[key]
                               for key in ('client_id', 'access_token', 'refresh_token'))
                    or 'chatgpt.tokens.use.direct' not in self.record.get('scopes', [])
                    or type(self.record.get('expires_in')) is not int
                    or not isinstance(self.record.get('saved_at'), (int, float))):
                raise ValueError('Invalid ChatGPT plan credentials')
        except BaseException:
            self.close()
            raise

    def close(self):
        self.lock_file.close()

    async def access_token(self):
        async with self.lock:
            if time.time() < self.record['saved_at'] + self.record['expires_in'] - 60:
                return self.record['access_token']
            form = {'grant_type': 'refresh_token', 'client_id': self.record['client_id'],
                    'refresh_token': self.record['refresh_token'], 'resource': RESOURCE}
            async with aiohttp.ClientSession(trust_env=False, timeout=aiohttp.ClientTimeout(total=15)) as session:
                async with session.post(self.token_url, data=form, allow_redirects=False) as response:
                    if response.status != 200:
                        raise RuntimeError('ChatGPT plan token renewal failed')
                    tokens = await response.json()
            if (not isinstance(tokens, dict)
                    or not all(isinstance(tokens.get(key), str) and tokens[key]
                               for key in ('access_token', 'refresh_token'))
                    or type(tokens.get('expires_in')) is not int or tokens['expires_in'] <= 0
                    or tokens.get('token_type', '').lower() != 'bearer'):
                raise RuntimeError('Invalid ChatGPT plan token renewal')
            scopes = tokens.get('scope')
            if scopes is not None and (not isinstance(scopes, str)
                                       or 'chatgpt.tokens.use.direct' not in scopes.split()):
                raise RuntimeError('ChatGPT plan permission is unavailable')
            updated = {**self.record, 'access_token': tokens['access_token'],
                       'refresh_token': tokens['refresh_token'], 'expires_in': tokens['expires_in'],
                       'token_type': tokens['token_type'], 'saved_at': time.time()}
            if scopes is not None:
                updated['scopes'] = scopes.split()
            write_private_json(self.path, updated)
            self.record = updated
            return updated['access_token']


class PlanGateway:
    def __init__(self, credentials, key, *, responses_url=RESPONSES_URL, images=None):
        if not isinstance(key, str) or not key or not key.isascii() or '\n' in key or '\r' in key:
            raise ValueError('A local gateway key is required')
        self.images = images
        self.credentials, self.key, self.responses_url = credentials, key, responses_url

    async def responses(self, request):
        values = request.headers.getall('Authorization', [])
        if len(values) != 1 or not values[0].isascii() or not hmac.compare_digest(values[0], 'Bearer ' + self.key):
            return web.json_response({'error': 'Unauthorized'}, status=401)
        if request.query_string or request.headers.get('Content-Encoding', 'identity').lower() != 'identity':
            return web.json_response({'error': 'Invalid request'}, status=400)
        try:
            body = await request.read()
        except web.HTTPRequestEntityTooLarge:
            return web.json_response({'error':'Model request exceeds gateway limit'},status=413)
        if len(body) > MAX_GATEWAY_REQUEST_BYTES:
            return web.json_response({'error':'Model request exceeds gateway limit'},status=413)
        if self.images is not None:
            try:
                payload = json.loads(body)
            except (ValueError, RecursionError):
                return web.json_response({"error": "Invalid request"}, status=400)
            from .image_action import IMAGE_TOOL
            if isinstance(payload, dict) and payload.get("tools") == [IMAGE_TOOL]:
                return await self.images.respond(payload)
        response = None
        try:
            token = await self.credentials.access_token()
        except Exception:
            return web.json_response({'error': 'ChatGPT plan credentials are unavailable'}, status=503)
        headers = {'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json',
                   'Accept-Encoding': 'identity'}
        try:
            async with aiohttp.ClientSession(trust_env=False, auto_decompress=False,
                                             timeout=aiohttp.ClientTimeout(total=600)) as session:
                async with session.post(self.responses_url, data=io.BytesIO(body), headers=headers,
                                        allow_redirects=False) as upstream:
                    if 300 <= upstream.status < 400:
                        return web.json_response({'error': 'Unexpected provider redirect'}, status=502)
                    response = web.StreamResponse(status=upstream.status)
                    for name in ('Content-Type', 'x-request-id', 'retry-after'):
                        if upstream.headers.get(name):
                            response.headers[name] = upstream.headers[name]
                    await response.prepare(request)
                    async for chunk in upstream.content.iter_chunked(65536):
                        await response.write(chunk)
                    await response.write_eof()
                    return response
        except asyncio.CancelledError:
            raise
        except Exception:
            if response is not None and response.prepared and request.transport:
                request.transport.close()
                return response
            return web.json_response({'error': 'ChatGPT plan provider is unavailable'}, status=503)

    async def listen(self, port):
        if type(port) is not int or not 0 <= port <= 65535:
            raise ValueError('Invalid gateway port')
        app = web.Application(client_max_size=MAX_GATEWAY_REQUEST_BYTES + 1)
        app.router.add_post('/v1/responses', self.responses)
        runner = web.AppRunner(app, access_log=None, shutdown_timeout=2)
        await runner.setup()
        try:
            site = web.TCPSite(runner, '127.0.0.1', port)
            await site.start()
            return runner, site
        except BaseException:
            await runner.cleanup()
            raise
