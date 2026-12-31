import asyncio
import io
import json
import os
from pathlib import Path
import tempfile
import time
import unittest

import aiohttp
from aiohttp import web

from maple.chatgpt_plan_gateway import Credentials, MAX_GATEWAY_REQUEST_BYTES, PlanGateway
from maple.model_limits import MAX_REQUEST_BYTES


class PlanGatewayTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name)
        self.records = []
        self.refreshes = []
        self.refresh_status = 200
        self.provider_status = 200

        async def token(request):
            self.refreshes.append(dict(await request.post()))
            if self.refresh_status != 200:
                return web.json_response({'error': 'temporary'}, status=self.refresh_status)
            return web.json_response({'access_token': 'renewed-access', 'refresh_token': 'renewed-refresh',
                                      'expires_in': 3600, 'token_type': 'Bearer'})

        async def responses(request):
            self.records.append((dict(request.headers), await request.read()))
            if self.provider_status != 200:
                return web.json_response({'detail': 'ineligible'}, status=self.provider_status,
                                         headers={'x-request-id': 'fixture-request'})
            return web.Response(text='event: response.completed\ndata: {"type":"response.completed"}\n\n',
                                content_type='text/event-stream')

        app = web.Application(client_max_size=MAX_GATEWAY_REQUEST_BYTES + 1)
        app.router.add_post('/token', token)
        app.router.add_post('/v1/responses', responses)
        self.upstream_runner = web.AppRunner(app, access_log=None)
        await self.upstream_runner.setup()
        site = web.TCPSite(self.upstream_runner, '127.0.0.1', 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        self.base = f'http://127.0.0.1:{port}'
        self.record = {'client_id': 'fixture-client', 'access_token': 'old-access',
                       'refresh_token': 'old-refresh', 'expires_in': 3600, 'saved_at': time.time(),
                       'scopes': ['chatgpt.tokens.use.direct']}
        (self.directory / 'credentials.json').write_text(json.dumps(self.record))
        os.chmod(self.directory / 'credentials.json', 0o600)
        self.credentials = Credentials(self.directory, token_url=self.base + '/token')
        self.gateway = PlanGateway(
            self.credentials, 'fixture-gateway-key', responses_url=self.base + '/v1/responses')
        self.gateway_runner, gateway_site = await self.gateway.listen(0)
        gateway_port = gateway_site._server.sockets[0].getsockname()[1]
        self.gateway_url = f'http://127.0.0.1:{gateway_port}/v1/responses'

    async def asyncTearDown(self):
        await self.gateway_runner.cleanup()
        self.credentials.close()
        await self.upstream_runner.cleanup()
        self.temporary.cleanup()

    async def test_native_provider_only_receives_authenticated_image_calls(self):
        from unittest.mock import AsyncMock
        from maple.image_action import IMAGE_TOOL
        self.gateway.images = AsyncMock()
        self.gateway.images.respond.return_value = web.Response(text="image")
        headers = {"Authorization": "Bearer fixture-gateway-key"}
        body = {"tools": [IMAGE_TOOL]}
        async with aiohttp.ClientSession() as session:
            async with session.post(self.gateway_url, json=body) as response:
                self.assertEqual(response.status, 401)
            async with session.post(self.gateway_url, json={"input":"image_generation"},
                                    headers=headers) as response:
                self.assertEqual(response.status, 200)
            self.gateway.images.respond.assert_not_called()
            async with session.post(self.gateway_url, json=body, headers=headers) as response:
                self.assertEqual(await response.text(), "image")
        self.gateway.images.respond.assert_awaited_once_with(body)
        self.assertEqual(len(self.records), 1)

    async def test_stream_preserves_reviewed_payload_and_separates_credentials(self):
        body = b'{"model":"fixture","input":[],"store":false,"stream":true}'
        async with aiohttp.ClientSession() as session:
            async with session.post(self.gateway_url, data=body) as response:
                self.assertEqual(response.status, 401)
            async with session.post(self.gateway_url, data=body,
                                    headers={'Authorization': 'Bearer fixture-gateway-key'}) as response:
                self.assertEqual(response.status, 200)
                self.assertIn(b'response.completed', await response.read())
        self.assertEqual(len(self.records), 1)
        headers, sent = self.records[0]
        self.assertEqual(headers['Authorization'], 'Bearer old-access')
        self.assertEqual(sent, body)
        self.assertNotIn(b'fixture-gateway-key', sent)

    async def test_gateway_accepts_full_worker_request_and_bounds_proxy_overhead(self):
        headers={'Authorization':'Bearer fixture-gateway-key','Content-Type':'application/json'}
        async with aiohttp.ClientSession() as session:
            for size in (MAX_REQUEST_BYTES, MAX_GATEWAY_REQUEST_BYTES):
                body=b'x'*size
                async with session.post(self.gateway_url,data=io.BytesIO(body),headers=headers) as response:
                    self.assertEqual(response.status,200)
                    await response.read()
                self.assertEqual(self.records[-1][1],body)
            before=len(self.records)
            async with session.post(self.gateway_url,data=io.BytesIO(b'x'*(MAX_GATEWAY_REQUEST_BYTES+1)),
                                    headers=headers) as response:
                self.assertEqual(response.status,413)
                await response.read()
            self.assertEqual(len(self.records),before)

    async def test_concurrent_expiry_renews_once_and_persists_rotation(self):
        self.credentials.record['saved_at'] = 0
        tokens = await asyncio.gather(*(self.credentials.access_token() for _ in range(8)))
        self.assertEqual(tokens, ['renewed-access'] * 8)
        self.assertEqual(len(self.refreshes), 1)
        self.assertEqual(self.refreshes[0]['refresh_token'], 'old-refresh')
        self.assertEqual(self.refreshes[0]['resource'], 'https://api.openai.com/v1')
        saved = json.loads((self.directory / 'credentials.json').read_text())
        self.assertEqual(saved['refresh_token'], 'renewed-refresh')
        self.assertEqual(os.stat(self.directory / 'credentials.json').st_mode & 0o777, 0o600)
        with self.assertRaises(BlockingIOError):
            Credentials(self.directory, token_url=self.base + '/token')

    async def test_failed_refresh_preserves_credentials_and_provider_errors_are_forwarded(self):
        self.refresh_status = 503
        self.credentials.record['saved_at'] = 0
        async with aiohttp.ClientSession() as session:
            async with session.post(self.gateway_url, data=b'{}',
                                    headers={'Authorization': 'Bearer fixture-gateway-key'}) as response:
                self.assertEqual(response.status, 503)
            self.assertEqual(len(self.records), 0)
            self.assertEqual(json.loads((self.directory / 'credentials.json').read_text())['refresh_token'],
                             'old-refresh')
            self.credentials.record['saved_at'] = time.time()
            self.provider_status = 403
            async with session.post(self.gateway_url, data=b'{}',
                                    headers={'Authorization': 'Bearer fixture-gateway-key'}) as response:
                self.assertEqual(response.status, 403)
                self.assertEqual(response.headers['x-request-id'], 'fixture-request')
                self.assertEqual(await response.json(), {'detail': 'ineligible'})


if __name__ == '__main__':
    unittest.main()
