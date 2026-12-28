"""Loopback Responses API bridge to the governed model socket.

The optional legacy X-Maple-Justification header is retained as supplied.
This bridge does not enforce Sandbox network isolation.
"""

import asyncio

from aiohttp import web

from .mediation import EffectUncertain
from .model_limits import MAX_JUSTIFICATION_BYTES, MAX_REQUEST_BYTES, REQUEST_TOO_LARGE_MESSAGE
from .model_relay import ModelRelayClient


class ModelHTTP:
    """Expose only POST /v1/responses on the Sandbox's IPv4 loopback."""

    def __init__(self, client):
        if not isinstance(client, ModelRelayClient): raise ValueError('A model relay client is required')
        self.client = client

    def _justification(self, request):
        values = request.headers.getall('X-Maple-Justification', [])
        if len(values) > 1 or values and len(values[0].encode('utf-8')) > MAX_JUSTIFICATION_BYTES:
            return None
        return values[0] if values else ''

    async def responses(self, request):
        encodings = request.headers.getall('Content-Encoding', [])
        if len(encodings) > 1 or encodings and encodings[0].strip().lower() != 'identity':
            return web.json_response({'decision':False,'reason':'Content encoding is unsupported.'},status=415)
        justification = self._justification(request)
        if justification is None:
            return web.json_response({'decision':False,'reason':'Invalid justification header.'},status=400)
        if request.query_string:
            return web.json_response({'decision':False,'reason':'Model query parameters are unsupported.'},status=400)
        def too_large():
            return web.json_response({'error':{
                'type':'invalid_request_error',
                'code':'maple_request_too_large',
                'message':REQUEST_TOO_LARGE_MESSAGE,
            }},status=413)
        try:
            body = await request.read()
        except web.HTTPRequestEntityTooLarge:
            return too_large()
        if len(body) > MAX_REQUEST_BYTES:
            return too_large()
        # Preserve header bytes for review; InkBox rejects client credentials
        # and removes hop-by-hop headers before forwarding to its fixed endpoint.
        headers = tuple((name.decode('latin-1'), value.decode('latin-1')) for name,value in request.raw_headers)
        stream = self.client.stream(body, justification.encode('utf-8'), headers=headers)
        response = None
        try:
            first = await anext(stream)
            if first.get('decision') is False:
                return web.json_response(first,status=403)
            if first.get('type') != 'start': raise EffectUncertain('Model stream did not start')
            headers = {}
            if first['content_type']:
                if '\r' in first['content_type'] or '\n' in first['content_type']:
                    raise EffectUncertain('Model response content type was invalid')
                headers['Content-Type'] = first['content_type']
            response = web.StreamResponse(status=first['status'],headers=headers)
            await response.prepare(request)
            completed = False
            async for event in stream:
                if event.get('type') == 'chunk':
                    await response.write(event['data'])
                elif event.get('type') == 'done':
                    completed = True
                    break
                else: raise EffectUncertain('Model stream was invalid')
            if not completed: raise EffectUncertain('Model stream ended without confirmation')
            await response.write_eof()
            return response
        except asyncio.CancelledError:
            raise
        except Exception:
            if response is None or not response.prepared:
                return web.json_response({'error':'Model request was not confirmed.'},status=503)
            # Do not append a fabricated success or error event to a partial SSE stream.
            if request.transport is not None: request.transport.close()
            return response
        finally:
            await stream.aclose()

    async def listen(self, *, port=0):
        if type(port) is not int or not 0 <= port <= 65535: raise ValueError('Invalid loopback port')
        # aiohttp versions differ on whether this limit is inclusive. Allow an
        # exact-limit body and enforce Maple's inclusive limit explicitly above.
        app = web.Application(client_max_size=MAX_REQUEST_BYTES + 1)
        app.router.add_post('/v1/responses', self.responses)
        # Do not let an abandoned in-flight stream prevent the Sandbox bridge
        # from stopping indefinitely. Its caller must treat interruption as uncertain.
        runner = web.AppRunner(app, access_log=None, shutdown_timeout=2)
        await runner.setup()
        try:
            site = web.TCPSite(runner, '127.0.0.1', port)
            await site.start()
            return runner, site
        except BaseException:
            await runner.cleanup()
            raise
