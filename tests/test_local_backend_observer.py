"""The synthetic observer forwards bytes and reports only request shapes."""

import json
import unittest
import uuid

import aiohttp
from aiohttp import web

from scripts.observe_local_backend import Observer, tool_digest


class LocalBackendObserverTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.received=[]
        self.chunks=[b'data: first\n\n',b'data: second\n\n']
        async def endpoint(request):
            self.received.append(await request.read())
            response=web.StreamResponse(headers={'Content-Type':'text/event-stream'})
            await response.prepare(request)
            for chunk in self.chunks: await response.write(chunk)
            return response
        app=web.Application(); app.router.add_post('/v1/chat/completions',endpoint)
        app.router.add_post('/v1/responses',endpoint)
        self.upstream=web.AppRunner(app,access_log=None); await self.upstream.setup()
        site=web.TCPSite(self.upstream,'127.0.0.1',0); await site.start()
        port=site._server.sockets[0].getsockname()[1]
        self.observer=Observer(upstream=f'http://127.0.0.1:{port}')
        self.route=uuid.uuid4().hex; self.port=await self.observer.start(self.route)
        self.client=aiohttp.ClientSession(trust_env=False)

    async def asyncTearDown(self):
        await self.client.close(); await self.observer.close(); await self.upstream.cleanup()

    async def test_byte_forwarding_and_content_free_counts(self):
        raw=json.dumps({'messages':[{'content':'private fixture'}], 'tools':[
            {'type':'function','function':{'name':'private-tool'}}, {'type':'custom'}, {'type':'other'}]}).encode()
        async with self.client.post(f'http://127.0.0.1:{self.port}/{self.route}/v1/chat/completions',data=raw) as response:
            self.assertEqual(response.status,200)
            self.assertEqual(await response.read(),b'data: first\n\ndata: second\n\n')
        self.assertEqual(self.received,[raw])
        summary=self.observer.summary()
        self.assertEqual(summary,{'requests':1,'tool_requests':1,'function_tools_max':1,
                                  'custom_tools_max':1,'other_tools_max':1,'fingerprints':[tool_digest(json.loads(raw)['tools'])],
                                  'fingerprints_truncated':False,
                                  'sequence':[
                                      {'function_tools':1,'custom_tools':1,'other_tools':1,'status':200,
                                       'tool_choice':'absent','event_stream':True,'tool_delta':False,
                                       'text_delta':False,'unclassified_stream':True,'endpoint':'chat'}]})
        self.assertNotIn('private',repr(summary))

    async def test_unexpected_route_is_not_forwarded(self):
        async with self.client.post(f'http://127.0.0.1:{self.port}/wrong/v1/chat/completions',data=b'{}') as response:
            self.assertEqual(response.status,404)
        self.assertEqual(self.received,[]); self.assertEqual(self.observer.summary()['requests'],0)

    async def test_split_tool_delta_reports_only_its_presence(self):
        self.chunks=[b'data: {"choices":[{"delta":{"tool_calls":[{"function":',
                     b'{"arguments":"private data"}}]}}]}\n\ndata: [DONE]\n\n']
        async with self.client.post(f'http://127.0.0.1:{self.port}/{self.route}/v1/chat/completions',
                                    data=b'{"tool_choice":"auto"}') as response:
            self.assertEqual(await response.read(),b''.join(self.chunks))
        observed=self.observer.summary()['sequence'][0]
        self.assertTrue(observed['tool_delta']); self.assertFalse(observed['text_delta'])
        self.assertFalse(observed['unclassified_stream']); self.assertEqual(observed['tool_choice'],'auto')
        self.assertNotIn('private',repr(observed))

    async def test_responses_tool_item_is_observed_without_content(self):
        self.chunks=[b'data: {"type":"response.output_item.added","item":',
                     b'{"type":"function_call","arguments":"private data"}}\n\n']
        async with self.client.post(f'http://127.0.0.1:{self.port}/{self.route}/v1/responses',
                                    data=b'{}') as response:
            self.assertEqual(await response.read(),b''.join(self.chunks))
        observed=self.observer.summary()['sequence'][0]
        self.assertEqual(observed['endpoint'],'responses'); self.assertTrue(observed['tool_delta'])
        self.assertFalse(observed['unclassified_stream']); self.assertNotIn('private',repr(observed))

    def test_tool_comparison_ignores_object_key_order_but_detects_changes(self):
        left=[{'type':'function','name':'fixture','parameters':{'type':'object','required':['value']}}]
        reordered=[{'parameters':{'required':['value'],'type':'object'},'name':'fixture','type':'function'}]
        changed=[{'type':'function','name':'fixture','parameters':{'type':'object','required':[]}}]
        self.assertEqual(tool_digest(left),tool_digest(reordered))
        self.assertNotEqual(tool_digest(left),tool_digest(changed))

    def test_too_many_observations_are_marked_truncated(self):
        for _ in range(21): self.observer.observe(b'{"tools":[{"type":"function"}]}')
        summary=self.observer.summary()
        self.assertEqual(len(summary['fingerprints']),20)
        self.assertTrue(summary['fingerprints_truncated'])


if __name__=='__main__': unittest.main()
