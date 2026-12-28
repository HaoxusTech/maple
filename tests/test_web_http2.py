"""Exercise the production web relay against a local TLS HTTP/2 peer."""

import asyncio
import os
from pathlib import Path
import ssl
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

import httpcore
import h2.config
import h2.connection
import h2.events

from maple.audit_latch import AuditLatch
from maple.web_read import PublicNetworkBackend, PublicResolver, WebReadClient, WebReadRelay
from test_model_relay import Audit


class WebHTTP2Test(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.key=self.root/'server.key'; self.cert=self.root/'server.pem'
        proc=await asyncio.create_subprocess_exec(
            'openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
            '-keyout',str(self.key),'-out',str(self.cert),'-subj','/CN=127.0.0.1',
            '-addext','subjectAltName=IP:127.0.0.1,DNS:example.test',
            stdout=asyncio.subprocess.DEVNULL,stderr=asyncio.subprocess.DEVNULL)
        if await proc.wait(): raise RuntimeError('Could not generate fixture certificate')
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(self.cert,self.key); tls.set_alpn_protocols(['h2'])
        self.negotiated=[]; self.paths=[]

        async def handle(reader,writer):
            self.negotiated.append(writer.get_extra_info('ssl_object').selected_alpn_protocol())
            connection=h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=False))
            connection.initiate_connection(); writer.write(connection.data_to_send()); await writer.drain()
            try:
                while data:=await reader.read(65536):
                    for event in connection.receive_data(data):
                        if isinstance(event,h2.events.RequestReceived):
                            path=dict(event.headers)[b':path']; self.paths.append(path)
                            if path==b'/redirect':
                                connection.send_headers(event.stream_id,[(b':status',b'302'),(b'location',b'/source')],end_stream=True)
                            elif path==b'/private':
                                connection.send_headers(event.stream_id,[(b':status',b'302'),
                                    (b'location',b'http://169.254.169.254/latest')],end_stream=True)
                            elif path==b'/multiple':
                                connection.send_headers(event.stream_id,[(b':status',b'302'),
                                    (b'location',b'/source'),(b'location',b'/other')],end_stream=True)
                            else:
                                connection.send_headers(event.stream_id,[(b':status',b'200'),(b'content-type',b'text/plain')])
                                body=b'x'*1024 if path==b'/large' else b'HTTP/2 fixture evidence'
                                connection.send_data(event.stream_id,body,end_stream=True)
                    writer.write(connection.data_to_send()); await writer.drain()
            finally:
                writer.close(); await writer.wait_closed()

        self.peer=await asyncio.start_server(handle,'127.0.0.1',0,ssl=tls)
        self.port=self.peer.sockets[0].getsockname()[1]
        self.audit_store=Audit(); self.audit=AuditLatch(self.audit_store)
        self.trust=ssl.create_default_context(cafile=str(self.cert))
        self.socket=self.root/'web.sock'
        self.relay=WebReadRelay(self.audit,peer_uid=os.getuid(),principal='fixture@example.org',
                                allow_loopback_fixture=True)
        self.server=await self.relay.listen(self.socket)

    async def asyncTearDown(self):
        self.server.close(); await self.server.wait_closed()
        self.peer.close(); await self.peer.wait_closed()

    async def test_redirect_and_bytes_are_audited_over_http2(self):
        client=WebReadClient(self.socket,peer_uid=os.getuid())
        with patch('maple.web_read.ssl.create_default_context',return_value=self.trust):
            events=[event async for event in client.stream('fetch',f'https://127.0.0.1:{self.port}/redirect')]
        self.assertEqual(self.negotiated,['h2'])
        self.assertEqual(self.paths,[b'/redirect',b'/source'])
        self.assertEqual(b''.join(item['data'] for item in events if item['type']=='chunk'),b'HTTP/2 fixture evidence')
        self.assertEqual(events[-1],{'type':'done','bytes':23})
        self.assertEqual([kind for kind,_ in self.audit_store.rows].count('web_read_http_request'),2)
        self.assertEqual([kind for kind,_ in self.audit_store.rows].count('web_read_http_response'),2)
        self.assertTrue(all(row['http_version']=='HTTP/2' for kind,row in self.audit_store.rows
                            if kind=='web_read_http_response'))
        self.assertIn('web_read_http_complete',[kind for kind,_ in self.audit_store.rows])

    async def test_untrusted_certificate_is_rejected(self):
        client=WebReadClient(self.socket,peer_uid=os.getuid())
        loop=asyncio.get_running_loop(); previous=loop.get_exception_handler()
        def handler(loop,context):
            if not isinstance(context.get('exception'),ConnectionResetError):
                if previous: previous(loop,context)
                else: loop.default_exception_handler(context)
        loop.set_exception_handler(handler)
        try:
            with self.assertRaises(OSError):
                _=[event async for event in client.stream('fetch',f'https://127.0.0.1:{self.port}/source')]
            await asyncio.sleep(0)
        finally:
            loop.set_exception_handler(previous)
        self.assertEqual(self.paths,[])
        self.assertIn('web_read_failure',[kind for kind,_ in self.audit_store.rows])

    async def test_private_redirect_is_not_followed(self):
        client=WebReadClient(self.socket,peer_uid=os.getuid())
        with patch('maple.web_read.ssl.create_default_context',return_value=self.trust),self.assertRaises(OSError):
            _=[event async for event in client.stream('fetch',f'https://127.0.0.1:{self.port}/private')]
        self.assertEqual(self.paths,[b'/private'])
        self.assertEqual([kind for kind,_ in self.audit_store.rows].count('web_read_http_request'),1)

    async def test_multiple_redirect_locations_are_rejected(self):
        client=WebReadClient(self.socket,peer_uid=os.getuid())
        with patch('maple.web_read.ssl.create_default_context',return_value=self.trust),self.assertRaises(OSError):
            _=[event async for event in client.stream('fetch',f'https://127.0.0.1:{self.port}/multiple')]
        self.assertEqual(self.paths,[b'/multiple'])

    async def test_http2_body_limit_fails_with_audited_failure(self):
        self.relay.max_bytes=512
        client=WebReadClient(self.socket,peer_uid=os.getuid())
        with patch('maple.web_read.ssl.create_default_context',return_value=self.trust),self.assertRaises(OSError):
            _=[event async for event in client.stream('fetch',f'https://127.0.0.1:{self.port}/large')]
        self.assertIn('web_read_failure',[kind for kind,_ in self.audit_store.rows])
        self.assertNotIn('web_read_http_complete',[kind for kind,_ in self.audit_store.rows])

    async def test_hostname_tls_validation_survives_dialing_checked_ip(self):
        original=httpcore.AnyIOBackend.connect_tcp
        async def dial(backend,host,port,**kwargs):
            self.assertEqual(host,'8.8.8.8')
            return await original(backend,'127.0.0.1',port,**kwargs)
        client=WebReadClient(self.socket,peer_uid=os.getuid())
        with patch('maple.web_read.ssl.create_default_context',return_value=self.trust),\
                patch('aiohttp.resolver.DefaultResolver.resolve',AsyncMock(return_value=[{'host':'8.8.8.8'}])),\
                patch.object(httpcore.AnyIOBackend,'connect_tcp',dial):
            events=[event async for event in client.stream('fetch',f'https://example.test:{self.port}/source')]
        self.assertEqual(events[-1],{'type':'done','bytes':23})
        self.assertEqual(self.negotiated,['h2'])


class PublicNetworkBackendTest(unittest.IsolatedAsyncioTestCase):
    async def test_dns_timeout_is_not_classified_as_a_connection_timeout(self):
        async def stalled(*args,**kwargs): await asyncio.Event().wait()
        with patch.object(PublicResolver,'resolve',stalled):
            with self.assertRaises(TimeoutError):
                await PublicNetworkBackend().connect_tcp('example.org',443,timeout=0.02)

    async def test_rejects_mixed_dns_before_any_connection(self):
        resolved=[{'host':'8.8.8.8'},{'host':'127.0.0.1'}]
        with patch('aiohttp.resolver.DefaultResolver.resolve',AsyncMock(return_value=resolved)),\
                patch.object(httpcore.AnyIOBackend,'connect_tcp',new_callable=AsyncMock) as dial:
            with self.assertRaises(OSError): await PublicNetworkBackend().connect_tcp('example.org',443)
            dial.assert_not_awaited()

    async def test_dials_checked_address_and_refuses_rebinding(self):
        resolution=AsyncMock(side_effect=[[{'host':'8.8.8.8'}],[{'host':'127.0.0.1'}]])
        with patch('aiohttp.resolver.DefaultResolver.resolve',resolution),\
                patch.object(httpcore.AnyIOBackend,'connect_tcp',new_callable=AsyncMock) as dial:
            await PublicNetworkBackend().connect_tcp('example.org',443,timeout=1)
            self.assertEqual(dial.await_args.args,('8.8.8.8',443))
            with self.assertRaises(OSError): await PublicNetworkBackend().connect_tcp('example.org',443,timeout=1)
            self.assertEqual(dial.await_count,1)

    async def test_private_ip_literal_cannot_skip_dns_validation(self):
        with patch.object(httpcore.AnyIOBackend,'connect_tcp',new_callable=AsyncMock) as dial:
            for host in ('127.0.0.1','169.254.169.254','::1','fec0::1'):
                with self.subTest(host=host),self.assertRaises(OSError):
                    await PublicNetworkBackend().connect_tcp(host,443)
            dial.assert_not_awaited()

    async def test_stalled_first_address_does_not_block_second(self):
        stalled=asyncio.Event(); cancelled=asyncio.Event(); stream=type('Stream',(),{'aclose':AsyncMock()})()
        async def dial(backend,host,port,**kwargs):
            if host=='8.8.8.8':
                stalled.set()
                try: await asyncio.Event().wait()
                finally: cancelled.set()
            self.assertEqual(host,'1.1.1.1')
            self.assertTrue(stalled.is_set())
            return stream
        addresses=[{'host':'8.8.8.8'},{'host':'1.1.1.1'}]
        with patch('aiohttp.resolver.DefaultResolver.resolve',AsyncMock(return_value=addresses)),\
                patch.object(httpcore.AnyIOBackend,'connect_tcp',dial):
            result=await asyncio.wait_for(PublicNetworkBackend().connect_tcp('example.org',443,timeout=2),1)
        self.assertIs(result,stream)
        self.assertTrue(cancelled.is_set())
        stream.aclose.assert_not_awaited()

    async def test_two_addresses_keep_the_full_connection_timeout(self):
        addresses=[{'host':'8.8.8.8'},{'host':'1.1.1.1'}]
        stream=type('Stream',(),{'aclose':AsyncMock()})()
        with patch('aiohttp.resolver.DefaultResolver.resolve',AsyncMock(return_value=addresses)),\
                patch.object(httpcore.AnyIOBackend,'connect_tcp',new_callable=AsyncMock,return_value=stream) as dial:
            self.assertIs(await PublicNetworkBackend().connect_tcp('example.org',443,timeout=30),stream)
        self.assertEqual(dial.await_args.kwargs['timeout'],30)

    async def test_losing_connected_address_is_closed(self):
        ready=asyncio.Event(); streams=[type('Stream',(),{'aclose':AsyncMock()})() for _ in range(2)]
        async def dial(backend,host,port,**kwargs):
            if host=='1.1.1.1': ready.set()
            await ready.wait()
            return streams[0 if host=='8.8.8.8' else 1]
        addresses=[{'host':'8.8.8.8'},{'host':'1.1.1.1'}]
        with patch('aiohttp.resolver.DefaultResolver.resolve',AsyncMock(return_value=addresses)),\
                patch.object(httpcore.AnyIOBackend,'connect_tcp',dial):
            winner=await PublicNetworkBackend().connect_tcp('example.org',443,timeout=2)
        loser=next(stream for stream in streams if stream is not winner)
        loser.aclose.assert_awaited_once()
        winner.aclose.assert_not_awaited()

    async def test_cancelled_connection_stops_all_attempts(self):
        started=asyncio.Event(); cancelled=asyncio.Event(); calls=[]
        async def dial(backend,host,port,**kwargs):
            calls.append(host); started.set()
            try: await asyncio.Event().wait()
            finally: cancelled.set()
        addresses=[{'host':'8.8.8.8'},{'host':'1.1.1.1'}]
        with patch('aiohttp.resolver.DefaultResolver.resolve',AsyncMock(return_value=addresses)),\
                patch.object(httpcore.AnyIOBackend,'connect_tcp',dial):
            task=asyncio.create_task(PublicNetworkBackend().connect_tcp('example.org',443,timeout=2))
            await started.wait(); task.cancel()
            with self.assertRaises(asyncio.CancelledError): await task
            await asyncio.sleep(.3)
        self.assertTrue(cancelled.is_set())
        self.assertEqual(calls,['8.8.8.8'])
