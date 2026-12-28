"""Check the audited, unapproved web-read exception through real sockets."""

import asyncio
import base64
from contextlib import asynccontextmanager
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from aiohttp import web
import httpcore

from maple.audit_latch import AuditLatch
from maple.model_relay import _encode, _read, _write
from maple.web_read import PublicResolver, WebReadClient, WebReadRelay, _url
from test_model_relay import Audit


INLINE_FILING = (
    b'<html><body><!-- <ix:header> --><h1>Income statement</h1>\r\n'
    b'<IX:HEADER><ix:hidden>hidden taxonomy</ix:hidden><!-- </ix:header> -->'
    b'<ix:references>hidden references</ix:references></IX:HEADER>\r\n'
    b'<p>Revenue: <ix:nonfraction>17,103</ix:nonfraction></p></body></html>'
)


def fixture_pdf():
    """Create a small text-only PDF without storing a binary fixture in Git."""
    content=b'BT /F1 12 Tf 36 120 Td (Maple PDF evidence.) Tj ET'
    objects=(b'<< /Type /Catalog /Pages 2 0 R >>',
             b'<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
             b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] '
             b'/Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>',
             b'<< /Length '+str(len(content)).encode()+b' >>\nstream\n'+content+b'\nendstream',
             b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>')
    pdf=bytearray(b'%PDF-1.4\n'); offsets=[]
    for index,body in enumerate(objects,1):
        offsets.append(len(pdf)); pdf.extend(f'{index} 0 obj\n'.encode()+body+b'\nendobj\n')
    xref=len(pdf); pdf.extend(b'xref\n0 6\n0000000000 65535 f \n')
    for offset in offsets: pdf.extend(f'{offset:010} 00000 n \n'.encode())
    pdf.extend(b'trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n'+str(xref).encode()+b'\n%%EOF\n')
    return bytes(pdf)


class WebReadTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.audit_store=Audit(); self.audit=AuditLatch(self.audit_store); self.calls=[]
        async def endpoint(request):
            self.calls.append((request.method,request.path_qs))
            if request.path=='/redirect': raise web.HTTPFound('/download')
            if request.path=='/anchor-redirect': raise web.HTTPFound('/article?topic=maple#section')
            if request.path=='/private': raise web.HTTPFound('http://169.254.169.254/latest')
            if request.path=='/private-anchor': raise web.HTTPFound('http://169.254.169.254/latest#section')
            if request.path=='/private-site-local': raise web.HTTPFound('http://[fec0::1]/')
            if request.path=='/private-numeric':
                port=request.transport.get_extra_info('sockname')[1]
                raise web.HTTPFound(f'http://127.000.000.001:{port}/download')
            if request.path=='/large': return web.Response(body=b'x'*1024)
            if request.path=='/bulk': return web.Response(body=b'x'*(1024*1024))
            if request.path=='/challenge':
                return web.Response(status=202,text='<html>Human verification required</html>',content_type='text/html')
            if request.path in ('/challenge200','/challenge202'):
                return web.Response(status=200 if request.path.endswith('200') else 202,
                    text='<form id="challenge-form"></form><a class="result-link" '
                         'href="https://example.org/not-a-result">Not a result</a>',content_type='text/html')
            if request.path=='/search':
                return web.Response(text='<a class="result-link" href="https://example.org/source">'
                                    'A source</a><td class="result-snippet">Fixture snippet</td>',content_type='text/html')
            if request.path=='/article':
                return web.Response(text='<html><head><script>not visible evidence</script></head>'
                                    '<body><h1>Source title</h1><p>Verifiable source content.</p></body></html>',
                                    content_type='text/html')
            if request.path=='/filing':
                return web.Response(body=INLINE_FILING,content_type='text/html',charset='utf-8')
            if request.path=='/plain':
                return web.Response(body='Caf\u00e9 evidence'.encode('latin-1'),
                                    content_type='text/plain',charset='iso-8859-1')
            if request.path=='/quote':
                return web.json_response({'symbol':'MSFT','price':403.25})
            if request.path=='/quote-unavailable':
                return web.Response(status=503,text='temporary fixture outage')
            if request.path=='/document.pdf':
                return web.Response(body=fixture_pdf(),content_type='application/pdf')
            return web.Response(body=b'fixture\x00bytes',content_type='application/octet-stream')
        app=web.Application(); app.router.add_route('*','/{path:.*}',endpoint)
        self.runner=web.AppRunner(app); await self.runner.setup()
        site=web.TCPSite(self.runner,'127.0.0.1',0); await site.start()
        self.url=f'http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}'
        self.socket=self.root/'web.sock'
        self.relay=WebReadRelay(self.audit,peer_uid=os.getuid(),principal='owner@example.org',
                                max_bytes=512,allow_loopback_fixture=True)
        self.server=await self.relay.listen(self.socket)
        self.client=WebReadClient(self.socket,peer_uid=os.getuid())

    async def asyncTearDown(self):
        self.server.close(); await self.server.wait_closed(); await self.runner.cleanup()

    async def test_chat_search_and_read_share_the_relay_without_a_native_session(self):
        from maple.web_preview import preview
        from unittest.mock import AsyncMock

        resolver = AsyncMock()
        self.relay.session_resolver = resolver
        with patch("maple.web_read._SEARCH", self.url + "/search"):
            found = await self.relay.chat("message", "search", "local forecast")
        result = await preview("web_search", found)
        self.assertIn("Fixture snippet", result["text"])
        page = await self.relay.chat("message", "fetch", self.url + "/plain")
        self.assertEqual((await preview("web_read", page))["text"], "Café evidence")
        self.assertEqual(self.calls, [("GET", "/search?q=local+forecast"), ("GET", "/plain")])
        resolver.assert_not_awaited()
        links = [row for kind,row in self.audit_store.rows if kind == "web_read_session_binding"]
        self.assertEqual([(row["principal"], row["source_event_id"]) for row in links],
                         [("owner@example.org", "message")] * 2)

    async def test_web_evidence_reaches_the_model_but_stays_out_of_thread_history(self):
        from maple.record_actions import Records
        from maple.turn_socket import run_turn, serve
        from test_maple_actions import Log, call

        proof = []
        log = Log()
        path = self.root / "chat.sock"
        catalog = Path(__file__).resolve().parents[1] / "config" / "plugin-manifest.json"

        async def model(source, inputs, tools):
            if len(inputs) == 2:
                return [call(1, "web_read", url=self.url + "/plain")]
            proof.append(json.loads(inputs[-1]["output"]))
            return [call(2, content="The café is listed.")]

        async def effect(key, name, args):
            if name == "web_read":
                return await self.relay.chat("message", "fetch", args["url"])
            self.assertEqual(name, "say")
            return {"delivered": True}

        event = dict(source="message", history=[], web=True, text="Is the café listed?")
        with patch("maple.turn_socket.Path.home", return_value=self.root):
            server = asyncio.create_task(serve(path, os.getuid(), os.getgid(), model, [],
                                               Records(catalog, self.root, {})))
            try:
                async with asyncio.timeout(10):
                    while not path.exists():
                        await asyncio.sleep(.01)
                    await run_turn(path, os.getuid(), event, log, effect)
            finally:
                server.cancel()
                await asyncio.gather(server, return_exceptions=True)
        self.assertEqual(proof[0]["text"], "Café evidence")
        self.assertEqual(log.results["test-1"], {"status": 200, "applied": True})

    async def test_chat_returns_no_body_for_private_redirects_errors_or_incomplete_reads(self):
        for path in ("/private", "/quote-unavailable", "/large"):
            result = await self.relay.chat("message", "fetch", self.url + path)
            self.assertIn("error", result)
            self.assertNotIn("body", result)
        self.assertEqual(len(self.calls), 3)

    async def test_download_streams_exact_bytes_without_checkbox(self):
        events=[event async for event in self.client.stream('fetch',self.url+'/download')]
        self.assertEqual(events[0]['status'],200)
        self.assertEqual(b''.join(event['data'] for event in events if event['type']=='chunk'),b'fixture\x00bytes')
        self.assertEqual(events[-1],{'type':'done','bytes':13})
        kinds=[kind for kind,_ in self.audit_store.rows]
        self.assertIn('web_read_request',kinds); self.assertIn('web_read_http_complete',kinds)
        response=next(row for kind,row in self.audit_store.rows if kind=='web_read_http_response')
        self.assertEqual(response['http_version'],'HTTP/1.1')
        self.assertNotIn('checkbox_decision',kinds)
        request=next(row for kind,row in self.audit_store.rows if kind=='web_read_request')
        self.assertEqual(request['approval'],'web_read_exception')
        chunks=[row for kind,row in self.audit_store.rows if kind=='web_read_http_chunk']
        self.assertEqual(request['body_capture'],'metadata-v1')
        self.assertEqual([(row['offset'],row['bytes'],row['sha256']) for row in chunks],
                         [(0,13,hashlib.sha256(b'fixture\x00bytes').hexdigest())])
        self.assertTrue(all('data_base64' not in row for row in chunks))
        complete=next(row for kind,row in self.audit_store.rows if kind=='web_read_http_complete')
        self.assertEqual((complete['body_sha256'],complete['capture_policy']),
                         (hashlib.sha256(b'fixture\x00bytes').hexdigest(),'metadata-v1'))

    async def test_fetch_cli_separates_json_body_from_status_and_fails_on_http_error(self):
        async def fetch(path):
            process=await asyncio.create_subprocess_exec(
                sys.executable,'-m','scripts.web_read','--socket',str(self.socket),
                '--inkbox-uid',str(os.getuid()),'fetch',self.url+path,
                stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
            stdout,stderr=await process.communicate()
            return process.returncode,stdout,stderr
        code,body,diagnostics=await fetch('/quote')
        self.assertEqual(code,0)
        self.assertEqual(json.loads(body),{'symbol':'MSFT','price':403.25})
        self.assertTrue(diagnostics.startswith(b'HTTP 200;'))
        code,_,diagnostics=await fetch('/quote-unavailable')
        self.assertNotEqual(code,0)
        self.assertTrue(diagnostics.startswith(b'HTTP 503;'))

    async def test_fetched_pdf_is_readable_with_installed_standard_tool(self):
        self.relay.max_bytes=4096
        path=self.root/'document.pdf'
        with path.open('wb') as output:
            fetch=await asyncio.create_subprocess_exec(
                sys.executable,'-m','scripts.web_read','--socket',str(self.socket),
                '--inkbox-uid',str(os.getuid()),'fetch',self.url+'/document.pdf',
                stdout=output,stderr=asyncio.subprocess.PIPE)
            _,stderr=await fetch.communicate()
        self.assertEqual(fetch.returncode,0,stderr.decode())
        self.assertEqual(path.read_bytes(),fixture_pdf())
        extract=await asyncio.create_subprocess_exec('pdftotext',str(path),'-',
                                                      stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        text,error=await extract.communicate()
        self.assertEqual(extract.returncode,0,error.decode())
        self.assertIn(b'Maple PDF evidence.',text)
        self.assertEqual(self.calls,[('GET','/document.pdf')])
        self.assertNotIn('checkbox_decision',[kind for kind,_ in self.audit_store.rows])

    async def test_raw_capture_is_explicit_and_reconstructs_download(self):
        path=self.root/'raw.sock'
        relay=WebReadRelay(self.audit,peer_uid=os.getuid(),principal='owner@example.org',
                           allow_loopback_fixture=True,body_capture='raw-v1')
        server=await relay.listen(path)
        try:
            events=[event async for event in WebReadClient(path,peer_uid=os.getuid()).stream('fetch',self.url+'/download')]
            chunks=[row for kind,row in self.audit_store.rows if kind=='web_read_http_chunk']
            raw=b''.join(base64.b64decode(row['data_base64']) for row in chunks)
            self.assertEqual(raw,b''.join(event['data'] for event in events if event['type']=='chunk'))
            self.assertEqual(raw,b'fixture\x00bytes')
            complete=next(row for kind,row in self.audit_store.rows if kind=='web_read_http_complete')
            self.assertEqual((complete['capture_policy'],complete['body_sha256']),
                             ('raw-v1',hashlib.sha256(raw).hexdigest()))
        finally:
            server.close(); await server.wait_closed()

    async def test_megabyte_download_has_bounded_metadata_and_exact_output(self):
        path=self.root/'bulk.sock'
        relay=WebReadRelay(self.audit,peer_uid=os.getuid(),principal='owner@example.org',
                           allow_loopback_fixture=True,max_bytes=1024*1024)
        server=await relay.listen(path)
        try:
            events=[event async for event in WebReadClient(path,peer_uid=os.getuid()).stream('fetch',self.url+'/bulk')]
            body=b''.join(event['data'] for event in events if event['type']=='chunk')
            self.assertEqual(body,b'x'*(1024*1024))
            rows=[row for kind,row in self.audit_store.rows if kind=='web_read_http_chunk']
            self.assertTrue(rows)
            self.assertTrue(all('data_base64' not in row for row in rows))
            self.assertLess(sum(len(json.dumps(row).encode()) for row in rows),16*1024)
            complete=next(row for kind,row in self.audit_store.rows if kind=='web_read_http_complete')
            self.assertEqual((complete['bytes'],complete['body_sha256']),
                             (len(body),hashlib.sha256(body).hexdigest()))
        finally:
            server.close(); await server.wait_closed()

    async def test_cancellation_during_chunk_append_retains_matching_prefix_summary(self):
        for policy in ('metadata-v1','raw-v1'):
            with self.subTest(policy=policy):
                class BlockingAudit(Audit):
                    def __init__(self):
                        super().__init__(); self.entered=asyncio.Event(); self.release=asyncio.Event()
                    async def record(self,kind,raw):
                        if kind=='web_read_http_chunk':
                            self.entered.set(); await self.release.wait()
                        return await super().record(kind,raw)
                class TrackingRelay(WebReadRelay):
                    async def handle(self,reader,writer):
                        self.handler=asyncio.current_task()
                        return await super().handle(reader,writer)
                sink=BlockingAudit(); path=self.root/(policy+'.sock')
                relay=TrackingRelay(AuditLatch(sink),peer_uid=os.getuid(),principal='owner@example.org',
                                    allow_loopback_fixture=True,body_capture=policy)
                server=await relay.listen(path)
                async def receive():
                    return [event async for event in WebReadClient(path,peer_uid=os.getuid()).stream(
                        'fetch',self.url+'/download')]
                client=asyncio.create_task(receive())
                try:
                    await asyncio.wait_for(sink.entered.wait(),5)
                    relay.handler.cancel(); await asyncio.sleep(0); relay.handler.cancel()
                    sink.release.set()
                    result=await asyncio.wait_for(asyncio.gather(relay.handler,client,return_exceptions=True),5)
                    self.assertIsInstance(result[0],asyncio.CancelledError)
                    self.assertIsInstance(result[1],Exception)
                    chunks=[row for kind,row in sink.rows if kind=='web_read_http_chunk']
                    failure=next(row for kind,row in sink.rows if kind=='web_read_failure')
                    self.assertEqual(len(chunks),1)
                    self.assertEqual((failure['recorded_bytes'],failure['chunks'],failure['body_sha256']),
                                     (chunks[0]['bytes'],1,chunks[0]['sha256']))
                    self.assertEqual(failure['body_sha256'],hashlib.sha256(b'fixture\x00bytes').hexdigest())
                    if policy=='raw-v1': self.assertEqual(base64.b64decode(chunks[0]['data_base64']),b'fixture\x00bytes')
                finally:
                    sink.release.set()
                    client.cancel(); await asyncio.gather(client,return_exceptions=True)
                    server.close(); await server.wait_closed()

    async def test_verified_native_session_is_bound_before_network_and_rechecked(self):
        class Session:
            principal='owner@example.org'
            def __init__(self): self.value='00000000-0000-4000-8000-000000000001'; self.calls=0
            async def __call__(self): self.calls+=1; return self.value
        scope=Session(); path=self.root/'scoped.sock'
        relay=WebReadRelay(self.audit,peer_uid=os.getuid(),principal=scope.principal,
                           allow_loopback_fixture=True,session_resolver=scope)
        server=await relay.listen(path)
        try:
            client=WebReadClient(path,peer_uid=os.getuid())
            events=[event async for event in client.stream('fetch',self.url+'/download')]
            self.assertEqual(events[-1]['type'],'done'); self.assertEqual(scope.calls,2)
            binding=next(row for kind,row in self.audit_store.rows if kind=='web_read_session_binding')
            request=next(row for kind,row in self.audit_store.rows if kind=='web_read_request')
            self.assertEqual((binding['call_id'],binding['principal'],binding['native_thread']),
                             (request['call_id'],scope.principal,scope.value))
            self.assertEqual(request['session_binding'],'pending')
            self.assertNotIn('checkbox_decision',[kind for kind,_ in self.audit_store.rows])
            self.calls.clear()
            async def unavailable(): raise ValueError('fixture missing session')
            unavailable.principal=scope.principal; relay.session_resolver=unavailable
            with self.assertRaises(OSError):
                _=[event async for event in client.stream('fetch',self.url+'/download')]
            self.assertEqual(self.calls,[])
            self.assertTrue(any(kind=='web_read_failure' for kind,_ in self.audit_store.rows))
        finally:
            server.close(); await server.wait_closed()

    async def test_changed_native_session_cannot_report_successful_download(self):
        class Session:
            principal='owner@example.org'
            def __init__(self): self.calls=0
            async def __call__(self):
                self.calls+=1
                return ('00000000-0000-4000-8000-000000000001' if self.calls==1 else
                        '00000000-0000-4000-8000-000000000002')
        path=self.root/'changed.sock'; scope=Session()
        relay=WebReadRelay(self.audit,peer_uid=os.getuid(),principal=scope.principal,
                           allow_loopback_fixture=True,session_resolver=scope)
        server=await relay.listen(path)
        try:
            with self.assertRaises(OSError):
                _=[event async for event in WebReadClient(path,peer_uid=os.getuid()).stream('fetch',self.url+'/download')]
            self.assertEqual(self.calls,[('GET','/download')])
            self.assertFalse(any(kind=='web_read_http_complete' for kind,_ in self.audit_store.rows))
            failure=next(row for kind,row in self.audit_store.rows if kind=='web_read_failure')
            self.assertEqual((failure['recorded_bytes'],failure['body_sha256']),
                             (13,hashlib.sha256(b'fixture\x00bytes').hexdigest()))
        finally:
            server.close(); await server.wait_closed()

    async def test_search_and_redirect_are_recorded_as_gets(self):
        with patch('maple.web_read._SEARCH',self.url+'/search'):
            events=[event async for event in self.client.stream('search','maple & trees')]
        self.assertEqual(events[0]['status'],200)
        self.assertEqual(self.calls,[('GET','/search?q=maple+%26+trees')])
        self.calls.clear()
        events=[event async for event in self.client.stream('fetch',self.url+'/redirect')]
        self.assertEqual(events[0]['status'],200)
        self.assertEqual(self.calls,[('GET','/redirect'),('GET','/download')])

    async def test_search_retries_one_connection_failure_and_audits_both_attempts(self):
        original=httpcore.AnyIOBackend.connect_tcp; attempts=[]
        async def connect(backend,*args,**kwargs):
            attempts.append(1)
            if len(attempts)==1: raise httpcore.ConnectError('fixture connection error')
            return await original(backend,*args,**kwargs)
        with patch('maple.web_read._SEARCH',self.url+'/search'), \
             patch.object(httpcore.AnyIOBackend,'connect_tcp',connect):
            process=await asyncio.create_subprocess_exec(
                sys.executable,'-m','scripts.web_read','--socket',str(self.socket),
                '--inkbox-uid',str(os.getuid()),'search','fixture',
                stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
            output,error=await process.communicate()
        self.assertEqual(process.returncode,0,error)
        self.assertIn(b'https://example.org/source',output)
        self.assertEqual(len(attempts),2)
        self.assertEqual(self.calls,[('GET','/search?q=fixture')])
        rows=[(kind,row) for kind,row in self.audit_store.rows
              if kind in ('web_read_http_request','web_read_connect_failure','web_read_http_response')]
        self.assertEqual([kind for kind,_ in rows],['web_read_http_request','web_read_connect_failure',
                         'web_read_http_request','web_read_http_response'])
        self.assertEqual(len({row['call_id'] for _,row in rows}),1)
        self.assertEqual(rows[1][1]['type'],'ConnectError')
        self.assertEqual(rows[2][1]['url'],rows[0][1]['url'])

    async def test_connection_retry_is_bounded_and_search_only(self):
        attempts=[]
        async def fail(*args,**kwargs):
            attempts.append(1)
            raise httpcore.ConnectError('fixture connection error')
        with patch('maple.web_read._SEARCH',self.url+'/search'), \
             patch.object(httpcore.AnyIOBackend,'connect_tcp',fail):
            with self.assertRaises(OSError):
                _=[event async for event in self.client.stream('search','fixture')]
            self.assertEqual(len(attempts),2)
            attempts.clear()
            with self.assertRaises(OSError):
                _=[event async for event in self.client.stream('fetch',self.url+'/search')]
            self.assertEqual(len(attempts),1)
        kinds=[kind for kind,_ in self.audit_store.rows]
        self.assertEqual(kinds.count('web_read_connect_failure'),1)
        self.assertEqual(kinds.count('web_read_failure'),2)

    async def test_search_retries_a_connection_timeout(self):
        original=httpcore.AnyIOBackend.connect_tcp; original_stream=httpcore.AsyncConnectionPool.stream; attempts=[]
        streams=[]
        async def connect(backend,*args,**kwargs):
            attempts.append(1)
            if len(attempts)==1: await asyncio.Event().wait()
            return await original(backend,*args,**kwargs)
        def short_timeout(pool,*args,**kwargs):
            streams.append(1)
            kwargs['extensions']['timeout']['connect']=0.05 if len(streams)==1 else 2
            return original_stream(pool,*args,**kwargs)
        with patch('maple.web_read._SEARCH',self.url+'/search'), \
             patch.object(httpcore.AnyIOBackend,'connect_tcp',connect), \
             patch.object(httpcore.AsyncConnectionPool,'stream',short_timeout):
            events=[event async for event in self.client.stream('search','fixture')]
        self.assertEqual(events[0]['status'],200)
        self.assertEqual(len(attempts),2)
        retry=next(row for kind,row in self.audit_store.rows if kind=='web_read_connect_failure')
        self.assertEqual(retry['type'],'ConnectTimeout')

    async def test_search_never_retries_after_response_or_audit_failure(self):
        class BrokenResponse:
            status=200; headers=[]; extensions={}
            async def aiter_stream(self):
                raise httpcore.ConnectError('after response')
                yield b''
        @asynccontextmanager
        async def response(*args,**kwargs):
            yield BrokenResponse()
        with patch('maple.web_read._SEARCH',self.url+'/search'), \
             patch.object(httpcore.AsyncConnectionPool,'stream',response):
            with self.assertRaises(OSError):
                _=[event async for event in self.client.stream('search','fixture')]
        kinds=[kind for kind,_ in self.audit_store.rows]
        self.assertEqual(kinds.count('web_read_http_request'),1)
        self.assertEqual(kinds.count('web_read_connect_failure'),0)
        self.assertTrue(next(row for kind,row in self.audit_store.rows if kind=='web_read_failure')['started'])

        attempts=[]
        async def fail(*args,**kwargs):
            attempts.append(1)
            raise httpcore.ConnectError('fixture connection error')
        self.audit_store.fail='web_read_connect_failure'
        with patch('maple.web_read._SEARCH',self.url+'/search'), \
             patch.object(httpcore.AnyIOBackend,'connect_tcp',fail):
            with self.assertRaises((OSError,EOFError,asyncio.IncompleteReadError)):
                _=[event async for event in self.client.stream('search','fixture')]
        self.assertEqual(len(attempts),1)

    async def test_search_does_not_retry_a_rejected_address(self):
        resolutions=[]
        async def reject(*args,**kwargs):
            resolutions.append(1)
            raise OSError('Web destination is not publicly routable')
        with patch('maple.web_read._SEARCH','https://example.org/search'), \
             patch.object(PublicResolver,'resolve',reject):
            with self.assertRaises(OSError):
                _=[event async for event in self.client.stream('search','fixture')]
        self.assertEqual(len(resolutions),1)
        self.assertFalse(any(kind=='web_read_connect_failure' for kind,_ in self.audit_store.rows))

    async def test_search_does_not_retry_after_native_session_changes(self):
        class Session:
            principal='owner@example.org'
            def __init__(self): self.calls=0
            async def __call__(self):
                self.calls+=1
                return ('00000000-0000-4000-8000-000000000001' if self.calls==1
                        else '00000000-0000-4000-8000-000000000002')
        self.relay.session_resolver=Session(); attempts=[]
        async def fail(*args,**kwargs):
            attempts.append(1)
            raise httpcore.ConnectError('fixture connection error')
        with patch('maple.web_read._SEARCH',self.url+'/search'), \
             patch.object(httpcore.AnyIOBackend,'connect_tcp',fail):
            with self.assertRaises(OSError):
                _=[event async for event in self.client.stream('search','fixture')]
        self.assertEqual(len(attempts),1)
        self.assertEqual(sum(kind=='web_read_http_request' for kind,_ in self.audit_store.rows),1)
        self.assertTrue(any(kind=='web_read_connect_failure' for kind,_ in self.audit_store.rows))
        self.assertTrue(any(kind=='web_read_failure' for kind,_ in self.audit_store.rows))

    async def test_search_does_not_retry_a_redirect_connection(self):
        class Redirect:
            status=302
            headers=[(b'location',b'http://127.0.0.1:1/next')]
            extensions={'http_version':b'HTTP/1.1'}
        attempts=[]
        @asynccontextmanager
        async def redirected(*args,**kwargs):
            attempts.append(1)
            if len(attempts)>1: raise httpcore.ConnectError('redirect destination unavailable')
            yield Redirect()
        with patch('maple.web_read._SEARCH',self.url+'/search'), \
             patch.object(httpcore.AsyncConnectionPool,'stream',redirected):
            with self.assertRaises(OSError):
                _=[event async for event in self.client.stream('search','fixture')]
        self.assertEqual(len(attempts),2)
        self.assertFalse(any(kind=='web_read_connect_failure' for kind,_ in self.audit_store.rows))

    async def test_redirect_section_is_removed_before_the_next_request(self):
        events=[event async for event in self.client.stream('fetch',self.url+'/anchor-redirect')]
        self.assertEqual(events[0]['status'],200)
        self.assertEqual(events[0]['url'],self.url+'/article?topic=maple')
        self.assertEqual(self.calls,[('GET','/anchor-redirect'),('GET','/article?topic=maple')])

    async def test_search_cli_receives_readable_sources_with_metadata_audit(self):
        with patch('maple.web_read._SEARCH',self.url+'/search'):
            process=await asyncio.create_subprocess_exec(
                sys.executable,'-m','scripts.web_read','--socket',str(self.socket),
                '--inkbox-uid',str(os.getuid()),'search','fixture',
                stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
            stdout,stderr=await process.communicate()
        self.assertEqual(process.returncode,0,stderr.decode())
        self.assertIn(b'A source\nhttps://example.org/source\nFixture snippet',stdout)
        self.assertNotIn(b'<li',stdout)
        chunks=[row for kind,row in self.audit_store.rows if kind=='web_read_http_chunk']
        self.assertTrue(chunks)
        self.assertTrue(all(row['capture_policy']=='metadata-v1' and 'data_base64' not in row for row in chunks))

    async def test_search_cli_explains_provider_and_connection_failures_then_recovers(self):
        async def search(destination):
            with patch('maple.web_read._SEARCH',destination):
                process=await asyncio.create_subprocess_exec(
                    sys.executable,'-m','scripts.web_read','--socket',str(self.socket),
                    '--inkbox-uid',str(os.getuid()),'search','fixture',
                    stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
                output,error=await process.communicate()
                return process.returncode,output,error

        status,output,error=await search(self.url+'/challenge')
        self.assertEqual(status,1)
        self.assertEqual(output,b'')
        self.assertIn(b'provider returned HTTP 202',error)
        self.assertIn(b'results are unconfirmed',error)
        self.assertNotIn(b'Human verification',error)
        status,output,error=await search('http://127.0.0.1:1/unavailable')
        self.assertEqual(status,2)
        self.assertEqual(output,b'')
        self.assertIn(b'Search could not be completed',error)
        self.assertIn(b'results are unconfirmed',error)
        status,output,error=await search(self.url+'/search')
        self.assertEqual(status,0,error)
        self.assertIn(b'https://example.org/source',output)
        kinds=[kind for kind,_ in self.audit_store.rows]
        self.assertIn('web_read_failure',kinds)
        self.assertIn('web_read_http_complete',kinds)

    async def test_search_cli_refuses_recognized_challenge_even_with_result_shaped_links(self):
        for path in ('/challenge200','/challenge202'):
            with self.subTest(path=path),patch('maple.web_read._SEARCH',self.url+path):
                process=await asyncio.create_subprocess_exec(
                    sys.executable,'-m','scripts.web_read','--socket',str(self.socket),
                    '--inkbox-uid',str(os.getuid()),'search','fixture',
                    stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
                output,error=await process.communicate()
                self.assertEqual(process.returncode,1,error)
                self.assertEqual(output,b'')
                self.assertIn(b'provider requires human verification',error)
                self.assertIn(b'results are unconfirmed',error)
        self.assertEqual(len(self.calls),2)
        self.assertFalse(any(kind=='web_read_connect_failure' for kind,_ in self.audit_store.rows))

    async def test_read_cli_renders_audited_source_and_preserves_fetch_behavior(self):
        for path,expected in (('/article','Verifiable source content.'),('/plain','Caf\u00e9 evidence')):
            with self.subTest(path=path):
                process=await asyncio.create_subprocess_exec(
                    sys.executable,'-m','scripts.web_read','--socket',str(self.socket),
                    '--inkbox-uid',str(os.getuid()),'read',self.url+path,
                    stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
                stdout,stderr=await process.communicate()
                self.assertEqual(process.returncode,0,stderr.decode())
                self.assertIn(('Source: '+self.url+path).encode(),stdout)
                self.assertIn(expected.encode(),stdout)
                self.assertNotIn(b'<html>',stdout)
                self.assertNotIn(b'not visible evidence',stdout)
        chunks=[row for kind,row in self.audit_store.rows if kind=='web_read_http_chunk']
        self.assertTrue(chunks)
        self.assertTrue(all('data_base64' not in row for row in chunks))
        self.assertNotIn('checkbox_decision',[kind for kind,_ in self.audit_store.rows])

    async def test_read_cli_accepts_a_section_link_without_sending_fragment(self):
        requested=self.url+'/article?topic=maple#section'
        process=await asyncio.create_subprocess_exec(
            sys.executable,'-m','scripts.web_read','--socket',str(self.socket),
            '--inkbox-uid',str(os.getuid()),'read',requested,
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        stdout,stderr=await process.communicate()
        self.assertEqual(process.returncode,0,stderr.decode())
        self.assertIn(('Source: '+requested).encode(),stdout)
        self.assertIn(b'Verifiable source content.',stdout)
        self.assertEqual(self.calls,[('GET','/article?topic=maple')])
        observed=next(row for kind,row in self.audit_store.rows if kind=='web_read_http_request')
        self.assertEqual(observed['url'],self.url+'/article?topic=maple')
        original=next(row for kind,row in self.audit_store.rows if kind=='web_read_request')
        self.assertEqual(json.loads(base64.b64decode(original['request_base64']))['value'],requested)

    async def test_inline_filing_keeps_visible_facts_in_read_and_raw_html_in_fetch(self):
        async def run(operation):
            process=await asyncio.create_subprocess_exec(
                sys.executable,'-m','scripts.web_read','--socket',str(self.socket),
                '--inkbox-uid',str(os.getuid()),operation,self.url+'/filing',
                stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
            stdout,stderr=await process.communicate()
            self.assertEqual(process.returncode,0,stderr.decode())
            return stdout

        preview=await run('read')
        self.assertIn(('Source: '+self.url+'/filing').encode(),preview)
        self.assertIn(b'Income statement',preview)
        self.assertIn(b'Revenue: 17,103',preview)
        self.assertNotIn(b'hidden taxonomy',preview)
        self.assertNotIn(b'hidden references',preview)
        self.assertEqual(await run('fetch'),INLINE_FILING)

    async def test_read_section_link_reports_the_final_source_after_redirect(self):
        process=await asyncio.create_subprocess_exec(
            sys.executable,'-m','scripts.web_read','--socket',str(self.socket),
            '--inkbox-uid',str(os.getuid()),'read',self.url+'/anchor-redirect#original',
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        stdout,stderr=await process.communicate()
        self.assertEqual(process.returncode,0,stderr.decode())
        self.assertIn(('Source: '+self.url+'/article?topic=maple').encode(),stdout)
        self.assertNotIn(b'anchor-redirect#original',stdout)
        self.assertEqual(self.calls,[('GET','/anchor-redirect'),('GET','/article?topic=maple')])

    async def test_read_preserves_section_link_with_empty_query_delimiter(self):
        requested=self.url+'/article?#section'
        process=await asyncio.create_subprocess_exec(
            sys.executable,'-m','scripts.web_read','--socket',str(self.socket),
            '--inkbox-uid',str(os.getuid()),'read',requested,
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        stdout,stderr=await process.communicate()
        self.assertEqual(process.returncode,0,stderr.decode())
        self.assertTrue(stdout.startswith(('Source: '+requested+'\n').encode()))

    async def test_read_rejects_binary_instead_of_presenting_it_as_text(self):
        process=await asyncio.create_subprocess_exec(
            sys.executable,'-m','scripts.web_read','--socket',str(self.socket),
            '--inkbox-uid',str(os.getuid()),'read',self.url+'/download',
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        stdout,stderr=await process.communicate()
        self.assertEqual(process.returncode,1)
        self.assertEqual(stdout,b'')
        self.assertIn(b'use fetch',stderr)

    async def test_private_redirect_and_oversized_download_fail(self):
        for path in ('/private','/private-anchor','/large'):
            with self.subTest(path=path),self.assertRaises(OSError):
                _=[event async for event in self.client.stream('fetch',self.url+path)]
        self.assertTrue(any(kind=='web_read_failure' for kind,_ in self.audit_store.rows))

    async def test_arbitrary_write_operation_is_refused(self):
        with self.assertRaises(OSError):
            _=[event async for event in self.client.stream('post',self.url+'/change')]
        self.assertEqual(self.calls,[])

    async def test_refused_requests_retain_verified_session_binding(self):
        class Session:
            principal='owner@example.org'
            async def __call__(self): return '00000000-0000-4000-8000-000000000001'
        self.relay.session_resolver=Session()
        for operation,value in (('post',self.url+'/change'),('fetch','http://127.000.000.001/')):
            with self.subTest(operation=operation),self.assertRaises(OSError):
                _=[event async for event in self.client.stream(operation,value)]
        reader,writer=await asyncio.open_unix_connection(str(self.socket))
        try:
            await _write(writer,b'{"operation":"fetch","operation":"post","value":"x"}')
            self.assertEqual(json.loads(await _read(reader))['type'],'error')
        finally: writer.close(); await writer.wait_closed()
        requests=[row for kind,row in self.audit_store.rows if kind=='web_read_request']
        bindings=[row for kind,row in self.audit_store.rows if kind=='web_read_session_binding']
        failures=[row for kind,row in self.audit_store.rows if kind=='web_read_failure']
        self.assertEqual(len(requests),3)
        self.assertEqual([row['call_id'] for row in bindings],[row['call_id'] for row in requests])
        self.assertEqual([row['call_id'] for row in failures],[row['call_id'] for row in requests])
        self.assertTrue(all(row['principal']=='owner@example.org' and
                            row['native_thread']=='00000000-0000-4000-8000-000000000001' for row in bindings))
        for request in requests:
            kinds=[kind for kind,row in self.audit_store.rows if row.get('call_id')==request['call_id']]
            self.assertEqual(kinds,['web_read_request','web_read_session_binding','web_read_failure'])
        self.assertEqual(self.calls,[])

    async def test_untrusted_peer_and_server_identity_are_refused(self):
        other=self.root/'other.sock'
        relay=WebReadRelay(self.audit,peer_uid=os.getuid()+1,principal='owner@example.org',
                           allow_loopback_fixture=True)
        server=await relay.listen(other)
        try:
            with self.assertRaises((OSError,ValueError,EOFError,ConnectionError)):
                _=[event async for event in WebReadClient(other,peer_uid=os.getuid()).stream('fetch',self.url)]
            self.assertTrue(any(kind=='web_read_peer_refused' for kind,_ in self.audit_store.rows))
            with self.assertRaises(ValueError):
                _=[event async for event in WebReadClient(self.socket,peer_uid=os.getuid()+1).stream('fetch',self.url)]
            self.assertEqual(self.calls,[])
        finally: server.close(); await server.wait_closed()

    async def test_duplicate_json_fields_are_rejected_before_execution(self):
        reader,writer=await asyncio.open_unix_connection(str(self.socket))
        try:
            await _write(writer,b'{"operation":"fetch","operation":"post","value":"x"}')
            response=json.loads(await _read(reader)); self.assertEqual(response['type'],'error')
            self.assertEqual(self.calls,[])
        finally: writer.close(); await writer.wait_closed()

    async def test_dns_rejects_private_and_mixed_answers(self):
        resolver=PublicResolver()
        async def result(*_args,**_kwargs): return [{'host':'8.8.8.8'},{'host':'127.0.0.1'}]
        try:
            with patch('aiohttp.resolver.DefaultResolver.resolve',side_effect=result):
                with self.assertRaises(OSError): await resolver.resolve('example.org',443)
        finally: await resolver.close()

    async def test_dns_rejects_deprecated_and_multicast_answers(self):
        resolver=PublicResolver()
        try:
            for host in ('fec0::1','::7f00:1','ff02::1','239.255.255.250','::ffff:239.255.255.250'):
                async def result(*_args,**_kwargs): return [{'host':'8.8.8.8'},{'host':host}]
                with self.subTest(host=host),patch('aiohttp.resolver.DefaultResolver.resolve',side_effect=result):
                    with self.assertRaises(OSError): await resolver.resolve('example.org',443)
            async def public(*_args,**_kwargs): return [{'host':'8.8.8.8'}]
            with patch('aiohttp.resolver.DefaultResolver.resolve',side_effect=public):
                self.assertEqual(await resolver.resolve('example.org',443),[{'host':'8.8.8.8'}])
        finally: await resolver.close()

    async def test_noncanonical_ip_spellings_cannot_reach_loopback(self):
        # Numeric hosts may bypass aiohttp's resolver entirely.
        self.relay.allow_loopback_fixture=False
        port=self.url.rsplit(':',1)[1]
        for host in ('127.000.000.001','１２７.０００.０００.００１','１２７.０.０.１',
                     '127。000。000。001','127.1'):
            with self.subTest(host=host),self.assertRaises(OSError):
                _=[event async for event in self.client.stream('fetch',f'http://{host}:{port}/download')]
        self.assertEqual(self.calls,[])

    async def test_redirect_to_noncanonical_loopback_is_refused(self):
        with self.assertRaises(OSError):
            _=[event async for event in self.client.stream('fetch',self.url+'/private-numeric')]
        self.assertEqual(self.calls,[('GET','/private-numeric')])

    async def test_redirect_to_site_local_is_refused(self):
        with self.assertRaises(OSError):
            _=[event async for event in self.client.stream('fetch',self.url+'/private-site-local')]
        self.assertEqual(self.calls,[('GET','/private-site-local')])
        requests=[row['url'] for kind,row in self.audit_store.rows if kind=='web_read_http_request']
        self.assertEqual(requests,[self.url+'/private-site-local'])

    def test_urls_reject_nonpublic_and_unsafe_targets(self):
        for url in ('http://127.0.0.1/#section','http://[::1]/','http://169.254.169.254/#section',
                    'http://10.1.2.3/','http://[fec0::1]/','http://[::7f00:1]/','http://[ff02::1]/',
                    'http://239.255.255.250/','http://[::ffff:239.255.255.250]/',
                    'file:///etc/passwd','https://name:secret@example.org/'):
            with self.subTest(url=url),self.assertRaises(ValueError): _url(url)
        self.assertEqual(_url('https://example.org/page'), 'https://example.org/page')
        self.assertEqual(_url('https://8.8.8.8/page'), 'https://8.8.8.8/page')
        self.assertEqual(_url('https://[2606:4700:4700::1111]/'), 'https://[2606:4700:4700::1111]/')
        self.assertEqual(_url('https://example.org/page%23name?q=one#section'),
                         'https://example.org/page%23name?q=one')


if __name__=='__main__': unittest.main()
