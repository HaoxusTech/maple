"""Exercise the restricted gateway over real Unix and HTTP fixture sockets."""

import asyncio
import base64
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from aiohttp import web

from maple.checkbox_model import CheckBoxModel
from maple.governor_gateway import GatewayError, GovernorGateway, GovernorGatewayClient
from maple.mediation import Mediator
from test_checkbox_model import Executor, Loader, provider


class Audit:
    def __init__(self):
        self.rows = []
        self.fail = None

    async def record(self, kind, raw):
        if kind == self.fail:
            raise OSError("fixture audit failure")
        self.rows.append((kind, json.loads(raw)))


@unittest.skipUnless(hasattr(asyncio, "start_unix_server") and hasattr(os, "getuid"), "Linux Unix sockets required")
class GatewayTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = self.enterContext(tempfile.TemporaryDirectory())
        self.path = str(Path(self.temporary) / "gateway.sock")
        self.audit, self.received = Audit(), []
        self.status, self.reply = 200, provider()
        self.mode = "normal"
        self.partial_sent = asyncio.Event()
        self.release = asyncio.Event()
        self.handlers = set()

        async def endpoint(request):
            self.received.append((await request.read(), request.headers.get("Authorization")))
            if self.status == 302:
                raise web.HTTPFound("/redirected")
            response = web.StreamResponse(status=self.status)
            if self.mode == "disconnect":
                response.content_length = 1000
            await response.prepare(request)
            await response.write(self.reply[:10])
            self.partial_sent.set()
            if self.mode == "disconnect":
                request.transport.abort()
                return response
            if self.mode == "wait":
                await self.release.wait()
                return response
            await asyncio.sleep(0.01)
            await response.write(self.reply[10:])
            await response.write_eof()
            return response

        async def redirected(request):
            self.fail("The gateway followed a redirect")

        app = web.Application()
        app.router.add_post("/v1/chat/completions", endpoint)
        app.router.add_post("/redirected", redirected)
        self.runner = web.AppRunner(app)
        await self.runner.setup()
        site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await site.start()
        self.endpoint = "http://127.0.0.1:%d/v1/chat/completions" % site._server.sockets[0].getsockname()[1]
        self.gateway = GovernorGateway(self.audit, model="fixture/model", endpoint=self.endpoint,
                                       peer_uid=os.getuid(), token="fixture-secret", allow_loopback_fixture=True)
        original_handle = self.gateway.handle

        async def track(reader, writer):
            task = asyncio.current_task()
            self.handlers.add(task)
            try:
                await original_handle(reader, writer)
            finally:
                self.handlers.discard(task)

        self.gateway.handle = track
        self.server = await self.gateway.listen(self.path)
        self.client = GovernorGatewayClient(self.path)
        self.executor = Executor()

    async def asyncTearDown(self):
        self.release.set()
        self.server.close()
        await self.server.wait_closed()
        if self.handlers:
            await asyncio.gather(*self.handlers, return_exceptions=True)
        await self.runner.cleanup()

    async def send(self):
        checkbox = CheckBoxModel(self.client, self.audit, model="fixture/model")
        return await Mediator(self.audit, Loader(self.audit), checkbox, self.executor).handle(
            principal="owner@example.org", request=b"fixture request", justification=b"fixture reason")

    async def test_actual_socket_gateway_records_exact_exchange_and_permits(self):
        result = await self.send()
        self.assertTrue(result.decision)
        self.assertEqual(len(self.executor.calls), 1)
        self.assertEqual(self.received[0][1], "Bearer fixture-secret")
        entries = {kind: row for kind, row in self.audit.rows if kind.startswith("gateway_")}
        self.assertEqual(base64.b64decode(entries["gateway_model_request"]["raw_base64"]), self.received[0][0])
        self.assertEqual(base64.b64decode(entries["gateway_model_response"]["raw_base64"]), self.reply)
        self.assertEqual(entries["gateway_model_request"]["call_id"], entries["gateway_model_response"]["call_id"])
        self.assertNotIn("fixture-secret", repr(self.audit.rows))

    async def test_arbitrary_requests_and_wrong_peer_never_reach_model(self):
        with self.assertRaises(GatewayError):
            await self.client.complete(b'{"model":"fixture/model","tools":[]}')
        self.gateway.peer_uid = os.getuid() + 1
        result = await self.send()
        self.assertFalse(result.decision)
        self.assertEqual(self.received, [])
        self.assertEqual(self.executor.calls, [])

    async def test_client_checks_gateway_uid_before_disclosing_request(self):
        self.client = GovernorGatewayClient(self.path, peer_uid=os.getuid()+1)
        self.assertFalse((await self.send()).decision)
        self.assertEqual(self.received, [])
        self.assertFalse(any(kind == 'gateway_model_request' for kind, _ in self.audit.rows))
        self.client = GovernorGatewayClient(self.path, peer_uid=os.getuid())
        self.assertTrue((await self.send()).decision)

    async def test_audit_failure_and_redirect_fail_closed(self):
        self.audit.fail = "gateway_model_request"
        self.assertFalse((await self.send()).decision)
        self.assertEqual(self.received, [])
        self.audit.fail = "gateway_model_response"
        self.assertFalse((await self.send()).decision)
        self.audit.fail = None
        self.status = 302
        self.assertFalse((await self.send()).decision)
        self.assertEqual(len(self.received), 2)
        self.assertEqual(self.executor.calls, [])

    async def test_network_endpoint_requires_tls_except_explicit_fixture(self):
        with self.assertRaises(ValueError):
            GovernorGateway(self.audit, model="fixture/model", endpoint=self.endpoint, peer_uid=os.getuid())
        with self.assertRaises(ValueError):
            GovernorGateway(self.audit, model="fixture/model", endpoint="http://example.com/v1/chat/completions",
                            peer_uid=os.getuid(), allow_loopback_fixture=True)

    async def test_reasoning_and_unknown_response_fields_never_reach_audit_or_effect(self):
        marker=b'fixture-hidden-reasoning'
        for response,expected in ((provider(reasoning_content=marker.decode()),'gateway_model_response_excluded'),
                         (json.dumps({'choices':[],'unknown':marker.decode()}).encode(),'gateway_model_response_unclassified')):
            self.audit.rows.clear(); self.reply=response
            self.assertFalse((await self.send()).decision)
            self.assertTrue(any(kind==expected for kind,_ in self.audit.rows))
            self.assertFalse(any(kind=='gateway_model_response' for kind,_ in self.audit.rows))
            if expected=='gateway_model_response_excluded':
                row=next(row for kind,row in self.audit.rows if kind==expected)
                start,end=row['excluded_start'],row['excluded_end']
                self.assertEqual(base64.b64decode(row['prefix_base64']),response[:start])
                self.assertEqual(base64.b64decode(row['suffix_base64']),response[end:])
                self.assertEqual(json.loads(response[start:end]),marker.decode())
            for _,row in self.audit.rows:
                self.assertNotIn(marker.decode(),json.dumps(row))
                if 'raw_base64' in row: self.assertNotIn(marker,base64.b64decode(row['raw_base64']))
                for key in ('prefix_base64','suffix_base64'):
                    if key in row: self.assertNotIn(marker,base64.b64decode(row[key]))
        self.assertEqual(self.executor.calls,[])

    async def test_interrupted_reasoning_prefix_is_not_recorded(self):
        self.reply=b'private-42'+provider(); self.mode='disconnect'
        self.assertFalse((await self.send()).decision)
        rows=[row for kind,row in self.audit.rows if kind=='gateway_model_response_partial']
        self.assertEqual(len(rows),1); self.assertEqual(rows[0]['bytes'],10)
        self.assertNotIn('raw_base64',rows[0]); self.assertNotIn('private-42',json.dumps(self.audit.rows))
        self.assertEqual(self.executor.calls,[])

    async def test_interrupted_responses_record_status_and_size_without_raw_prefix(self):
        for mode in ("disconnect", "timeout", "cancellation"):
            self.audit.rows.clear()
            self.partial_sent.clear()
            self.release.clear()
            self.mode = "disconnect" if mode == "disconnect" else "wait"
            with patch("maple.governor_gateway._TIMEOUT", 0.3 if mode == "timeout" else 5):
                task = asyncio.create_task(self.send())
                await asyncio.wait_for(self.partial_sent.wait(), 2)
                if mode == "cancellation":
                    # Cancel the gateway handler, not just its client.
                    await asyncio.sleep(0.05)
                    for handler in tuple(self.handlers):
                        handler.cancel()
                await asyncio.wait_for(task, 2)
                if self.handlers:
                    await asyncio.gather(*self.handlers, return_exceptions=True)
            partial = [row for kind, row in self.audit.rows if kind == "gateway_model_response_partial"]
            self.assertEqual(len(partial), 1, mode)
            self.assertEqual(partial[0]["status"], 200)
            self.assertEqual(partial[0]["bytes"], len(self.reply[:10]))
            self.assertNotIn("raw_base64",partial[0])
            self.assertEqual(self.executor.calls, [])
            self.release.set()


if __name__ == "__main__":
    unittest.main()
