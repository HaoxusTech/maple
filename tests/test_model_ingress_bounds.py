"""Oversized model metadata must not disable the shared audit path."""

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

from aiohttp import web

from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditClient, CheckBoxAuditServer
from maple.governed_model import GovernedModel
from maple.mediation import EffectUncertain
from maple.model_relay import ModelRelay, ModelRelayClient
from test_mediation import CheckBox, Loader


class AuditSink:
    def __init__(self):
        self.rows, self.fail_on = [], None

    async def record(self, kind, raw):
        value = json.loads(raw)
        if kind == 'checkbox_observation' and value['kind'] == self.fail_on:
            raise OSError('fixture audit failure')
        self.rows.append((kind, value))
        return len(self.rows)


@unittest.skipUnless(hasattr(asyncio, 'start_unix_server'), 'Unix sockets required')
class ModelIngressBoundsTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.sink = AuditSink()
        self.audit_server = await CheckBoxAuditServer(
            AuditLatch(self.sink), peer_uid=os.getuid()).listen(self.root / 'audit.sock')
        self.audit = AuditLatch(CheckBoxAuditClient(self.root / 'audit.sock', peer_uid=os.getuid()))
        self.checkbox, self.calls = CheckBox(), []

        async def provider(request):
            self.calls.append(await request.read())
            return web.json_response({'status': 'completed', 'output': []})

        app = web.Application()
        app.router.add_post('/v1/responses', provider)
        self.runner = web.AppRunner(app)
        await self.runner.setup()
        site = web.TCPSite(self.runner, '127.0.0.1', 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        model = GovernedModel(self.audit, Loader(self.audit), self.checkbox,
                              endpoint=f'http://127.0.0.1:{port}/v1/responses',
                              allow_loopback_fixture=True)
        self.relay = ModelRelay(model, self.audit, principal='owner@example.org')
        self.relay_server = await self.relay.listen(self.root / 'model.sock')
        self.client = ModelRelayClient(self.root / 'model.sock', peer_uid=os.getuid())

    async def asyncTearDown(self):
        self.relay_server.close()
        await self.relay_server.wait_closed()
        self.audit_server.close()
        await self.audit_server.wait_closed()
        await self.runner.cleanup()

    async def assert_rejected_without_disabling_audit(self, *, justification=b'', headers=()):
        try:
            events = [event async for event in self.client.stream(b'{}', justification, headers=headers)]
        finally:
            self.assertFalse(self.audit.failed, 'invalid metadata latched the shared audit writer')
        self.assertEqual(len(events), 1)
        self.assertIs(events[0]['decision'], False)
        self.assertFalse(self.audit.failed)
        self.assertEqual(self.checkbox.material, [])
        self.assertEqual(self.calls, [])

        observations = [json.loads(base64.b64decode(row['raw_base64']))
                        for kind, row in self.sink.rows
                        if kind == 'checkbox_observation' and row['kind'] == 'model_ingress']
        self.assertEqual(len(observations), 1)
        self.assertEqual(observations[0]['content'], 'omitted')
        self.assertEqual(observations[0]['justification_content'], 'omitted')
        self.assertEqual(observations[0]['headers'], 'omitted')
        self.assertEqual(observations[0]['headers_count'], len(headers))
        self.assertEqual(observations[0]['justification_bytes'], len(justification))
        self.assertEqual(observations[0]['justification_sha256'], hashlib.sha256(justification).hexdigest())

        accepted = [event async for event in self.client.stream(b'{}')]
        self.assertEqual(accepted[-1]['type'], 'done')
        self.assertEqual(len(self.checkbox.material), 1)
        self.assertEqual(self.calls, [b'{}'])
        self.assertFalse(self.audit.failed)

    async def test_oversized_justification_is_rejected_before_audit_envelope(self):
        await self.assert_rejected_without_disabling_audit(justification=b'x' * 600000)

    async def test_oversized_headers_are_rejected_before_audit_envelope(self):
        await self.assert_rejected_without_disabling_audit(headers=(('X-Fixture', 'x' * 900000),))

    async def test_justification_just_above_limit_is_rejected(self):
        await self.assert_rejected_without_disabling_audit(justification=b'x' * 8193)

    async def test_headers_just_above_limit_are_rejected(self):
        await self.assert_rejected_without_disabling_audit(headers=(('X', 'x' * 65536),))

    async def test_metadata_at_limits_reaches_review_and_is_retained(self):
        self.checkbox.raw = b'{"decision":false,"explaination":"fixture denial","mutating":false}'
        headers = (('X', 'h' * 6551),) * 10 + (('Y', 'z' * 15),)
        justification = b'j' * 8192
        events = [event async for event in self.client.stream(b'{}', justification, headers=headers)]
        self.assertEqual(events[0]['reason'], 'fixture denial')
        self.assertEqual(self.checkbox.material[0].bound.justification, justification)
        self.assertEqual(json.loads(self.checkbox.material[0].bound.request)['headers'],
                         [list(pair) for pair in headers])
        observations = [json.loads(base64.b64decode(row['raw_base64']))
                        for kind, row in self.sink.rows
                        if kind == 'checkbox_observation' and row['kind'] == 'model_ingress']
        self.assertEqual(base64.b64decode(observations[0]['justification_base64']), justification)
        self.assertEqual(observations[0]['headers'], [list(pair) for pair in headers])
        self.assertFalse(self.audit.failed)
        self.assertEqual(self.calls, [])

    async def test_rejection_does_not_hide_an_audit_failure(self):
        self.sink.fail_on = 'model_ingress'
        with self.assertRaises(EffectUncertain):
            _ = [event async for event in self.client.stream(b'{}', b'x' * 8193)]
        self.assertTrue(self.audit.failed)
        self.assertEqual(self.checkbox.material, [])
        self.assertEqual(self.calls, [])


if __name__ == '__main__':
    unittest.main()
