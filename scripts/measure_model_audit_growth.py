"""Measure synthetic model-request audit rows through the current local transports.

Run with ``python3 -m scripts.measure_model_audit_growth`` in an isolated
environment. All inputs, policy, identity and provider responses are fixtures.
The reported byte counts are serialized audit values, not PostgreSQL disk use.
"""

import argparse
import asyncio
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import tempfile

from aiohttp import web

from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditClient, CheckBoxAuditServer
from maple.checkbox_transport import CheckBoxClient, CheckBoxServer
from maple.governed_model import GovernedModel
from maple.model_relay import ModelRelay, ModelRelayClient
from maple.rules_snapshot import RulesSnapshot


class CounterSink:
    """Count the serialized values received by the authoritative writer."""

    def __init__(self):
        self.sequence = 0
        self.bytes = Counter()
        self.records = 0

    async def record(self, kind, raw):
        self.sequence += 1
        self.records += 1
        value = json.loads(raw)
        if kind == 'checkbox_observation':
            kind += '/' + value['kind']
        self.bytes[kind] += len(raw)
        return self.sequence

    def reset(self):
        self.bytes.clear()
        self.records = 0


class FixturePolicy:
    def __init__(self, audit):
        self.audit = audit
        content = b'fixture policy'
        self.snapshot = RulesSnapshot('a'*40, 'b'*40, hashlib.sha256(content).hexdigest(), content)

    async def load_current(self):
        return self.snapshot


class MeasuringAuditClient(CheckBoxAuditClient):
    async def record(self, kind, raw):
        try:
            return await super().record(kind, raw)
        except ValueError as error:
            print(f'audit_rejected_kind={kind} raw={len(raw)} bytes error={error}')
            raise


class FixtureReviewer:
    def __init__(self):
        self.allow = True
        self.requests = []

    async def review(self, material):
        self.requests.append(json.loads(material.bound.request)['body'].encode())
        if self.allow:
            return b'{"decision":true,"explaination":"","mutating":false}'
        return b'{"decision":false,"explaination":"fixture denial","mutating":false}'


async def measure(*,model_audit_capture='metadata-v1'):
    sink = CounterSink()
    provider_calls = []
    async def provider(request):
        provider_calls.append(await request.read())
        return web.json_response({'id':'fixture','object':'response','status':'completed','output':[]})

    app = web.Application()
    app.router.add_post('/v1/responses', provider)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, '127.0.0.1', 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    servers = []
    try:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            audit_path = root/'audit.sock'
            servers.append(await CheckBoxAuditServer(AuditLatch(sink), peer_uid=os.getuid()).listen(audit_path))
            audit = AuditLatch(MeasuringAuditClient(audit_path, peer_uid=os.getuid()))
            reviewer = FixtureReviewer()
            checkbox_path = root/'checkbox.sock'
            servers.append(await CheckBoxServer(reviewer, FixturePolicy(audit), audit,
                                                peer_uid=os.getuid()).listen(checkbox_path))
            checkbox = CheckBoxClient(checkbox_path, audit, peer_uid=os.getuid())
            model = GovernedModel(audit, checkbox, checkbox, endpoint=f'http://127.0.0.1:{port}/v1/responses',
                                  allow_loopback_fixture=True,model_audit_capture=model_audit_capture)
            relay_path = root/'model.sock'
            servers.append(await ModelRelay(model, audit, principal='fixture@example.org').listen(relay_path))
            client = ModelRelayClient(relay_path, peer_uid=os.getuid())
            for size, allow in ((4096, True), (65536, True), (65536, False), (262144, True), (524288, True)):
                reviewer.allow = allow
                request = json.dumps({'input':'x'*size}, separators=(',', ':')).encode()
                before = len(provider_calls)
                sink.reset()
                try:
                    events = [event async for event in client.stream(request)]
                except Exception as error:
                    if size != 524288: raise
                    print(f'large request={len(request)} bytes unconfirmed={type(error).__name__} '
                          f'provider_calls={len(provider_calls)-before} audit_failed={audit.failed}')
                    continue
                if (not reviewer.requests or reviewer.requests[-1] != request
                        or allow and (events[-1].get('type') != 'done' or len(provider_calls) != before+1
                                      or provider_calls[-1] != request)
                        or not allow and (events[-1].get('decision') is not False or len(provider_calls) != before)):
                    raise RuntimeError('Synthetic model request did not produce the expected outcome')
                print(f'{"allowed" if allow else "denied"} request={len(request)} bytes '
                      f'audit_values={sum(sink.bytes.values())} bytes records={sink.records}')
                for kind, count in sink.bytes.most_common(6):
                    print(f'  {kind}: {count} bytes')
    finally:
        for server in servers:
            server.close()
            await server.wait_closed()
        await runner.cleanup()


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--model-audit-capture',choices=('metadata-v1','raw-v1'),default='metadata-v1')
    args=parser.parse_args()
    asyncio.run(measure(model_audit_capture=args.model_audit_capture))
