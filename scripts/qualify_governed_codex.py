"""Exercise the real Codex TUI through the governed model bridge with fixtures.

The justification header is supplied by this test's static configuration, not
authored by the agent. This does not qualify the owner-required justification
contract, real policy approval, hosted inference or deployed isolation.
"""

import argparse
import asyncio
import hashlib
import json
from pathlib import Path
import tempfile

from aiohttp import web

from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.governed_model import GovernedModel
from maple.live import NativeSession
from maple.model_http import ModelHTTP
from maple.model_relay import ModelRelay, ModelRelayClient
from maple.rules_snapshot import RulesSnapshot


async def qualify(binary):
    calls=asyncio.Queue()
    async def provider(request):
        await calls.put(await request.json())
        response=web.StreamResponse(headers={'Content-Type':'text/event-stream'}); await response.prepare(request)
        event={'type':'response.completed','response':{'id':'fixture','object':'response','status':'completed',
            'model':'offline-test','output':[],'usage':{'input_tokens':1,'output_tokens':1,'total_tokens':2}}}
        await response.write(('data: '+json.dumps(event)+'\n\n').encode()); await response.write_eof(); return response
    app=web.Application(); app.router.add_post('/v1/responses',provider)
    provider_runner=web.AppRunner(app); await provider_runner.setup()
    provider_site=web.TCPSite(provider_runner,'127.0.0.1',0); await provider_site.start()
    provider_port=provider_site._server.sockets[0].getsockname()[1]
    binary=Path(binary).resolve(strict=True)
    try:
        with tempfile.TemporaryDirectory(prefix='maple-governed-',dir=Path.home()) as temporary:
            root=Path(temporary); home=root/'home'; work=root/'work'; home.mkdir(mode=0o700); work.mkdir()
            journal=AuditJournal(root/'audit'); audit=AuditLatch(journal)
            class Loader:
                def __init__(self): self.audit=audit
                async def load_current(self):
                    rules=b'fixture rules'; return RulesSnapshot('a'*40,'b'*40,hashlib.sha256(rules).hexdigest(),rules)
            class Gate:
                def __init__(self): self.material=[]
                async def review(self, material):
                    self.material.append(material)
                    assert material.bound.justification==b'fixture reason supplied by test'
                    return b'{"decision":true,"explaination":"fixture decision","mutating":true}'
            gate=Gate()
            model=GovernedModel(audit,Loader(),gate,endpoint=f'http://127.0.0.1:{provider_port}/v1/responses',
                                allow_loopback_fixture=True)
            socket=root/'model.sock'; relay=await ModelRelay(model,audit,principal='fixture@example.org').listen(socket)
            header_names=set()
            class Probe(ModelHTTP):
                async def responses(self, request):
                    header_names.update(name.lower() for name in request.headers)
                    return await super().responses(request)
            bridge,site=await Probe(ModelRelayClient(socket)).listen()
            bridge_port=site._server.sockets[0].getsockname()[1]
            (home/'config.toml').write_text('model_provider = "maple"\nmodel = "offline-test"\n'
                '[model_providers.maple]\nname = "Maple"\n'+f'base_url = "http://127.0.0.1:{bridge_port}/v1"\n'
                'wire_api = "responses"\nrequires_openai_auth = false\n'
                '[model_providers.maple.http_headers]\n"X-Maple-Justification" = "fixture reason supplied by test"\n'
                +f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n')
            env={'HOME':str(root),'PATH':f'{binary.parent}:/usr/bin:/bin','LANG':'C.UTF-8'}
            session=NativeSession(binary,work,root/'state',home,environment=env)
            try:
                await session.start(); original='Original governed fixture Ω\nsecond line'
                await session.send(original,'fixture-correlation')
                async with asyncio.timeout(20):
                    while True:
                        payload=await calls.get()
                        texts=[part.get('text') for item in payload['input'] if item.get('role')=='user'
                               for part in item.get('content',[]) if part.get('type')=='input_text']
                        if original in texts: break
                if any(item.get('type')!='function' for item in payload.get('tools',[])):
                    raise RuntimeError('Codex advertised a provider-hosted tool instead of the InkBox path')
                await session.wait_screen(lambda text: 'Original governed fixture Ω' in text and 'second line' in text)
                async with asyncio.timeout(20):
                    while session.busy: await asyncio.sleep(.05)
                kinds=[row[0] for row in journal.db.execute('SELECT kind FROM observations ORDER BY sequence')]
                assert 'checkbox_decision' in kinds and 'model_http_response_chunk' in kinds and 'effect_result' in kinds
                assert gate.material
                print('Real Codex reached the model fixture through the governed socket and loopback bridge.')
                print('Codex advertised only local function tools; hosted web search was disabled.')
                print('Observed fixture request header names:', ', '.join(sorted(header_names)))
                print('The static justification was supplied by the test, not authored by Codex.')
            finally:
                await session.close(); await bridge.cleanup(); relay.close(); await relay.wait_closed(); await journal.close()
    finally:
        await provider_runner.cleanup()


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('binary')
    asyncio.run(qualify(parser.parse_args().binary))
