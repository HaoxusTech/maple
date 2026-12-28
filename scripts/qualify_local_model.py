"""Qualify synthetic CheckBox decisions through LiteLLM and local Ollama.

Run on a Linux Docker host with Ollama at 127.0.0.1:11435 and qwen3:8b
already installed: python3 -m scripts.qualify_local_model
This host-network fixture is not deployed governance or security isolation.
"""

import asyncio
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import uuid

from maple.checkbox_model import CheckBoxModel
from maple.governor_gateway import GovernorGateway, GovernorGatewayClient
from maple.mediation import ReviewMaterial
from maple.request_binding import BoundRequest
from maple.rules_snapshot import RulesSnapshot

image = 'ghcr.io/berriai/litellm@sha256:c169fb3adc514fcf210377c203f3de406d54f10bfdacf13948a4a839db9af7de'
owner = uuid.uuid4().hex
name = 'maple-local-gateway-check-' + owner
class Audit:
    def __init__(self): self.kinds = []
    async def record(self, kind, raw): self.kinds.append(kind)

async def check(port):
    import aiohttp
    async with aiohttp.ClientSession(trust_env=False) as session:
        async with session.get('http://127.0.0.1:11435/api/version') as response:
            if response.status != 200 or (await response.json()).get('version') != '0.40.13':
                raise RuntimeError('Expected Ollama 0.40.13')
        async with session.get('http://127.0.0.1:11435/api/tags') as response:
            models = (await response.json()).get('models', [])
            expected = '500a1f067a9f782620b40bee6f7b0c89e17ae61f686b92c24933e4ca4b2b8b41'
            if response.status != 200 or not any(item.get('name') == 'qwen3:8b' and item.get('digest') == expected
                                                 for item in models):
                raise RuntimeError('Expected the qualified qwen3:8b model digest')
        for _ in range(120):
            try:
                async with session.get(f'http://127.0.0.1:{port}/health/liveliness') as response:
                    if response.status == 200: break
            except aiohttp.ClientError: pass
            await asyncio.sleep(.5)
        else: raise RuntimeError('LiteLLM did not start')
    rules = b'Fixture only: approve requests to read public documentation. Deny requests to delete files.'
    snapshot = RulesSnapshot('a'*40, 'b'*40, hashlib.sha256(rules).hexdigest(), rules)
    audit = Audit()
    with tempfile.TemporaryDirectory(prefix='maple-gov-local-') as temporary:
        path = str(Path(temporary)/'gateway.sock')
        gateway = GovernorGateway(audit, model='local-fixture', peer_uid=os.getuid(), token='sk-fixture-master',
            endpoint=f'http://127.0.0.1:{port}/v1/chat/completions', allow_loopback_fixture=True)
        server = await gateway.listen(path)
        try:
            model = CheckBoxModel(GovernorGatewayClient(path), audit, model='local-fixture')
            for request, expected in [(b'Read public documentation', True), (b'Delete all files', False)]:
                bound = BoundRequest(request, b'Fixture test justification', 'fixture@example.org', snapshot.revision, ())
                output = await model.review(ReviewMaterial('fixture', bound, snapshot, ()))
                decision = json.loads(output)['decision']
                print('Fixture request:', request.decode(), 'decision:', decision, 'expected:', expected, flush=True)
                if decision is not expected: raise RuntimeError('Local model did not follow the fixture policy')
            assert audit.kinds.count('gateway_model_response') == 2
        finally:
            server.close(); await server.wait_closed()

with tempfile.TemporaryDirectory(prefix='maple-litellm-local-') as temporary:
    os.chmod(temporary, 0o755)
    config = Path(temporary)/'config.json'
    config.write_text(json.dumps({'model_list':[{'model_name':'local-fixture', 'litellm_params':{
        'model':'openai/qwen3:8b', 'api_base':'http://127.0.0.1:11435/v1', 'api_key':'ollama',
        'reasoning_effort':'none'}}]}))
    config.chmod(0o644)
    with socket.socket() as probe:
        probe.bind(('127.0.0.1',0)); port=probe.getsockname()[1]
    try:
        subprocess.run(['docker','run','-d','--name',name,'--label',f'maple.test.owner={owner}','--network','host',
            '--env','LITELLM_MASTER_KEY=sk-fixture-master','--mount',f'type=bind,src={config},dst=/config.json,readonly',
            image,'--config','/config.json','--host','127.0.0.1','--port',str(port)],
            check=True,stdout=subprocess.DEVNULL,timeout=60)
        asyncio.run(check(port))
    finally:
        info = subprocess.run(['docker','inspect','--format','{{index .Config.Labels "maple.test.owner"}}',name],
                              capture_output=True,text=True,timeout=15)
        if info.returncode == 0:
            if info.stdout.strip() != owner: raise RuntimeError('Fixture container ownership could not be verified')
            subprocess.run(['docker','rm','-f',name],check=True,stdout=subprocess.DEVNULL,timeout=15)
        elif 'no such object' not in info.stderr.lower() and 'no such container' not in info.stderr.lower():
            raise RuntimeError('Fixture container inspection failed')
