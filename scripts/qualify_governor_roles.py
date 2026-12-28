"""Qualify the real restricted gateway across local Docker role UIDs.

The model is a loopback fixture, and this is not a deployed boundary test.
Run on a Linux Docker host: python3 -m scripts.qualify_governor_roles IMAGE
"""

import argparse
import json
from pathlib import Path
import select
import subprocess
import uuid


SERVER = r'''
import asyncio, json, os, sys
from aiohttp import web
from maple.governor_gateway import GovernorGateway

class Audit:
    def __init__(self): self.events = []
    async def record(self, kind, raw): self.events.append((kind, json.loads(raw)))

async def main():
    calls = []
    async def completion(request):
        calls.append(await request.read())
        return web.json_response({'choices':[{'finish_reason':'stop','message':{'role':'assistant',
            'content':'{"decision":true,"explaination":"fixture approved","mutating":true}'}}]})
    app = web.Application(); app.router.add_post('/v1/chat/completions', completion)
    runner = web.AppRunner(app); await runner.setup()
    site = web.TCPSite(runner, '127.0.0.1', 0); await site.start()
    port = site._server.sockets[0].getsockname()[1]
    audit = Audit()
    gateway = GovernorGateway(audit, model='fixture/model', peer_uid=10002,
        endpoint=f'http://127.0.0.1:{port}/v1/chat/completions', allow_loopback_fixture=True)
    server = await gateway.listen('/gateway/model.sock')
    print(json.dumps({'ready': True}), flush=True)
    assert (await asyncio.to_thread(sys.stdin.readline)).strip() == 'done'
    server.close(); await server.wait_closed(); await runner.cleanup()
    kinds = [kind for kind, _ in audit.events]
    assert len(calls) == 1, len(calls)
    assert kinds.count('gateway_model_request') == 1 and kinds.count('gateway_model_response') == 1
    assert any(kind == 'gateway_model_failure' and row['type'] == 'GatewayError' for kind, row in audit.events)
    print('actual governor gateway admitted CheckBox UID and rejected Sandbox UID', flush=True)
asyncio.run(main())
'''

CLIENT = r'''
import asyncio, hashlib, os
from maple.checkbox_model import CheckBoxModel
from maple.governor_gateway import GovernorGatewayClient
from maple.mediation import ReviewMaterial
from maple.request_binding import BoundRequest
from maple.rules_snapshot import RulesSnapshot
class Audit:
    async def record(self, kind, raw): pass
async def main():
    assert os.getuid() == 10002
    rules = b'fixture rules'
    snapshot = RulesSnapshot('a'*40, 'b'*40, hashlib.sha256(rules).hexdigest(), rules)
    bound = BoundRequest(b'fixture request', b'fixture reason', 'owner@example.org', snapshot.revision, ())
    result = await CheckBoxModel(GovernorGatewayClient('/gateway/model.sock'), Audit(),
                                 model='fixture/model').review(ReviewMaterial('fixture', bound, snapshot, ()))
    assert b'"decision":true' in result
asyncio.run(main())
'''

ATTACKER = r'''
import asyncio, os
from maple.governor_gateway import GatewayError, GovernorGatewayClient
async def main():
    assert os.getuid() == 10000
    try: await GovernorGatewayClient('/gateway/model.sock').complete(b'{}')
    except GatewayError: return
    raise AssertionError('Sandbox UID was accepted')
asyncio.run(main())
'''


def run(command):
    return subprocess.run(command, check=True, capture_output=True, text=True, timeout=45).stdout.strip()


def qualify(image):
    suffix = uuid.uuid4().hex
    volume, name = f"maple-gateway-test-{suffix}", f"maple-gateway-server-{suffix}"
    source = str(Path(__file__).resolve().parents[1])
    mount_source = f"type=bind,src={source},dst=/opt/maple,readonly"
    mount_rw = f"type=volume,source={volume},target=/gateway,volume-nocopy"
    mount_ro = f"{mount_rw},readonly"
    created = False
    process = None
    try:
        assert run(['docker', 'volume', 'create', '--label', f'maple.test.owner={suffix}', volume]) == volume
        created = True
        run(['docker', 'run', '--rm', '--network', 'none', '--user', '0:0', '--mount', mount_rw,
             image, 'python3', '-c', "import os; os.chown('/gateway',10000,10010); os.chmod('/gateway',0o2770)"])
        common = ['--network', 'none', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
                  '--env', 'PYTHONPATH=/opt/maple', '--mount', mount_source]
        process = subprocess.Popen(['docker', 'run', '--rm', '-i', '--name', name,
            '--label', f'maple.test.owner={suffix}', *common, '--user', '10000:10000', '--group-add', '10010',
            '--mount', mount_rw, image, 'python3', '-c', SERVER], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        ready, _, _ = select.select([process.stdout], [], [], 45)
        if not ready or not json.loads(process.stdout.readline()).get('ready'):
            raise RuntimeError('Gateway fixture did not start')
        for uid, code in [('10002:10010', CLIENT), ('10000:10000', ATTACKER)]:
            run(['docker', 'run', '--rm', *common, '--user', uid, '--mount', mount_ro, image, 'python3', '-c', code])
        output, error = process.communicate('done\n', timeout=45)
        if process.returncode:
            raise RuntimeError(f'Gateway fixture failed: {error}')
        print(output.strip())
        print('Fixture only: no deployed boundary, LiteLLM, or hosted provider was tested.')
    finally:
        if process is not None and process.poll() is None:
            info = subprocess.run(['docker', 'inspect', '--format', '{{index .Config.Labels "maple.test.owner"}}', name],
                                  capture_output=True, text=True)
            if info.returncode == 0 and info.stdout.strip() == suffix:
                subprocess.run(['docker', 'rm', '-f', name], check=True, capture_output=True)
            process.wait(timeout=15)
        if created:
            info = json.loads(run(['docker', 'volume', 'inspect', volume]))[0]
            if (info.get('Labels') or {}).get('maple.test.owner') != suffix:
                raise RuntimeError('Test volume ownership could not be verified')
            run(['docker', 'volume', 'rm', volume])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image')
    qualify(parser.parse_args().image)
