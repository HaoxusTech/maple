"""Exercise the real pinned LiteLLM proxy with a loopback-only model fixture.

Run on a Linux Docker host: python3 -m scripts.qualify_litellm maple-session:dev
This is not a hosted-provider, production credential or deployment test.
"""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile
import uuid


IMAGE = 'ghcr.io/berriai/litellm@sha256:c169fb3adc514fcf210377c203f3de406d54f10bfdacf13948a4a839db9af7de'
MOCK = r'''
import json
from aiohttp import web
async def complete(request):
    body = await request.json()
    expected = {'type':'json_schema','json_schema':{'name':'maple_governor','strict':True,
      'schema':{'type':'object','properties':{'decision':{'type':'boolean'},
      'explaination':{'type':'string'},'mutating':{'type':'boolean'}},'required':['decision','explaination','mutating'],'additionalProperties':False}}}
    assert json.dumps(body['response_format'], sort_keys=True) == json.dumps(expected, sort_keys=True)
    assert 'tools' not in body and 'functions' not in body
    print('fixture model request', flush=True)
    return web.json_response({'id':'fixture','object':'chat.completion','created':1,'model':'fixture',
      'choices':[{'index':0,'finish_reason':'stop','message':{'role':'assistant',
      'content':'{"decision":true,"explaination":"fixture approved","mutating":true}'}}],
      'usage':{'prompt_tokens':1,'completion_tokens':1,'total_tokens':2}})
async def responses(request):
    body = await request.json()
    assert body['input']=='fixture model input' and body['stream'] is True
    print('fixture responses request', flush=True)
    event={'type':'response.completed','response':{'id':'fixture-response','object':'response',
        'status':'completed','model':'fixture','output':[],'usage':{'input_tokens':1,'output_tokens':1,'total_tokens':2}}}
    return web.Response(body=('event: response.completed\ndata: '+json.dumps(event)+'\n\n').encode(),
                        content_type='text/event-stream')
app = web.Application(); app.router.add_post('/v1/chat/completions', complete); app.router.add_post('/v1/responses', responses)
web.run_app(app, host='127.0.0.1', port=18081, print=None)
'''
CAPACITY_MOCK = r'''
import asyncio, hashlib, json
from aiohttp import web
from maple.chatgpt_plan_gateway import MAX_GATEWAY_REQUEST_BYTES, PlanGateway
class Credentials:
    async def access_token(self): return 'fixture-provider-access'
async def responses(request):
    raw=await request.read()
    if request.headers.get('Authorization')!='Bearer fixture-provider-access':
        raise RuntimeError('Wrong fixture provider credential')
    print('fixture responses request',flush=True)
    event={'type':'response.completed','response':{'id':'fixture-response','object':'response',
        'status':'completed','model':'fixture','output':[],
        'metadata':{'fixture_sha256':hashlib.sha256(raw).hexdigest()},
        'usage':{'input_tokens':1,'output_tokens':1,'total_tokens':2}}}
    return web.Response(body=('event: response.completed\ndata: '+json.dumps(event)+'\n\n').encode(),
                        content_type='text/event-stream')
async def main():
    app=web.Application(client_max_size=MAX_GATEWAY_REQUEST_BYTES+1)
    app.router.add_post('/v1/responses',responses)
    runner=web.AppRunner(app); await runner.setup()
    await web.TCPSite(runner,'127.0.0.1',18082).start()
    gateway,_=await PlanGateway(Credentials(),'sk-fixture-provider',
        responses_url='http://127.0.0.1:18082/v1/responses').listen(18081)
    try: await asyncio.Event().wait()
    finally: await gateway.cleanup(); await runner.cleanup()
asyncio.run(main())
'''

CAPACITY_CHECK = r'''
import asyncio, hashlib, io, json, os, tempfile
from pathlib import Path
import aiohttp
from maple.audit_latch import AuditLatch
from maple.development_reviewer import DevelopmentReviewer, DevelopmentRules
from maple.checkbox_transport import CheckBoxClient, CheckBoxServer
from maple.governed_model import GovernedModel
from maple.model_http import ModelHTTP
from maple.model_limits import MAX_REQUEST_BYTES
from maple.model_relay import ModelRelay, ModelRelayClient
class Audit:
    def __init__(self): self.rows=[]
    async def record(self,kind,raw): self.rows.append((kind,json.loads(raw)))
class Reviewer:
    def __init__(self,audit): self.audit=audit; self.allowed=True; self.requests=[]
    async def review(self,material):
        self.requests.append(material.bound.request)
        if self.allowed: return await DevelopmentReviewer(self.audit).review(material)
        return b'{"decision":false,"explaination":"fixture denial","mutating":false}'
async def main():
    async with aiohttp.ClientSession(trust_env=False) as client:
        for attempt in range(120):
            try:
                async with client.get('http://127.0.0.1:4000/health/liveliness') as response:
                    if response.status==200: break
            except aiohttp.ClientError: pass
            await asyncio.sleep(.5)
        else: raise RuntimeError('LiteLLM fixture did not become ready')
        audit=AuditLatch(Audit()); rules=DevelopmentRules(audit); reviewer=Reviewer(audit)
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); servers=[]
            try:
                checkbox_path=root/'checkbox.sock'
                servers.append(await CheckBoxServer(reviewer,rules,audit,peer_uid=os.getuid()).listen(checkbox_path))
                checkbox=CheckBoxClient(checkbox_path,audit,peer_uid=os.getuid())
                model=GovernedModel(audit,checkbox,checkbox,endpoint='http://127.0.0.1:4000/v1/responses',
                                    token='sk-fixture-master',allow_loopback_fixture=True)
                relay_path=root/'model.sock'
                servers.append(await ModelRelay(model,audit,principal='fixture@example.org').listen(relay_path))
                bridge,site=await ModelHTTP(ModelRelayClient(relay_path,peer_uid=os.getuid())).listen()
                try:
                    url=f'http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}/v1/responses'
                    empty=json.dumps({'model':'fixture','input':'','stream':True},ensure_ascii=False,
                                     separators=(',',':')).encode()
                    for label,char in [('ascii','a'),('unicode',chr(0x1f600)),('escaped',chr(92))]:
                        width=len(json.dumps(char,ensure_ascii=False)[1:-1].encode())
                        content=char*((MAX_REQUEST_BYTES-len(empty))//width)
                        body=json.dumps({'model':'fixture','input':content,'stream':True},
                                        ensure_ascii=False,separators=(',',':')).encode()
                        body+=b' '*(MAX_REQUEST_BYTES-len(body))
                        async with client.post(url,data=io.BytesIO(body),headers={'Content-Type':'application/json'}) as response:
                            result=await response.read()
                            if response.status!=200: raise RuntimeError(label+' did not reach fixture provider')
                        if hashlib.sha256(body).hexdigest().encode() not in result:
                            raise RuntimeError(label+' changed before the fixture provider')
                        if json.loads(reviewer.requests[-1])['body'].encode()!=body:
                            raise RuntimeError(label+' review differed from the request')
                    reviewer.allowed=False
                    async with client.post(url,data=b'{}',headers={'Content-Type':'application/json'}) as response:
                        if response.status!=403: raise RuntimeError('Denied request was not refused')
                    print('Full-size ASCII, Unicode and escaped requests matched review and fixture provider.',flush=True)
                    print('A denied request did not reach the fixture provider.',flush=True)
                finally: await bridge.cleanup()
            finally:
                for server in servers: server.close(); await server.wait_closed()
asyncio.run(main())
'''

CHECK = r'''
import asyncio, base64, hashlib, json, os, tempfile
from pathlib import Path
import aiohttp
from maple.checkbox_model import CheckBoxModel, CheckBoxUnavailable
from maple.audit_latch import AuditLatch
from maple.governor_gateway import GovernorGateway, GovernorGatewayClient
from maple.governed_model import GovernedModel
from maple.model_relay import ModelRelay, ModelRelayClient
from maple.mediation import ReviewMaterial
from maple.request_binding import BoundRequest
from maple.rules_snapshot import RulesSnapshot
class Audit:
    def __init__(self): self.rows=[]
    async def record(self, kind, raw): self.rows.append((kind, json.loads(raw)))
async def main():
    async with aiohttp.ClientSession(trust_env=False) as session:
        for attempt in range(120):
            try:
                async with session.get('http://127.0.0.1:4000/health/liveliness') as r:
                    if r.status == 200: break
            except aiohttp.ClientError: pass
            await asyncio.sleep(0.5)
        else: raise RuntimeError('LiteLLM fixture did not become ready')
    rules=b'fixture rules'; snapshot=RulesSnapshot('a'*40, 'b'*40, hashlib.sha256(rules).hexdigest(), rules)
    bound=BoundRequest(b'fixture request', b'fixture justification', 'owner@example.org', snapshot.revision, ())
    material=ReviewMaterial('fixture', bound, snapshot, ()); audit=Audit()
    with tempfile.TemporaryDirectory() as tmp:
        path=str(Path(tmp)/'gateway.sock')
        gateway=GovernorGateway(audit, model='fixture', peer_uid=os.getuid(), token='sk-fixture-master',
          endpoint='http://127.0.0.1:4000/v1/chat/completions', allow_loopback_fixture=True)
        server=await gateway.listen(path)
        try:
            model=CheckBoxModel(GovernorGatewayClient(path), audit, model='fixture')
            response=await model.review(material)
            assert b'"decision":true' in response
            assert any(kind == 'gateway_model_request' for kind, _ in audit.rows)
            assert any(kind == 'gateway_model_response' and row['status'] == 200 for kind, row in audit.rows)
            gateway.token='sk-wrong-fixture'
            try: await model.review(material)
            except CheckBoxUnavailable: pass
            else: raise AssertionError('LiteLLM accepted an incorrect key')
            rejected = [row for kind, row in audit.rows if kind == 'gateway_model_response_unclassified' and row['status'] != 200]
            assert rejected, 'Missing rejected model response'
            # Unclassified error bodies are not persisted by the gateway.
            assert rejected[-1]['status'] == 400 and 'raw_base64' not in rejected[-1]
        finally:
            server.close(); await server.wait_closed()
    class Loader:
        def __init__(self, audit): self.audit=audit
        async def load_current(self): return snapshot
    class Gate:
        def __init__(self): self.allow=True; self.reviews=[]
        async def review(self, material):
            self.reviews.append(material)
            return json.dumps({'decision':self.allow,'explaination':'fixture decision','mutating':True}).encode()
    gate=Gate(); model_audit=AuditLatch(audit)
    action=GovernedModel(model_audit,Loader(model_audit),gate,token='sk-fixture-master',
        endpoint='http://127.0.0.1:4000/v1/responses',allow_loopback_fixture=True)
    body=b'{"model":"fixture","input":"fixture model input","stream":true}'
    with tempfile.TemporaryDirectory() as tmp:
        path=str(Path(tmp)/'model.sock')
        relay=ModelRelay(action,model_audit,principal='owner@example.org'); server=await relay.listen(path)
        try:
            client=ModelRelayClient(path)
            events=[e async for e in client.stream(body,b'fixture reason')]
            assert events[0]['type']=='start' and events[0]['status']==200 and events[-1]['type']=='done'
            assert b'response.completed' in b''.join(e['data'] for e in events if e['type']=='chunk')
            gate.allow=False
            events=[e async for e in client.stream(body,b'fixture reason')]
            assert events==[{'decision':False,'reason':'fixture decision'}]
        finally:
            server.close(); await server.wait_closed()
    assert len(gate.reviews)==2
    print('Worker socket streamed a governed request through LiteLLM; the denied request did not reach the backend')
    print('CheckBox reached LiteLLM; a wrong key failed with HTTP 400 and its body was not captured')
asyncio.run(main())
'''


def run(command, *, timeout=90):
    try:
        return subprocess.run(command, check=True, text=True, capture_output=True, timeout=timeout).stdout.strip()
    except subprocess.CalledProcessError as error:
        raise RuntimeError(f'Fixture command failed: {error.stderr.strip()}') from None


def qualify(test_image, *, capacity=False):
    suffix = uuid.uuid4().hex
    proxy, mock = f'maple-litellm-test-{suffix}', f'maple-model-test-{suffix}'
    source = Path(__file__).resolve().parents[1]
    created = []
    config = {'model_list': [{'model_name': 'fixture', 'litellm_params': {'model': 'openai/fixture',
               'api_base': 'http://127.0.0.1:18081/v1', 'api_key': 'sk-fixture-provider'}}]}
    with tempfile.TemporaryDirectory(prefix='maple-litellm-') as temporary:
        config_path = Path(temporary) / 'config.json'
        config_path.write_text(json.dumps(config), encoding='utf-8')
        config_path.chmod(0o644)
        Path(temporary).chmod(0o755)
        try:
            run(['docker', 'run', '-d', '--name', proxy, '--label', f'maple.test.owner={suffix}',
                 '--network', 'none', '--env', 'LITELLM_MASTER_KEY=sk-fixture-master',
                 '--mount', f'type=bind,src={config_path},dst=/config.json,readonly', IMAGE,
                 '--config', '/config.json', '--port', '4000'])
            created.append(proxy)
            mock_mount=(['--env','PYTHONPATH=/opt/maple','--mount',
                         f'type=bind,src={source},dst=/opt/maple,readonly'] if capacity else [])
            run(['docker', 'run', '-d', '--name', mock, '--label', f'maple.test.owner={suffix}',
                 '--network', f'container:{proxy}', *mock_mount, test_image, 'python3', '-c',
                 CAPACITY_MOCK if capacity else MOCK])
            created.append(mock)
            print(run(['docker', 'run', '--rm', '--network', f'container:{proxy}',
                       '--env', 'PYTHONPATH=/opt/maple', '--mount',
                       f'type=bind,src={source},dst=/opt/maple,readonly', test_image, 'python3', '-c',
                       CAPACITY_CHECK if capacity else CHECK]))
            logs = run(['docker', 'logs', mock])
            if not capacity and logs.count('fixture model request') != 1:
                raise RuntimeError('The fixture did not receive exactly one authorized request')
            expected=3 if capacity else 1
            if logs.count('fixture responses request') != expected:
                raise RuntimeError('The fixture did not receive exactly the governed worker requests')
            print('No real provider or deployed boundary was tested.')
        finally:
            for name in reversed(created):
                label = run(['docker', 'inspect', '--format', '{{index .Config.Labels "maple.test.owner"}}', name])
                if label != suffix:
                    raise RuntimeError('Test container ownership could not be verified')
                run(['docker', 'rm', '-f', name])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('test_image')
    parser.add_argument('--capacity',action='store_true',help='Exercise full-size model requests')
    args=parser.parse_args()
    qualify(args.test_image,capacity=args.capacity)
