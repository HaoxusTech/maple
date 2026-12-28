"""Exercise native Codex continuity across Maple's model-request byte boundary.

Uses a synthetic model, policy and local audit; it does not test live Slack,
a real provider, model quality, or native compaction.
"""

import argparse
import asyncio
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import tempfile
import uuid

from aiohttp import web

from maple.audit_latch import AuditLatch
from maple.checkbox_transport import CheckBoxClient, CheckBoxServer
from maple.development_reviewer import DevelopmentReviewer, DevelopmentRules
from maple.governed_model import GovernedModel
from maple.live import NativeSession
from maple.model_http import ModelHTTP
from maple.model_limits import MAX_REQUEST_BYTES
from maple.model_relay import ModelRelay, ModelRelayClient
from maple.worker_events import _project


class Audit:
    def __init__(self):
        self.counts = {}

    async def record(self, kind, raw):
        self.counts[kind] = self.counts.get(kind, 0) + 1


class RecordingModelHTTP(ModelHTTP):
    def __init__(self, client):
        super().__init__(client)
        self.refusals = 0

    async def responses(self, request):
        response = await super().responses(request)
        if response.status == 413:
            self.refusals += 1
        return response


class Reviewer:
    def __init__(self, audit):
        self.audit = audit
        self.requests = []

    async def review(self, material):
        body = json.loads(material.bound.request)['body'].encode()
        self.requests.append(hashlib.sha256(body).hexdigest())
        return await DevelopmentReviewer(self.audit).review(material)


async def qualify(binary):
    received = []

    async def provider(request):
        raw = await request.read()
        body = json.loads(raw)
        received.append({'bytes':len(raw), 'sha256':hashlib.sha256(raw).hexdigest(),
                         'input':json.dumps(body.get('input',[]))})
        item_id = 'msg_' + uuid.uuid4().hex
        part = {'type':'output_text','text':'Fixture acknowledged.','annotations':[],'logprobs':[]}
        item = {'id':item_id,'type':'message','role':'assistant','status':'completed','content':[part]}
        response = {'id':'resp_'+uuid.uuid4().hex,'object':'response','status':'completed',
                    'model':'offline-test','output':[item],
                    'usage':{'input_tokens':1,'output_tokens':1,'total_tokens':2}}
        events = [
            {'type':'response.created','response':{**response,'status':'in_progress','output':[]}},
            {'type':'response.output_item.added','output_index':0,'item':{**item,'status':'in_progress','content':[]}},
            {'type':'response.content_part.added','item_id':item_id,'output_index':0,'content_index':0,
             'part':{**part,'text':''}},
            {'type':'response.output_text.delta','item_id':item_id,'output_index':0,'content_index':0,
             'delta':part['text'],'logprobs':[]},
            {'type':'response.output_text.done','item_id':item_id,'output_index':0,'content_index':0,
             'text':part['text'],'logprobs':[]},
            {'type':'response.content_part.done','item_id':item_id,'output_index':0,'content_index':0,'part':part},
            {'type':'response.output_item.done','output_index':0,'item':item},
            {'type':'response.completed','response':response},
        ]
        wire = ''.join('data: '+json.dumps(event)+'\n\n' for event in events).encode()
        return web.Response(body=wire,content_type='text/event-stream')

    app = web.Application(client_max_size=MAX_REQUEST_BYTES+1)
    app.router.add_post('/v1/responses',provider)
    upstream = web.AppRunner(app,access_log=None)
    await upstream.setup()
    site = web.TCPSite(upstream,'127.0.0.1',0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]

    with tempfile.TemporaryDirectory(prefix='maple-native-capacity-') as temporary:
        root=Path(temporary); home=root/'home'; work=root/'work'
        home.mkdir(mode=0o700); work.mkdir()
        audit=AuditLatch(Audit()); reviewer=Reviewer(audit); rules=DevelopmentRules(audit)
        servers=[]; bridge=None; session=None
        try:
            checkbox_path=root/'checkbox.sock'
            servers.append(await CheckBoxServer(reviewer,rules,audit,peer_uid=os.getuid()).listen(checkbox_path))
            checkbox=CheckBoxClient(checkbox_path,audit,peer_uid=os.getuid())
            model=GovernedModel(audit,checkbox,checkbox,endpoint=f'http://127.0.0.1:{port}/v1/responses',
                                allow_loopback_fixture=True)
            relay_path=root/'model.sock'
            servers.append(await ModelRelay(model,audit,principal='fixture@example.org').listen(relay_path))
            handler=RecordingModelHTTP(ModelRelayClient(relay_path,peer_uid=os.getuid()))
            bridge,bridge_site=await handler.listen()
            bridge_port=bridge_site._server.sockets[0].getsockname()[1]
            (home/'config.toml').write_text('model_provider = "maple"\nmodel = "offline-test"\n'
                'model_context_window = 20000000\nmodel_auto_compact_token_limit = 19000000\n'
                '[model_providers.maple]\nname = "Maple"\n'
                +f'base_url = "http://127.0.0.1:{bridge_port}/v1"\nwire_api = "responses"\n'
                'requires_openai_auth = false\n'
                +f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n',encoding='utf-8')
            env={'HOME':str(root),'PATH':str(Path(binary).parent)+':/usr/bin:/bin','LANG':'C.UTF-8'}

            async def open_session(resume=None):
                current=NativeSession(binary,work,root/'state',home,resume=resume,environment=env)
                await current.start()
                return current

            async def send_turn(text):
                started=await session.send(text,str(uuid.uuid4()))
                turn_id=started.get('turn',{}).get('id')
                if not isinstance(turn_id,str): raise RuntimeError('Native turn did not start')
                async with asyncio.timeout(90):
                    while True:
                        method,params=await session.events.get()
                        if method=='turn/completed' and params.get('turn',{}).get('id')==turn_id:
                            return params['turn']
                        if method=='maple/error':
                            raise RuntimeError('Native worker failed before a turn outcome')

            session=await open_session()
            thread=session.thread
            markers=[]
            crossed=False
            for index in range(1,9):
                marker='CAPACITY_SEGMENT_'+str(index)+'_'
                markers.append(marker)
                text=marker+('x'*360000)
                before=len(received); reviews_before=len(reviewer.requests); refusals_before=handler.refusals
                turn=await send_turn(text)
                if session.thread!=thread:
                    raise RuntimeError('The native session changed')
                if turn.get('status')=='completed':
                    new=received[before:]
                    if not new or Counter(reviewer.requests[reviews_before:])!=Counter(item['sha256'] for item in new):
                        raise RuntimeError(f'Native request mismatch at turn {index}: '
                                           f'before={before}, providers={len(received)}, reviews={len(reviewer.requests)}')
                    if not any(all(marker in request['input'] for marker in markers) for request in new):
                        raise RuntimeError('Native conversation context was lost')
                    crossed |= any(request['bytes']>1024*1024 for request in new)
                    print('Completed synthetic native turn '+str(index)+': '+
                          ', '.join(str(request['bytes']) for request in new)+' request bytes.',flush=True)
                    if index==2:
                        await session.close()
                        session=await open_session(thread)
                        if session.thread!=thread: raise RuntimeError('Resume changed the native session')
                    continue
                new=received[before:]
                if (turn.get('status')!='failed' or handler.refusals<=refusals_before
                        or any(text in request['input'] for request in new)
                        or 'Maple cannot send a model request larger than' not in json.dumps(turn)):
                    detail=json.dumps({'status':turn.get('status'),'error':turn.get('error'),
                                       'provider_bytes':[item['bytes'] for item in new]})
                    raise RuntimeError('Oversized native request did not fail as expected: '+detail[:1200])
                projected=_project('turn/completed',{'turn':turn})
                if not projected or projected.get('failure_reason')!='request_too_large':
                    raise RuntimeError('Native size failure was not classified for the Slack status path')
                if not crossed:
                    raise RuntimeError('No request crossed the previous limit')
                print('Native session resumed and sent a request above the old 1 MiB limit.',flush=True)
                print('The oversized request failed before review/provider with the Maple size error.',flush=True)
                print('No live Slack, native compaction or real provider was exercised.',flush=True)
                break
            else:
                raise RuntimeError('The native request did not reach the configured limit')
        finally:
            if session is not None: await session.close()
            if bridge is not None: await bridge.cleanup()
            for server in servers: server.close(); await server.wait_closed()
    await upstream.cleanup()


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary',required=True)
    args=parser.parse_args()
    asyncio.run(qualify(str(Path(args.binary).resolve(strict=True))))
