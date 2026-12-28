"""Qualify a real pinned Codex question against an offline model fixture."""

import argparse
import asyncio
import json
from pathlib import Path
import tempfile

from aiohttp import web

from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.live import NativeSession
from maple.worker_events import WorkerEventClient
from maple.worker_service import serve
from maple.worker_transport import WorkerClient
from scripts.qualify_native_events import response_events


def question_events(question='Which option?'):
    arguments=json.dumps({'questions':[{'id':'choice','header':'Choice','question':question,
                                        'options':[{'label':'A','description':'The first option'},
                                                   {'label':'B','description':'The second option'}]}]})
    item={'id':'call_item_fixture','type':'function_call','name':'request_user_input',
          'call_id':'call_fixture','arguments':arguments,'status':'completed'}
    response={'id':'response_question_fixture','object':'response','status':'completed','model':'offline-test',
              'output':[item],'usage':{'input_tokens':1,'output_tokens':1,'total_tokens':2}}
    yield {'type':'response.created','response':{**response,'status':'in_progress','output':[]}}
    yield {'type':'response.output_item.added','output_index':0,'item':{**item,'status':'in_progress','arguments':''}}
    yield {'type':'response.function_call_arguments.delta','item_id':item['id'],'output_index':0,'delta':arguments}
    yield {'type':'response.function_call_arguments.done','item_id':item['id'],'output_index':0,'arguments':arguments}
    yield {'type':'response.output_item.done','output_index':0,'item':item}
    yield {'type':'response.completed','response':response}


async def qualify(binary,*,enable_default_questions=False):
    requests=[]; issued=False; original='Ask a question about the fixture.'
    async def provider(request):
        nonlocal issued
        body=await request.json(); requests.append(body)
        root=any(item.get('role')=='user' and any(part.get('text')==original for part in item.get('content',[])
                 if isinstance(part,dict)) for item in body.get('input',[]) if isinstance(item,dict))
        ask=root and not issued
        if ask:
            issued=True
            print('Advertised model tools:',[tool.get('name') for tool in body.get('tools',[])],flush=True)
        else:
            print('Follow-up tool outputs:',[item for item in body.get('input',[]) if item.get('type')=='function_call_output'],flush=True)
        response=web.StreamResponse(headers={'Content-Type':'text/event-stream'}); await response.prepare(request)
        for event in (question_events() if ask else response_events()):
            await response.write(('data: '+json.dumps(event,ensure_ascii=True)+'\n\n').encode())
        await response.write_eof(); return response
    app=web.Application(); app.router.add_post('/v1/responses',provider)
    runner=web.AppRunner(app); await runner.setup()
    site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
    port=site._server.sockets[0].getsockname()[1]; binary=Path(binary).resolve(strict=True)
    try:
        with tempfile.TemporaryDirectory(prefix='maple-question-probe-',dir=Path.home()) as temporary:
            root=Path(temporary); home=root/'home'; work=root/'work'; home.mkdir(mode=0o700); work.mkdir()
            (home/'config.toml').write_text('model_provider = "maple"\nmodel = "offline-test"\n'
                '[model_providers.maple]\nname = "Maple"\n'+f'base_url = "http://127.0.0.1:{port}/v1"\n'
                'wire_api = "responses"\nrequires_openai_auth = false\n'
                +f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n')
            env={'HOME':str(root),'PATH':f'{binary.parent}:/usr/bin:/bin','LANG':'C.UTF-8'}
            session=NativeSession(binary,work,root/'state',home,environment=env,native_questions=enable_default_questions)
            journal=AuditJournal(root/'audit'); audit=AuditLatch(journal); stop=asyncio.Event(); service=None
            try:
                service=asyncio.create_task(serve(session,root/'worker.sock',root/'events.sock',stop,
                                                  socket_state_directory=root/'socket-state'))
                async with asyncio.timeout(40):
                    while not (root/'worker.sock').exists() or not (root/'events.sock').exists():
                        if service.done(): await service
                        await asyncio.sleep(.05)
                inputs=WorkerClient(root/'worker.sock',audit); events=WorkerEventClient(root/'events.sock',audit,
                                                                                        principal='fixture@example.org')
                await inputs.send(original,'fixture-input')
                kinds=[]; answered=False
                async with asyncio.timeout(25):
                    while True:
                        event=await events.next(); native=event['event']; kinds.append(native['type'])
                        if native['type']=='native_prompt':
                            prompt=native['prompt']
                            print('Native prompt method:',prompt['method'],flush=True)
                            await asyncio.sleep(5)
                            continued=any(item.get('type')=='function_call_output' and item.get('call_id')=='call_fixture'
                                          for request in requests for item in request.get('input',[]))
                            if continued: raise RuntimeError('Root model continued before the native answer')
                            await inputs.answer(prompt['token'],{'answers':{'choice':{'answers':['A']}}},'fixture-answer')
                            answered=True
                        if native['type']=='final_answer': print('Fixture final answer:',native.get('text'),flush=True)
                        await events.ack(event['id'])
                        if native['type']=='turn/completed': break
                print('Worker observations:',kinds,flush=True)
                if not answered: raise RuntimeError('Pinned Codex did not emit a native question')
                output=[item for request in requests for item in request.get('input',[])
                        if item.get('type')=='function_call_output' and item.get('call_id')=='call_fixture']
                if len(output)!=1 or json.loads(output[0]['output'])!={'answers':{'choice':{'answers':['A']}}}:
                    raise RuntimeError('Fixture did not observe the native answer in a later request')
                print('Pinned Codex question and answer reached the audited worker transports.')
            finally:
                stop.set()
                try:
                    if service is not None: await asyncio.wait_for(service,20)
                finally: await journal.close()
    finally: await runner.cleanup()


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('binary')
    parser.add_argument('--enable-default-questions',action='store_true')
    args=parser.parse_args(); asyncio.run(qualify(args.binary,enable_default_questions=args.enable_default_questions))
