"""Run real Codex through the internal model relay with synthetic responses.

This fixture does not establish approval, live policy, or deployment isolation.
"""

import argparse
import asyncio
import json
import os
from pathlib import Path
import tempfile

from aiohttp import web

from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.governance_agent_model import GovernanceAgentModel, GovernanceAgentModelHTTP, GovernanceAgentRelay
from maple.live import NativeSession
from maple.model_relay import ModelRelayClient
from scripts import qualify_native_events as events


async def qualify(binary):
    calls=[]
    async def provider(request):
        value=await request.json(); calls.append(value)
        if any(item.get('type')!='function' for item in value.get('tools',[])):
            raise RuntimeError('A hosted tool reached the model provider')
        response=web.StreamResponse(headers={'Content-Type':'text/event-stream'}); await response.prepare(request)
        if len(calls)==1:
            arguments=json.dumps({'cmd':'cat requirement-a.txt requirement-b.txt'})
            generated=list(events.command_events())
            for event in generated:
                if isinstance(event.get('item'),dict) and event['item'].get('type')=='function_call':
                    event['item']['arguments']=arguments if event['type'].endswith('.done') else ''
                if event['type']=='response.function_call_arguments.delta': event['delta']=arguments
                if event['type']=='response.function_call_arguments.done': event['arguments']=arguments
                if event['type']=='response.completed': event['response']['output'][0]['arguments']=arguments
        else:
            events.ANSWER='{"decision":true,"explaination":"fixture requirements inspected","mutating":true}'
            generated=events.response_events()
        for event in generated:
            await response.write(('data: '+json.dumps(event,ensure_ascii=True)+'\n\n').encode())
        await response.write_eof(); return response
    app=web.Application(); app.router.add_post('/v1/responses',provider)
    runner=web.AppRunner(app); await runner.setup()
    site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
    port=site._server.sockets[0].getsockname()[1]
    with tempfile.TemporaryDirectory(prefix='maple-governance-agent-') as temporary:
        root=Path(temporary); home=root/'home'; work=root/'requirements'; home.mkdir(mode=0o700); work.mkdir()
        (work/'requirement-a.txt').write_text('fixture requirement alpha\n')
        (work/'requirement-b.txt').write_text('fixture requirement beta\n')
        journal=AuditJournal(root/'audit'); audit=AuditLatch(journal)
        model=GovernanceAgentModel(audit,model='offline-test',endpoint=f'http://127.0.0.1:{port}/v1/responses',
                                   allow_loopback_fixture=True)
        relay=GovernanceAgentRelay(model,audit,agent_uid=os.getuid(),sandbox_uid=os.getuid()+1,
                                   allow_same_uid_fixture=True)
        server=await relay.listen(root/'model.sock')
        bridge,model_site=await GovernanceAgentModelHTTP(ModelRelayClient(root/'model.sock',peer_uid=os.getuid())).listen()
        model_port=model_site._server.sockets[0].getsockname()[1]
        (home/'config.toml').write_text('web_search = "disabled"\nmodel_provider = "maple"\nmodel = "offline-test"\n'
            '[model_providers.maple]\nname = "Maple"\n'+f'base_url = "http://127.0.0.1:{model_port}/v1"\n'
            'wire_api = "responses"\nrequires_openai_auth = false\n'
            +f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n')
        session=NativeSession(binary,work,root/'state',home,environment={
            'HOME':str(root),'PATH':str(Path(binary).parent)+':/usr/bin:/bin','LANG':'C.UTF-8'})
        try:
            await session.start(); await session.send('Review both fixture requirement files.','fixture')
            commands=[]
            async with asyncio.timeout(30):
                while True:
                    method,params=await session.events.get()
                    if method=='item/completed' and params.get('item',{}).get('type')=='commandExecution':
                        commands.append(params['item'])
                    if method=='item/completed' and params.get('item',{}).get('phase')=='final_answer': break
                    if method=='maple/error': raise RuntimeError('Native governance fixture failed')
            if len(calls)<2 or not any(all(item in json.dumps(call) for item in
                                       ('fixture requirement alpha','fixture requirement beta')) for call in calls[1:]):
                raise RuntimeError(f'Both requirement files did not reach the second model request: '
                                   f'calls={len(calls)} commands={commands!r}')
            kinds=[row[0] for row in journal.db.execute('SELECT kind FROM observations ORDER BY sequence')]
            if kinds.count('governance_agent_model_complete')<2:
                raise RuntimeError('Internal model calls were not recorded')
            print('Real Codex used local tools and made multiple audited internal model calls.',flush=True)
        finally:
            await session.close(); await bridge.cleanup(); server.close(); await server.wait_closed()
            await journal.close()
    await runner.cleanup()


if __name__=='__main__':
    parser=argparse.ArgumentParser(); parser.add_argument('--binary',required=True)
    asyncio.run(qualify(str(Path(parser.parse_args().binary).resolve(strict=True))))
