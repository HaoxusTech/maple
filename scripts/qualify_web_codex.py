"""Exercise Codex calling the installed InkBox web command with fixture peers."""

import argparse
import asyncio
import json
import os
from pathlib import Path
import tempfile

from aiohttp import web

from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.live import NativeSession
from maple.web_read import WebReadRelay
import maple.web_read as web_read
from scripts import qualify_native_events as native_events


async def qualify(binary):
    original='Search for the fixture topic using the InkBox web command.'
    calls=[]; sent_tool=False
    async def search(_request):
        return web.Response(text='<a class="result-link" href="https://example.org/">'
                            'fixture search result</a><td class="result-snippet">Fixture snippet</td>',content_type='text/html')
    async def model(request):
        nonlocal sent_tool
        payload=await request.json(); calls.append(payload)
        if any(item.get('type')!='function' for item in payload.get('tools',[])):
            raise RuntimeError('A provider-hosted tool was advertised')
        text=json.dumps(payload)
        if original in text and not sent_tool:
            sent_tool=True
            arguments=json.dumps({'cmd':"maple-web search 'fixture topic'"})
            generated=list(native_events.command_events())
            for event in generated:
                if isinstance(event.get('item'),dict) and event['item'].get('type')=='function_call':
                    event['item']['arguments']=arguments if event['type'].endswith('.done') else ''
                if event['type']=='response.function_call_arguments.delta': event['delta']=arguments
                if event['type']=='response.function_call_arguments.done': event['arguments']=arguments
                if event['type']=='response.completed': event['response']['output'][0]['arguments']=arguments
        elif sent_tool and 'fixture search result' in text:
            generated=native_events.response_events()
        else:
            generated=[{'type':'response.completed','response':{'id':'fixture-empty','object':'response',
                'status':'completed','model':'offline-test','output':[],
                'usage':{'input_tokens':1,'output_tokens':1,'total_tokens':2}}}]
        response=web.StreamResponse(headers={'Content-Type':'text/event-stream'}); await response.prepare(request)
        for event in generated: await response.write(('data: '+json.dumps(event)+'\n\n').encode())
        await response.write_eof(); return response
    app=web.Application(); app.router.add_get('/search',search); app.router.add_post('/v1/responses',model)
    runner=web.AppRunner(app); await runner.setup()
    site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
    port=site._server.sockets[0].getsockname()[1]
    web_read._SEARCH=f'http://127.0.0.1:{port}/search'
    with tempfile.TemporaryDirectory(prefix='maple-web-codex-') as temporary:
        root=Path(temporary); home=root/'home'; work=root/'work'; home.mkdir(mode=0o700); work.mkdir()
        journal=AuditJournal(root/'audit'); audit=AuditLatch(journal)
        relay=WebReadRelay(audit,peer_uid=os.getuid(),principal='fixture@example.org',allow_loopback_fixture=True)
        server=await relay.listen(root/'web.sock')
        (home/'config.toml').write_text('model_provider = "maple"\nmodel = "offline-test"\n'
            '[model_providers.maple]\nname = "Maple"\n'+f'base_url = "http://127.0.0.1:{port}/v1"\n'
            'wire_api = "responses"\nrequires_openai_auth = false\n'
            +f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n')
        session=NativeSession(binary,work,root/'state',home,environment={
            'HOME':str(root),'PATH':str(Path(binary).parent)+':/usr/bin:/bin','LANG':'C.UTF-8',
            'MAPLE_WEB_SOCKET':str(root/'web.sock'),'MAPLE_INKBOX_UID':str(os.getuid())})
        try:
            await session.start(); await session.send(original,'fixture')
            command=None
            async with asyncio.timeout(40):
                while True:
                    method,params=await session.events.get(); item=params.get('item',{})
                    if method=='item/completed' and item.get('type')=='commandExecution': command=item
                    if method=='item/completed' and item.get('phase')=='final_answer': break
                    if method=='maple/error': raise RuntimeError('Codex web fixture failed')
            if not command or command.get('exitCode')!=0 or 'fixture search result' not in command.get('aggregatedOutput',''):
                raise RuntimeError('Codex did not receive the fixture web result')
            kinds=[row[0] for row in journal.db.execute('SELECT kind FROM observations')]
            if 'web_read_http_complete' not in kinds or 'checkbox_decision' in kinds:
                raise RuntimeError('Fixture search did not use the audited exception')
            print('Real Codex called maple-web and received an audited fixture search result.',flush=True)
        finally:
            await session.close(); server.close(); await server.wait_closed(); await journal.close()
    await runner.cleanup()


if __name__=='__main__':
    parser=argparse.ArgumentParser(); parser.add_argument('--binary',required=True)
    asyncio.run(qualify(str(Path(parser.parse_args().binary).resolve(strict=True))))
