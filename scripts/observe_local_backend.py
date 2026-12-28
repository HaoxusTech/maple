"""Content-free observer for a synthetic local LiteLLM-to-Ollama fixture.

This loopback-only test proxy retains counts in memory, forwards request and
response bytes to one fixed local service, and never prints payloads. It is
not a production gateway, audit plane, or credential boundary.
"""

import asyncio
import hashlib
import json
import sys

import aiohttp
from aiohttp import web
from maple.response_frames import ResponseFrameError, ResponseFrames


def tool_digest(tools):
    """Hash synthetic tool definitions for an in-memory equality comparison."""
    raw=json.dumps(tools,sort_keys=True,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()
    return hashlib.sha256(raw).hexdigest()


class Observer:
    def __init__(self, *, upstream='http://127.0.0.1:11435'):
        self.upstream=upstream
        self.requests=0; self.tool_requests=0
        self.function_tools_max=0; self.custom_tools_max=0; self.other_tools_max=0
        self.sequence=[]
        self.fingerprints=[]; self.fingerprints_truncated=False
        self.session=None

    def observe(self, raw):
        try: value=json.loads(raw)
        except (ValueError,UnicodeError,RecursionError): return None
        if not isinstance(value,dict): return None
        self.requests+=1
        tools=value.get('tools')
        if not isinstance(tools,list): tools=[]
        if tools: self.tool_requests+=1
        if tools:
            if len(self.fingerprints)>=20: self.fingerprints_truncated=True
            else:
                try: self.fingerprints.append(tool_digest(tools))
                except (TypeError,ValueError,UnicodeError,RecursionError): self.fingerprints_truncated=True
        function=sum(isinstance(item,dict) and item.get('type')=='function' for item in tools)
        custom=sum(isinstance(item,dict) and item.get('type')=='custom' for item in tools)
        self.function_tools_max=max(self.function_tools_max,function)
        self.custom_tools_max=max(self.custom_tools_max,custom)
        self.other_tools_max=max(self.other_tools_max,len(tools)-function-custom)
        choice=value.get('tool_choice')
        choice=choice if choice in ('auto','none','required') else ('absent' if choice is None else 'other')
        item={'function_tools':function,'custom_tools':custom,'other_tools':len(tools)-function-custom,
              'status':0,'tool_choice':choice,'event_stream':False,'tool_delta':False,'text_delta':False,
              'unclassified_stream':False,'endpoint':'unknown'}
        if len(self.sequence)<20: self.sequence.append(item)
        return item

    def summary(self):
        return {'requests':self.requests,'tool_requests':self.tool_requests,
                'function_tools_max':self.function_tools_max,'custom_tools_max':self.custom_tools_max,
                'other_tools_max':self.other_tools_max,'sequence':self.sequence,'fingerprints':self.fingerprints,
                'fingerprints_truncated':self.fingerprints_truncated}

    async def handle(self, request):
        raw=await request.read(); observation=self.observe(raw)
        path=request.match_info['kind']
        if path not in ('chat/completions','responses'): raise web.HTTPNotFound()
        if observation is not None: observation['endpoint']='chat' if path=='chat/completions' else 'responses'
        headers={'Content-Type':'application/json','Accept-Encoding':'identity',
                 'Authorization':'Bearer ollama'}
        async with self.session.post(self.upstream+'/v1/'+path,data=raw,headers=headers,
                                     allow_redirects=False) as response:
            if observation is not None: observation['status']=response.status
            parser=None
            if observation is not None and response.content_type=='text/event-stream':
                observation['event_stream']=True; parser=ResponseFrames()
            allowed={name:value for name,value in response.headers.items()
                     if name.lower() in ('content-type','content-encoding','cache-control')}
            output=web.StreamResponse(status=response.status,headers=allowed)
            await output.prepare(request)
            async for chunk in response.content.iter_chunked(65536):
                if parser is not None:
                    try:
                        for frame in parser.feed(chunk):
                            data='\n'.join(value for key,value in frame.fields if key=='data')
                            if data=='[DONE]': continue
                            try: value=json.loads(data)
                            except (ValueError,TypeError,RecursionError): observation['unclassified_stream']=True; continue
                            if path=='responses' and isinstance(value,dict):
                                name=value.get('type')
                                if name in ('response.output_item.added','response.output_item.done'):
                                    item=value.get('item')
                                    observation['tool_delta'] |= isinstance(item,dict) and item.get('type')=='function_call'
                                elif name in ('response.function_call_arguments.delta','response.function_call_arguments.done'):
                                    observation['tool_delta']=True
                                elif name in ('response.output_text.delta','response.output_text.done'):
                                    observation['text_delta']=True
                                elif not isinstance(name,str) or not name.startswith('response.'):
                                    observation['unclassified_stream']=True
                                continue
                            choices=value.get('choices') if isinstance(value,dict) else None
                            if not isinstance(choices,list): observation['unclassified_stream']=True; continue
                            for choice in choices:
                                delta=choice.get('delta') if isinstance(choice,dict) else None
                                if not isinstance(delta,dict): continue
                                observation['tool_delta'] |= isinstance(delta.get('tool_calls'),list) and bool(delta['tool_calls'])
                                observation['text_delta'] |= isinstance(delta.get('content'),str) and bool(delta['content'])
                    except ResponseFrameError:
                        observation['unclassified_stream']=True; parser=None
                await output.write(chunk)
            if parser is not None:
                try:
                    if parser.finish(): observation['unclassified_stream']=True
                except ResponseFrameError: observation['unclassified_stream']=True
            await output.write_eof()
            return output

    async def start(self, route):
        self.session=aiohttp.ClientSession(trust_env=False,auto_decompress=False,
                                            timeout=aiohttp.ClientTimeout(total=240))
        app=web.Application(client_max_size=2*1024*1024)
        app.router.add_post('/'+route+'/v1/{kind:chat/completions|responses}',self.handle)
        self.runner=web.AppRunner(app,access_log=None); await self.runner.setup()
        site=web.TCPSite(self.runner,'127.0.0.1',0); await site.start()
        return site._server.sockets[0].getsockname()[1]

    async def close(self):
        await self.runner.cleanup(); await self.session.close()


async def main(route):
    if len(route)!=32 or any(c not in '0123456789abcdef' for c in route):
        raise ValueError('Invalid fixture route')
    observer=Observer(); port=await observer.start(route)
    try:
        print(json.dumps({'port':port}),flush=True)
        await asyncio.to_thread(sys.stdin.readline)
        print(json.dumps(observer.summary()),flush=True)
    finally: await observer.close()


if __name__=='__main__': asyncio.run(main(sys.argv[1]))
