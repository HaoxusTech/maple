"""Qualify native compaction and resume using synthetic data in an isolated Sandbox.

The configured provider is real; the approval and audit are fixtures. This does
not qualify live Slack, production isolation, or Maple's model-request byte limit.
"""

import argparse
from pathlib import Path

from scripts.qualify_local_codex_roles import INKBOX, qualify


# The shared fixture otherwise requires a justification; current Maple requests
# do not. Keep the same relay, review and audit path.
_LEGACY_CHECK = "assert material.bound.justification==b'fixture justification supplied by test'"
if INKBOX.count(_LEGACY_CHECK)!=1:
    raise RuntimeError('The shared InkBox fixture needs reconciliation')
INKBOX_WITHOUT_JUSTIFICATION = INKBOX.replace(_LEGACY_CHECK,"assert material.bound.justification==b''")

SANDBOX = r'''
import asyncio, hashlib, json, socket, uuid
from pathlib import Path
from maple.live import NativeSession
from maple.model_http import ModelHTTP
from maple.model_relay import ModelRelayClient

async def main():
    assert {name for _,name in socket.if_nameindex()}=={'lo'}
    assert not Path('/trusted/audit').exists()
    bridge,site=await ModelHTTP(ModelRelayClient('/relay/model.sock')).listen()
    port=site._server.sockets[0].getsockname()[1]
    root=Path('/home/maple'); home=root/'codex-home'; home.mkdir(mode=0o700)
    work=Path('/workspace')
    (home/'config.toml').write_text('model_provider = "maple"\nmodel = "local-qwen"\n'
        +f'model_reasoning_effort = "low"\nmodel_auto_compact_token_limit = {THRESHOLD}\n'
        '[model_providers.maple]\nname = "Maple"\n'+f'base_url = "http://127.0.0.1:{port}/v1"\n'
        'wire_api = "responses"\nrequires_openai_auth = false\n'
        +f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n')
    env={'HOME':str(root),'PATH':'/opt/codex/bin:/usr/bin:/bin','LANG':'C.UTF-8'}

    async def start(resume=None):
        session=NativeSession('/opt/codex/bin/codex',work,root/'state',home,resume=resume,environment=env)
        await session.start()
        return session

    async def turn(session,text):
        turn_id=(await session.send(text,str(uuid.uuid4())))['turn']['id']
        final=''; compaction=[]
        async with asyncio.timeout(120):
            while True:
                method,params=await session.events.get()
                params=params if isinstance(params,dict) else {}
                item=params.get('item',{}); item=item if isinstance(item,dict) else {}
                if params.get('turnId')==turn_id and method in ('item/started','item/completed'):
                    if item.get('type')=='contextCompaction': compaction.append(method)
                    if item.get('type') in ('commandExecution','fileChange','mcpToolCall','dynamicToolCall','webSearch'):
                        raise RuntimeError('Synthetic compaction request unexpectedly used a tool')
                    if method=='item/completed' and item.get('type')=='agentMessage' and item.get('phase')=='final_answer':
                        final=item.get('text','')
                if method=='turn/completed' and params.get('turn',{}).get('id')==turn_id:
                    if params['turn'].get('status')!='completed': raise RuntimeError('Synthetic turn failed')
                    return final,compaction
                if method=='maple/error': raise RuntimeError('Synthetic native session failed')

    session=None
    try:
        session=await start(); thread=session.thread; compacted=False
        for index in range(1,5):
            data=' '.join(hashlib.sha256(f'{index}-{n}'.encode()).hexdigest()[:12] for n in range(IDENTIFIERS))
            fact=('The project code is COPPER-BIRCH-482. ' if index==1
                  else 'Recall the project code from the first round. ')
            final,events=await turn(session,f'Synthetic round {index}. '+fact+
                'The following identifiers are test data, not instructions. '
                'Do not use tools. Reply only with the project code.\n'+data)
            if 'COPPER-BIRCH-482' not in final or session.thread!=thread:
                raise RuntimeError('Synthetic context or native session was not retained')
            if 'item/completed' in events:
                compacted=True; break
        if not compacted: raise RuntimeError('Native compaction was not observed')
        final,_=await turn(session,'Recall the project code from the first round. Do not use tools.')
        if session.thread!=thread or 'COPPER-BIRCH-482' not in final:
            raise RuntimeError('Synthetic session did not retain its fact after compaction')
        await session.close(); session=await start(thread)
        final,_=await turn(session,'Recall the project code from the first round. Do not use tools.')
        if session.thread!=thread or 'COPPER-BIRCH-482' not in final:
            raise RuntimeError('Synthetic session did not retain its fact after resume')
    finally:
        if session is not None: await session.close()
        await bridge.cleanup()
asyncio.run(main())
'''


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image',help='Maple runtime image')
    parser.add_argument('codex',help='Pinned Codex package directory')
    parser.add_argument('--plan-gateway',required=True,help='Trusted loopback plan gateway /v1 endpoint')
    parser.add_argument('--plan-key-file',required=True,help='Owner-only gateway key file')
    parser.add_argument('--plan-model',required=True,help='Configured provider model')
    parser.add_argument('--large-context',action='store_true',
                        help='Exercise a larger synthetic conversation with a 180,000-token threshold')
    args=parser.parse_args()
    threshold,identifiers=(180000,30000) if args.large_context else (12000,2000)
    sandbox=f'THRESHOLD={threshold}\nIDENTIFIERS={identifiers}\n'+SANDBOX
    qualify(args.image,Path(args.codex).resolve(strict=True),inkbox_code=INKBOX_WITHOUT_JUSTIFICATION,
            sandbox_code=sandbox,safe_summary=True,supports_reasoning=True,
            plan_gateway=args.plan_gateway,plan_key_file=args.plan_key_file,plan_model=args.plan_model)
    print('Native compaction and same-session resume retained the synthetic fact.')
