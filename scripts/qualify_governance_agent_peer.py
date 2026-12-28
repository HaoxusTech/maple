"""Check real Linux peer UIDs on the internal governance-model socket.

Run as root in a disposable network-disabled container. This does not prove
separate container mounts, deployed isolation, or governance decisions.
"""

import asyncio
import json
import os
from pathlib import Path
import sys
import tempfile

from aiohttp import web

from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.governance_agent_model import GovernanceAgentModel, GovernanceAgentRelay


CLIENT=r'''
import asyncio, json, sys
from maple.governance_agent_model import _PURPOSE
from maple.model_relay import ModelRelayClient
async def main():
    try:
        events=[event async for event in ModelRelayClient(sys.argv[1]).stream(
            b'{"model":"fixture-model","store":false}',_PURPOSE.encode())]
        print(json.dumps({'ok':any(event.get('type')=='done' for event in events)}),flush=True)
    except Exception:
        print(json.dumps({'ok':False}),flush=True)
asyncio.run(main())
'''


async def qualify():
    if os.getuid()!=0: raise RuntimeError('This disposable fixture requires root for UID changes')
    calls=[]
    async def provider(request):
        calls.append(await request.read())
        return web.Response(content_type='text/event-stream',body=b'data: [DONE]\n\n')
    app=web.Application(); app.router.add_post('/v1/responses',provider)
    runner=web.AppRunner(app); await runner.setup()
    site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
    port=site._server.sockets[0].getsockname()[1]
    with tempfile.TemporaryDirectory(prefix='maple-peer-',dir='/tmp') as temporary:
        root=Path(temporary); root.chmod(0o755)
        journal=AuditJournal(root/'audit'); audit=AuditLatch(journal)
        model=GovernanceAgentModel(audit,model='fixture-model',
            endpoint=f'http://127.0.0.1:{port}/v1/responses',allow_loopback_fixture=True)
        relay=GovernanceAgentRelay(model,audit,agent_uid=10002,sandbox_uid=10000)
        path=root/'model.sock'; server=await relay.listen(path); path.chmod(0o666)
        async def invoke(uid):
            def drop():
                os.setgroups([]); os.setgid(uid); os.setuid(uid)
            process=await asyncio.create_subprocess_exec(sys.executable,'-c',CLIENT,str(path),
                stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,preexec_fn=drop,cwd='/tmp')
            stdout,stderr=await asyncio.wait_for(process.communicate(),15)
            if process.returncode!=0: raise RuntimeError('Fixture client failed: '+stderr.decode())
            return json.loads(stdout)
        try:
            if (await invoke(10002)).get('ok') is not True: raise RuntimeError('Agent UID was rejected')
            if (await invoke(10000)).get('ok') is not False: raise RuntimeError('Sandbox UID was accepted')
            if len(calls)!=1: raise RuntimeError('Unexpected provider calls')
            kinds=[row[0] for row in journal.db.execute('SELECT kind FROM observations ORDER BY sequence')]
            if 'governance_agent_model_peer_refused' not in kinds: raise RuntimeError('Refusal was not audited')
            print('The agent UID reached the model; the Sandbox UID was rejected and audited.',flush=True)
        finally:
            server.close(); await server.wait_closed(); await journal.close()
    await runner.cleanup()


if __name__=='__main__': asyncio.run(qualify())
