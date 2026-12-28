"""Exercise the production governance-agent bridge entry point."""

import asyncio
import os
from pathlib import Path
import sys
import tempfile
import unittest

import aiohttp
from aiohttp import web

from maple.audit_latch import AuditLatch
from maple.governance_agent_model import GovernanceAgentModel, GovernanceAgentRelay
from test_model_relay import Audit


class AgentBridgeTest(unittest.IsolatedAsyncioTestCase):
    async def test_entrypoint_streams_and_stops(self):
        root=Path(self.enterContext(tempfile.TemporaryDirectory())); audit=AuditLatch(Audit()); calls=[]
        async def provider(request):
            calls.append(await request.read())
            return web.Response(content_type='text/event-stream',body=b'data: [DONE]\n\n')
        app=web.Application(); app.router.add_post('/v1/responses',provider)
        runner=web.AppRunner(app); await runner.setup()
        site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
        provider_port=site._server.sockets[0].getsockname()[1]
        model=GovernanceAgentModel(audit,model='fixture',
            endpoint=f'http://127.0.0.1:{provider_port}/v1/responses',allow_loopback_fixture=True)
        relay=GovernanceAgentRelay(model,audit,agent_uid=os.getuid(),sandbox_uid=os.getuid()+1,
                                   allow_same_uid_fixture=True)
        path=root/'model.sock'; server=await relay.listen(path)
        process=await asyncio.create_subprocess_exec(sys.executable,'-m','scripts.run_governance_agent_model_bridge',
            '--socket',str(path),'--inkbox-uid',str(os.getuid()),'--port','0',
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        try:
            line=(await asyncio.wait_for(process.stdout.readline(),8)).decode().strip()
            self.assertTrue(line.startswith('Governance agent model bridge ready on 127.0.0.1:'))
            port=int(line.rsplit(':',1)[1])
            async with aiohttp.ClientSession(trust_env=False) as client:
                async with client.post(f'http://127.0.0.1:{port}/v1/responses',
                                       data=b'{"model":"fixture","store":false}',
                                       headers={'Content-Type':'application/json'}) as response:
                    self.assertEqual((response.status,await response.read()),(200,b'data: [DONE]\n\n'))
            self.assertEqual(len(calls),1)
        finally:
            if process.returncode is None: process.terminate()
            await asyncio.wait_for(process.wait(),8)
            server.close(); await server.wait_closed(); await runner.cleanup()
        self.assertEqual(process.returncode,0)


if __name__=='__main__': unittest.main()
