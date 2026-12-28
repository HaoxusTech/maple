"""Task-owned model relay for the real-agent event fixture."""
import asyncio
import os
from pathlib import Path
import signal
import sys
from urllib.parse import urlsplit

sys.path.insert(0,'/opt/maple/tests')
from maple.audit_latch import AuditLatch
from maple.governed_model import GovernedModel
from maple.model_relay import ModelRelay
from maple.trusted_secret import read_secret
from test_mediation import CheckBox, Loader
from test_model_relay import Audit


async def main():
    if os.environ.get('MAPLE_AGENT_CRON_FIXTURE')!='1' or os.getuid()!=10001:
        raise RuntimeError('A dedicated InkBox fixture is required')
    audit=AuditLatch(Audit()); gate=CheckBox()
    endpoint=os.environ['MAPLE_FIXTURE_MODEL_ENDPOINT']; parsed=urlsplit(endpoint)
    if (parsed.scheme!='https' or parsed.hostname not in ('127.0.0.1','::1')
            or parsed.path!='/v1/responses' or parsed.username or parsed.password or parsed.query or parsed.fragment):
        raise ValueError('A local HTTPS model gateway is required')
    model=GovernedModel(audit,Loader(audit),gate,endpoint=endpoint,
                        token=read_secret('/model-secret/gateway-token'))
    server=await ModelRelay(model,audit,principal='owner@example.org').listen('/relay/model.sock')
    os.chown('/relay/model.sock',-1,10010); os.chmod('/relay/model.sock',0o660)
    stop=asyncio.Event(); asyncio.get_running_loop().add_signal_handler(signal.SIGTERM,stop.set)
    print('AGENT_CRON_INKBOX_READY',flush=True)
    try: await stop.wait()
    finally: server.close(); await server.wait_closed()


asyncio.run(main())
