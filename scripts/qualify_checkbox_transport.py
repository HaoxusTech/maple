"""Qualify CheckBox review over isolated local Docker UIDs and a shared socket.

The rules and model are fixtures. This does not establish approved production
rules, permanent audit storage, deployed isolation or audit-write recursion.
"""

import argparse
import json
from pathlib import Path
import select
import subprocess
import uuid

from scripts.qualify_role_journey import cleanup


SERVER = r'''
import asyncio, hashlib, json, os, sys
from maple.checkbox_model import CheckBoxModel
from maple.checkbox_transport import CheckBoxServer
from maple.audit_latch import AuditLatch
from maple.rules_snapshot import RulesSnapshot
class Audit:
    def __init__(self): self.rows=[]
    async def record(self,kind,raw): self.rows.append((kind,json.loads(raw)))
class Loader:
    def __init__(self,audit): self.audit=audit
    async def load_current(self):
        raw=b'fixture rules'; return RulesSnapshot('a'*40,'b'*40,hashlib.sha256(raw).hexdigest(),raw)
class Gateway:
    def __init__(self): self.calls=[]
    async def complete(self,raw):
        self.calls.append(json.loads(raw))
        return json.dumps({'choices':[{'finish_reason':'stop','message':{'role':'assistant',
            'content':'{"decision":true,"explaination":"fixture approval","mutating":true}'}}]}).encode()
async def main():
    assert os.getuid()==10002
    audit_store=Audit(); audit=AuditLatch(audit_store); gateway=Gateway()
    reviewer=CheckBoxModel(gateway,audit,model='fixture')
    server=await CheckBoxServer(reviewer,Loader(audit),audit,peer_uid=10000).listen('/channel/check.sock')
    print(json.dumps({'ready':True}),flush=True)
    try:
        assert (await asyncio.to_thread(sys.stdin.readline)).strip()=='finish'
        assert len(gateway.calls)==1 and 'tools' not in gateway.calls[0]
        kinds=[kind for kind,_ in audit_store.rows]
        assert 'checkbox_server_request' in kinds and 'checkbox_server_response' in kinds
        assert 'checkbox_server_failure' in kinds
        print('CheckBox reviewed one bound request and rejected stale fixture rules.',flush=True)
    finally:
        server.close(); await server.wait_closed()
asyncio.run(main())
'''

CLIENT = r'''
import asyncio, hashlib, json, os
from maple.audit_latch import AuditLatch
from maple.checkbox_transport import CheckBoxClient, CheckBoxTransportError
from maple.mediation import CapturedFile, ReviewMaterial
from maple.request_binding import BoundRequest
from maple.rules_snapshot import RulesSnapshot
class Audit:
    def __init__(self): self.rows=[]
    async def record(self,kind,raw): self.rows.append((kind,json.loads(raw)))
async def main():
    assert os.getuid()==10000
    audit=AuditLatch(Audit()); client=CheckBoxClient('/channel/check.sock',audit,peer_uid=10002)
    content=b'fixture rules'; digest=hashlib.sha256(content).hexdigest()
    files=(CapturedFile('/workspace/fixture',b'original fixture bytes'),)
    def material(revision):
        rules=RulesSnapshot(revision,'b'*40,digest,content)
        bound=BoundRequest(b'fixture request',b'agent reason','owner@example.org',revision,
                           tuple(item.identity() for item in files))
        return ReviewMaterial('fixture',bound,rules,files)
    assert json.loads(await client.review(material('a'*40)))['decision'] is True
    try: await client.review(material('c'*40))
    except CheckBoxTransportError: pass
    else: raise AssertionError('stale fixture rules were accepted')
asyncio.run(main())
'''

ATTACKER = r'''
import asyncio, hashlib, os
from maple.audit_latch import AuditLatch
from maple.checkbox_transport import CheckBoxClient, CheckBoxTransportError
from maple.mediation import ReviewMaterial
from maple.request_binding import BoundRequest
from maple.rules_snapshot import RulesSnapshot
class Audit:
    async def record(self,kind,raw): pass
async def main():
    assert os.getuid()==10000 and 10010 not in os.getgroups()
    content=b'fixture rules'; rules=RulesSnapshot('a'*40,'b'*40,hashlib.sha256(content).hexdigest(),content)
    bound=BoundRequest(b'request',b'reason','owner@example.org',rules.revision,())
    try: await CheckBoxClient('/channel/check.sock',AuditLatch(Audit()),peer_uid=10002).review(
        ReviewMaterial('fixture',bound,rules,()))
    except CheckBoxTransportError: return
    raise AssertionError('Sandbox fixture reached the CheckBox socket')
asyncio.run(main())
'''


def qualify(image):
    suffix = uuid.uuid4().hex
    volume, name = f'maple-checkbox-channel-{suffix}', f'maple-checkbox-server-{suffix}'
    source = Path(__file__).resolve().parents[1]
    mount_source = f'type=bind,source={source},target=/opt/maple,readonly'
    mount_channel = f'type=volume,source={volume},target=/channel,volume-nocopy'
    common = ['--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
              '--env','PYTHONPATH=/opt/maple','--mount',mount_source]
    created = []; process = None
    def run(command):
        return subprocess.run(command,check=True,capture_output=True,text=True,timeout=45).stdout.strip()
    try:
        if subprocess.run(['docker','volume','inspect',volume],capture_output=True).returncode == 0:
            raise RuntimeError('Fixture volume name already exists')
        assert run(['docker','volume','create','--label',f'maple.test.owner={suffix}',volume]) == volume
        created.append(volume)
        run(['docker','run','--rm','--network','none','--user','0:0','--mount',mount_channel,image,'python3','-c',
             "import os; os.chown('/channel',10002,10010); os.chmod('/channel',0o2770)"])
        process = subprocess.Popen(['docker','run','--rm','-i','--name',name,
            '--label',f'maple.test.owner={suffix}',*common,'--user','10002:10010',
            '--mount',mount_channel,image,'python3','-c',SERVER],stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        ready,_,_ = select.select([process.stdout],[],[],45)
        if not ready or not json.loads(process.stdout.readline()).get('ready'):
            raise RuntimeError('CheckBox fixture did not start')
        run(['docker','run','--rm',*common,'--user','10000:10000','--group-add','10010',
             '--mount',mount_channel+',readonly',image,'python3','-c',CLIENT])
        run(['docker','run','--rm',*common,'--user','10000:10000',
             '--mount',mount_channel+',readonly',image,'python3','-c',ATTACKER])
        output,error = process.communicate('finish\n',timeout=45)
        if process.returncode: raise RuntimeError('CheckBox fixture failed: '+error.strip())
        print(output.strip())
        print('InkBox UID and channel group succeeded; the Sandbox fixture lacked channel access.')
        print('Fixture rules, model and audit only; no deployed isolation or production policy was established.')
    finally:
        try: cleanup((name,),created,suffix)
        finally:
            if process is not None and process.poll() is None:
                try: process.wait(timeout=15)
                except subprocess.TimeoutExpired: process.kill(); process.wait(timeout=15)


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('image')
    qualify(parser.parse_args().image)
