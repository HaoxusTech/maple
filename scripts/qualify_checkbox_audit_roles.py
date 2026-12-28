"""Qualify CheckBox audit transport across local Docker role UIDs.

The audit data and identities are fixtures. This does not establish deployed
isolation, permanent retention or audit-write recursion handling.
"""

import argparse
import json
from pathlib import Path
import select
import subprocess
import uuid

from scripts.qualify_role_journey import cleanup


SERVER = r'''
import asyncio, base64, json, os, sys
from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditServer
async def main():
    assert os.getuid()==10000
    journal=AuditJournal('/private/audit'); audit=AuditLatch(journal)
    server=await CheckBoxAuditServer(audit,peer_uid=10002).listen('/channel/audit.sock')
    try:
        print(json.dumps({'ready':True}),flush=True)
        assert (await asyncio.to_thread(sys.stdin.readline)).strip()=='finish'
        rows=journal.db.execute("SELECT kind,raw FROM observations ORDER BY sequence").fetchall()
        observed=[json.loads(raw) for kind,raw in rows if kind=='checkbox_observation']
        assert len(observed)==1 and observed[0]['uid']==10002 and observed[0]['kind']=='fixture_event'
        assert base64.b64decode(observed[0]['raw_base64'])==b'fixture\x00bytes\xff'
        assert any(kind=='checkbox_audit_peer_refused' for kind,_ in rows)
        print('InkBox retained the exact CheckBox observation and refused the Sandbox UID.',flush=True)
    finally:
        server.close(); await server.wait_closed(); await journal.close()
asyncio.run(main())
'''

CLIENT = r'''
import asyncio, os
from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditClient
async def main():
    assert os.getuid()==10002
    sequence=await AuditLatch(CheckBoxAuditClient('/channel/audit.sock',peer_uid=10000)).record(
        'fixture_event',b'fixture\x00bytes\xff')
    assert sequence>0
asyncio.run(main())
'''

ATTACKER = r'''
import asyncio, os
from maple.checkbox_audit import CheckBoxAuditClient, CheckBoxAuditUnavailable
async def main():
    assert os.getuid()==10000
    try: await CheckBoxAuditClient('/channel/audit.sock',peer_uid=10000).record('fixture_event',b'forged')
    except CheckBoxAuditUnavailable: return
    raise AssertionError('Sandbox fixture was accepted as CheckBox')
asyncio.run(main())
'''


def qualify(image):
    suffix=uuid.uuid4().hex
    channel,private=(f'maple-checkbox-audit-{label}-{suffix}' for label in ('channel','private'))
    name=f'maple-checkbox-audit-server-{suffix}'; created=[]; process=None
    source=Path(__file__).resolve().parents[1]
    code=f'type=bind,source={source},target=/opt/maple,readonly'
    channel_mount=f'type=volume,source={channel},target=/channel,volume-nocopy'
    private_mount=f'type=volume,source={private},target=/private,volume-nocopy'
    common=['--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
            '--env','PYTHONPATH=/opt/maple','--mount',code]
    def run(command):
        return subprocess.run(command,check=True,capture_output=True,text=True,timeout=45).stdout.strip()
    try:
        for volume in (channel,private):
            if subprocess.run(['docker','volume','inspect',volume],capture_output=True).returncode==0:
                raise RuntimeError('Fixture volume name already exists')
            assert run(['docker','volume','create','--label',f'maple.test.owner={suffix}',volume])==volume
            created.append(volume)
        run(['docker','run','--rm','--network','none','--user','0:0','--mount',channel_mount,
             '--mount',private_mount,image,'python3','-c',
             "import os; os.chown('/channel',10000,10010); os.chmod('/channel',0o2770); "
             "os.chown('/private',10000,10000); os.chmod('/private',0o700)"])
        process=subprocess.Popen(['docker','run','--rm','-i','--name',name,
            '--label',f'maple.test.owner={suffix}',*common,'--user','10000:10000','--group-add','10010',
            '--mount',channel_mount,'--mount',private_mount,image,'python3','-c',SERVER],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        ready,_,_=select.select([process.stdout],[],[],45)
        if not ready or not json.loads(process.stdout.readline()).get('ready'):
            raise RuntimeError('CheckBox audit fixture did not start')
        for uid,code_text in [('10002:10010',CLIENT),('10000:10010',ATTACKER)]:
            run(['docker','run','--rm',*common,'--user',uid,'--mount',channel_mount+',readonly',
                 image,'python3','-c',code_text])
        output,error=process.communicate('finish\n',timeout=45)
        if process.returncode: raise RuntimeError('Audit fixture failed: '+error.strip())
        print(output.strip())
        print('Fixture identities and local journal only; no deployed isolation or permanent retention was tested.')
    finally:
        try: cleanup((name,),created,suffix)
        finally:
            if process is not None and process.poll() is None:
                try: process.wait(timeout=15)
                except subprocess.TimeoutExpired: process.kill(); process.wait(timeout=15)


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('image')
    qualify(parser.parse_args().image)
