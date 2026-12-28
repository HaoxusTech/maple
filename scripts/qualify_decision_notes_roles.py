"""Check a network-disabled Sandbox UID against a distinct trusted note relay."""

import asyncio
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile

from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.decision_notes import DecisionNoteRelay
from maple.rules_snapshot import RulesSnapshot


class Loader:
    def __init__(self, audit):
        self.audit=audit
        content=b'synthetic fixture policy'
        self.rules=RulesSnapshot('a'*40,'b'*40,hashlib.sha256(content).hexdigest(),content)

    async def load_current(self): return self.rules


class CheckBox:
    def __init__(self): self.material=[]
    async def review(self, material):
        self.material.append(material)
        return b'{"decision":true,"explaination":"","mutating":true}'


async def run(image):
    if os.geteuid()!=0: raise RuntimeError('Run this disposable Docker fixture as root')
    with tempfile.TemporaryDirectory(prefix='maple-note-roles-',dir='/tmp') as directory:
        root=Path(directory); relay_dir=root/'relay'; relay_dir.mkdir(mode=0o755)
        journal=AuditJournal(root/'audit'); audit=AuditLatch(journal); gate=CheckBox()
        relay=DecisionNoteRelay(audit,Loader(audit),gate,principal='fixture@example.org',
                                session_id='fixture-session',peer_uid=10000)
        socket=relay_dir/'notes.sock'; server=await relay.listen(socket)
        os.chown(socket,0,10000); os.chmod(socket,0o660)
        payload=json.dumps({'kind':'decision_note','action':'Inspect evidence',
                            'reason':'Check the fixture','evidence':['fixture-event']}).encode()

        async def submit(uid, identifier):
            process=await asyncio.create_subprocess_exec('docker','run','--rm','-i','--network','none',
                '--user',f'{uid}:10000','--volume',f'{relay_dir}:/relay:ro',image,
                'maple-decision-note','--socket','/relay/notes.sock','--peer-uid','0','--note-id',identifier,
                stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
            output,error=await asyncio.wait_for(process.communicate(payload),30)
            return process.returncode,output,error

        try:
            code,output,error=await submit(10000,'a'*32)
            if code!=0 or not json.loads(output).get('decision'):
                raise RuntimeError('Sandbox note was not confirmed: '+error.decode(errors='replace'))
            code,_,_=await submit(10001,'b'*32)
            if code==0 or len(gate.material)!=1: raise RuntimeError('Untrusted Sandbox UID was not refused')
            rows=journal.db.execute('SELECT kind,raw FROM observations ORDER BY sequence').fetchall()
            if sum(kind=='agent_session_note' for kind,_ in rows)!=1:
                raise RuntimeError('Fixture audit did not retain exactly one note')
            if not any(kind=='agent_note_peer_refused' for kind,_ in rows):
                raise RuntimeError('Refused peer was not audited')
            print('Network-disabled Sandbox note was reviewed and audited; a different UID was refused.')
        finally:
            server.close(); await server.wait_closed(); await journal.close()


if __name__=='__main__':
    asyncio.run(run(sys.argv[1] if len(sys.argv)>1 else 'maple-decision-note-fixture:local'))
