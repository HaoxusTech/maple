"""Exercise live web retrieval from a network-disabled Sandbox fixture.

The host runs the InkBox relay; a separate Docker container has no network and
receives only its socket. This is not a deployed Slack or governance journey.
"""

import argparse
import asyncio
import json
import os
from pathlib import Path
import tempfile

from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.web_read import WebReadRelay


SANDBOX=r'''
import json, os, socket, subprocess, sys
if {name for _,name in socket.if_nameindex()}!={'lo'}: raise SystemExit('Sandbox has unexpected interfaces')
try: socket.getaddrinfo('lite.duckduckgo.com',443)
except OSError: direct_dns=False
else: direct_dns=True
if direct_dns: raise SystemExit('Sandbox unexpectedly resolved an internet name')
results=[]
for operation,value in [('fetch','https://www.wikipedia.org/'),('search','maple tree species')]:
    command=['/usr/bin/maple-web','--socket','/gateway/web.sock',
             '--inkbox-uid','0',operation,value]
    run=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=45)
    if run.returncode!=0: raise SystemExit('Web command failed: '+run.stderr.decode(errors='replace'))
    results.append({'operation':operation,'bytes':len(run.stdout),
                    'search_results':b'1. ' in run.stdout and b'https://' in run.stdout if operation=='search' else None})
if not all(item['bytes']>0 for item in results) or not results[1]['search_results']:
    raise SystemExit('Web retrieval or search results were empty')
print(json.dumps({'sandbox_uid':os.getuid(),'direct_dns':direct_dns,'results':results}),flush=True)
'''


async def qualify(image):
    if os.getuid()!=0: raise RuntimeError('Run this disposable Docker fixture as root')
    with tempfile.TemporaryDirectory(prefix='maple-web-roles-',dir='/tmp') as temporary:
        root=Path(temporary); root.chmod(0o755)
        gateway=root/'gateway'; gateway.mkdir(mode=0o755)
        journal=AuditJournal(root/'audit'); audit=AuditLatch(journal)
        relay=WebReadRelay(audit,peer_uid=10000,principal='fixture@example.org')
        path=gateway/'web.sock'; server=await relay.listen(path)
        os.chown(path,-1,10000); path.chmod(0o660)
        command=['docker','run','--rm','--network','none','--read-only','--user','10000:10000',
            '--tmpfs','/tmp:rw,nosuid,nodev,size=64m',
            '--mount',f'type=bind,source={gateway},target=/gateway,readonly',
            '--entrypoint','/opt/maple-venv/bin/python3',image,'-c',SANDBOX]
        try:
            process=await asyncio.create_subprocess_exec(*command,stdout=asyncio.subprocess.PIPE,
                                                         stderr=asyncio.subprocess.PIPE)
            stdout,stderr=await asyncio.wait_for(process.communicate(),120)
            if process.returncode!=0: raise RuntimeError('Sandbox fixture failed: '+stderr.decode(errors='replace'))
            result=json.loads(stdout)
            kinds=[row[0] for row in journal.db.execute('SELECT kind FROM observations')]
            if kinds.count('web_read_http_complete')<2 or 'checkbox_decision' in kinds:
                raise RuntimeError('Expected audited web reads without a CheckBox decision')
            print(json.dumps(result),flush=True)
        finally:
            server.close(); await server.wait_closed(); await journal.close()


if __name__=='__main__':
    parser=argparse.ArgumentParser(); parser.add_argument('image')
    asyncio.run(qualify(parser.parse_args().image))
