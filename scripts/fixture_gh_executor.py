"""Run the real gh executor in a disposable, network-disabled fixture role."""

import asyncio
import json
import os
import socket
import sys

from maple.gh_executor_service import serve


async def main(binary_sha256):
    if os.getuid()!=10003 or {name for _,name in socket.if_nameindex()}!={'lo'}:
        raise RuntimeError('The fixture executor must be isolated')
    with open('/proc/self/mountinfo',encoding='utf-8') as mountinfo:
        mounts={line.split()[4] for line in mountinfo}
    if mounts.intersection({'/workspace','/trusted','/sandbox/workspace'}):
        raise RuntimeError('The fixture executor must not see the workspace or credentials')
    stop=asyncio.Event(); ready=asyncio.Event()
    service=asyncio.create_task(serve(binary='/opt/gh',binary_sha256=binary_sha256,
        relay_socket='/gh-relay/github.sock',command_socket='/gh-control/gh.sock',
        state_directory='/tmp/gh-state',inkbox_uid=10001,socket_gid=10011,
        owner='owner',repository='workspace',stop=stop,ready=ready))
    waiting=asyncio.create_task(ready.wait())
    try:
        done,_=await asyncio.wait((service,waiting),return_when=asyncio.FIRST_COMPLETED)
        if service in done:
            await service
            raise RuntimeError('Fixture gh executor stopped before readiness')
        print(json.dumps({'ready':'executor'}),flush=True)
        if (await asyncio.to_thread(sys.stdin.readline)).strip()!='finish':
            raise RuntimeError('Fixture gh executor shutdown was not requested')
        stop.set(); await asyncio.wait_for(service,20)
        print('The isolated native gh executor stopped cleanly.',flush=True)
    finally:
        stop.set()
        for task in (service,waiting):
            if not task.done(): task.cancel()
        await asyncio.gather(service,waiting,return_exceptions=True)


if __name__=='__main__':
    asyncio.run(main(sys.argv[1]))
