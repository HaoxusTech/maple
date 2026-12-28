"""Start Maple's actual pinned native session in a disposable mapped worker."""

import asyncio
import os
from pathlib import Path

from maple.live import NativeSession
from scripts.run_sandbox_service import configure_model_bridge


async def main():
    if os.environ.get('MAPLE_MAPPED_FIXTURE')!='1' or os.geteuid()!=0:
        raise RuntimeError('A disposable mapped-root worker is required')
    base=Path('/home/maple/native-session-fixture')
    base.mkdir(mode=0o700,exist_ok=True)
    work=base/'work'; work.mkdir(mode=0o700,exist_ok=True)
    home=base/'native-home'; state=base/'state'
    configure_model_bridge(home,work,18437,'gpt-fixture')
    session=NativeSession('/codex/bin/codex',work,state,home,environment={
        'HOME':'/home/maple','PATH':'/codex/bin:/usr/bin:/bin','LANG':'C.UTF-8',
        'MAPLE_WEB_SOCKET':'/relay/web.sock','MAPLE_INKBOX_UID':'65534'},model='gpt-fixture')
    try:
        await session.start()
        if not session.thread or not session.yolo_confirmed():
            raise RuntimeError('Native session and worker settings were not confirmed')
        print('real pinned native agent attached in mapped-root worker',flush=True)
    finally:
        await session.close()


if __name__=='__main__': asyncio.run(main())
