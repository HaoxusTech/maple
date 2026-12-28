"""Supervise an isolated governance agent's native worker and model bridge.

The host must provide the read-only requirements mount, isolated network and
filesystem, distinct Linux identities, authenticated socket mounts, and
per-review process lifecycle. This service is not an isolation boundary itself.
"""

import asyncio
from pathlib import Path
import re

from .governance_agent_model import GovernanceAgentModelHTTP
from .model_relay import ModelRelayClient
from .worker_service import serve as serve_worker


def require_readonly_workspace(path,*,mountinfo='/proc/self/mountinfo'):
    """Require a read-only covering mount with no writable nested mounts."""
    path=Path(path)
    if not path.is_absolute() or '..' in path.parts or not path.is_dir() or path.resolve()!=path:
        raise ValueError('An absolute non-symlink requirements directory is required')
    mounts=[]
    def unescape(value):
        return re.sub(r'\\([0-7]{3})',lambda match:chr(int(match.group(1),8)),value)
    try:
        for line in Path(mountinfo).read_text(encoding='utf-8').splitlines():
            before,_=line.split(' - ',1); fields=before.split()
            if len(fields)<6: raise ValueError('Invalid mount information')
            point=Path(unescape(fields[4]))
            if not point.is_absolute(): raise ValueError('Invalid mount point')
            mounts.append((point,set(fields[5].split(','))))
    except (OSError,ValueError,UnicodeError):
        raise ValueError('Requirements mount information is unavailable') from None
    ancestors=[(index,point,options) for index,(point,options) in enumerate(mounts)
               if point==path or point in path.parents]
    if not ancestors: raise ValueError('Requirements mount is unavailable')
    _,point,options=max(ancestors,key=lambda item:(len(item[1].parts),item[0]))
    if 'ro' not in options or 'rw' in options:
        raise ValueError('Requirements workspace must be mounted read-only')
    if any(path in point.parents and ('ro' not in options or 'rw' in options) for point,options in mounts):
        raise ValueError('Requirements workspace contains a writable nested mount')
    return path


async def serve(session_factory,*,model_socket,inkbox_uid,worker_socket,event_socket,
                socket_state_directory,checkbox_uid,checkbox_gid,stop,ready=None):
    """Start a loopback model bridge, then the peer-restricted native worker."""
    try: paths=[Path(value) for value in (model_socket,worker_socket,event_socket,socket_state_directory)]
    except (TypeError,ValueError): raise ValueError('Absolute service paths are required') from None
    if (not callable(session_factory) or any(not path.is_absolute() or '..' in path.parts for path in paths)
            or len(set(paths))!=len(paths) or any(type(uid) is not int or uid<0 for uid in
                                                   (inkbox_uid,checkbox_uid,checkbox_gid))
            or not isinstance(stop,asyncio.Event) or (ready is not None and
               (not isinstance(ready,asyncio.Event) or ready.is_set() or ready is stop))):
        raise ValueError('Distinct paths, trusted peers and lifecycle events are required')
    if stop.is_set(): return
    bridge=worker=stopping=waiting=None
    worker_stop,worker_ready=asyncio.Event(),asyncio.Event()
    try:
        bridge,site=await GovernanceAgentModelHTTP(ModelRelayClient(paths[0],peer_uid=inkbox_uid)).listen()
        port=site._server.sockets[0].getsockname()[1]
        session=session_factory(port)
        worker=asyncio.create_task(serve_worker(session,paths[1],paths[2],worker_stop,
            socket_state_directory=paths[3],ready=worker_ready,socket_gid=checkbox_gid,
            input_peer_uid=checkbox_uid,event_peer_uid=checkbox_uid,governance_events=True))
        stopping=asyncio.create_task(stop.wait()); waiting=asyncio.create_task(worker_ready.wait())
        done,_=await asyncio.wait((worker,stopping,waiting),return_when=asyncio.FIRST_COMPLETED)
        if worker in done:
            await worker
            raise RuntimeError('Governance worker stopped during startup')
        if stopping in done: return
        if ready is not None: ready.set()
        while not stop.is_set():
            if worker.done():
                await worker
                raise RuntimeError('Governance worker stopped unexpectedly')
            if not site._server.is_serving(): raise RuntimeError('Governance model bridge stopped unexpectedly')
            try: await asyncio.wait_for(stop.wait(),.25)
            except TimeoutError: pass
    finally:
        if ready is not None: ready.clear()
        worker_stop.set()
        if worker is not None and not worker_ready.is_set() and not worker.done(): worker.cancel()
        try:
            if worker is not None:
                try: await asyncio.wait_for(worker,15)
                except asyncio.CancelledError:
                    if asyncio.current_task().cancelling(): raise
        finally:
            for task in (waiting,stopping):
                if task is not None: task.cancel()
            await asyncio.gather(*(task for task in (waiting,stopping) if task is not None),return_exceptions=True)
            if bridge is not None: await bridge.cleanup()
