"""Run one native worker and its governed model bridge in the Sandbox.

The host must supply network isolation, principal-bound mounts, a supervised
InkBox relay and model configuration. This process supplies none of those boundaries.
"""

import asyncio
import os
from pathlib import Path

from .collector_watch import watch as watch_collector
from .model_bridge_service import run as run_bridge
from .worker_service import serve as serve_worker


async def _started(task, ready, stopping, *, watch=()):
    ready_task=asyncio.create_task(ready.wait())
    try:
        done,_=await asyncio.wait((task,ready_task,stopping,*watch),return_when=asyncio.FIRST_COMPLETED)
        for component in (task,*watch):
            if component in done:
                await component
                raise RuntimeError('Sandbox component stopped during startup')
        return stopping not in done
    finally:
        ready_task.cancel(); await asyncio.gather(ready_task,return_exceptions=True)


async def serve(session, *, worker_socket, event_socket, socket_state_directory,
                model_socket, model_port, stop, ready=None, audit_health_socket=None,
                collector_uid=None, inkbox_uid=None, inkbox_gid=None, allow_unmonitored_fixture=False,
                terminal_control=False):
    """Start the bridge before the worker; stop both if either one fails."""
    try: paths=[Path(value) for value in (worker_socket,event_socket,model_socket,socket_state_directory)]
    except (TypeError,ValueError): raise ValueError('Absolute Sandbox paths are required') from None
    if audit_health_socket is not None:
        try: health_path=Path(audit_health_socket)
        except (TypeError,ValueError): raise ValueError('Absolute health socket path is required') from None
        if not health_path.is_absolute() or '..' in health_path.parts or health_path in paths:
            raise ValueError('A distinct absolute health socket path is required')
    if (type(allow_unmonitored_fixture) is not bool or type(terminal_control) is not bool
            or terminal_control and inkbox_uid is None
            or (allow_unmonitored_fixture and (audit_health_socket is not None or collector_uid is not None))
            or (not allow_unmonitored_fixture and (audit_health_socket is None or type(collector_uid) is not int
                                                    or collector_uid<0 or inkbox_uid is None))
            or (inkbox_gid is not None and (type(inkbox_gid) is not int or inkbox_gid<0))
            or (inkbox_uid is not None and (type(inkbox_uid) is not int or inkbox_uid<0))
            or not isinstance(stop,asyncio.Event) or (ready is not None and
            (not isinstance(ready,asyncio.Event) or ready.is_set() or ready is stop))
            or any(not path.is_absolute() or '..' in path.parts for path in paths)
            or len(set(paths[:3]))!=3):
        raise ValueError('Distinct absolute socket paths, private state and lifecycle events are required')
    if stop.is_set(): return
    bridge_stop=asyncio.Event(); worker_stop=asyncio.Event()
    bridge_ready=asyncio.Event(); worker_ready=asyncio.Event(); admission=asyncio.Event()
    storage_ready=asyncio.Event(); connected=asyncio.Event()
    session_id=asyncio.get_running_loop().create_future()
    bridge=worker=stopping=watcher=None
    try:
        stopping=asyncio.create_task(stop.wait())
        if not allow_unmonitored_fixture:
            watcher=asyncio.create_task(watch_collector(audit_health_socket,peer_uid=collector_uid,
                                                        storage_ready=storage_ready,connected=connected,
                                                        admission=admission,session_id=session_id))
            if not await _started(watcher,storage_ready,stopping): return
            resume=session_id.result()
            if resume is not None:
                if getattr(session,'resume',None) not in (None,resume):
                    raise ValueError('Configured native session differs from InkBox')
                session.resume=resume
        else: admission.set()
        bridge=asyncio.create_task(run_bridge(model_socket,model_port,bridge_stop,ready=bridge_ready,
                                               peer_uid=inkbox_uid))
        watchers=(watcher,) if watcher is not None else ()
        if not await _started(bridge,bridge_ready,stopping,watch=watchers): return
        worker=asyncio.create_task(serve_worker(session,worker_socket,event_socket,worker_stop,
            socket_state_directory=socket_state_directory,ready=worker_ready,admission=admission,socket_gid=inkbox_gid,
            input_peer_uid=inkbox_uid if inkbox_uid is not None else collector_uid,event_peer_uid=collector_uid,
            terminal_control=terminal_control,
            sandbox_input_uid=(os.getuid() if inkbox_uid is not None and inkbox_uid != os.getuid() else None)))
        if not await _started(worker,worker_ready,stopping,watch=(bridge,*watchers)): return
        if watcher is not None:
            if not await _started(watcher,connected,stopping,watch=(bridge,worker)): return
            admission.set()
        if ready is not None: ready.set()
        done,_=await asyncio.wait((bridge,worker,stopping,*watchers),return_when=asyncio.FIRST_COMPLETED)
        for task in (bridge,worker,*watchers):
            if task in done:
                await task
                raise RuntimeError('Sandbox component stopped unexpectedly')
    finally:
        admission.clear()
        bridge_stop.set(); worker_stop.set()
        if worker is not None and not worker_ready.is_set() and not worker.done(): worker.cancel()
        if watcher is not None: watcher.cancel()
        components=[task for task in (bridge,worker,watcher) if task is not None]
        if components:
            _,pending=await asyncio.wait(components,timeout=15)
            timed_out=bool(pending)
            for task in pending: task.cancel()
            results=await asyncio.gather(*components,return_exceptions=True)
        else: results=[]; timed_out=False
        if stopping is not None:
            stopping.cancel(); await asyncio.gather(stopping,return_exceptions=True)
        failures=[result for result in results if isinstance(result,Exception)]
        if failures: raise RuntimeError('Sandbox component cleanup or execution failed') from failures[0]
        if timed_out: raise RuntimeError('Sandbox component shutdown timed out')
