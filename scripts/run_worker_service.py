"""Run one Codex worker inside a separately provisioned local Sandbox."""

import argparse
import asyncio
import os
from pathlib import Path
import signal
import sys

from maple.live import NativeSession
from maple.cgroup_handoff import acquire_configured
from maple.worker_service import serve


async def run(args):
    paths = [Path(getattr(args, name)) for name in ('binary', 'worktree', 'state_directory', 'native_home', 'home')]
    if any(not path.is_absolute() or '..' in path.parts for path in paths):
        raise ValueError('Absolute worker paths are required')
    binary, worktree, state, native_home, home = paths
    environment = {'HOME':str(home), 'PATH':f'/opt/maple/bin:{binary.parent}:/usr/bin:/bin', 'LANG':'C.UTF-8'}
    placement_fd, received = await acquire_configured(getattr(args, 'native_cgroup_fd', None),
        getattr(args, 'native_cgroup_socket', None), getattr(args, 'native_cgroup_host_uid', None))
    try:
        session = NativeSession(binary, worktree, state, native_home, resume=getattr(args,'resume_thread',None),
                                environment=environment, placement_fd=placement_fd,
                                persist_empty=True, coding_worker=True,
                                native_questions=getattr(args,'enable_native_questions',False),
                                model=getattr(args,'native_model',None),
                                reasoning_effort=getattr(args,'native_reasoning_effort',None),
                                approved_skills_directory=getattr(args,'approved_skills_directory',None),
                                approved_skills_manifest_sha256=getattr(args,'approved_skills_manifest_sha256',None),
                                approved_skills_uid=getattr(args,'approved_skills_uid',None))
    except BaseException:
        if received: os.close(placement_fd)
        raise
    if placement_fd is not None: os.close(placement_fd)
    stop = asyncio.Event(); loop = asyncio.get_running_loop()
    loop.add_signal_handler(signal.SIGTERM, stop.set)
    try:
        await serve(session, args.worker_socket, args.event_socket, stop,
                    socket_state_directory=state/'socket-leases')
    finally:
        loop.remove_signal_handler(signal.SIGTERM)
        if placement_fd is not None and not session.closed: await session.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('binary', 'worktree', 'state-directory', 'native-home', 'home', 'worker-socket', 'event-socket'):
        parser.add_argument('--'+name, required=True)
    placement = parser.add_mutually_exclusive_group()
    placement.add_argument('--native-cgroup-fd', type=int, help='Trusted inherited cgroup v2 process-placement descriptor')
    placement.add_argument('--native-cgroup-socket', help='Trusted host placement handoff socket')
    parser.add_argument('--native-cgroup-host-uid', type=int, help='Expected host handoff UID')
    parser.add_argument('--native-model',help='Codex model alias to use for new and resumed sessions')
    parser.add_argument('--resume-thread',help='Native Codex thread ID to resume')
    parser.add_argument('--native-reasoning-effort',choices=('none','minimal','low','medium','high','xhigh'))
    parser.add_argument('--enable-native-questions',action='store_true',
                        help='Enable pinned Codex questions in default collaboration mode')
    parser.add_argument('--approved-skills-directory',help='Read-only host-approved skill snapshot')
    parser.add_argument('--approved-skills-manifest-sha256',help='Deployment-selected skill snapshot digest')
    parser.add_argument('--approved-skills-uid',type=int,help='Expected trusted snapshot producer UID')
    args = parser.parse_args()
    try:
        asyncio.run(run(args))
    except KeyboardInterrupt:
        return 130
    except Exception as error:
        print(f'Worker service stopped: {type(error).__name__}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
