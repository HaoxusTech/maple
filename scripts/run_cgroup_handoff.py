"""Run one trusted, audited cgroup placement handoff on a Linux host."""

import argparse
import asyncio
import sys

from maple.audit_latch import AuditLatch
from maple.cgroup_handoff import serve_once
from maple.checkbox_audit import CheckBoxAuditClient


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('socket','group','audit-socket','peer-start-time','peer-boot-id','principal','session-id'):
        parser.add_argument('--'+name,required=True)
    for name in ('peer-pid','peer-uid','socket-gid','audit-uid'):
        parser.add_argument('--'+name,type=int,required=True)
    parser.add_argument('--timeout',type=float,default=60)
    args=parser.parse_args()
    audit=AuditLatch(CheckBoxAuditClient(args.audit_socket,peer_uid=args.audit_uid))
    try:
        asyncio.run(serve_once(path=args.socket,group=args.group,peer_pid=args.peer_pid,
            peer_uid=args.peer_uid,peer_start_time=args.peer_start_time,peer_boot_id=args.peer_boot_id,
            principal=args.principal,session_id=args.session_id,socket_gid=args.socket_gid,
            audit=audit,timeout=args.timeout))
    except Exception as error:
        print('Cgroup handoff stopped: '+type(error).__name__,file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__': raise SystemExit(main())
