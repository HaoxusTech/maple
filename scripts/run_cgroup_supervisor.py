"""Provision one pinned Sandbox's native cgroup on a trusted Docker host."""

import argparse
import asyncio
import json
import sys

from maple.audit_latch import AuditLatch
from maple.cgroup_supervisor import load_mount_manifest, provision
from maple.checkbox_audit import CheckBoxAuditClient


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('container','image','principal','session-id','socket','sandbox-socket','state-directory','audit-socket',
                 'mount-manifest'):
        parser.add_argument('--'+name,required=True)
    for name in ('peer-uid','socket-gid','audit-uid'):
        parser.add_argument('--'+name,type=int,required=True)
    parser.add_argument('--timeout',type=float,default=60)
    args=parser.parse_args()
    audit=AuditLatch(CheckBoxAuditClient(args.audit_socket,peer_uid=args.audit_uid))
    try:
        result=asyncio.run(provision(container=args.container,image=args.image,principal=args.principal,
            session_id=args.session_id,peer_uid=args.peer_uid,socket_gid=args.socket_gid,socket_path=args.socket,
            sandbox_socket=args.sandbox_socket,state_directory=args.state_directory,
            approved_mounts=load_mount_manifest(args.mount_manifest),audit=audit,timeout=args.timeout))
        print(json.dumps(result,sort_keys=True))
    except Exception as error:
        print('Cgroup supervisor stopped: '+type(error).__name__,file=sys.stderr)
        return 1
    return 0


if __name__=='__main__': raise SystemExit(main())
