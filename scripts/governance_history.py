"""Read authorized audit history for the current session or governance review."""

import argparse
import asyncio
import json
import os
import sys

from maple.deadlines import CHECKBOX_CLIENT_SECONDS, CHECKBOX_SNAPSHOT_SECONDS
from maple.governance_history_tool import GovernanceHistoryClient, HistoryDenied
from maple.session_audit_history import MAX_HISTORY_READ_BYTES


def same_socket_path(first,second):
    if os.path.abspath(first)==os.path.abspath(second):
        return True
    try:
        return os.path.samefile(first,second)
    except OSError:
        return False


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    socket=os.environ.get('MAPLE_HISTORY_SOCKET'); uid=os.environ.get('MAPLE_INKBOX_UID')
    parser.add_argument('--socket',default=socket,
        help='History socket (defaults to MAPLE_HISTORY_SOCKET; do not use the decision-note socket)')
    parser.add_argument('--peer-uid',default=uid,type=int,
        help='Trusted history service UID (defaults to MAPLE_INKBOX_UID)')
    sub=parser.add_subparsers(dest='operation',required=True)
    query=sub.add_parser('query')
    query.add_argument('--category',action='append',required=True,
                       choices=('note','chat','tool','governance','outcome'))
    query.add_argument('--before',type=int)
    query.add_argument('--limit',type=int,default=50)
    read=sub.add_parser('read')
    read.add_argument('--sequence',type=int,required=True)
    read.add_argument('--offset',type=int,default=0)
    read.add_argument('--length',type=int,default=MAX_HISTORY_READ_BYTES,
                      help=f'bytes per read, between 1 and {MAX_HISTORY_READ_BYTES} (default: {MAX_HISTORY_READ_BYTES})')
    mediation=sub.add_parser('mediation',help='Find the scoped records for one mediation request')
    mediation.add_argument('--request-id',required=True,help='Canonical mediation request UUID')
    github=sub.add_parser('github',help='Find scoped evidence for one retained GitHub request')
    github.add_argument('--request-id',required=True,help='Retained GitHub request ID')
    args=parser.parse_args()
    if args.operation=='read' and not 1<=args.length<=MAX_HISTORY_READ_BYTES:
        read.error(f'--length must be between 1 and {MAX_HISTORY_READ_BYTES} bytes')
    if not args.socket:
        print('Scoped audit history is not configured: MAPLE_HISTORY_SOCKET is unset.',file=sys.stderr)
        return 2
    note_socket=os.environ.get('MAPLE_NOTE_SOCKET')
    if note_socket and same_socket_path(args.socket,note_socket):
        print('The decision-note socket is not an audit-history socket.',file=sys.stderr)
        return 2
    if args.peer_uid is None:
        print('The trusted audit-history peer UID is not configured.',file=sys.stderr)
        return 2
    if args.operation=='query':
        request={'operation':'query','categories':args.category,'before':args.before,'limit':args.limit}
    elif args.operation=='read':
        request={'operation':'read','sequence':args.sequence,'offset':args.offset,'length':args.length}
    elif args.operation=='mediation':
        request={'operation':'mediation','request_id':args.request_id}
    else:
        request={'operation':'github','request_id':args.request_id}
    try:
        timeout=2*CHECKBOX_CLIENT_SECONDS+CHECKBOX_SNAPSHOT_SECONDS+360 if socket is not None else 30
        result=asyncio.run(GovernanceHistoryClient(args.socket,peer_uid=args.peer_uid,timeout=timeout).call(request))
    except HistoryDenied as error:
        print('Audit history denied: '+str(error),file=sys.stderr)
        return 3
    except (OSError,ValueError):
        print('Scoped audit history is unavailable.',file=sys.stderr)
        return 2
    print(json.dumps(result,ensure_ascii=True,separators=(',',':')))
    return 0


if __name__=='__main__': raise SystemExit(main())
