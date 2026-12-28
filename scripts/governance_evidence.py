"""Inspect the exact evidence bound to this governance review."""

import argparse
import asyncio
import base64
import hashlib
import json
import sys

from maple.governance_evidence_tool import GovernanceEvidenceClient
from maple.governance_evidence_scope import read_scope


async def run(args):
    client = GovernanceEvidenceClient(args.socket, peer_uid=args.peer_uid)
    scope=None
    if args.scope_file:
        scope=read_scope(args.scope_file,owner_uid=args.peer_uid)
        manifest=await client.call({'operation':'manifest'})
        if any(manifest.get(key)!=value for key,value in scope.items()):
            raise OSError('Evidence scope differs from the socket')
        args.binding=scope['request_digest']
        if args.review_binding is not None and args.review_binding!=scope['review_binding']:
            raise OSError('Evidence review binding differs')
        args.review_binding=scope['review_binding']
    if args.operation == 'manifest':
        result = await client.call({'operation': 'manifest'})
        if (result.get('request_digest') != args.binding
                or scope is not None and any(result.get(key)!=value for key,value in scope.items())):
            raise OSError('Evidence binding differs')
        return json.dumps(result, ensure_ascii=True, separators=(',', ':')).encode() + b'\n'
    if args.operation == 'page':
        raw = await client.read_page(args.key, args.offset, binding=args.binding,expected_scope=scope)
        if args.format == 'base64-json':
            result = {'request_digest': args.binding, 'key': args.key, 'offset': args.offset,
                      'size': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
                      'data_base64': base64.b64encode(raw).decode('ascii')}
            return json.dumps(result, ensure_ascii=True, separators=(',', ':')).encode() + b'\n'
        return raw
    if args.operation == 'window':
        return await client.read_text_window(args.offset, binding=args.binding,expected_scope=scope)
    if args.operation == 'requirements-list':
        result=await client.requirements_list(args.cursor,binding=args.binding,review_binding=args.review_binding)
        return json.dumps(result,ensure_ascii=False,separators=(',',':')).encode()+b'\n'
    if args.operation == 'requirements-page':
        result=await client.requirements_page(args.path,args.offset,binding=args.binding,review_binding=args.review_binding)
        return json.dumps(result,ensure_ascii=False,separators=(',',':')).encode()+b'\n'
    return await client.read_all(args.key, binding=args.binding,expected_scope=scope)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--socket', required=True)
    parser.add_argument('--peer-uid', required=True, type=int)
    source=parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--binding')
    source.add_argument('--scope-file',help='Read the trusted review scope instead of copying its binding')
    parser.add_argument('--review-binding',default=None,
                        help='Required for requirements-list and requirements-page')
    sub = parser.add_subparsers(dest='operation', required=True)
    sub.add_parser('manifest')
    read = sub.add_parser('read')
    read.add_argument('--key', required=True)
    page = sub.add_parser('page')
    page.add_argument('--key', required=True)
    page.add_argument('--offset', default=0, type=int)
    page.add_argument('--format', choices=('raw', 'base64-json'), default='raw',
                      help='Emit exact bytes directly or as a bounded, hashed JSON page')
    window = sub.add_parser('window')
    window.add_argument('--offset', default=0, type=int)
    requirements_list = sub.add_parser('requirements-list')
    requirements_list.add_argument('--cursor',default=0,type=int)
    requirements_page = sub.add_parser('requirements-page')
    requirements_page.add_argument('--path',required=True)
    requirements_page.add_argument('--offset',default=0,type=int)
    args = parser.parse_args()
    try:
        raw = asyncio.run(run(args))
        sys.stdout.buffer.write(raw)
        sys.stdout.buffer.flush()
    except (OSError, ValueError):
        print('Bound review evidence is unavailable.', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
