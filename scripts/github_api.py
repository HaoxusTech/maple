"""Call the configured governed GitHub repository relay without credentials.

This is a narrow repository API
command, not a substitute for native git or gh, durable retry or local audit.
"""

import argparse
import asyncio
import base64
import json
import sys
import uuid

from maple.github_relay import GitHubRelayClient
from maple.github_outbox_contract import _ID, _provenance
from maple.mediation import EffectUncertain

_BODY_LIMIT = 1024 * 1024


async def run(args, body):
    client=GitHubRelayClient(args.socket)
    return await client.request(method=args.method,path=args.path,body=body,
                                justification=args.justification.encode('utf-8'),request_id=args.request_id,
                                provenance=args.provenance)


def _sources(values):
    if not values: return None
    result={}
    for value in values:
        name,separator,request_id=value.partition('=')
        if not separator or name in result:
            raise ValueError('Invalid retained source')
        result[name]=request_id
    return _provenance(result)


def main():
    parser=argparse.ArgumentParser(description=__doc__,epilog=(
        'Linked publication: record a base commit read and inline tree write; pass their IDs as '
        '--source base=ID --source tree=ID when creating the commit. Add --source commit=ID '
        'when creating the branch. Read that branch, then add --source ref=ID when creating '
        'the pull request. Each request still requires approval.'))
    parser.add_argument('--socket',required=True)
    parser.add_argument('--method',required=True,choices=('GET','POST','PUT','PATCH','DELETE'))
    parser.add_argument('--path',required=True,help='Relative path within the configured repository API')
    parser.add_argument('--justification',default='',help='Optional agent-supplied context')
    parser.add_argument('--request-id',help='Stable ID for reconciling an unconfirmed request')
    parser.add_argument('--source',action='append',default=[],metavar='LABEL=REQUEST_ID',
                        help='Link a confirmed base, tree, commit, ref or pr_lookup request for review')
    parser.add_argument('--body-stdin',action='store_true',help='Read up to 1 MiB of request body from stdin')
    parser.add_argument('--headers',action='store_true',help='Print returned safe headers to stderr')
    args=parser.parse_args()
    try: args.provenance=_sources(args.source)
    except ValueError:
        print('Retained sources must have valid distinct publication or pr_lookup labels and request IDs.',file=sys.stderr)
        return 2
    try: reason=args.justification.encode('utf-8')
    except UnicodeError:
        print('The supplied justification must be valid UTF-8.',file=sys.stderr); return 2
    if len(reason)>8192:
        print('The supplied justification exceeds the supported limit.',file=sys.stderr); return 2
    body=sys.stdin.buffer.read(_BODY_LIMIT+1) if args.body_stdin else b''
    if len(body)>_BODY_LIMIT:
        print('The request body exceeds the supported limit.',file=sys.stderr); return 2
    args.request_id=args.request_id or str(uuid.uuid4())
    if not _ID.fullmatch(args.request_id):
        print('The request ID is invalid.',file=sys.stderr); return 2
    print('GitHub request ID: '+args.request_id,file=sys.stderr,flush=True)
    try: result=asyncio.run(run(args,body))
    except EffectUncertain:
        print('GitHub request was not confirmed; a retry may repeat an effect.',file=sys.stderr); return 2
    except (ValueError,OSError):
        print('GitHub request could not be submitted.',file=sys.stderr); return 2
    if result['decision'] is False:
        print('GitHub request denied: '+result['reason'],file=sys.stderr); return 3
    response=result['response']; status=response['status']
    print(f'GitHub HTTP {status}',file=sys.stderr)
    if args.headers: print(json.dumps(response['headers'],ensure_ascii=True),file=sys.stderr)
    try:
        sys.stdout.buffer.write(base64.b64decode(response['body_base64'],validate=True))
        sys.stdout.buffer.flush()
    except (OSError,ValueError): return 2
    return 0 if 200<=status<300 else 1


if __name__=='__main__': raise SystemExit(main())
