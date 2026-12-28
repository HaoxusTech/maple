#!/usr/bin/env -S python3 -I
"""Fetch or submit an ordinary Git bundle through governed local Git."""

import argparse
import asyncio
import hashlib
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from maple.local_git_proposal import _BUNDLE_LIMIT
from maple.local_git_transport import LocalGitOutcomeUncertain, LocalGitProposalClient, LocalGitReadUnavailable
from maple.agent import ControlRefused, UncertainDelivery
from maple.workspace_sync import import_workspace_objects, observe_object_base


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository', required=True)
    parser.add_argument('--fetch', action='store_true', help='Fetch the current main as a Git bundle')
    parser.add_argument('--publish', action='store_true', help='Publish an authorized workspace change to main')
    parser.add_argument('--retain-worktree', type=Path, help='Retain a confirmed publication for future sessions; '
                        'the checkout needs refs/heads/main or refs/maple/workspace-main')
    parser.add_argument('--output', type=Path, help='New file for the fetched bundle')
    parser.add_argument('--base', help='Full current main commit ID')
    parser.add_argument('--ref', help='refs/heads/proposals/...')
    parser.add_argument('--bundle', type=Path, help='Bundle made with git bundle create')
    args = parser.parse_args()
    if args.retain_worktree is not None and not args.publish:
        parser.error('--retain-worktree requires --publish')
    if args.fetch:
        if args.publish or args.output is None or any(value is not None for value in
                                      (args.base, args.ref, args.bundle)):
            parser.error('--fetch requires --output and cannot be combined with proposal options')
    elif args.output is not None or any(
            value is None for value in (args.base, args.ref, args.bundle)):
        parser.error('a proposal requires --base, --ref, and --bundle')
    try:
        if args.retain_worktree is not None:
            observe_object_base(args.retain_worktree)
        socket = os.environ['MAPLE_LOCAL_GIT_SOCKET']
        peer_uid = int(os.environ['MAPLE_INKBOX_UID'])
        client = LocalGitProposalClient(socket, peer_uid=peer_uid)
        if args.fetch:
            result = asyncio.run(client.fetch(repository=args.repository))
            if result['type'] == 'result':
                bundle = result['snapshot'].pop('bundle')
                flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, 'O_NOFOLLOW', 0)
                with os.fdopen(os.open(args.output, flags, 0o600), 'wb') as stream:
                    stream.write(bundle)
                result['snapshot']['path'] = str(args.output)
        else:
            with args.bundle.open('rb') as stream:
                bundle = stream.read(_BUNDLE_LIMIT + 1)
            result = asyncio.run(client.propose(repository=args.repository, base=args.base,
                                                proposal_ref=args.ref, bundle=bundle, publish=args.publish))
    except LocalGitOutcomeUncertain as error:
        print(str(error), file=sys.stderr)
        return 4
    except LocalGitReadUnavailable as error:
        print(str(error), file=sys.stderr)
        return 2
    except ControlRefused as error:
        print('Workspace retention could not start: ' + str(error), file=sys.stderr)
        return 2
    except (KeyError, OSError, ValueError) as error:
        print('Local Git operation could not be completed: ' + str(error), file=sys.stderr)
        return 2
    if result['type'] == 'denied':
        operation = ('snapshot' if args.fetch else 'publication' if args.publish else 'proposal')
        if result['retryable']:
            print('Local Git ' + operation + ' review is unavailable: ' + result['reason'], file=sys.stderr)
            return 2
        print('Local Git ' + operation + ' was not approved: ' + result['reason'], file=sys.stderr)
        return 3
    if args.retain_worktree is not None:
        revision=result['publication']['candidate']
        try:
            import_workspace_objects(args.retain_worktree,args.base,revision,bundle,hashlib.sha256(bundle).hexdigest(),
                                     bundle_ref=args.ref)
        except (ControlRefused,UncertainDelivery,OSError,ValueError):
            result['retention']={'status':'pending','revision':revision}
            print(json.dumps(result,ensure_ascii=True,separators=(',',':')))
            print('Publication succeeded, but workspace retention is unconfirmed; reconcile before retrying.',
                  file=sys.stderr)
            return 4
        result['retention']={'status':'retained','revision':revision}
    print(json.dumps(result, ensure_ascii=True, separators=(',', ':')))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
