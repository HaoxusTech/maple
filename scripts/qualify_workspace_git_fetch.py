"""Run an operator-initiated governed workspace Git acquisition canary.

This uses a direct trusted audit client, not the durable audit outbox. It does
not deliver the bundle, alter the live worktree, or originate from Slack.
"""

import argparse
import asyncio
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditClient
from maple.checkbox_transport import CheckBoxClient
from maple.github_repository import GitHubRepository
from maple.trusted_secret import read_secret
from maple.workspace_git_fetch import WorkspaceGitFetch


async def qualify(args):
    audit=AuditLatch(CheckBoxAuditClient(args.audit_socket,peer_uid=args.audit_uid))
    checkbox=CheckBoxClient(args.checkbox_socket,audit,peer_uid=args.checkbox_uid)
    repository=GitHubRepository(audit,checkbox,checkbox,owner=args.owner,repository=args.repository,
                                token=read_secret(args.token_file))
    with tempfile.TemporaryDirectory(prefix='maple-workspace-fetch-') as directory:
        fetcher=WorkspaceGitFetch(repository,audit,principal=args.principal,directory=directory)
        result=await fetcher.fetch(args.base)
        if hashlib.sha256(result.content).hexdigest()!=result.sha256:
            raise RuntimeError('Returned bundle hash does not match')
        if result.content:
            bundle=Path(directory)/'snapshot.bundle'; bundle.write_bytes(result.content)
            heads=subprocess.check_output(['/usr/bin/git','bundle','list-heads',str(bundle)],
                                          text=True,stderr=subprocess.DEVNULL,timeout=15).strip()
            if heads!=result.target+' refs/maple/export': raise RuntimeError('Bundle target does not match')
        print(json.dumps({'base':result.base,'target':result.target,'bytes':len(result.content),
            'sha256':result.sha256,'observation_id':result.observation_id,
            'confirmation_id':result.confirmation_id,'fetch_id':result.fetch_id,
            'audit':'direct trusted client, not outbox','origin':'operator canary'}))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('audit-socket','checkbox-socket','token-file','owner','repository','principal','base'):
        parser.add_argument('--'+name,required=True)
    parser.add_argument('--audit-uid',type=int,required=True)
    parser.add_argument('--checkbox-uid',type=int,required=True)
    asyncio.run(qualify(parser.parse_args()))


if __name__=='__main__': main()
