#!/usr/bin/env python3
"""Operator-only historical recovery. This command never creates an approval."""

import argparse
import asyncio
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditClient
from maple.checkbox_audit_outbox_postgres import PostgresAuditOutbox
from maple.local_git_recovery import recover_local_git_review
from maple.local_git_repository import ReadOnlyGitRepository
from maple.local_requirements_evidence import PostgresApprovalLookup
from maple.slack_receipts_postgres import PostgresSlackReceipts
from maple.trusted_secret import read_private_bytes
from maple.worker_transport import _json


async def run(args):
    expected=_json(read_private_bytes(args.expected,limit=8192))
    reader=ReadOnlyGitRepository(args.repository,owner_uid=args.repository_owner_uid)
    lookup=outbox=receipts=None
    try:
        lookup=await PostgresApprovalLookup.open(args.audit_reader_secret)
        outbox=await PostgresAuditOutbox.open(args.state_secret,
            CheckBoxAuditClient(args.audit_socket,peer_uid=args.audit_peer_uid))
        receipts=await PostgresSlackReceipts.open(args.state_secret,team_id=args.team_id,
            bot_id=args.bot_id,principal=args.receipt_owner_principal)
        scope=receipts.scope(principal=args.principal,user_id=args.user_id)
        return await recover_local_git_review(scope,reader,lookup,AuditLatch(outbox),expected=expected,
            attempt=args.attempt,inkbox_uid=args.approval_producer_uid)
    finally:
        if receipts is not None: await receipts.close()
        if outbox is not None: await outbox.close()
        if lookup is not None: await lookup.close()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('expected','repository','audit-reader-secret','state-secret','audit-socket',
                 'team-id','bot-id','receipt-owner-principal','principal','user-id'):
        parser.add_argument('--'+name,required=True)
    for name in ('repository-owner-uid','audit-peer-uid','approval-producer-uid','attempt'):
        parser.add_argument('--'+name,required=True,type=int)
    args=parser.parse_args()
    try:
        result=asyncio.run(run(args))
    except Exception as error:
        # Never print database connection strings, raw interactions or tokens.
        print(json.dumps({'recovered':False,'outcome':'uncertain','error_type':type(error).__name__,
                          'notice':'Recovery was not confirmed. Preserve state and inspect retained evidence; '
                                   'do not repeat the Git operation or approval.'}))
        return 2
    print(json.dumps(result,sort_keys=True))
    return 0


if __name__=='__main__':
    raise SystemExit(main())
