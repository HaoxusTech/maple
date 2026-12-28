"""Publish selected worktree changes through the configured governed GitHub relay."""

import argparse
import asyncio
import os
from pathlib import Path
import sqlite3
import sys
import uuid

from maple.github_publish import PublishError, PublishPlan, Publisher, new_plan
from maple.github_relay import GitHubRelayClient
from maple.mediation import EffectUncertain
from maple.skill_routes import skill_socket


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--socket',help='Principal-bound InkBox GitHub relay socket; optional for configured skill routes')
    parser.add_argument('--state-directory',default=str(Path.home()/'.local/state/maple/publish'))
    parser.add_argument('--run-id',help='Stable publication ID; printed when a run starts')
    parser.add_argument('--resume',action='store_true',help='Continue the saved plan for --run-id')
    parser.add_argument('--branch-only',action='store_true',help='Stage and verify a branch without opening a PR')
    parser.add_argument('--workspace',help='Git worktree root; defaults to the current directory')
    parser.add_argument('--owner'); parser.add_argument('--repository'); parser.add_argument('--base')
    parser.add_argument('--branch',help='New branch name; defaults to maple/<run-id>')
    parser.add_argument('--title'); parser.add_argument('--body')
    parser.add_argument('--justification',help='Optional agent-supplied context for publication requests')
    parser.add_argument('--path',action='append',default=[],
                        help='Changed file or directory to include, not a branch name; repeat as needed')
    parser.add_argument('--all',action='store_true',help='Explicitly include all tracked and unignored untracked changes')
    args=parser.parse_args()
    if args.resume and not args.run_id:
        print('A publication ID is required to resume.',file=sys.stderr); return 2
    if args.resume and (any(value is not None for value in (args.workspace,args.owner,args.repository,args.base,
            args.branch,args.title,args.body,args.justification)) or args.path or args.all):
        print('Resume uses the saved plan; do not supply new publication arguments.',file=sys.stderr); return 2
    run_id=args.run_id or uuid.uuid4().hex
    print('Publication ID: '+run_id,file=sys.stderr,flush=True)
    plan=None
    try:
        plan=PublishPlan(args.state_directory,run_id)
        existing=plan.load()
        if args.resume:
            if existing is None: raise PublishError('The publication plan was not found')
            if args.branch_only and not existing.get('branch_only',False):
                raise PublishError('The saved plan is not branch-only; start a new publication')
        else:
            if existing is not None: raise PublishError('This publication ID already exists; resume it instead')
            value=new_plan(run_id=run_id,workspace=args.workspace or os.getcwd(),owner=args.owner,repository=args.repository,
                base=args.base or 'main',branch=args.branch or 'maple/'+run_id,title=args.title,body=args.body or '',
                justification=args.justification,paths=args.path,all_changes=args.all,branch_only=args.branch_only)
            plan.save(value)
        socket=args.socket
        if socket is None and os.environ.get('MAPLE_SKILL_ROUTES'):
            saved=plan.load()
            socket=skill_socket(os.environ['MAPLE_SKILL_ROUTES'],saved['owner'],saved['repository'])
        if socket is None: raise PublishError('The repository relay socket is not configured')
        result=asyncio.run(Publisher(GitHubRelayClient(socket),plan).publish())
        print('Verified branch: '+result if plan.load().get('branch_only',False) else result)
        return 0
    except EffectUncertain:
        print('A GitHub request was not confirmed. Resume this publication ID; retries may repeat effects.',file=sys.stderr)
        return 2
    except PublishError as error:
        print('Publication stopped: '+str(error),file=sys.stderr)
        return 2
    except (ValueError,OSError,UnicodeError,sqlite3.Error):
        print('Publication stopped because local state or input was invalid.',file=sys.stderr)
        return 2
    finally:
        if plan is not None: plan.close()


if __name__=='__main__': raise SystemExit(main())
