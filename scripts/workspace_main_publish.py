"""Publish selected worktree text to remote workspace main."""

import argparse
import asyncio
import os
from pathlib import Path
import sqlite3
import sys
import uuid

from maple.github_publish import PublishError, PublishPlan
from maple.github_relay import GitHubRelayClient
from maple.mediation import EffectUncertain
from maple.workspace_main_publish import MainPublisher, new_main_plan


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--socket',required=True)
    parser.add_argument('--state-directory',default=str(Path.home()/'.local/state/maple/main-publication'))
    parser.add_argument('--run-id'); parser.add_argument('--resume',action='store_true')
    parser.add_argument('--workspace'); parser.add_argument('--main-worktree',help='Legacy option; no checkout is modified')
    parser.add_argument('--owner'); parser.add_argument('--repository'); parser.add_argument('--title')
    parser.add_argument('--justification'); parser.add_argument('--path',action='append',default=[])
    parser.add_argument('--all',action='store_true')
    args=parser.parse_args()
    if args.resume and (not args.run_id or any(value is not None for value in
            (args.workspace,args.main_worktree,args.owner,args.repository,args.title,args.justification))
            or args.path or args.all):
        print('Resume requires an ID and uses the saved plan.',file=sys.stderr); return 2
    run_id=args.run_id or uuid.uuid4().hex
    print('Publication ID: '+run_id,file=sys.stderr,flush=True)
    plan=None
    try:
        plan=PublishPlan(args.state_directory,run_id)
        existing=plan.load()
        if args.resume:
            if existing is None: raise PublishError('The publication plan was not found')
        else:
            if existing is not None: raise PublishError('This publication ID already exists; resume it instead')
            value=new_main_plan(run_id=run_id,workspace=args.workspace or os.getcwd(),main_worktree=args.main_worktree,
                owner=args.owner,repository=args.repository,title=args.title,justification=args.justification,
                paths=args.path,all_changes=args.all)
            plan.save(value)
        revision=asyncio.run(MainPublisher(GitHubRelayClient(args.socket),plan).publish())
        print(revision)
        return 0
    except EffectUncertain:
        print('Publication was not confirmed. Resume this ID; retries may repeat effects.',file=sys.stderr)
        return 2
    except PublishError as error:
        print('Publication stopped: '+str(error),file=sys.stderr); return 2
    except (ValueError,OSError,UnicodeError,sqlite3.Error):
        print('Publication stopped because local state or input was invalid.',file=sys.stderr); return 2
    finally:
        if plan is not None: plan.close()


if __name__=='__main__': raise SystemExit(main())
