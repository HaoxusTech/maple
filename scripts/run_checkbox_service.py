"""Run CheckBox with protected rules or the explicit stage-one reviewer.

The caller must provision isolated mounts and trusted UIDs. Requirements-aware
review also needs a current human-approved rules snapshot. This does not
establish deployed security.
"""

import argparse
import asyncio
import signal
import sys

from maple.checkbox_service import serve
from maple.governance_docker_factory import DockerGovernanceFactory
from maple.governance_requirements_evidence import DelegatedBootstrap


async def run(args):
    outbox_secret = getattr(args,'audit_outbox_postgres_secret_file',None)
    if not outbox_secret:
        raise ValueError('Set --audit-outbox-postgres-secret-file after reconciling any legacy CheckBox queue')
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for item in (signal.SIGINT, signal.SIGTERM): loop.add_signal_handler(item, stop.set)
    try:
        bootstrap_values=tuple(getattr(args,'delegated_bootstrap_'+name,None)
                               for name in ('pull','head','tree','reviewer'))
        if any(value is not None for value in bootstrap_values) and not all(
                value is not None for value in bootstrap_values):
            raise ValueError('Delegated bootstrap pin is incomplete')
        bootstrap=(DelegatedBootstrap(args.repository_id,args.branch,*bootstrap_values)
                   if all(value is not None for value in bootstrap_values) else None)
        development=getattr(args,'development_allow_all',False) or False
        def builder(audit):
            return DockerGovernanceFactory(audit, state_directory=args.agent_state_directory,
                image=args.agent_image, binary_package=args.agent_binary_package,
                model_socket=args.agent_model_socket, model=args.agent_model,
                agent_uid=args.agent_uid, agent_gid=args.agent_gid, model_gid=args.agent_model_gid,
                checkbox_gid=args.checkbox_gid, inkbox_uid=args.inkbox_uid,
                sandbox_uid=args.sandbox_uid, sandbox_gid=args.sandbox_gid,
                review_audit_capture=getattr(args,'review_audit_capture','metadata-v1'))
        await serve(state_directory=args.state_directory, review_socket=args.review_socket,
                    audit_socket=args.audit_socket, repository_id=args.repository_id,
                    branch=args.branch, human_reviewers=frozenset(args.human_reviewer_id or ()),
                    inkbox_uid=args.inkbox_uid, stop=stop, github_rules_socket=args.github_rules_socket,
                    rules_refresh_interval=getattr(args,'rules_refresh_interval',30.0),
                    rules_notification_interval=getattr(args,'rules_notification_interval',1.0),
                    requirements_git_socket=args.requirements_git_socket,
                    requirements_repository=args.requirements_repository,
                    governance_factory_builder=None if development else builder,
                    development_allow_all=development,audit_peer_uid=getattr(args,'audit_peer_uid',None),
                    audit_outbox_postgres_secret_file=outbox_secret,
                    allow_insecure_loopback_fixture=getattr(args,'allow_loopback_fixture',False),
                    delegated_bootstrap=bootstrap,
                    session_scope_secret_file=getattr(args,'session_scope_secret_file',None),
                    session_history_secret_file=getattr(args,'session_history_secret_file',None),
                    session_scope_team_id=getattr(args,'session_scope_team_id',None),
                    worker_history_only=getattr(args,'worker_history_only',False),
                    review_audit_capture=getattr(args,'review_audit_capture','metadata-v1'),
                    local_rules_bootstrap_file=getattr(args,'local_rules_bootstrap_file',None),
                    local_rules_audit_secret_file=getattr(args,'local_rules_audit_secret_file',None),
                    local_rules_owner_uid=getattr(args,'local_rules_owner_uid',None))
    finally:
        for item in (signal.SIGINT, signal.SIGTERM): loop.remove_signal_handler(item)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('state-directory','review-socket','audit-socket'):
        parser.add_argument('--'+name,required=True)
    parser.add_argument('--inkbox-uid',type=int,required=True)
    common_strings=('requirements-repository','agent-state-directory','agent-image',
                    'agent-binary-package','agent-model-socket','agent-model')
    common_integers=('agent-uid','agent-gid','agent-model-gid','checkbox-gid','sandbox-uid','sandbox-gid')
    github_strings=('branch','github-rules-socket','requirements-git-socket')
    github_integers=('repository-id',)
    local_strings=('local-rules-bootstrap-file','local-rules-audit-secret-file')
    local_integers=('local-rules-owner-uid',)
    policy_strings=(*common_strings,*github_strings,*local_strings)
    policy_integers=(*common_integers,*github_integers,*local_integers)
    for name in policy_strings: parser.add_argument('--'+name)
    for name in policy_integers: parser.add_argument('--'+name,type=int)
    parser.add_argument('--development-allow-all',action='store_true',
                        help='Stage-one development only: approve valid requests without assessing requirements')
    parser.add_argument('--audit-peer-uid',type=int)
    parser.add_argument('--audit-outbox-postgres-secret-file',required=True,
                        help='Protected PostgreSQL outbox URI. Reconcile old queues with scripts.migrate_sqlite_audit_outbox.')
    parser.add_argument('--session-scope-secret-file')
    parser.add_argument('--session-history-secret-file')
    parser.add_argument('--session-scope-team-id')
    parser.add_argument('--worker-history-only',action='store_true',
                        help='Stage-one only: enable scoped history reads without binding review context')
    parser.add_argument('--review-audit-capture',choices=('metadata-v1','raw-v1'),default='metadata-v1',
                        help='Record governance-review metadata or opt into raw internal observations')
    parser.add_argument('--allow-loopback-fixture',action='store_true')
    parser.add_argument('--rules-refresh-interval',type=float,default=30.0)
    parser.add_argument('--rules-notification-interval',type=float,default=1.0)
    parser.add_argument('--human-reviewer-id',type=int,action='append')
    parser.add_argument('--delegated-bootstrap-pull',type=int)
    parser.add_argument('--delegated-bootstrap-head')
    parser.add_argument('--delegated-bootstrap-tree')
    parser.add_argument('--delegated-bootstrap-reviewer',type=int)
    args=parser.parse_args()
    policy_names=(*policy_strings,*policy_integers,'human-reviewer-id',
                  'delegated-bootstrap-pull','delegated-bootstrap-head',
                  'delegated-bootstrap-tree','delegated-bootstrap-reviewer')
    def configured(name): return getattr(args,name.replace('-','_')) is not None
    local_names=(*local_strings,*local_integers)
    github_names=(*github_strings,*github_integers,'human-reviewer-id')
    local=any(configured(name) for name in local_names)
    if args.development_allow_all:
        forbidden=[name for name in policy_names if name not in ('requirements-repository',*local_names,*github_names)]
        if any(configured(name) for name in forbidden):
            parser.error('Development allow-all cannot be combined with a governance agent or delegated review')
        if local and any(configured(name) for name in github_names):
            parser.error('Local requirements cannot be combined with GitHub requirements settings')
        if any(configured(name) for name in ('requirements-repository',*local_names,*github_names)):
            missing=[name for name in ('requirements-repository',*(local_names if local else github_names))
                     if not configured(name)]
            if missing: parser.error('Development requirements need '+', '.join('--'+name for name in missing))
    else:
        missing=[name for name in (*common_strings,*common_integers,*(local_names if local else github_names))
                 if not configured(name)]
        if missing: parser.error('Governance review requires '+', '.join('--'+name for name in missing))
        if local and any(configured(name) for name in (*github_names,'delegated-bootstrap-pull',
                                                        'delegated-bootstrap-head','delegated-bootstrap-tree',
                                                        'delegated-bootstrap-reviewer')):
            parser.error('Local requirements cannot be combined with GitHub requirements settings')
    context=(args.session_scope_secret_file,args.session_history_secret_file,args.session_scope_team_id)
    if args.worker_history_only and (not args.development_allow_all or not all(value is not None for value in context)):
        parser.error('Worker history requires stage-one review and all session scope settings')
    if any(value is not None for value in context) and (not all(value is not None for value in context)
                                                        or not (args.allow_loopback_fixture or args.worker_history_only)):
        parser.error('Session review context requires all settings and --allow-loopback-fixture')
    bootstrap=(args.delegated_bootstrap_pull,args.delegated_bootstrap_head,
               args.delegated_bootstrap_tree,args.delegated_bootstrap_reviewer)
    if any(value is not None for value in bootstrap) and (
            not all(value is not None for value in bootstrap) or args.requirements_git_socket is None):
        parser.error('Delegated bootstrap requires its complete pin and whole requirements mode')
    try:
        asyncio.run(run(args))
    except KeyboardInterrupt:
        return 130
    except Exception as error:
        print(f'CheckBox service stopped: {type(error).__name__}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__': raise SystemExit(main())
