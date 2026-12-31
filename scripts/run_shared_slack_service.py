"""Run one shared Slack intake with a persistent Docker Sandbox per person.

The trusted host supplies Docker access, PostgreSQL, CheckBox, audit, model and
Slack credentials. The Sandbox receives only principal-bound relay sockets.
This entry point does not provision governance policy or a production deployment.
"""

import argparse
import asyncio
from contextlib import AsyncExitStack
from importlib.metadata import version
import json
import os
from pathlib import Path
import signal
import sys

from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditClient
from maple.checkbox_audit_outbox_postgres import PostgresAuditOutbox
from maple.checkbox_transport import CheckBoxClient
from maple.docker_user_sandbox import DockerUserSandbox
from maple.github_repository import GitHubRepository
from maple.github_rules_proposals import GitHubRulesProposals
from maple.local_git_iam import LocalGitPolicy, _REPOSITORY
from maple.local_git_isolation import require_git_quarantine
from maple.local_git_repository import TrustedGitRepository
from maple.native_user_sessions import PostgresNativeUserSessions
from maple.shared_user_runtime import SharedUserRuntimeFactory
from maple.shared_rules_service import SharedRulesService
from maple.skill_routes import skill_route_name
from maple.slack_coordination import SlackCoordinator
from maple.slack_pause_control import SlackPauseControl
from maple.plugin_jobs import schedules
from maple.action_log import saved_completions
from maple.slack_receipt_acknowledgement import SlackReceiptAcknowledgements
from maple.slack_reaction import SlackReaction, SlackReactionLifecycle
from maple.slack_receipts_postgres import PostgresSlackReceipts
from maple.slack_service import read_token
from maple.slack_shared_delivery import DEFAULT_MW, SharedSlackDelivery
from maple.worker_slots import DEFAULT_CW
from maple.slack_socket import SocketIntake
from maple.trusted_secret import read_private_bytes, read_secret


def _github_configuration(args):
    config=[getattr(args,name,None) for name in ('github_owner','github_repository','github_token_file',
            'gh_binary','gh_sha256','gh_executor_uid','gh_executor_gid')]
    if any(value is not None for value in config) and not all(value is not None for value in config):
        raise ValueError('GitHub repository, executor and account token are required together')
    return config


def _local_git_configuration(args):
    entries=getattr(args,'local_git_repository',None) or ()
    policy=getattr(args,'local_git_policy',None)
    quarantine=getattr(args,'local_git_quarantine',None)
    if not entries and policy is None and quarantine is None: return None
    if not entries or policy is None or quarantine is None:
        raise ValueError('Local Git repositories, policy and quarantine must be configured together')
    repositories={}
    for entry in entries:
        if not isinstance(entry,str) or '=' not in entry:
            raise ValueError('A local Git repository requires NAME=PATH')
        name,path=entry.split('=',1)
        if (not _REPOSITORY.fullmatch(name) or '..' in name or name in repositories
                or not Path(path).is_absolute() or '..' in Path(path).parts
                or Path(path) in map(Path,repositories.values())):
            raise ValueError('Local Git repository names and absolute paths must be unique')
        repositories[name]=path
    if any(not Path(value).is_absolute() or '..' in Path(value).parts for value in (policy,quarantine)):
        raise ValueError('Local Git policy and quarantine paths must be absolute')
    return repositories,policy,quarantine


def _github_repositories(audit,checkbox,config,rules,skills,*,origin,fixture,additional_skills=(),local_git=None):
    token=read_secret(config[2]) if config[2] is not None else None
    configured=[item for item in (config[:2],rules,skills,*additional_skills) if item[0] is not None]
    if local_git is not None:
        names=[item[1].casefold() for item in configured]
        policy=LocalGitPolicy.load(local_git[1])
        if (len(names)!=len(set(names)) or any(item[1] not in local_git[0]
                or not policy.contains_repository(item[1]) for item in configured)
                or config[0] is not None and policy.is_protected(config[1])
                or any(item[0] is not None and not policy.is_protected(item[1])
                       for item in (rules,skills,*additional_skills))):
            raise ValueError('Each GitHub repository requires a distinct same-named local Git policy mapping')
    policy=local_git[1] if local_git is not None else None
    def protected(values):
        if values[0] is None: return None
        return GitHubRulesProposals(audit,checkbox,checkbox,owner=values[0],repository=values[1],
            token=token,protected_branch='main',origin=origin,
            allow_loopback_fixture=fixture,local_git_policy=policy)
    rules_repository=protected(rules); skills_repository=protected(skills)
    extra=tuple(protected(item) for item in additional_skills)
    approved=tuple(item for item in (skills_repository,*extra) if item is not None)
    workspace=(GitHubRepository(audit,checkbox,checkbox,owner=config[0],repository=config[1],
        token=token,origin=origin,allow_loopback_fixture=fixture,approved_skills=approved,local_git_policy=policy)
        if config[0] is not None else None)
    return workspace,rules_repository,skills_repository,extra


def _rules_gateway_configuration(args, *, fixture, github_gid):
    names=('github_rules_socket_directory','github_rules_socket_gid','rules_read_token_file',
           'rules_repository_id','rules_webhook_secret_file','rules_webhook_port','requirements_cache_directory')
    values=[getattr(args,name,None) for name in names]
    if not any(value is not None for value in values): return None
    if (any(value is None for value in values) or not getattr(args,'rules_owner',None)
            or not getattr(args,'rules_repository',None)
            or type(values[1]) is not int or values[1]<0
            or not fixture and (values[1] in (args.sandbox_gid,args.socket_gid,github_gid)
                                or args.checkbox_uid in (args.sandbox_uid,os.getuid()))):
        raise ValueError('A complete, isolated GitHub rules gateway configuration is required')
    return values


async def _supervise(coordinator,audit,stop,terminal=None,control=None,rules=None,*,acknowledgements=None,maintenance=None):
    async def audit_watch():
        while True:
            if audit.failed: raise OSError('InkBox audit path is unavailable')
            await asyncio.sleep(.1)
    components=[asyncio.create_task(coordinator.run()),
                asyncio.create_task(audit_watch())]
    if acknowledgements is not None: components.append(asyncio.create_task(acknowledgements.run()))
    if terminal is not None: components.append(asyncio.create_task(terminal.watch()))
    if maintenance is not None: components.append(asyncio.create_task(maintenance()))
    listeners=([control] if control is not None else [])+list(rules or ())
    for listener,_ in listeners: components.append(asyncio.create_task(listener.serve_forever()))
    components.append(asyncio.create_task(stop.wait()))
    try:
        done,_=await asyncio.wait(components,return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            if task is not components[-1]:
                await task
                raise RuntimeError('Shared Slack component stopped unexpectedly')
    finally:
        handlers=()
        if listeners:
            for listener,_ in listeners: listener.close()
            await asyncio.sleep(0)
            handlers=tuple(task for listener in listeners for task in listener[1])
            for task in handlers: task.cancel()
        for task in components: task.cancel()
        results=await asyncio.gather(*components,*handlers,return_exceptions=True)
        failures=[result for result in results if isinstance(result,Exception)]
        if failures: raise RuntimeError('Shared Slack component failed or cleanup was unconfirmed') from failures[0]


async def run(args, stop):
    if version('slack-sdk')!='3.45.0': raise ValueError('The qualified Slack SDK 3.45.0 is required')
    if not isinstance(stop,asyncio.Event): raise ValueError('A stop event is required')
    if stop.is_set(): return
    if (getattr(args,'enable_mapped_root_worker',False)
            and 1073741824<=args.checkbox_uid<1610612736):
        raise ValueError('CheckBox UID overlaps the reserved mapped-worker identity range')
    if getattr(args,'enable_session_preservation',False) and not getattr(args,'enable_session_notes',False):
        raise ValueError('Session preservation requires session notes')
    if getattr(args,'enable_worker_history',False) and not getattr(args,'enable_session_notes',False):
        raise ValueError('Worker audit history requires session notes')
    thread_scoped = getattr(args, 'thread_scoped_sessions', False)
    if not thread_scoped or not args.enable_session_notes:
        raise ValueError("Shared chat requires session notes and thread-scoped sessions")
    if args.maple_workers < 1 or args.codex_workers < 1:
        raise ValueError("Worker counts must be positive")
    from slack_sdk.socket_mode.aiohttp import SocketModeClient
    from slack_sdk.web.async_client import AsyncWebClient

    app_token=read_token(args.app_token_file,'xapp-')
    bot_token=read_token(args.bot_token_file,'xoxb-')
    model_token=read_secret(args.model_token_file) if args.model_token_file else None
    fixture=args.allow_loopback_fixture
    queue_id = os.environ.get("MAPLE_SLACK_QUEUE_ID")
    if not fixture and not queue_id:
        raise ValueError("Set MAPLE_SLACK_QUEUE_ID from the intended Slack receipt database before connecting")
    github_config=_github_configuration(args)
    local_git_config=_local_git_configuration(args)
    if local_git_config is not None:
        LocalGitPolicy.load(local_git_config[1])
        require_git_quarantine(local_git_config[2])
        for repository in local_git_config[0].values(): TrustedGitRepository(repository)
    gateway_config=_rules_gateway_configuration(args,fixture=fixture,github_gid=github_config[6])
    if getattr(args,'enable_workspace_refresh',False) and github_config[0] is None:
        raise ValueError('Workspace refresh requires a configured GitHub repository')
    if github_config[5] is not None and github_config[5]==args.checkbox_uid:
        raise ValueError('The GitHub executor must be separate from CheckBox')
    rules_config=[getattr(args,name,None) for name in ('rules_owner','rules_repository')]
    if any(value is not None for value in rules_config) and (
            not all(value is not None for value in rules_config)
            or github_config[0] is None and gateway_config is None):
        raise ValueError('Protected proposals require both repository names and the shared GitHub executor')
    proposal_rules=rules_config if github_config[0] is not None else [None,None]
    skills_config=[getattr(args,name,None) for name in ('skills_owner','skills_repository')]
    if any(value is not None for value in skills_config) and (
            not all(value is not None for value in skills_config) or github_config[0] is None):
        raise ValueError('Shared-skills proposals require both repository names and the shared GitHub executor')
    extra=[]
    for value in getattr(args,'additional_skills_repository',()) or ():
        if not isinstance(value,str) or value.count('/')!=1:
            raise ValueError('Additional skill repositories must be OWNER/REPOSITORY')
        owner,repository=value.split('/')
        skill_route_name(owner,repository)
        extra.append((owner,repository))
    if extra and github_config[0] is None:
        raise ValueError('Additional skill repositories require the shared GitHub executor')
    async with AsyncExitStack() as stack:
        audit_client=CheckBoxAuditClient(args.audit_socket,peer_uid=args.checkbox_uid)
        # A standby waits on the existing exclusive PostgreSQL owner lock.
        # It must not open Slack or any shared listener while another owner is live.
        while not stop.is_set():
            try:
                outbox=await PostgresAuditOutbox.open(args.database_secret_file,audit_client,
                                                     allow_insecure_loopback_fixture=fixture)
                break
            except BlockingIOError:
                if fixture:
                    raise
                try:
                    await asyncio.wait_for(stop.wait(), 5)
                except TimeoutError:
                    pass
        else:
            return
        stack.push_async_callback(outbox.close)
        await outbox.flush()
        audit=AuditLatch(outbox)
        sessions=await PostgresNativeUserSessions.open(args.database_secret_file,
            allow_insecure_loopback_fixture=fixture,thread_scoped=thread_scoped)
        stack.push_async_callback(sessions.close)
        receipts=await PostgresSlackReceipts.open(args.database_secret_file,team_id=args.team_id,bot_id=args.bot_id,
            principal=args.receipt_owner,allow_insecure_loopback_fixture=fixture,queue_id=queue_id,
            thread_scoped=thread_scoped)
        stack.push_async_callback(receipts.close)
        if not fixture:
            from maple.task_queue import replay_audit
            while await replay_audit(receipts, audit) == 100:
                if stop.is_set():
                    return
        checkbox=CheckBoxClient(args.checkbox_socket,audit,peer_uid=args.checkbox_uid)
        github,rules,skills,extra_repositories=_github_repositories(audit,checkbox,github_config,
            proposal_rules,skills_config,origin=getattr(args,'github_origin','https://api.github.com'),fixture=fixture,
            additional_skills=extra,local_git=local_git_config)
        host=DockerUserSandbox(audit,root=args.sandbox_root,namespace=args.namespace,image=args.sandbox_image,
            workspace_volume=args.workspace_volume,persona_volume=args.persona_volume,
            worker_package=args.worker_package,chat_package=args.chat_package or args.worker_package,persona_revision=args.persona_revision,
            model=args.model,sandbox_uid=args.sandbox_uid,sandbox_gid=args.sandbox_gid,socket_gid=args.socket_gid,
            inkbox_uid=os.getuid(),shared_main=args.shared_main,
            native_reasoning_effort=getattr(args,'native_reasoning_effort',None),
            reasoning_model=getattr(args,'reasoning_model',None),chat_model=getattr(args,'chat_model',None),
            chat_reasoning_effort=getattr(args,'chat_reasoning_effort',None),legacy_principal=args.legacy_principal,
            native_questions=getattr(args,'enable_slack_questions',False),
            legacy_home=args.legacy_home,legacy_worktree=args.legacy_worktree,
            github_owner=github_config[0],github_repository=github_config[1],gh_binary=github_config[3],
            gh_sha256=github_config[4],gh_executor_uid=github_config[5],gh_executor_gid=github_config[6],
            rules_owner=proposal_rules[0],rules_repository=proposal_rules[1],
            skills_owner=skills_config[0],skills_repository=skills_config[1],
            session_notes=getattr(args,'enable_session_notes',False),additional_skills=extra,
            worker_history=getattr(args,'enable_worker_history',False),local_git=local_git_config is not None,
            local_git_policy=local_git_config[1] if local_git_config else None,
            mapped_root_worker=getattr(args,'enable_mapped_root_worker',False),
            approved_skills_volume=getattr(args,'approved_skills_volume',None),
            approved_skills_manifest_sha256=getattr(args,'approved_skills_manifest_sha256',None),
            approved_skills_uid=getattr(args,'approved_skills_uid',None),
            approved_skill_profiles=json.loads(Path(args.approved_skill_profiles).read_bytes())
            if getattr(args,'approved_skill_profiles',None) is not None else None)
        from maple.deployed_source import running_source
        source = None if fixture else await running_source(host)
        # Disable environment-selected SDK proxies before any connection.
        web=AsyncWebClient(token=bot_token,proxy='http://127.0.0.1:9')
        client=SocketModeClient(app_token=app_token,web_client=web,proxy='http://127.0.0.1:9')
        web.proxy=client.proxy=None
        async def close_client():
            if not client.closed: await client.close()
        stack.push_async_callback(close_client)
        reaction_lifecycle = SlackReactionLifecycle()
        installed = getattr(args,'installed_optional_module',None) or ()
        factory=SharedUserRuntimeFactory(client,audit,checkbox,sessions,host.paths_for,host.provision,
            initial_modules_for=host.initial_chat_modules,reaction_lifecycle=reaction_lifecycle,
            optional_plugin_for=lambda principal: host.optional_plugin(principal,installed),
            inbox_secret=args.database_secret_file,reply_secret=args.database_secret_file,bot_token=bot_token,
            team_id=args.team_id,bot_id=args.bot_id,model_endpoint=args.responses_endpoint,model_token=model_token,
            sandbox_uid=args.sandbox_uid,sandbox_gid=args.socket_gid,identity_endpoint=args.identity_endpoint,
            reply_endpoint=args.reply_endpoint,allow_loopback_fixture=fixture,allow_same_uid_fixture=fixture,
            github_repository=github,
            session_ledger_secret=args.database_secret_file if getattr(args,'enable_session_notes',False) else None,
            enable_session_preservation=getattr(args,'enable_session_preservation',False),
            enable_worker_history=getattr(args,'enable_worker_history',False),
            local_git_repositories=local_git_config[0] if local_git_config else None,
            local_git_policy=local_git_config[1] if local_git_config else None,
            local_git_quarantine=local_git_config[2] if local_git_config else None,
            github_account_principals=getattr(args,'github_account_principal',()),
            github_account_issue_principals=getattr(args,'github_account_issue_principal',()),
            account_gh_binary=github_config[3] if getattr(args,'github_account_principal',()) else None,
            account_gh_sha256=github_config[4] if getattr(args,'github_account_principal',()) else None,
            gh_executor_uid=github_config[5],gh_executor_gid=github_config[6],
            rules_repository=rules,skills_repository=skills,
            additional_skills_repositories=extra_repositories,
            workspace_refresh=getattr(args,'enable_workspace_refresh',False),
            enable_questions=getattr(args,'enable_slack_questions',False),
            modal_endpoint=getattr(args,'modal_endpoint','https://slack.com/api/views.open'),
            model_audit_capture=getattr(args,'model_audit_capture','metadata-v1'),
            web_body_capture=getattr(args,'web_body_capture','metadata-v1'))
        identity=factory.identity
        reactions=SlackReaction(audit,checkbox,checkbox,team_id=args.team_id,token=bot_token,
                                reply_endpoint=args.reply_endpoint,allow_loopback_fixture=fixture,
                                lifecycle=reaction_lifecycle)
        acknowledgements=SlackReceiptAcknowledgements(receipts,identity,reactions,audit)
        intake=SocketIntake(client,receipts,audit,team_id=args.team_id,bot_id=args.bot_id,
                            receipt_notify=acknowledgements.offer)
        view_config = tuple(getattr(args, "view_"+key, None) for key in
                            ("origin", "port", "assets", "audit_key_file"))
        if any(item is not None for item in view_config):
            from aiohttp import web
            from maple.slack_views import SlackViews
            origin, port, assets, key_file = view_config
            if not all(view_config) or not 1 <= port <= 65535 or fixture:
                raise ValueError("View requires HTTPS origin, local port, assets and private audit key")
            views = SlackViews(audit, identity, checkbox, checkbox, origin=origin, bot_token=bot_token,
                               audit_key=read_private_bytes(key_file, limit=32), assets=assets, receipts=receipts,
                               preview_file=getattr(args, "view_preview_file", None),
                               previous_origins=getattr(args, "view_previous_origin", ()))
            app = web.Application()
            views.routes(app)
            runner = web.AppRunner(app, access_log=None)
            await runner.setup()
            stack.push_async_callback(runner.cleanup)
            await web.TCPSite(runner, "127.0.0.1", port).start()
            factory.view_panes = views
        delivery=SharedSlackDelivery(receipts,audit,identity,sessions,factory,team_id=args.team_id,bot_id=args.bot_id,
            worker_limit=getattr(args,'codex_workers',DEFAULT_CW),acknowledgements=acknowledgements,
            installed_modules=installed, plugin_manifest=schedules(),
            chat_limit=getattr(args,'maple_workers',DEFAULT_MW),
            remove_conversation_volume=host.remove_conversation_volume)
        delivery.source = source
        stack.push_async_callback(delivery.close)
        delivery.saved = await saved_completions(receipts)
        coordinator=SlackCoordinator(intake,delivery,audit)
        if getattr(factory, "view_panes", None):
            coordinator.set_event_notify(factory.view_panes.offer)
        profiles = getattr(args,'approved_skill_profiles',None)
        async def stage_profile(principal,digest):
            return await host.stage_skill_profile(principal,digest,json.loads(Path(profiles).read_bytes()))

        async def replace_profile(**values):
            return await delivery.replace_user_profile(**values,stage_profile=stage_profile)

        release = getattr(args, "upgrade_release", None)
        if release:
            from maple.releases import Releases
            from maple.slack_reply import SlackReply
            sender = SlackReply(audit, checkbox, checkbox, team_id=args.team_id, token=bot_token,
                                endpoint=args.reply_endpoint, allow_loopback_fixture=fixture)
            delivery.upgrades = Releases(coordinator, checkbox, sender, os.getenv("MAPLE_REVISION"), release)
            await delivery.upgrades.recover()

        control = SlackPauseControl(coordinator, audit, peer_uid=os.getuid(),
                                    upgrade=delivery.upgrades.control if release else None,
                                    replace_profile=replace_profile if profiles else None)
        control_listener=await stack.enter_async_context(control.listen_private(args.sandbox_root))
        rules_listener=None
        if gateway_config is not None:
            directory,gid,token_file,repository_id,webhook_file,port,cache_directory=gateway_config
            rules_service=SharedRulesService(audit,owner=rules_config[0],repository=rules_config[1],
                repository_id=repository_id,branch=getattr(args,'rules_branch','main'),token=read_secret(token_file),
                webhook_secret=read_secret(webhook_file).encode('ascii'),peer_uid=args.checkbox_uid,
                socket_directory=directory,socket_gid=gid,cache_directory=cache_directory,webhook_port=port,
                origin=getattr(args,'rules_read_origin','https://api.github.com'),allow_loopback_fixture=fixture)
            rules_listener=await stack.enter_async_context(rules_service.listen())
        await _supervise(coordinator,audit,stop,control=control_listener,rules=rules_listener,
                         acknowledgements=acknowledgements,maintenance=delivery.maintain_conversation_sessions)


async def _main(args):
    stop=asyncio.Event(); loop=asyncio.get_running_loop()
    for item in (signal.SIGINT,signal.SIGTERM): loop.add_signal_handler(item,stop.set)
    try: await run(args,stop)
    finally:
        for item in (signal.SIGINT,signal.SIGTERM): loop.remove_signal_handler(item)


def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument("--upgrade-release", help="InkBox owner and prepared release JSON")
    parser.add_argument('--installed-optional-module', action='append', default=[])
    parser.add_argument('--maple-workers',type=int,default=os.environ.get('MW',DEFAULT_MW),
                        help='Maximum concurrent Maple chat tasks (MW)')
    parser.add_argument('--codex-workers',type=int,default=os.environ.get('CW',DEFAULT_CW),
                        help='Maximum live Codex sessions in this deployment (default: 5)')
    for name in ('app-token-file','bot-token-file','database-secret-file','audit-socket','checkbox-socket',
                 'team-id','bot-id','receipt-owner','sandbox-root','namespace','sandbox-image','workspace-volume',
                 'worker-package','model','responses-endpoint'):
        parser.add_argument('--'+name,required=True)
    for name in ('checkbox-uid','sandbox-uid','sandbox-gid','socket-gid'):
        parser.add_argument('--'+name,type=int,required=True)
    for name in ('persona-volume','persona-revision','chat-package','model-token-file','legacy-principal','legacy-home','legacy-worktree','reasoning-model','chat-model'):
        parser.add_argument('--'+name)
    for name in ('native-reasoning-effort','chat-reasoning-effort'):
        parser.add_argument('--'+name,choices=('none','minimal','low','medium','high','xhigh'))
    for name in ('github-owner','github-repository','github-token-file','gh-binary','gh-sha256',
                 'rules-owner','rules-repository','skills-owner','skills-repository'):
        parser.add_argument('--'+name)
    for name in ('gh-executor-uid','gh-executor-gid'):
        parser.add_argument('--'+name,type=int)
    for name in ('github-rules-socket-directory','rules-read-token-file','rules-webhook-secret-file',
                 'requirements-cache-directory'):
        parser.add_argument('--'+name)
    for name in ('github-rules-socket-gid','rules-repository-id','rules-webhook-port'):
        parser.add_argument('--'+name,type=int)
    parser.add_argument('--rules-branch',default='main')
    parser.add_argument('--rules-read-origin',default='https://api.github.com',help=argparse.SUPPRESS)
    parser.add_argument('--additional-skills-repository',action='append',default=[],
                        help='Additional protected skills repository as OWNER/REPOSITORY; repeat as needed')
    parser.add_argument('--github-account-principal',action='append',default=[],
                        help='Verified email authorized to use the configured GitHub account for bounded reads')
    parser.add_argument('--github-account-issue-principal',action='append',default=[],
                        help='Previously granted verified email additionally authorized to create GitHub issues')
    parser.add_argument('--local-git-repository',action='append',default=[],
                        help='Trusted local Git repository as NAME=PATH; repeat as needed')
    parser.add_argument('--local-git-policy',help='Trusted local Git IAM policy file')
    parser.add_argument('--approved-skills-volume',help='Existing immutable approved-skill snapshot volume')
    parser.add_argument('--approved-skills-manifest-sha256',help='Deployment-selected approved snapshot digest')
    parser.add_argument('--approved-skills-uid',type=int,help='Trusted host UID owning the snapshot files')
    parser.add_argument('--approved-skill-profiles',help='Trusted host JSON mapping verified users to approved snapshots')
    parser.add_argument('--local-git-quarantine',help='Bounded private Git quarantine mount')
    parser.add_argument('--github-origin',default='https://api.github.com',help=argparse.SUPPRESS)
    parser.add_argument('--model-audit-capture',choices=('metadata-v1','raw-v1'),default='metadata-v1',
                        help='Record model-request metadata or opt into raw disclosure evidence')
    parser.add_argument('--web-body-capture',choices=('metadata-v1','raw-v1'),default='metadata-v1',
                        help='Record web response metadata or opt into raw response bytes')
    parser.add_argument('--shared-main',default='/workspace/main')
    parser.add_argument('--view-origin', help='Dedicated HTTPS origin for private Slack charts')
    parser.add_argument('--view-preview-file', help='Private route published by the local View tunnel monitor')
    parser.add_argument('--view-previous-origin', action='append', default=[], help='Recognize older Slack cards')
    parser.add_argument('--view-port', type=int, help='Loopback port behind the HTTPS proxy')
    parser.add_argument('--view-assets', help='Trusted Maple View pane asset directory')
    parser.add_argument('--view-audit-key-file', help='Private 32-byte audit encryption key')
    parser.add_argument('--identity-endpoint',default='https://slack.com/api/users.info')
    parser.add_argument('--reply-endpoint',default='https://slack.com/api/chat.postMessage')
    parser.add_argument('--enable-slack-questions',action='store_true',help='Enable Slack-native worker questions')
    parser.add_argument('--enable-session-notes',action='store_true',
                        help='Enable per-user audit-scoped session notes')
    parser.add_argument('--thread-scoped-sessions',action='store_true',
                        help='Select native workers by verified Slack thread after applying the scoped migrations')
    parser.add_argument('--enable-mapped-root-worker',action='store_true',
                        help='Enable a persistent mapped-root worker with cron')
    parser.add_argument('--enable-worker-history',action='store_true',
                        help='Enable governed worker audit history; requires session notes and CheckBox history')
    parser.add_argument('--enable-session-preservation',action='store_true',
                        help='Schedule inactive-session retrospectives; requires session notes')
    parser.add_argument('--enable-workspace-refresh',action='store_true',
                        help='Refresh shared workspace Git objects without changing active worktrees')
    parser.add_argument('--modal-endpoint',default='https://slack.com/api/views.open',help=argparse.SUPPRESS)
    parser.add_argument('--allow-loopback-fixture',action='store_true',help=argparse.SUPPRESS)
    try: asyncio.run(_main(parser.parse_args()))
    except KeyboardInterrupt: return 130
    except Exception as error:
        print('Shared Slack service stopped: '+type(error).__name__,file=sys.stderr)
        return 1
    return 0


if __name__=='__main__': raise SystemExit(main())
