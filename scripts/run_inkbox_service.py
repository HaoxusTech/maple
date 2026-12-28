"""Run one configured InkBox with protected credentials and reviewed rules.

The host must provision role isolation, private state, current human-approved
rules and trusted socket mounts. This entry point does not establish deployment
security, complete audit, or a live Slack journey on its own.
"""

import argparse
import asyncio
import base64
import binascii
from contextlib import AsyncExitStack
from importlib.metadata import version
import signal
import sys

from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditClient, CheckBoxAuditServer
from maple.checkbox_audit_outbox_postgres import PostgresAuditOutbox
from maple.checkbox_transport import CheckBoxClient
from maple.decision_notes import DecisionNoteRelay
from maple.governed_model import GovernedModel
from maple.governance_agent_model import GovernanceAgentModel, GovernanceAgentRelay
from maple.governance_git_cache import GitObjectCache
from maple.gh_command_transport import GhCommandGateway, GhExecutorClient
from maple.github_relay import GitHubRelay
from maple.github_repository import GitHubRepository
from maple.github_outbox_postgres import PostgresGitHubOutbox
from maple.github_outbox_supervision import GitHubOutboxSupervisor
from maple.github_rules_gateway import GitHubRulesGateway
from maple.github_rules_proposals import GitHubRulesProposals
from maple.github_rules_webhook import RulesSignal, RulesWebhook
from maple.inkbox_runtime import InkBoxRuntime, ProtectedProposal
from maple.local_terminal_connection import LocalTerminalConnection
from maple.model_relay import ModelRelay
from maple.rules_publish import RulesPublisher
from maple.rules_reader import GiteaRulesReader
from maple.slack_ingress import canonical_principal
from maple.slack_receipts_postgres import PostgresSlackReceipts
from maple.slack_reply_outbox_postgres import PostgresSlackReplyOutbox
from maple.slack_reply_service import build_reply_service
from maple.slack_service import read_token
from maple.slack_terminal_handoff import SlackTerminalHandoff
from maple.slack_pause_control import SlackPauseControl
from maple.session_ledger_postgres import PostgresSessionLedger
from maple.native_user_sessions import PostgresNativeUserSessions
from maple.trusted_secret import read_secret
from maple.terminal_grants import TerminalGrants
from maple.terminal_web import SlackTerminalPane
from maple.worker_event_inbox_postgres import PostgresWorkerEventInbox
from maple.web_read import WebReadRelay
from maple.worker_transport import WorkerClient
from maple.workspace_git_fetch import WorkspaceGitFetch
from maple.workspace_sync_coordinator import WorkspaceSyncCoordinator
from maple.workspace_sync_supervisor import WorkspaceSyncSupervisor


class AuditConfigurationError(ValueError):
    """The audit backend must be configured before startup."""


async def run(args, stop):
    remote_audit=getattr(args,'postgres_audit_socket',None)
    audit_directory=getattr(args,'audit_directory',None)
    audit_socket=getattr(args,'audit_socket',None)
    outbox_secret=getattr(args,'audit_outbox_postgres_secret_file',None)
    legacy_audit=audit_directory is not None or audit_socket is not None
    if legacy_audit and not args.allow_loopback_fixture:
        raise AuditConfigurationError('Reconcile and archive the legacy InkBox journal before removing --audit-directory and --audit-socket')
    if remote_audit and legacy_audit:
        raise AuditConfigurationError('Choose one InkBox audit backend')
    if not remote_audit and (not audit_directory or not audit_socket or outbox_secret is not None):
        raise AuditConfigurationError('Configure --postgres-audit-socket for the PostgreSQL audit outbox')
    if not outbox_secret and not args.allow_loopback_fixture:
        raise AuditConfigurationError('Configure --audit-outbox-postgres-secret-file for InkBox audit')
    if version('slack-sdk') != '3.45.0': raise ValueError('The qualified Slack SDK 3.45.0 is required')
    from slack_sdk.socket_mode.aiohttp import SocketModeClient
    from slack_sdk.web.async_client import AsyncWebClient
    github_config=[getattr(args,name,None) for name in ('github_token_file','github_owner',
                                                        'github_repository','github_socket')]
    if getattr(args,'github_outbox_directory',None) is not None:
        raise ValueError('Import the legacy workspace queue with scripts.migrate_sqlite_github_outbox, '
                         'then remove --github-outbox-directory and configure --github-outbox-postgres-secret-file.')
    if getattr(args,'rules_proposal_outbox_directory',None) is not None:
        raise ValueError('Import the legacy requirements queue with scripts.migrate_sqlite_github_outbox, '
                         'then remove --rules-proposal-outbox-directory and configure '
                         '--rules-proposal-outbox-postgres-secret-file.')
    github_postgres=getattr(args,'github_outbox_postgres_secret_file',None)
    github_enabled=any(value is not None for value in (*github_config,github_postgres))
    github_origin=getattr(args,'github_origin','https://api.github.com')
    if (github_enabled and (not all(github_config) or not github_postgres)
            or not github_enabled and github_origin!='https://api.github.com'):
        raise ValueError('GitHub settings must be configured together')
    if github_enabled and (args.github_owner.casefold(),args.github_repository.casefold())==(
            args.rules_owner.casefold(),args.rules_repository.casefold()):
        raise ValueError('Workspace and protected rules repositories must differ')
    objects_directory=getattr(args,'workspace_objects_directory',None)
    objects_fixture=getattr(args,'workspace_objects_fixture_remote',None)
    if objects_directory is not None and not github_enabled:
        raise ValueError('Workspace object refresh requires GitHub and a private directory')
    if objects_fixture is not None and (objects_directory is None or not args.allow_loopback_fixture):
        raise ValueError('A fixture workspace remote requires the loopback fixture mode')
    gh_config=[getattr(args,name,None) for name in ('gh_command_socket','gh_executor_socket',
               'gh_executor_relay_socket','gh_executor_uid','gh_executor_gid')]
    gh_enabled=any(value is not None for value in gh_config)
    if gh_enabled and (not all(value is not None for value in gh_config) or not github_enabled
                       or gh_config[4]==args.checkbox_gid):
        raise ValueError('gh command requires complete executor settings and the workspace GitHub relay')
    gh_rules_config=[getattr(args,name,None) for name in
                     ('gh_rules_executor_socket','gh_rules_executor_relay_socket')]
    gh_rules_enabled=any(value is not None for value in gh_rules_config)
    if gh_rules_enabled and (not gh_enabled or not all(value is not None for value in gh_rules_config)):
        raise ValueError('The rules gh executor requires both sockets and the workspace gh command')
    skills_config=[getattr(args,name,None) for name in ('skills_owner','skills_repository','skills_proposal_socket',
                                                        'skills_proposal_outbox_postgres_secret_file')]
    skills_enabled=any(value is not None for value in skills_config)
    if skills_enabled and (not github_enabled or not all(value is not None for value in skills_config)):
        raise ValueError('Shared-skills proposals require a workspace and complete PostgreSQL settings')
    if skills_enabled and (skills_config[0].casefold(),skills_config[1].casefold()) in {
            (args.github_owner.casefold(),args.github_repository.casefold()),
            (args.rules_owner.casefold(),args.rules_repository.casefold())}:
        raise ValueError('Shared-skills and other repositories must differ')
    gh_skills_config=[getattr(args,name,None) for name in
                      ('gh_skills_executor_socket','gh_skills_executor_relay_socket')]
    gh_skills_enabled=any(value is not None for value in gh_skills_config)
    if gh_skills_enabled and (not gh_enabled or not skills_enabled
                              or not all(value is not None for value in gh_skills_config)):
        raise ValueError('The shared-skills gh executor requires both sockets and its proposal relay')
    app_token=read_token(args.app_token_file,'xapp-'); bot_token=read_token(args.bot_token_file,'xoxb-')
    rules_token=read_secret(args.rules_token_file); model_token=read_secret(args.model_token_file)
    principal=canonical_principal(args.principal)
    pane_config=[getattr(args,name,None) for name in
                 ('terminal_web_origin','terminal_web_port','terminal_web_session_id','terminal_audit_key_file')]
    if any(value is not None for value in pane_config) and not all(value is not None for value in pane_config):
        raise ValueError('Terminal web origin, port, session and audit key must be configured together')
    if pane_config[1] is not None and (type(pane_config[1]) is not int or not 1<=pane_config[1]<=65535):
        raise ValueError('Terminal web port must be between 1 and 65535')
    receipt_secret=getattr(args,'receipt_postgres_secret_file',None)
    if getattr(args,'receipt_directory',None) is not None:
        raise ValueError('SQLite Slack receipts are no longer supported by InkBox. '
                         'Import any retained receipts with scripts.migrate_sqlite_slack_receipts, '
                         'then remove --receipt-directory and configure --receipt-postgres-secret-file.')
    if receipt_secret is None:
        raise ValueError('Configure --receipt-postgres-secret-file for Slack receipts.')
    reply_secret=getattr(args,'reply_postgres_secret_file',None)
    if getattr(args,'outbox_directory',None) is not None:
        raise ValueError('Import retained SQLite replies with scripts.migrate_sqlite_slack_outbox, '
                         'then remove --outbox-directory and configure --reply-postgres-secret-file.')
    if reply_secret is None:
        raise ValueError('Configure --reply-postgres-secret-file for Slack replies.')
    inbox_secret=getattr(args,'inbox_postgres_secret_file',None)
    if getattr(args,'inbox_directory',None) is not None:
        raise ValueError('Import retained SQLite events with scripts.migrate_sqlite_worker_inbox, '
                         'then remove --inbox-directory and configure --inbox-postgres-secret-file.')
    if inbox_secret is None:
        raise ValueError('Configure --inbox-postgres-secret-file for worker events.')
    session_secret=getattr(args,'session_ledger_postgres_secret_file',None)
    native_session_secret=getattr(args,'native_session_postgres_secret_file',None)
    note_socket=getattr(args,'note_socket',None)
    if (session_secret is None)!=(note_socket is None):
        raise ValueError('Session ledger and note socket must be configured together')
    if session_secret is not None and native_session_secret is None:
        raise ValueError('Session ledger requires the trusted native-session mapping')
    if session_secret is not None and not args.allow_loopback_fixture:
        raise ValueError('Session lifecycle is not yet qualified for a live deployment')
    async with AsyncExitStack() as stack:
        if remote_audit:
            client=CheckBoxAuditClient(remote_audit,peer_uid=args.checkbox_uid)
            if outbox_secret:
                audit_outbox=await PostgresAuditOutbox.open(outbox_secret,client,
                    allow_insecure_loopback_fixture=args.allow_loopback_fixture)
                stack.push_async_callback(audit_outbox.close)
                await audit_outbox.flush()
                audit=AuditLatch(audit_outbox)
            else:
                audit=AuditLatch(client)
        else:
            journal=AuditJournal(audit_directory); stack.push_async_callback(journal.close)
            audit=AuditLatch(journal)
        native_sessions=None
        if native_session_secret is not None:
            native_sessions=await PostgresNativeUserSessions.open(native_session_secret,
                allow_insecure_loopback_fixture=args.allow_loopback_fixture)
            stack.push_async_callback(native_sessions.close)
        session_ledger=None
        if session_secret is not None:
            session_ledger=await PostgresSessionLedger.open(session_secret,audit,principal=principal,
                native_sessions=native_sessions,team_id=args.team_id,
                allow_insecure_loopback_fixture=args.allow_loopback_fixture)
            stack.push_async_callback(session_ledger.close)
        receipts=await PostgresSlackReceipts.open(receipt_secret,team_id=args.team_id,bot_id=args.bot_id,
            principal=principal,allow_insecure_loopback_fixture=args.allow_loopback_fixture)
        stack.push_async_callback(receipts.close)
        inbox=await PostgresWorkerEventInbox.open(inbox_secret,audit,principal=principal,
            allow_insecure_loopback_fixture=args.allow_loopback_fixture)
        stack.push_async_callback(inbox.close)
        outbox=await PostgresSlackReplyOutbox.open(reply_secret,audit,principal=principal,
            team_id=args.team_id,bot_id=args.bot_id,allow_insecure_loopback_fixture=args.allow_loopback_fixture)
        stack.push_async_callback(outbox.close)
        checkbox=CheckBoxClient(args.checkbox_socket,audit,peer_uid=args.checkbox_uid)
        rules_socket=getattr(args,'github_rules_socket',None)
        webhook_secret_file=getattr(args,'rules_webhook_secret_file',None)
        webhook_port=getattr(args,'rules_webhook_port',None)
        if any(value is not None for value in (rules_socket,webhook_secret_file,webhook_port)):
            if not all(value is not None for value in (rules_socket,webhook_secret_file,webhook_port)):
                raise ValueError('GitHub rules socket, webhook secret and port are required together')
            signal=RulesSignal()
            rules_gateway=GitHubRulesGateway(audit,owner=args.rules_owner,repository=args.rules_repository,
                branch=args.rules_branch,token=rules_token,peer_uid=args.checkbox_uid,
                origin=args.rules_origin,allow_loopback_fixture=args.allow_loopback_fixture,signal=signal)
            webhook=RulesWebhook(audit,signal,repository_id=args.rules_repository_id,branch=args.rules_branch,
                                 secret=read_secret(webhook_secret_file).encode())
            reader=checkbox; publisher=None
        else:
            rules_gateway=webhook=None
            reader=GiteaRulesReader(args.rules_origin,rules_token,audit,owner=args.rules_owner,
                repository=args.rules_repository,branch=args.rules_branch,repository_id=args.rules_repository_id,
                human_reviewers=frozenset(args.human_reviewer_id),cache=args.rules_cache,
                allow_local_http=args.allow_loopback_fixture)
            publisher=RulesPublisher(reader,audit,args.evidence_directory,checkbox_gid=args.checkbox_gid)
            stack.push_async_callback(publisher.close)
        note_relay=(DecisionNoteRelay(audit,reader,checkbox,principal=principal,session_id=None,
                                     peer_uid=args.sandbox_uid,session_ledger=session_ledger)
                    if session_ledger is not None else None)
        audit_server=CheckBoxAuditServer(audit,peer_uid=args.checkbox_uid) if remote_audit is None else None
        model=GovernedModel(audit,reader,checkbox,endpoint=args.responses_endpoint,token=model_token,
                            allow_loopback_fixture=args.allow_loopback_fixture,
                            model_audit_capture=getattr(args,'model_audit_capture','metadata-v1'))
        relay=ModelRelay(model,audit,principal=principal)
        github_relay=github_supervisor=None
        if github_enabled:
            github=GitHubRepository(audit,reader,checkbox,owner=args.github_owner,repository=args.github_repository,
                token=read_secret(args.github_token_file),origin=github_origin,
                allow_loopback_fixture=args.allow_loopback_fixture)
            github_outbox=await PostgresGitHubOutbox.open(github_postgres,github,audit,principal=principal,
                queue='workspace',allow_insecure_loopback_fixture=args.allow_loopback_fixture)
            stack.push_async_callback(github_outbox.close)
            github_relay=GitHubRelay(github,audit,principal=principal,outbox=github_outbox)
            github_supervisor=GitHubOutboxSupervisor(github_outbox,audit)
        objects_supervisor=None
        if objects_directory is not None:
            fetcher=WorkspaceGitFetch(github,audit,principal=principal,directory=objects_directory,
                                      fixture_remote=objects_fixture,allow_file_fixture=objects_fixture is not None)
            worker=WorkerClient(args.worker_socket,audit,peer_uid=args.sandbox_uid)
            coordinator=WorkspaceSyncCoordinator(fetcher,worker)
            objects_supervisor=WorkspaceSyncSupervisor(coordinator,
                interval=getattr(args,'workspace_objects_interval',300.0),
                retry_delay=getattr(args,'workspace_objects_retry_delay',30.0))
        proposal_socket=getattr(args,'rules_proposal_socket',None)
        proposal_postgres=getattr(args,'rules_proposal_outbox_postgres_secret_file',None)
        proposal_static=getattr(args,'rules_proposal_token_file',None)
        configured=any(value is not None for value in
                       (proposal_socket,proposal_postgres,proposal_static))
        if configured and (not proposal_socket or not proposal_postgres
                or rules_gateway is None or not proposal_static):
            raise ValueError('Rules proposals require GitHub rules and complete proposal settings')
        if gh_rules_enabled and not configured:
            raise ValueError('The rules gh executor requires the protected proposal relay')
        rules_proposals=proposal_supervisor=None
        if configured:
            proposal_token=read_secret(proposal_static)
            proposal_repository=GitHubRulesProposals(audit,reader,checkbox,owner=args.rules_owner,
                repository=args.rules_repository,token=proposal_token,
                protected_branch=args.rules_branch,origin=args.rules_origin,
                allow_loopback_fixture=args.allow_loopback_fixture)
            proposal_outbox=await PostgresGitHubOutbox.open(proposal_postgres,proposal_repository,audit,
                principal=principal,queue='requirements',allow_insecure_loopback_fixture=args.allow_loopback_fixture)
            stack.push_async_callback(proposal_outbox.close)
            rules_proposals=GitHubRelay(proposal_repository,audit,principal=principal,outbox=proposal_outbox)
            proposal_supervisor=GitHubOutboxSupervisor(proposal_outbox,audit)
        skills_proposals=skills_supervisor=skills_executor_relay=None
        if skills_enabled:
            skills_repository=GitHubRulesProposals(audit,reader,checkbox,owner=skills_config[0],
                repository=skills_config[1],token=github.token,protected_branch='main',origin=github.origin,
                allow_loopback_fixture=args.allow_loopback_fixture)
            skills_outbox=await PostgresGitHubOutbox.open(skills_config[3],skills_repository,audit,
                principal=principal,queue='shared-skills',allow_insecure_loopback_fixture=args.allow_loopback_fixture)
            stack.push_async_callback(skills_outbox.close)
            skills_proposals=GitHubRelay(skills_repository,audit,principal=principal,outbox=skills_outbox)
            skills_supervisor=GitHubOutboxSupervisor(skills_outbox,audit)
        gh_gateway=gh_executor_relay=gh_rules_executor_relay=None
        if gh_enabled:
            executor=GhExecutorClient(args.gh_executor_socket,owner=args.github_owner,
                                      repository=args.github_repository,peer_uid=args.gh_executor_uid)
            additional=()
            if gh_rules_enabled:
                additional=(GhExecutorClient(gh_rules_config[0],owner=args.rules_owner,
                            repository=args.rules_repository,peer_uid=args.gh_executor_uid),)
                gh_rules_executor_relay=GitHubRelay(proposal_repository,audit,principal=principal,
                                                    outbox=proposal_outbox)
            if gh_skills_enabled:
                additional+=(GhExecutorClient(gh_skills_config[0],owner=skills_config[0],
                            repository=skills_config[1],peer_uid=args.gh_executor_uid),)
                skills_executor_relay=GitHubRelay(skills_repository,audit,principal=principal,outbox=skills_outbox)
            gh_gateway=GhCommandGateway(executor,audit,principal=principal,owner=args.github_owner,
                repository=args.github_repository,sandbox_uid=args.sandbox_uid,additional_executors=additional)
            gh_executor_relay=GitHubRelay(github,audit,principal=principal,outbox=github_outbox)
        # Disable environment-selected SDK proxies before any connection.
        web_client=AsyncWebClient(token=bot_token,proxy='http://127.0.0.1:9')
        client=SocketModeClient(app_token=app_token,web_client=web_client,proxy='http://127.0.0.1:9')
        web_client.proxy=client.proxy=None
        async def close_client():
            if not client.closed: await client.close()
        stack.push_async_callback(close_client)
        slack=build_reply_service(client,receipts,inbox,outbox,audit,reader,checkbox,bot_token=bot_token,
            team_id=args.team_id,bot_id=args.bot_id,principal=principal,worker_socket=args.worker_socket,
            event_socket=args.event_socket,composer_socket=args.composer_socket,
            identity_endpoint=args.identity_endpoint,reply_endpoint=args.reply_endpoint,
            allow_loopback_fixture=args.allow_loopback_fixture,enable_session_preservation=True,
            session_ledger=session_ledger,worker_peer_uid=args.sandbox_uid,
            native_sessions=native_sessions,
            enable_questions=getattr(args,'enable_slack_questions',False),
            markdown=getattr(args,'enable_slack_markdown',False),
            terminal_origin=pane_config[0],terminal_session_id=pane_config[2],
            modal_endpoint=getattr(args,'modal_endpoint','https://slack.com/api/views.open'))
        web_socket=getattr(args,'web_socket',None)
        web_relay=(WebReadRelay(audit,peer_uid=args.sandbox_uid,principal=principal,
                               max_bytes=getattr(args,'web_max_bytes',256*1024*1024),
                               body_capture=getattr(args,'web_body_capture','metadata-v1'),
                               allow_loopback_fixture=args.allow_loopback_fixture) if web_socket else None)
        agent_config=[getattr(args,name,None) for name in
                      ('agent_model_socket','agent_model_uid','agent_model_gid','agent_model_name')]
        if any(value is not None for value in agent_config) and not all(value is not None for value in agent_config):
            raise ValueError('Governance agent model settings must be configured together')
        agent_relay=None
        if all(value is not None for value in agent_config):
            internal_model=GovernanceAgentModel(audit,model=args.agent_model_name,endpoint=args.responses_endpoint,
                token=model_token,allow_loopback_fixture=args.allow_loopback_fixture,
                model_audit_capture=getattr(args,'model_audit_capture','metadata-v1'))
            agent_relay=GovernanceAgentRelay(internal_model,audit,agent_uid=args.agent_model_uid,
                sandbox_uid=args.sandbox_uid)
        requirements_config=[getattr(args,name,None) for name in ('requirements_cache_directory','requirements_git_socket')]
        if any(value is not None for value in requirements_config) and (
                not all(value is not None for value in requirements_config) or rules_gateway is None):
            raise ValueError('Requirements cache needs GitHub rules, a directory and a socket')
        requirements_cache=None
        if all(value is not None for value in requirements_config):
            requirements_cache=GitObjectCache(requirements_config[0],audit,owner=args.rules_owner,
                repository=args.rules_repository,peer_uid=args.checkbox_uid,reader_gid=args.checkbox_gid)
            stack.callback(requirements_cache.close)
        terminal_config=[getattr(args,name,None) for name in ('terminal_socket','terminal_peer_uid','terminal_socket_gid')]
        if any(value is not None for value in terminal_config) and not all(value is not None for value in terminal_config):
            raise ValueError('Terminal socket, peer UID and socket group must be configured together')
        terminal=None
        if all(value is not None for value in terminal_config):
            terminal_worker=WorkerClient(args.worker_socket,audit,peer_uid=args.sandbox_uid)
            terminal=LocalTerminalConnection(terminal_worker,audit,principal=principal,peer_uid=terminal_config[1],
                                             delivery=slack.coordinator.delivery)
        pane=None
        if pane_config[0] is not None:
            if terminal is None: raise ValueError('Terminal web access requires a configured native terminal')
            try: terminal_audit_key=base64.b64decode(read_secret(pane_config[3]),validate=True)
            except (binascii.Error,ValueError): raise ValueError('Terminal audit key must be base64') from None
            grants=TerminalGrants(audit)
            pane=SlackTerminalPane(terminal,grants,session_id=pane_config[2],public_origin=pane_config[0])
            handoff=SlackTerminalHandoff(audit,slack.coordinator.delivery.verify,reader,checkbox,grants,
                principal=principal,team_id=args.team_id,session_id=pane_config[2],origin=pane_config[0],
                bot_token=bot_token,audit_key=terminal_audit_key)
            slack.enable_terminal_handoff(handoff)
        pause_config=[getattr(args,name,None) for name in ('slack_pause_socket','slack_pause_peer_uid','slack_pause_gid')]
        if any(value is not None for value in pause_config) and not all(value is not None for value in pause_config):
            raise ValueError('Slack pause socket, operator UID and group must be configured together')
        pause_control=(SlackPauseControl(slack.coordinator,audit,peer_uid=pause_config[1],terminal=terminal)
                       if all(value is not None for value in pause_config) else None)
        runtime=InkBoxRuntime(publisher,checkbox,audit_server,relay,slack,audit,
            state_directory=args.socket_state_directory,audit_socket=audit_socket,
            model_socket=args.model_socket,refresh_interval=args.refresh_interval,
            github_relay=github_relay,github_socket=getattr(args,'github_socket',None),github_supervisor=github_supervisor,
            health_socket=args.health_socket,health_state_directory=args.health_state_directory,
            sandbox_uid=args.sandbox_uid,sandbox_gid=args.sandbox_gid,rules_gateway=rules_gateway,
            rules_socket=rules_socket,rules_webhook=webhook,webhook_port=webhook_port or 0,
            webhook_host=getattr(args,'rules_webhook_host','127.0.0.1'),rules_proposal_relay=rules_proposals,
            rules_proposal_socket=getattr(args,'rules_proposal_socket',None),
            rules_proposal_supervisor=proposal_supervisor,web_relay=web_relay,web_socket=web_socket,
            agent_model_relay=agent_relay,agent_model_socket=agent_config[0],agent_model_gid=agent_config[2],
            requirements_cache=requirements_cache,requirements_socket=requirements_config[1],
            requirements_gid=args.checkbox_gid if requirements_cache is not None else None,
            gh_command_gateway=gh_gateway,gh_command_socket=gh_config[0],gh_executor_relay=gh_executor_relay,
            gh_executor_relay_socket=gh_config[2],gh_executor_gid=gh_config[4],
            gh_rules_executor_relay=gh_rules_executor_relay,gh_rules_executor_relay_socket=gh_rules_config[1],
            additional_proposals=(ProtectedProposal('skills',skills_proposals,skills_config[2],skills_supervisor,
                                  skills_executor_relay,gh_skills_config[1]),) if skills_enabled else (),
            note_relay=note_relay,note_socket=note_socket,workspace_objects_supervisor=objects_supervisor,
            terminal_connection=terminal,terminal_socket=terminal_config[0],terminal_socket_gid=terminal_config[2],
            terminal_pane=pane,terminal_web_port=pane_config[1],
            slack_pause_control=pause_control,slack_pause_socket=pause_config[0],slack_pause_gid=pause_config[2])
        await runtime.run(stop)


async def _main(args):
    stop=asyncio.Event(); loop=asyncio.get_running_loop()
    for item in (signal.SIGINT,signal.SIGTERM): loop.add_signal_handler(item,stop.set)
    try: await run(args,stop)
    finally:
        for item in (signal.SIGINT,signal.SIGTERM): loop.remove_signal_handler(item)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('app-token-file','bot-token-file','rules-token-file','model-token-file',
                 'socket-state-directory','rules-origin','rules-owner','rules-repository','rules-branch',
                 'responses-endpoint','team-id','bot-id',
                 'principal','worker-socket','event-socket','composer-socket','checkbox-socket',
                 'model-socket','health-socket','health-state-directory'):
        parser.add_argument('--'+name,required=True)
    for name in ('rules-repository-id','checkbox-uid','checkbox-gid','sandbox-uid','sandbox-gid'):
        parser.add_argument('--'+name,type=int,required=True)
    for name in ('audit-directory','audit-socket'):
        parser.add_argument('--'+name,help=argparse.SUPPRESS)
    for name in ('postgres-audit-socket','audit-outbox-postgres-secret-file'):
        parser.add_argument('--'+name)
    parser.add_argument('--receipt-directory',help=argparse.SUPPRESS)
    parser.add_argument('--inbox-directory',help=argparse.SUPPRESS)
    parser.add_argument('--outbox-directory',help=argparse.SUPPRESS)
    for name in ('receipt-postgres-secret-file','reply-postgres-secret-file',
                 'inbox-postgres-secret-file'):
        parser.add_argument('--'+name)
    parser.add_argument('--model-audit-capture',choices=('metadata-v1','raw-v1'),default='metadata-v1',
                        help='Record model-request metadata or opt into raw disclosure evidence')
    parser.add_argument('--human-reviewer-id',type=int,action='append',required=True)
    for name in ('evidence-directory','rules-cache','github-rules-socket','rules-webhook-secret-file'):
        parser.add_argument('--'+name)
    parser.add_argument('--requirements-cache-directory')
    parser.add_argument('--requirements-git-socket')
    parser.add_argument('--rules-webhook-host',default='127.0.0.1')
    parser.add_argument('--rules-webhook-port',type=int)
    parser.add_argument('--refresh-interval',type=float,default=30.0)
    parser.add_argument('--identity-endpoint',default='https://slack.com/api/users.info')
    parser.add_argument('--reply-endpoint',default='https://slack.com/api/chat.postMessage')
    parser.add_argument('--enable-slack-questions',action='store_true',help='Enable Slack-native worker questions')
    parser.add_argument('--enable-slack-markdown',action='store_true',help='Enable Slack Markdown final replies')
    parser.add_argument('--terminal-web-origin',help='Public HTTPS origin of the Slack terminal')
    parser.add_argument('--terminal-web-port',type=int,help='Loopback port for the trusted terminal endpoint')
    parser.add_argument('--terminal-web-session-id',help='Opaque, configured terminal session identifier')
    parser.add_argument('--terminal-audit-key-file',help='Private base64 audit-encryption key file')
    parser.add_argument('--modal-endpoint',default='https://slack.com/api/views.open')
    parser.add_argument('--github-outbox-directory',help=argparse.SUPPRESS)
    for name in ('github-token-file','github-owner','github-repository','github-socket'):
        parser.add_argument('--'+name)
    parser.add_argument('--github-outbox-postgres-secret-file')
    parser.add_argument('--workspace-objects-directory',help='Private InkBox directory for governed workspace fetches')
    parser.add_argument('--workspace-objects-fixture-remote',help='Loopback fixture Git remote')
    parser.add_argument('--workspace-objects-interval',type=float,default=300.0)
    parser.add_argument('--workspace-objects-retry-delay',type=float,default=30.0)
    parser.add_argument('--session-ledger-postgres-secret-file',help='Session ledger PostgreSQL credential file')
    parser.add_argument('--native-session-postgres-secret-file',help='Native user-session PostgreSQL credential file')
    parser.add_argument('--note-socket',help='Sandbox-facing governed session note socket')
    parser.add_argument('--terminal-socket',help='Optional local terminal socket')
    parser.add_argument('--terminal-peer-uid',type=int,help='Authorized local OS UID bound to the configured principal')
    parser.add_argument('--terminal-socket-gid',type=int,help='Group allowed to connect to the terminal socket')
    parser.add_argument('--slack-pause-socket',help='Optional trusted message-delivery pause socket')
    parser.add_argument('--slack-pause-peer-uid',type=int,help='Trusted operator UID for the pause socket')
    parser.add_argument('--slack-pause-gid',type=int,help='Group allowed to connect to the pause socket')
    for name in ('gh-command-socket','gh-executor-socket','gh-executor-relay-socket',
                 'gh-rules-executor-socket','gh-rules-executor-relay-socket',
                 'gh-skills-executor-socket','gh-skills-executor-relay-socket'):
        parser.add_argument('--'+name)
    parser.add_argument('--gh-executor-uid',type=int)
    parser.add_argument('--gh-executor-gid',type=int)
    parser.add_argument('--rules-proposal-outbox-directory',help=argparse.SUPPRESS)
    for name in ('rules-proposal-token-file','rules-proposal-socket'):
        parser.add_argument('--'+name)
    parser.add_argument('--rules-proposal-outbox-postgres-secret-file')
    for name in ('skills-owner','skills-repository','skills-proposal-socket',
                 'skills-proposal-outbox-postgres-secret-file'):
        parser.add_argument('--'+name)
    parser.add_argument('--github-origin',default='https://api.github.com')
    parser.add_argument('--web-socket',help='Sandbox-facing audited web-read socket')
    parser.add_argument('--web-max-bytes',type=int,default=256*1024*1024,help='Maximum bytes per web response')
    parser.add_argument('--web-body-capture',choices=('metadata-v1','raw-v1'),default='metadata-v1',
                        help='Record web response metadata or opt into raw response bytes')
    parser.add_argument('--agent-model-socket',help='Dedicated governance agent model socket')
    parser.add_argument('--agent-model-uid',type=int,help='Dedicated governance agent UID')
    parser.add_argument('--agent-model-gid',type=int,help='Dedicated governance agent socket group')
    parser.add_argument('--agent-model-name',help='Pinned governance agent model name')
    parser.add_argument('--allow-loopback-fixture',action='store_true')
    try: asyncio.run(_main(parser.parse_args()))
    except KeyboardInterrupt: return 130
    except AuditConfigurationError as error:
        print(f'InkBox audit configuration rejected: {error}',file=sys.stderr)
        return 1
    except Exception as error:
        print(f'InkBox service stopped: {type(error).__name__}',file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__': raise SystemExit(main())
