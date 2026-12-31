"""Supervise one trusted InkBox's policy, gateways and Slack reply service.

The host owns credentials, protected storage, role isolation and deployment.
This supervisor is not complete audit, automatic recovery or a security boundary.
"""

import asyncio
from dataclasses import dataclass
import json
import math
import os
from pathlib import Path
import re
import socket
import stat
import struct

from .audit_latch import AuditLatch
from .checkbox_audit import CheckBoxAuditClient, CheckBoxAuditServer
from .checkbox_audit_outbox_postgres import PostgresAuditOutbox
from .checkbox_service import _lease, _marker, _remove_socket, _save_marker
from .checkbox_transport import CheckBoxClient, _path
from .collector_health import serve as serve_collector_health
from .decision_notes import DecisionNoteRelay
from .governed_model import GovernedModel
from .governance_agent_model import GovernanceAgentRelay
from .governance_git_cache import GitObjectCache
from .gh_command_transport import GhCommandGateway
from .github_relay import GitHubRelay
from .github_repository import GitHubRepository
from .github_rules_gateway import GitHubRulesGateway
from .github_rules_proposals import GitHubRulesProposals
from .github_rules_webhook import RulesWebhook
from .github_outbox_supervision import GitHubOutboxSupervisor
from .local_terminal_connection import LocalTerminalConnection
from .local_terminal_service import serve as serve_local_terminal
from .local_git_transport import LocalGitProposalRelay
from .model_relay import ModelRelay
from .private_storage import private_directory
from .rules_publish import RulesPublisher
from .rules_reader import GiteaRulesReader
from .slack_identity import SlackIdentity
from .slack_pause_control import SlackPauseControl
from .slack_service import SlackService
from .terminal_web import SlackTerminalPane
from .worker_event_collector import WorkerEventCollector
from .worker_events import WorkerEventClient
from .worker_transport import _close
from .web_read import WebReadRelay
from .worker_audit_history import WorkerAuditHistoryRelay
from .workspace_sync_supervisor import WorkspaceSyncSupervisor


@dataclass(frozen=True)
class ProtectedProposal:
    """One additional protected repository using the existing proposal path."""
    name: str
    relay: GitHubRelay
    socket: Path
    supervisor: GitHubOutboxSupervisor
    executor_relay: GitHubRelay | None = None
    executor_socket: Path | None = None


class InkBoxRuntime:
    """Start only after current rules publish, then stop together on failure."""

    def __init__(self, publisher, checkbox, audit_server, model_relay, slack, audit, *,
                 state_directory, audit_socket, model_socket, refresh_interval=30.0,
                 allow_same_uid_fixture=False, github_relay=None, github_socket=None, github_supervisor=None,
                 health_socket=None, health_state_directory=None, sandbox_uid=None, sandbox_gid=None,
                 rules_gateway=None, rules_socket=None, rules_webhook=None, webhook_host='127.0.0.1', webhook_port=0,
                 rules_proposal_relay=None, rules_proposal_socket=None, rules_proposal_supervisor=None,
                 web_relay=None, web_socket=None, agent_model_relay=None, agent_model_socket=None,
                 agent_model_gid=None, requirements_cache=None, requirements_socket=None,
                 requirements_gid=None, gh_command_gateway=None, gh_command_socket=None,
                 gh_executor_relay=None, gh_executor_relay_socket=None, gh_executor_gid=None,
                 gh_rules_executor_relay=None, gh_rules_executor_relay_socket=None,
                 note_relay=None, note_socket=None, history_relay=None, history_socket=None,
                 local_git_relay=None, local_git_socket=None, workspace_objects_supervisor=None,
                 terminal_connection=None, terminal_socket=None, terminal_socket_gid=None,
                 slack_pause_control=None, slack_pause_socket=None, slack_pause_gid=None,
                 terminal_pane=None, terminal_web_port=None, shared_services=False,
                 additional_proposals=(), chat_model_socket=None,start_worker=None):
        if (type(shared_services) is not bool or
                shared_services and any(value is not None for value in
                    (publisher,audit_server,audit_socket,rules_gateway,rules_socket,rules_webhook))):
            raise ValueError('Shared per-user runtimes require external rules, governance and audit services')
        if ((terminal_pane is None)!=(terminal_web_port is None)
                or terminal_pane is not None and (not isinstance(terminal_pane,SlackTerminalPane)
                    or terminal_pane.terminal is not terminal_connection
                    or terminal_pane.grants.audit is not audit or type(terminal_web_port) is not int
                    or not 1<=terminal_web_port<=65535)):
            raise ValueError('A shared terminal pane and loopback port are required')
        if (audit_server is None)!=(audit_socket is None):
            raise ValueError('A local audit listener and socket must be configured together')
        paths = ([_path(audit_socket)] if audit_socket is not None else [])
        paths.append(_path(model_socket))
        if chat_model_socket is not None:
            chat_path = _path(chat_model_socket)
            worker_parent = _path(model_socket).parent
            from .workspace_worktrees import principal_worktree_id
            scoped_relay = (chat_path.parent.name == "models"
                            and re.fullmatch("[a-f0-9]{32}", worker_parent.parent.name)
                            and chat_path == worker_parent.parent.parent / principal_worktree_id(model_relay.principal)
                            / "models" / worker_parent.parent.name)
            if (not shared_services or not scoped_relay and (
                    chat_path.parent.parent != worker_parent.parent or chat_path.parent == worker_parent)):
                raise ValueError('The chat model socket requires a separate shared-runtime mount')
            paths.append(chat_path)
        if start_worker is not None and (chat_model_socket is None or not callable(start_worker)):
            raise ValueError('Deferred worker startup requires the dedicated chat socket')
        audit_writer=audit.writer if audit_server is None and isinstance(audit,AuditLatch) else None
        remote_audit=(audit_writer if isinstance(audit_writer,CheckBoxAuditClient) else
                      audit_writer.client if isinstance(audit_writer,PostgresAuditOutbox) else None)
        if audit_server is None and remote_audit is None:
            raise ValueError('A trusted remote audit client is required without a local listener')
        if (github_relay is None) != (github_socket is None):
            raise ValueError('GitHub relay and socket must be configured together')
        if github_socket is not None: paths.append(_path(github_socket))
        github_rules = rules_gateway is not None
        if github_rules != (rules_socket is not None) or github_rules != (rules_webhook is not None):
            raise ValueError('GitHub rules gateway, socket and webhook must be configured together')
        if github_rules: paths.append(_path(rules_socket))
        if (rules_proposal_relay is None) != (rules_proposal_socket is None):
            raise ValueError('Rules proposal relay and socket must be configured together')
        if rules_proposal_socket is not None: paths.append(_path(rules_proposal_socket))
        if (not isinstance(additional_proposals,(tuple,list))
                or any(not isinstance(item,ProtectedProposal) or not isinstance(item.name,str)
                       or re.fullmatch(r'skills(?:-[0-9a-f]{16})?',item.name) is None
                       for item in additional_proposals)
                or len({item.name for item in additional_proposals})!=len(additional_proposals)):
            raise ValueError('Invalid additional protected proposal configuration')
        additional_proposals=tuple(additional_proposals)
        for proposal in additional_proposals:
            paths.append(_path(proposal.socket))
        if (web_relay is None)!=(web_socket is None):
            raise ValueError('Web relay and socket must be configured together')
        if web_socket is not None: paths.append(_path(web_socket))
        if (note_relay is None)!=(note_socket is None):
            raise ValueError('Session note relay and socket must be configured together')
        if note_socket is not None: paths.append(_path(note_socket))
        if (history_relay is None)!=(history_socket is None):
            raise ValueError('Worker history relay and socket must be configured together')
        if history_socket is not None: paths.append(_path(history_socket))
        if (local_git_relay is None)!=(local_git_socket is None):
            raise ValueError('Local Git relay and socket must be configured together')
        if local_git_socket is not None: paths.append(_path(local_git_socket))
        agent_settings=(agent_model_relay,agent_model_socket,agent_model_gid)
        if any(value is not None for value in agent_settings) and not all(value is not None for value in agent_settings):
            raise ValueError('Governance agent relay, socket and group must be configured together')
        if agent_model_socket is not None: paths.append(_path(agent_model_socket))
        requirements_settings=(requirements_cache,requirements_socket,requirements_gid)
        if any(value is not None for value in requirements_settings) and not all(value is not None for value in requirements_settings):
            raise ValueError('Requirements cache, socket and group must be configured together')
        if requirements_socket is not None: paths.append(_path(requirements_socket))
        gh_settings=(gh_command_gateway,gh_command_socket,gh_executor_relay,gh_executor_relay_socket,gh_executor_gid)
        gh_enabled=any(value is not None for value in gh_settings)
        if gh_enabled and not all(value is not None for value in gh_settings):
            raise ValueError('gh command, executor relay, sockets and group must be configured together')
        if gh_enabled: paths.extend((_path(gh_command_socket),_path(gh_executor_relay_socket)))
        gh_rules_enabled=gh_rules_executor_relay is not None or gh_rules_executor_relay_socket is not None
        if gh_rules_enabled and (not gh_enabled or gh_rules_executor_relay is None
                                 or gh_rules_executor_relay_socket is None):
            raise ValueError('The rules gh executor requires its relay and socket')
        if gh_rules_enabled: paths.append(_path(gh_rules_executor_relay_socket))
        for proposal in additional_proposals:
            if (proposal.executor_relay is None)!=(proposal.executor_socket is None):
                raise ValueError('Protected gh executor relay and socket must be configured together')
            if proposal.executor_socket is not None:
                if not gh_enabled: raise ValueError('Protected gh executor requires the workspace gh command')
                paths.append(_path(proposal.executor_socket))
        pause_settings=(slack_pause_control,slack_pause_socket,slack_pause_gid)
        if any(value is not None for value in pause_settings) and not all(value is not None for value in pause_settings):
            raise ValueError('Slack pause control, socket and group must be configured together')
        if slack_pause_socket is not None: paths.append(_path(slack_pause_socket))
        terminal_values=(terminal_connection,terminal_socket,terminal_socket_gid)
        if any(value is not None for value in terminal_values) and not all(value is not None for value in terminal_values):
            raise ValueError('Terminal connection, socket and group must be configured together')
        terminal_path=_path(terminal_socket) if terminal_socket is not None else None
        policy = checkbox if github_rules or shared_services else getattr(publisher, 'reader', None)
        state = Path(state_directory)
        try:
            principal = slack.coordinator.delivery.principal
            collector = slack.event_collector
            peers = [Path(slack.coordinator.delivery.worker.path), Path(slack.event_collector.source.path)]
        except AttributeError:
            raise ValueError('A fully assembled Slack reply service is required') from None
        if gh_enabled and isinstance(gh_command_gateway,GhCommandGateway):
            peers.append(_path(gh_command_gateway.executor.path))
            peers.extend(_path(item.path) for item in gh_command_gateway.additional_executors)
        if remote_audit is not None: peers.append(_path(remote_audit.path))
        health_values=(health_socket,health_state_directory,sandbox_uid,sandbox_gid)
        if any(value is not None for value in health_values):
            if not all(value is not None for value in health_values):
                raise ValueError('Collector health settings must be configured together')
            health_path=_path(health_socket)
            health_state=Path(health_state_directory)
            if (not health_state.is_absolute() or '..' in health_state.parts or type(sandbox_uid) is not int
                    or sandbox_uid<0 or type(sandbox_gid) is not int or sandbox_gid<0
                    or health_path in paths+[Path(checkbox.path),state]+peers
                    or health_state in paths+[Path(checkbox.path)]+peers+[health_path,state]):
                raise ValueError('Distinct collector health paths and Sandbox UID are required')
        else: health_path=health_state=None
        if slack.coordinator.delivery.native_sessions is not None and health_path is None:
            raise ValueError('Native session lookup requires the collector health connection')
        if (not isinstance(audit,AuditLatch)
                or (not github_rules and not shared_services and not isinstance(publisher,RulesPublisher))
                or (github_rules and (publisher is not None or not isinstance(rules_gateway,GitHubRulesGateway)
                    or not isinstance(rules_webhook,RulesWebhook) or rules_gateway.audit is not audit
                    or rules_webhook.audit is not audit or rules_gateway.signal is not rules_webhook.signal
                    or rules_gateway.peer_uid != checkbox.peer_uid or not isinstance(webhook_host,str)
                    or not webhook_host or type(webhook_port) is not int or not 0 <= webhook_port <= 65535))
                or not isinstance(checkbox,CheckBoxClient)
                or (audit_server is not None and not isinstance(audit_server,CheckBoxAuditServer))
                or not isinstance(model_relay,ModelRelay)
                or not isinstance(model_relay.model,GovernedModel) or not isinstance(slack,SlackService)
                or (not github_rules and not shared_services and not isinstance(policy,GiteaRulesReader))
                or not isinstance(collector,WorkerEventCollector) or not isinstance(collector.source,WorkerEventClient)
                or not isinstance(slack.coordinator.delivery.verify,SlackIdentity)
                or (publisher is not None and publisher.audit is not audit) or checkbox.audit is not audit
                or (audit_server is not None and audit_server.audit is not audit)
                or model_relay.audit is not audit or slack.coordinator.audit is not audit
                or model_relay.model.rules_loader is not policy or model_relay.model.checkbox is not checkbox
                or (sandbox_uid is not None and (slack.coordinator.delivery.worker.peer_uid!=sandbox_uid
                    or collector.source.peer_uid!=sandbox_uid
                    or (slack.question_supervisor is not None and
                        getattr(getattr(getattr(slack.question_supervisor,'answer',None),'worker',None),'peer_uid',None)!=sandbox_uid)))
                or model_relay.principal != principal or slack.event_collector is None
                or (audit_server is not None and audit_server.peer_uid != checkbox.peer_uid)
                or (remote_audit is not None and (remote_audit.peer_uid != checkbox.peer_uid or Path(remote_audit.path)==state))
                or not state.is_absolute() or '..' in state.parts
                or len(set(paths+[Path(checkbox.path)]+peers)) != len(paths)+1+len(peers)
                or (github_relay is not None and (not isinstance(github_relay,GitHubRelay)
                    or not isinstance(github_relay.repository,GitHubRepository) or github_relay.audit is not audit
                    or github_relay.principal != principal or github_relay.repository.audit is not audit
                    or github_relay.repository.rules_loader is not policy
                    or github_relay.repository.checkbox is not checkbox))
                or (github_relay is None and github_supervisor is not None)
                or (github_relay is not None and github_relay.outbox is None and github_supervisor is not None)
                or (github_relay is not None and github_relay.outbox is None and not allow_same_uid_fixture)
                or (github_relay is not None and github_relay.outbox is not None and
                    (not isinstance(github_supervisor,GitHubOutboxSupervisor)
                     or github_supervisor.audit is not audit or github_supervisor.outbox is not github_relay.outbox))
                or (workspace_objects_supervisor is not None and (
                    not isinstance(workspace_objects_supervisor,WorkspaceSyncSupervisor)
                    or github_relay is None or health_path is None
                    or workspace_objects_supervisor.audit is not audit
                    or workspace_objects_supervisor.coordinator.fetcher.repository is not github_relay.repository
                    or workspace_objects_supervisor.coordinator.fetcher.principal!=principal
                    or workspace_objects_supervisor.coordinator.worker.path!=str(peers[0])
                    or workspace_objects_supervisor.coordinator.worker.peer_uid!=sandbox_uid))
                or (web_relay is not None and (not isinstance(web_relay,WebReadRelay)
                    or web_relay.audit is not audit or web_relay.principal!=principal
                    or health_path is None or web_relay.peer_uid!=sandbox_uid))
                or (note_relay is not None and (not isinstance(note_relay,DecisionNoteRelay)
                    or note_relay.audit is not audit or note_relay.principal!=principal
                    or note_relay.rules_loader is not policy or note_relay.checkbox is not checkbox
                    or health_path is None or note_relay.peer_uid!=sandbox_uid
                    or note_relay.session_ledger is None
                    or note_relay.session_ledger is not slack.coordinator.delivery.session_ledger))
                or (history_relay is not None and (not isinstance(history_relay,WorkerAuditHistoryRelay)
                    or history_relay.audit is not audit or history_relay.principal!=principal
                    or history_relay.rules_loader is not policy or history_relay.checkbox is not checkbox
                    or health_path is None or history_relay.peer_uid!=sandbox_uid
                    or history_relay.session_resolver is not model_relay.model.session_resolver))
                or (local_git_relay is not None and (not isinstance(local_git_relay,LocalGitProposalRelay)
                    or local_git_relay.audit is not audit or local_git_relay.principal!=principal
                    or local_git_relay.rules_loader is not policy or local_git_relay.checkbox is not checkbox
                    or health_path is None or local_git_relay.peer_uid!=sandbox_uid
                    or local_git_relay.session_resolver is not model_relay.model.session_resolver))
                or (terminal_connection is not None and (
                    not isinstance(terminal_connection,LocalTerminalConnection)
                    or terminal_connection.audit is not audit or terminal_connection.principal!=principal
                    or terminal_connection.delivery is not slack.coordinator.delivery
                    or Path(terminal_connection.worker.path)!=peers[0]
                    or (sandbox_uid is not None and terminal_connection.worker.peer_uid!=sandbox_uid)
                    or (not allow_same_uid_fixture and (health_path is None
                        or terminal_connection.peer_uid in (sandbox_uid,checkbox.peer_uid,os.getuid())
                        or terminal_socket_gid==sandbox_gid))
                    or type(terminal_socket_gid) is not int or terminal_socket_gid<0
                    or terminal_path in paths+[Path(checkbox.path),state,state/'local-terminal',health_path,health_state]+peers))
                or (slack_pause_control is not None and (
                    not isinstance(slack_pause_control,SlackPauseControl)
                    or slack_pause_control.coordinator is not slack.coordinator or slack_pause_control.audit is not audit
                    or slack_pause_control.terminal is not terminal_connection
                    or type(slack_pause_gid) is not int or slack_pause_gid<0
                    or _path(slack_pause_socket) in (state,state/'slack_pause_control')
                    or (not allow_same_uid_fixture and (health_path is None
                        or slack_pause_control.peer_uid in (sandbox_uid,checkbox.peer_uid,os.getuid(),
                            getattr(agent_model_relay,'agent_uid',None),
                            getattr(getattr(gh_command_gateway,'executor',None),'peer_uid',None))
                        or slack_pause_gid in (sandbox_gid,agent_model_gid,requirements_gid,gh_executor_gid,os.getgid())))))
                or (agent_model_relay is not None and (not isinstance(agent_model_relay,GovernanceAgentRelay)
                    or agent_model_relay.audit is not audit or health_path is None
                    or agent_model_relay.agent_uid in (sandbox_uid,checkbox.peer_uid)
                    or (agent_model_relay.agent_uid==os.getuid() and not allow_same_uid_fixture)
                    or type(agent_model_gid) is not int or agent_model_gid<0 or agent_model_gid==sandbox_gid))
                or (requirements_cache is not None and (not github_rules or health_path is None
                    or not isinstance(requirements_cache,GitObjectCache) or requirements_cache.audit is not audit
                    or requirements_cache.peer_uid!=checkbox.peer_uid
                    or requirements_cache.identity['owner']!=rules_gateway.owner
                    or requirements_cache.identity['repository']!=rules_gateway.repository
                    or type(requirements_gid) is not int or requirements_gid<0 or requirements_gid==sandbox_gid
                    or requirements_cache.reader_gid!=requirements_gid
                    or (requirements_cache.fixture and not allow_same_uid_fixture)))
                or (gh_enabled and (github_relay is None or health_path is None
                    or not isinstance(gh_command_gateway,GhCommandGateway)
                    or not isinstance(gh_executor_relay,GitHubRelay) or gh_executor_relay is github_relay
                    or gh_executor_relay.repository is not github_relay.repository
                    or gh_executor_relay.outbox is not github_relay.outbox
                    or gh_executor_relay.audit is not audit or gh_executor_relay.principal!=principal
                    or gh_command_gateway.audit is not audit or gh_command_gateway.principal!=principal
                    or gh_command_gateway.sandbox_uid!=sandbox_uid
                    or (gh_command_gateway.owner,gh_command_gateway.repository)!=(
                        github_relay.repository.owner,github_relay.repository.repository)
                    or gh_command_gateway.executor.peer_uid<=0
                    or gh_command_gateway.executor.peer_uid in (sandbox_uid,checkbox.peer_uid,os.getuid())
                    or (agent_model_relay is not None
                        and gh_command_gateway.executor.peer_uid==agent_model_relay.agent_uid)
                    or type(gh_executor_gid) is not int or gh_executor_gid<=0
                    or gh_executor_gid in (sandbox_gid,requirements_gid,agent_model_gid,os.getgid())))
                or type(allow_same_uid_fixture) is not bool
                or (checkbox.peer_uid == os.getuid() and not allow_same_uid_fixture)
                or type(refresh_interval) not in (int,float) or not math.isfinite(refresh_interval)
                or refresh_interval <= 0):
            raise ValueError('Shared policy, audit, principal, role identity and distinct sockets are required')
        if rules_proposal_relay is None and (rules_proposal_supervisor is not None or gh_rules_enabled):
            raise ValueError('Rules proposal supervision requires its relay')
        protected_proposals=((ProtectedProposal('rules',rules_proposal_relay,rules_proposal_socket,
            rules_proposal_supervisor,gh_rules_executor_relay,gh_rules_executor_relay_socket),)
            if rules_proposal_relay is not None else ()) + additional_proposals
        targets={(github_relay.repository.owner.casefold(),github_relay.repository.repository.casefold())} if github_relay else set()
        expected=[]
        for proposal in protected_proposals:
            protected=proposal.relay
            if (not (github_rules or shared_services) or not isinstance(protected,GitHubRelay)
                    or not isinstance(protected.repository,GitHubRulesProposals)
                    or protected.audit is not audit or protected.principal!=principal
                    or protected.repository.rules_loader is not policy or protected.repository.checkbox is not checkbox
                    or protected.outbox is None
                    or not isinstance(proposal.supervisor,GitHubOutboxSupervisor)
                    or proposal.supervisor.audit is not audit or proposal.supervisor.outbox is not protected.outbox):
                raise ValueError('A separately governed protected proposal route is required')
            if proposal.name=='rules' and github_rules and (
                    (protected.repository.owner,protected.repository.repository,protected.repository.protected_branch)!=
                    (rules_gateway.owner,rules_gateway.repository,rules_gateway.branch)):
                raise ValueError('The governance proposal must use the configured rules repository')
            if proposal.name!='rules' and (github_relay is None or protected.repository.protected_branch!='main'
                    or protected.repository.origin!=github_relay.repository.origin
                    or protected.repository.token!=github_relay.repository.token):
                raise ValueError('The shared-skills proposal must use the workspace GitHub identity')
            if shared_services and github_relay is None:
                raise ValueError('Shared protected proposals require the workspace GitHub route')
            identity=(protected.repository.owner.casefold(),protected.repository.repository.casefold())
            if identity in targets: raise ValueError('Protected proposal repositories must be distinct')
            targets.add(identity)
            if proposal.executor_relay is not None:
                executor_relay=proposal.executor_relay
                if (not gh_enabled or not isinstance(executor_relay,GitHubRelay) or executor_relay is protected
                        or executor_relay.repository is not protected.repository
                        or executor_relay.outbox is not protected.outbox or executor_relay.audit is not audit
                        or executor_relay.principal!=principal):
                    raise ValueError('A separate protected gh executor relay is required')
                expected.append(protected.repository)
        if gh_enabled:
            actual=gh_command_gateway.additional_executors
            identities={(item.owner.casefold(),item.repository.casefold()) for item in actual}
            if (len(actual)!=len(expected) or identities!={
                    (item.owner.casefold(),item.repository.casefold()) for item in expected}
                    or any(item.peer_uid!=gh_command_gateway.executor.peer_uid for item in actual)):
                raise ValueError('Protected gh executors must match their configured repositories')
        self.publisher,self.checkbox,self.audit_server,self.model_relay,self.slack,self.audit = (
            publisher,checkbox,audit_server,model_relay,slack,audit)
        # Both endpoints share the governed backend. Routing uses the verified Slack receipt.
        self.chat_relay = (ModelRelay(model_relay.model, audit, principal=principal,
                                      chat_source=slack.chat_source) if chat_model_socket is not None else None)
        self.start_worker=start_worker
        self.worker_started=asyncio.Event() if start_worker is not None else None
        self.shared_services=shared_services
        self.terminal_pane,self.terminal_web_port=terminal_pane,terminal_web_port
        self.state,self.paths,self.refresh_interval = state,paths,refresh_interval
        self.github_relay,self.github_supervisor=github_relay,github_supervisor
        self.rules_gateway,self.rules_webhook,self.webhook_host,self.webhook_port = (
            rules_gateway,rules_webhook,webhook_host,webhook_port)
        self.rules_proposal_relay,self.rules_proposal_supervisor=rules_proposal_relay,rules_proposal_supervisor
        self.additional_proposals=additional_proposals
        self.protected_proposals=protected_proposals
        self.web_relay=web_relay
        self.note_relay=note_relay
        self.history_relay=history_relay
        self.local_git_relay=local_git_relay
        self.workspace_objects_supervisor=workspace_objects_supervisor
        self.agent_model_relay,self.agent_model_gid=agent_model_relay,agent_model_gid
        self.requirements_cache,self.requirements_gid=requirements_cache,requirements_gid
        self.gh_command_gateway,self.gh_executor_relay,self.gh_executor_gid=(
            gh_command_gateway,gh_executor_relay,gh_executor_gid)
        self.gh_rules_executor_relay=gh_rules_executor_relay
        self.gh_executor_uid=gh_command_gateway.executor.peer_uid if gh_enabled else None
        self.health_path,self.health_state,self.sandbox_uid,self.sandbox_gid=health_path,health_state,sandbox_uid,sandbox_gid
        self.terminal_connection,self.terminal_path,self.terminal_socket_gid=(
            terminal_connection,terminal_path,terminal_socket_gid)
        self.slack_pause_control,self.slack_pause_gid=slack_pause_control,slack_pause_gid
        self.started = False

    async def run(self, stop, *, ready=None, shared_intake=False):
        if (self.started or not isinstance(stop,asyncio.Event) or type(shared_intake) is not bool
                or (self.shared_services and not shared_intake)
                or (ready is not None and not isinstance(ready,asyncio.Event))):
            raise ValueError('A fresh runtime and lifecycle events are required')
        self.slack.validate_user_pipeline()
        self.started = True
        entries, handlers, tasks = [], set(), []
        terminal=None
        health_stop=asyncio.Event()
        terminal_stop=asyncio.Event()
        webhook_runner=None
        pane_runner=None

        async def refresh():
            while True:
                await asyncio.sleep(self.refresh_interval)
                await self.publisher.publish()

        async def audit_watch():
            while True:
                if self.audit.failed: raise OSError('InkBox audit path is unavailable')
                await asyncio.sleep(.1)

        try:
            if self.requirements_cache is not None:
                await self.requirements_cache.prepare()
            if self.publisher is not None: await self.publisher.publish()
            state = private_directory(self.state,require_absolute=True)
            proposal_roles={proposal.name+'_proposals' for proposal in self.protected_proposals}
            executor_roles={'gh_executor_relay'} | {
                'gh_'+proposal.name+'_executor_relay' for proposal in self.protected_proposals}
            sandbox_roles={'model','chat_model','github','web','schedule','note','history','local_git','gh_command'} | proposal_roles
            roles=[('model',self.model_relay)]
            if self.chat_relay is not None: roles.append(('chat_model', self.chat_relay))
            if self.audit_server is not None: roles.insert(0,('audit',self.audit_server))
            if self.github_relay is not None: roles.append(('github',self.github_relay))
            if self.rules_gateway is not None: roles.append(('rules',self.rules_gateway))
            roles.extend((proposal.name+'_proposals',proposal.relay) for proposal in self.protected_proposals)
            if self.web_relay is not None: roles.append(('web',self.web_relay))
            if self.note_relay is not None: roles.append(('note',self.note_relay))
            if self.history_relay is not None: roles.append(('history',self.history_relay))
            if self.local_git_relay is not None: roles.append(('local_git',self.local_git_relay))
            if self.agent_model_relay is not None: roles.append(('governance_agent_model',self.agent_model_relay))
            if self.requirements_cache is not None: roles.append(('requirements_git',self.requirements_cache))
            if self.gh_command_gateway is not None:
                roles.extend((('gh_command',self.gh_command_gateway),('gh_executor_relay',self.gh_executor_relay)))
            roles.extend(('gh_'+proposal.name+'_executor_relay',proposal.executor_relay)
                         for proposal in self.protected_proposals if proposal.executor_relay is not None)
            if self.slack_pause_control is not None: roles.append(('slack_pause_control',self.slack_pause_control))
            for (name,listener),path in zip(roles,self.paths):
                lease,directory = _lease(state/name)
                entry = {'lease':lease,'parent':None,'server':None,'path':path,'identity':None}
                entries.append(entry)
                previous = _marker(directory,path)
                await self.audit.record('inkbox_socket_intent',json.dumps({'role':name,'socket':str(path),
                    'previous':previous},separators=(',',':')).encode())
                entry['parent'] = os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
                _remove_socket(entry['parent'],path.name,expected=previous)
                original = listener.handle
                async def tracked(reader,writer,callback=original,role=name):
                    task=asyncio.current_task(); handlers.add(task)
                    try:
                        if role in sandbox_roles|executor_roles and self.health_path is not None:
                            try:
                                peer=writer.get_extra_info('socket')
                                uid=struct.unpack('3i',peer.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,
                                                                      struct.calcsize('3i')))[1]
                                expected=self.gh_executor_uid if role in executor_roles else self.sandbox_uid
                                if uid!=expected:
                                    await self.audit.record('inkbox_socket_peer_refused',json.dumps(
                                        {'role':role,'uid':uid},separators=(',',':')).encode())
                            except BaseException:
                                await _close(writer)
                                raise
                            if uid!=expected:
                                await _close(writer)
                                return
                        await callback(reader,writer)
                    finally: handlers.discard(task)
                listener.handle=tracked
                entry['listener'],entry['original'],entry['tracked']=listener,original,tracked
                entry['server'] = await listener.listen(path)
                info=os.stat(path.name,dir_fd=entry['parent'],follow_symlinks=False)
                if not stat.S_ISSOCK(info.st_mode) or info.st_uid!=os.getuid():
                    raise ValueError('Bound InkBox socket identity is invalid')
                entry['identity']=(info.st_dev,info.st_ino)
                if name in sandbox_roles and self.health_path is not None:
                    os.chown(path.name,-1,self.sandbox_gid,dir_fd=entry['parent'],follow_symlinks=False)
                    os.chmod(path.name,0o660,dir_fd=entry['parent'])
                    info=os.stat(path.name,dir_fd=entry['parent'],follow_symlinks=False)
                    if ((info.st_dev,info.st_ino)!=entry['identity'] or info.st_gid!=self.sandbox_gid
                            or stat.S_IMODE(info.st_mode)!=0o660):
                        raise ValueError('InkBox socket group or identity is invalid')
                if name in executor_roles:
                    os.chown(path.name,-1,self.gh_executor_gid,dir_fd=entry['parent'],follow_symlinks=False)
                    os.chmod(path.name,0o660,dir_fd=entry['parent'])
                    info=os.stat(path.name,dir_fd=entry['parent'],follow_symlinks=False)
                    if ((info.st_dev,info.st_ino)!=entry['identity'] or info.st_gid!=self.gh_executor_gid
                            or stat.S_IMODE(info.st_mode)!=0o660):
                        raise ValueError('gh executor relay socket group or identity is invalid')
                if name=='governance_agent_model':
                    os.chown(path.name,-1,self.agent_model_gid,dir_fd=entry['parent'],follow_symlinks=False)
                    os.chmod(path.name,0o660,dir_fd=entry['parent'])
                    info=os.stat(path.name,dir_fd=entry['parent'],follow_symlinks=False)
                    if ((info.st_dev,info.st_ino)!=entry['identity'] or info.st_gid!=self.agent_model_gid
                            or stat.S_IMODE(info.st_mode)!=0o660):
                        raise ValueError('Governance agent socket group or identity is invalid')
                if name=='requirements_git':
                    os.chown(path.name,-1,self.requirements_gid,dir_fd=entry['parent'],follow_symlinks=False)
                    os.chmod(path.name,0o660,dir_fd=entry['parent'])
                    info=os.stat(path.name,dir_fd=entry['parent'],follow_symlinks=False)
                    if ((info.st_dev,info.st_ino)!=entry['identity'] or info.st_gid!=self.requirements_gid
                            or stat.S_IMODE(info.st_mode)!=0o660):
                        raise ValueError('Requirements cache socket group or identity is invalid')
                if name=='slack_pause_control':
                    os.chown(path.name,-1,self.slack_pause_gid,dir_fd=entry['parent'],follow_symlinks=False)
                    os.chmod(path.name,0o660,dir_fd=entry['parent'])
                    info=os.stat(path.name,dir_fd=entry['parent'],follow_symlinks=False)
                    if ((info.st_dev,info.st_ino)!=entry['identity'] or info.st_gid!=self.slack_pause_gid
                            or stat.S_IMODE(info.st_mode)!=0o660):
                        raise ValueError('Slack pause socket group or identity is invalid')
                _save_marker(directory,path,entry['identity'])
                await self.audit.record('inkbox_socket_bound',json.dumps({'role':name,'socket':str(path),
                    'device':info.st_dev,'inode':info.st_ino},separators=(',',':')).encode())
            if self.rules_webhook is not None or self.shared_services:
                if self.rules_webhook is not None:
                    webhook_runner,_=await self.rules_webhook.listen(host=self.webhook_host,port=self.webhook_port)
                while not stop.is_set():
                    if self.audit.failed: raise OSError('InkBox audit path is unavailable')
                    try:
                        await self.checkbox.load_current()
                        break
                    except Exception:
                        try: await asyncio.wait_for(stop.wait(),1.0)
                        except TimeoutError: pass
                if stop.is_set(): return
            stopping=asyncio.create_task(stop.wait()); tasks.append(stopping)
            if self.health_path is not None:
                health_ready=asyncio.Event()
                health=asyncio.create_task(serve_collector_health(self.slack.event_collector.source,self.audit,
                    path=self.health_path,state_directory=self.health_state,peer_uid=self.sandbox_uid,socket_gid=self.sandbox_gid,
                    stop=health_stop,ready=health_ready,
                    worker_started=self.worker_started,
                    native_sessions=self.slack.coordinator.delivery.native_sessions,
                    team_id=(self.slack.coordinator.delivery.team_id
                             if self.slack.coordinator.delivery.native_sessions is not None else None)))
                waiting=asyncio.create_task(health_ready.wait()); tasks.extend((health,waiting))
                done,_=await asyncio.wait((health,waiting,stopping),return_when=asyncio.FIRST_COMPLETED)
                if health in done:
                    await health
                    raise RuntimeError('Collector health stopped during startup')
                if stopping in done: return
                tasks.remove(waiting)
            if self.terminal_connection is not None:
                terminal_ready=asyncio.Event()
                terminal=asyncio.create_task(serve_local_terminal(self.terminal_connection,path=self.terminal_path,
                    state_directory=state/'local-terminal',socket_gid=self.terminal_socket_gid,
                    stop=terminal_stop,ready=terminal_ready))
                waiting=asyncio.create_task(terminal_ready.wait()); tasks.extend((terminal,waiting))
                done,_=await asyncio.wait((terminal,waiting,stopping),return_when=asyncio.FIRST_COMPLETED)
                if terminal in done:
                    await terminal
                    raise RuntimeError('Local terminal stopped during startup')
                if stopping in done: return
                tasks.remove(waiting)
            if self.terminal_pane is not None:
                from aiohttp import web
                application=web.Application(); self.terminal_pane.routes(application)
                pane_runner=web.AppRunner(application,access_log=None,shutdown_timeout=2)
                await pane_runner.setup()
                await web.TCPSite(pane_runner,'127.0.0.1',self.terminal_web_port).start()
            if ready is not None: ready.set()
            if shared_intake:
                worker_options={'worker_started':self.worker_started} if self.worker_started is not None else {}
                slack_run=self.slack.run_user_pipeline(**worker_options)
            else:
                slack_run=self.slack.run()
            tasks.extend((asyncio.create_task(slack_run),asyncio.create_task(audit_watch())))
            if self.publisher is not None: tasks.append(asyncio.create_task(refresh()))
            if self.github_supervisor is not None: tasks.append(asyncio.create_task(self.github_supervisor.run()))
            if self.workspace_objects_supervisor is not None:
                tasks.append(asyncio.create_task(self.workspace_objects_supervisor.run()))
            tasks.extend(asyncio.create_task(proposal.supervisor.run()) for proposal in self.protected_proposals)
            tasks.extend(asyncio.create_task(entry['server'].serve_forever()) for entry in entries)
            done,_=await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                if task is not stopping:
                    task.result()
                    raise RuntimeError('InkBox component stopped unexpectedly')
            if self.audit.failed: raise OSError('InkBox audit path is unavailable')
        finally:
            health_stop.set()
            terminal_stop.set()
            if pane_runner is not None: await pane_runner.cleanup()
            if webhook_runner is not None: await webhook_runner.cleanup()
            for entry in entries:
                if entry['server'] is not None: entry['server'].close()
            await asyncio.sleep(0)
            for task in [*tasks,*tuple(handlers)]: task.cancel()
            all_tasks=[*tasks,*tuple(handlers)]
            results=await asyncio.gather(*all_tasks,return_exceptions=True)
            errors=[]
            if terminal is not None and terminal in all_tasks:
                result=results[all_tasks.index(terminal)]
                if isinstance(result,Exception): errors.append('Local terminal: '+type(result).__name__)
            for entry in reversed(entries):
                try:
                    if entry['server'] is not None: await entry['server'].wait_closed()
                    if entry['parent'] is not None and entry['identity'] is not None:
                        try:
                            if not self.audit.failed:
                                await self.audit.record('inkbox_socket_remove_intent',json.dumps({
                                    'socket':str(entry['path']),'identity':entry['identity']}).encode())
                        finally:
                            _remove_socket(entry['parent'],entry['path'].name,expected=entry['identity'])
                except Exception as error:
                    errors.append(type(error).__name__)
                finally:
                    if ('listener' in entry and entry['listener'].handle is entry['tracked']):
                        entry['listener'].handle=entry['original']
                    if entry['parent'] is not None: os.close(entry['parent'])
                    os.close(entry['lease'])
            if errors: raise RuntimeError('InkBox socket cleanup could not be confirmed: '+','.join(errors))
