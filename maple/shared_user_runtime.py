"""Assemble one verified user's InkBox runtime around a host-provisioned worker."""

import asyncio
from contextlib import AsyncExitStack, asynccontextmanager
from weakref import WeakValueDictionary
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re

from .audit_latch import AuditLatch
from .slack_identity import SlackIdentity
from .checkbox_transport import CheckBoxClient
from .decision_notes import DecisionNoteRelay
from .governed_model import GovernedModel
from .gh_command_transport import GhCommandGateway, GhExecutorClient
from .github_account import GitHubAccount
from .github_outbox_postgres import PostgresGitHubOutbox
from .github_outbox_supervision import GitHubOutboxSupervisor
from .github_relay import GitHubRelay
from .github_repository import GitHubRepository
from .github_rules_proposals import GitHubRulesProposals
from .native_session_binding import NativeSessionBinding
from .native_user_sessions import SlackConversation
from .inkbox_runtime import InkBoxRuntime, ProtectedProposal
from .local_git_transport import LocalGitProposalRelay
from .model_relay import ModelRelay
from .session_ledger_postgres import PostgresSessionLedger
from .skill_routes import skill_route_name
from .slack_ingress import verified_email
from .slack_reply_outbox_postgres import PostgresSlackReplyOutbox
from .slack_reply_service import build_reply_service, reply_senders
from .slack_terminal_handoff import terminal_entity
from .web_read import WebReadRelay
from .worker_audit_history import WorkerAuditHistoryRelay
from .worker_event_inbox_postgres import PostgresWorkerEventInbox
from .worker_transport import WorkerClient
from .workspace_git_fetch import WorkspaceGitFetch
from .workspace_sync_coordinator import WorkspaceSyncCoordinator
from .workspace_sync_supervisor import WorkspaceSyncSupervisor


@dataclass(frozen=True)
class SkillRoutePaths:
    """Distinct per-user sockets for one configured skill repository."""
    owner: str
    repository: str
    proposal: Path
    executor: Path
    relay: Path

    @property
    def name(self): return skill_route_name(self.owner,self.repository)


@dataclass(frozen=True)
class UserRuntimePaths:
    """Host-provisioned private state and that worker's mounted socket paths."""

    worker: Path
    events: Path
    composer: Path
    model: Path
    web: Path
    health: Path
    state: Path
    health_state: Path
    note: Path | None = None
    history: Path | None = None
    local_git: Path | None = None
    github: Path | None = None
    gh_command: Path | None = None
    gh_executor: Path | None = None
    gh_relay: Path | None = None
    rules_proposal: Path | None = None
    gh_rules_executor: Path | None = None
    gh_rules_relay: Path | None = None
    skills_proposal: Path | None = None
    gh_skills_executor: Path | None = None
    gh_skills_relay: Path | None = None
    extra_skills: tuple[SkillRoutePaths, ...] = ()
    chat_model: Path | None = None

    def __post_init__(self):
        optional={'chat_model','note','history','local_git','github','gh_command','gh_executor','gh_relay',
                  'rules_proposal','gh_rules_executor','gh_rules_relay',
                  'skills_proposal','gh_skills_executor','gh_skills_relay'}
        if any(value is None for name,value in vars(self).items() if name not in optional and name!='extra_skills'):
            raise ValueError('Every required per-user runtime path must be configured')
        github=(self.github,self.gh_command,self.gh_executor,self.gh_relay)
        if any(value is not None for value in github) and not all(value is not None for value in github):
            raise ValueError('Per-user GitHub paths must be configured together')
        protected=((self.rules_proposal,self.gh_rules_executor,self.gh_rules_relay),
                   (self.skills_proposal,self.gh_skills_executor,self.gh_skills_relay))
        for route in protected:
            if any(value is not None for value in route) and (not all(value is not None for value in route)
                                                               or not all(value is not None for value in github)):
                raise ValueError('Protected proposal paths require a complete GitHub configuration')
        if (not isinstance(self.extra_skills,tuple)
                or any(not isinstance(route,SkillRoutePaths) for route in self.extra_skills)
                or self.extra_skills and not all(value is not None for value in github)
                or len({route.name for route in self.extra_skills})!=len(self.extra_skills)):
            raise ValueError('Additional skill routes require distinct repositories and GitHub paths')
        extra=tuple(path for route in self.extra_skills for path in (route.proposal,route.executor,route.relay))
        if any(value is None for value in extra): raise ValueError('Skill route paths must be complete')
        paths=self.all_paths()
        if (any(not path.is_absolute() or '..' in path.parts for path in paths)
                or len(set(paths))!=len(paths)):
            raise ValueError('Distinct absolute per-user runtime paths are required')
        sockets=(self.worker,self.events,self.composer,self.model,self.chat_model,
                 self.web,self.health,self.note,self.history,self.local_git,
                 self.github,self.gh_command,self.gh_executor,self.gh_relay)
        sockets+=tuple(path for route in protected for path in route)
        sockets+=extra
        if any(len(os.fsencode(path))>=108 for path in sockets if path is not None):
            raise ValueError('Per-user Unix socket paths must be shorter than 108 bytes')

    def all_paths(self):
        return tuple(Path(value) for name,value in vars(self).items()
                     if name!='extra_skills' and value is not None)+tuple(
                         Path(path) for route in self.extra_skills
                         for path in (route.proposal,route.executor,route.relay))


class SharedUserRuntimeFactory:
    """Build per-user services; the trusted host provisions and owns Sandboxes.

    ``paths_for`` returns stable host-selected paths for the verified principal
    before a worker is started. The host must isolate each user's mounts and
    preserve any explicitly adopted legacy paths across restarts.
    ``provision`` returns an async context manager which starts or finds that
    worker without waiting for the InkBox health socket; exiting releases
    host-owned resources. In deferred mode the yielded callback starts the
    worker with no arguments or one repository helper with executor_path.
    Neither callback receives provider, Slack or database
    credentials.
    """

    def __init__(self,client,audit,checkbox,native_sessions,paths_for,provision,*,
                 inbox_secret,reply_secret,bot_token,team_id,bot_id,model_endpoint,model_token,
                 sandbox_uid,sandbox_gid,identity_endpoint='https://slack.com/api/users.info',
                 reply_endpoint='https://slack.com/api/chat.postMessage',allow_loopback_fixture=False,
                 allow_same_uid_fixture=False,session_ledger_secret=None,terminal_origin=None,
                 github_repository=None,gh_executor_uid=None,gh_executor_gid=None,
                 model_audit_capture='metadata-v1',web_body_capture='metadata-v1',rules_repository=None,
                 skills_repository=None,enable_questions=False,modal_endpoint='https://slack.com/api/views.open',
                 workspace_refresh=False,workspace_refresh_fixture_remote=None,
                 enable_session_preservation=False,additional_skills_repositories=(),enable_worker_history=False,
                 local_git_repositories=None,local_git_policy=None,
                 local_git_quarantine=None,github_account_principals=(),github_account_issue_principals=(),
                 account_gh_binary=None,account_gh_sha256=None,initial_modules_for=None,
                 reaction_lifecycle=None,optional_plugin_for=None):
        if (not isinstance(audit,AuditLatch) or not isinstance(checkbox,CheckBoxClient)
                or checkbox.audit is not audit or any(not callable(getattr(native_sessions,name,None))
                    for name in ('reserve','lookup','lookup_principal','bind'))
                or not callable(paths_for) or not callable(provision) or type(sandbox_uid) is not int or sandbox_uid<0
                or initial_modules_for is not None and not callable(initial_modules_for)
                or type(sandbox_gid) is not int or sandbox_gid<0 or type(allow_loopback_fixture) is not bool
                or type(allow_same_uid_fixture) is not bool or type(enable_questions) is not bool
                or type(workspace_refresh) is not bool or type(enable_session_preservation) is not bool
                or type(enable_worker_history) is not bool
                or model_audit_capture not in ('metadata-v1','raw-v1')
                or web_body_capture not in ('metadata-v1','raw-v1')):
            raise ValueError('Trusted shared services and a host provisioner are required')
        if enable_session_preservation and session_ledger_secret is None:
            raise ValueError('Automatic session preservation requires a session ledger')
        if enable_worker_history and session_ledger_secret is None:
            raise ValueError('Worker audit history requires a session ledger')
        local_git=(local_git_repositories,local_git_policy,local_git_quarantine)
        if any(value is not None for value in local_git) and (
                not all(value is not None for value in local_git)
                or not isinstance(local_git_repositories,dict) or not local_git_repositories):
            raise ValueError('Local Git repositories, policy and quarantine must be configured together')
        if ((workspace_refresh and github_repository is None)
                or (workspace_refresh_fixture_remote is not None and
                    (not workspace_refresh or not allow_loopback_fixture))):
            raise ValueError('Workspace refresh requires a trusted GitHub repository')
        github=(github_repository,gh_executor_uid,gh_executor_gid)
        if any(value is not None for value in github):
            if (not isinstance(github_repository,GitHubRepository) or github_repository.audit is not audit
                    or github_repository.rules_loader is not checkbox or github_repository.checkbox is not checkbox
                    or type(gh_executor_uid) is not int or gh_executor_uid<=0
                    or gh_executor_uid in (sandbox_uid,checkbox.peer_uid)
                    or type(gh_executor_gid) is not int or gh_executor_gid<=0 or gh_executor_gid==sandbox_gid):
                raise ValueError('A trusted GitHub repository and isolated executor identity are required')
        if (not isinstance(github_account_principals,(tuple,list))
                or not isinstance(github_account_issue_principals,(tuple,list))):
            raise ValueError('GitHub account grants require verified email addresses')
        account_principals=tuple(verified_email(value).casefold() for value in github_account_principals)
        issue_principals=tuple(verified_email(value).casefold() for value in github_account_issue_principals)
        account_config=(account_gh_binary,account_gh_sha256)
        if (len(set(account_principals))!=len(account_principals)
                or len(set(issue_principals))!=len(issue_principals)
                or not set(issue_principals)<=set(account_principals)
                or bool(account_principals)!=any(value is not None for value in account_config)
                or account_principals and (github_repository is None or not isinstance(account_gh_binary,(str,Path))
                    or not Path(account_gh_binary).is_absolute()
                    or not isinstance(account_gh_sha256,str) or re.fullmatch(r'[0-9a-f]{64}',account_gh_sha256) is None)):
            raise ValueError('Account reads require explicit principals and the pinned gh binary')
        identities=({(github_repository.owner.casefold(),github_repository.repository.casefold())}
                    if github_repository is not None else set())
        if not isinstance(additional_skills_repositories,(tuple,list)):
            raise ValueError('Additional skills repositories must be a collection')
        additional_skills_repositories=tuple(additional_skills_repositories)
        if any(item is None for item in additional_skills_repositories):
            raise ValueError('Additional skills repositories must be configured')
        for protected in (rules_repository,skills_repository,*additional_skills_repositories):
            if protected is None: continue
            if (not isinstance(protected,GitHubRulesProposals) or github_repository is None
                    or isinstance(github_repository,GitHubRulesProposals) or protected.protected_branch!='main'
                    or protected.audit is not audit or protected.rules_loader is not checkbox
                    or protected.checkbox is not checkbox or protected.origin!=github_repository.origin
                    or (protected.owner.casefold(),protected.repository.casefold()) in identities):
                raise ValueError('A separate trusted protected repository is required')
            if github_repository.token!=protected.token:
                raise ValueError('Repositories must use the same shared GitHub service identity')
            identities.add((protected.owner.casefold(),protected.repository.casefold()))
        if len({skill_route_name(item.owner,item.repository) for item in additional_skills_repositories})!=len(additional_skills_repositories):
            raise ValueError('Additional skills route identifiers collide')
        if terminal_origin is not None: terminal_entity(terminal_origin,'U0')
        self.client,self.audit,self.checkbox,self.native_sessions,self.provision=(
            client,audit,checkbox,native_sessions,provision)
        self.paths_for=paths_for
        self.inbox_secret,self.reply_secret=inbox_secret,reply_secret
        self.session_ledger_secret=session_ledger_secret
        self.enable_session_preservation=enable_session_preservation
        self.enable_worker_history=enable_worker_history
        self.initial_modules_for=initial_modules_for
        self.optional_plugin_for=optional_plugin_for
        self.reaction_lifecycle=reaction_lifecycle
        self.local_git_repositories=(dict(local_git_repositories) if local_git_repositories is not None else None)
        self.local_git_policy,self.local_git_quarantine=local_git_policy,local_git_quarantine
        self.bot_token,self.team_id,self.bot_id=bot_token,team_id,bot_id
        self.model_endpoint,self.model_token=model_endpoint,model_token
        self.model_audit_capture=model_audit_capture
        self.web_body_capture=web_body_capture
        self.sandbox_uid,self.sandbox_gid=sandbox_uid,sandbox_gid
        self.identity_endpoint,self.reply_endpoint=identity_endpoint,reply_endpoint
        self.identity = SlackIdentity(audit, token=bot_token, team_id=team_id, bot_id=bot_id,
                                      principal=None, endpoint=identity_endpoint, allow_loopback_fixture=allow_loopback_fixture)
        self.allow_loopback_fixture,self.allow_same_uid_fixture=allow_loopback_fixture,allow_same_uid_fixture
        self.terminal_origin=terminal_origin
        self.enable_questions,self.modal_endpoint=enable_questions,modal_endpoint
        self.github_repository,self.gh_executor_uid,self.gh_executor_gid=github
        self.github_account_principals=frozenset(account_principals)
        self.github_account_issue_principals=frozenset(issue_principals)
        self.account_gh_binary,self.account_gh_sha256=account_gh_binary,account_gh_sha256
        self.rules_repository=rules_repository
        self.skills_repository=skills_repository
        self.additional_skills_repositories=additional_skills_repositories
        self.workspace_refresh=workspace_refresh
        self.workspace_refresh_fixture_remote=workspace_refresh_fixture_remote
        self.active={}; self.starting=set(); self.paths={}
        self._reply_locks = WeakValueDictionary()
        self._outboxes = {}

    @asynccontextmanager
    async def reply_outbox(self, principal, conversation):
        """A live chat and its timers share the single PostgreSQL conversation lease."""
        key = principal, conversation
        lock = self._reply_locks.setdefault(key, asyncio.Lock())
        async with lock:
            if key not in self._outboxes:
                box = await PostgresSlackReplyOutbox.open(
                    self.reply_secret, self.audit, principal=principal, conversation=conversation,
                    team_id=self.team_id, bot_id=self.bot_id, allow_insecure_loopback_fixture=self.allow_loopback_fixture)
                self._outboxes[key] = box, 0
            box, count = self._outboxes[key]
            self._outboxes[key] = box, count + 1
        try:
            yield box
        finally:
            async with lock:
                _, count = self._outboxes[key]
                if count == 1:
                    del self._outboxes[key]
                    await box.close()
                else:
                    self._outboxes[key] = box, count - 1

    @asynccontextmanager
    async def fixed_sender(self, scope):
        async with self.reply_outbox(scope.principal, scope.conversation) as box:
            yield reply_senders(self.audit, self.checkbox, self.checkbox, box, self.team_id,
                                self.bot_token, self.reply_endpoint, self.allow_loopback_fixture)

    async def __call__(self,*,scope,principal,user_id,native_thread,defer_worker=False):
        email=verified_email(principal).casefold()
        conversation=getattr(scope,'conversation',None)
        if conversation is not None and not isinstance(conversation,SlackConversation):
            raise ValueError('A trusted Slack conversation is required')
        runtime_key=user_id if conversation is None else (user_id,conversation)
        if (principal!=email or getattr(scope,'principal',None)!=principal or getattr(scope,'user_id',None)!=user_id
                or getattr(scope,'team_id',None)!=self.team_id or getattr(scope,'bot_id',None)!=self.bot_id
                or runtime_key in self.active or runtime_key in self.starting or runtime_key in self.paths):
            raise ValueError('A unique verified user and matching receipt scope are required')
        self.starting.add(runtime_key)
        stack=AsyncExitStack()
        try:
            sessions=self.native_sessions
            scope_options={}
            if conversation is not None:
                sessions=sessions.for_conversation(email=email,team_id=self.team_id,user_id=user_id,
                                                   conversation=conversation)
                scope_options={'conversation':conversation}
            stored=await sessions.reserve(email=email,team_id=self.team_id,user_id=user_id)
            if stored!=native_thread: raise ValueError('The saved native session changed before provisioning')
            paths=self.paths_for(principal=principal,user_id=user_id,**scope_options)
            if not isinstance(paths,UserRuntimePaths): raise ValueError('Host returned invalid per-user paths')
            if (paths.note is None)!=(self.session_ledger_secret is None):
                raise ValueError('The session ledger and per-user note socket must be configured together')
            if (paths.history is not None)!=self.enable_worker_history:
                raise ValueError('Worker audit history and its per-user socket must be configured together')
            if (paths.local_git is None)!=(self.local_git_repositories is None):
                raise ValueError('Local Git repositories and the per-user socket must be configured together')
            if (paths.github is None)!=(self.github_repository is None):
                raise ValueError('The GitHub repository and per-user sockets must be configured together')
            if (paths.rules_proposal is None)!=(self.rules_repository is None):
                raise ValueError('The protected repository and per-user sockets must be configured together')
            if (paths.skills_proposal is None)!=(self.skills_repository is None):
                raise ValueError('The shared-skills repository and per-user sockets must be configured together')
            if ({(route.owner.casefold(),route.repository.casefold()) for route in paths.extra_skills}
                    != {(item.owner.casefold(),item.repository.casefold()) for item in self.additional_skills_repositories}):
                raise ValueError('Additional skills repositories and per-user sockets differ')
            configured_paths=paths.all_paths()
            route = None
            if conversation and paths.chat_model and paths.chat_model.parent.name == "models":
                from .workspace_worktrees import principal_worktree_id
                shared = paths.worker.parent.parent.parent / principal_worktree_id(principal)
                route = paths.worker.parent.parent.name
                if (not re.fullmatch("[a-f0-9]{32}", route)
                        or paths.chat_model != shared / "models" / route
                        or paths.composer != shared / "mw" / "composer.sock"):
                    raise ValueError("Shared chat sockets must match the verified principal and conversation")
                # Only the user-scoped listener is reusable. The relay remains unique.
                configured_paths = tuple(p for p in configured_paths if p != paths.composer)
            resolved={Path(value).resolve() for value in configured_paths}
            if (len(resolved)!=len(configured_paths) or any(
                    left==right or left in right.parents or right in left.parents
                    for other in self.paths.values() for left in resolved for right in other)):
                raise ValueError('Per-user runtime paths overlap')
            self.paths[runtime_key]=resolved
            await self.audit.record('shared_user_provision_request',json.dumps({
                'principal':principal,'user_id':user_id,'thread_id':native_thread},ensure_ascii=True).encode())
            provision_options={'defer_worker':True} if defer_worker else {}
            optional = await self.optional_plugin_for(principal) if self.optional_plugin_for else None
            if optional:
                chosen = await optional.current(scope)
                provision_options["profile_digest"] = optional.selections[chosen]
            start_worker=await stack.enter_async_context(self.provision(principal=principal,user_id=user_id,
                native_thread=native_thread,paths=paths,**scope_options,**provision_options))
            if defer_worker and (paths.chat_model is None or not callable(start_worker)):
                raise ValueError('First-message routing requires a separate chat model socket and deferred worker')
            ledger=None
            if self.session_ledger_secret is not None:
                ledger=await PostgresSessionLedger.open(self.session_ledger_secret,self.audit,principal=principal,
                    native_sessions=sessions,team_id=self.team_id,
                    allow_insecure_loopback_fixture=self.allow_loopback_fixture)
                stack.push_async_callback(ledger.close)
            inbox=await PostgresWorkerEventInbox.open(self.inbox_secret,self.audit,principal=principal,
                conversation=conversation,
                allow_insecure_loopback_fixture=self.allow_loopback_fixture)
            stack.push_async_callback(inbox.close)
            outbox = await stack.enter_async_context(self.reply_outbox(principal, conversation))
            worker=WorkerClient(paths.worker,self.audit,peer_uid=self.sandbox_uid)
            session=NativeSessionBinding(sessions,worker,principal=principal,
                                         team_id=self.team_id,user_id=user_id)
            slack=build_reply_service(self.client,scope,inbox,outbox,self.audit,self.checkbox,self.checkbox,
                bot_token=self.bot_token,team_id=self.team_id,bot_id=self.bot_id,principal=principal,
                worker_socket=paths.worker,event_socket=paths.events,composer_socket=paths.composer,
                identity_endpoint=self.identity_endpoint,reply_endpoint=self.reply_endpoint,shared_identity=self.identity,
                allow_loopback_fixture=self.allow_loopback_fixture,worker_peer_uid=self.sandbox_uid,
                terminal_origin=self.terminal_origin if conversation is None else None,
                terminal_session_id=(user_id if conversation is None and self.terminal_origin is not None else None),
                native_sessions=sessions,session_ledger=ledger,
                enable_session_preservation=self.enable_session_preservation,enable_questions=self.enable_questions,
                modal_endpoint=self.modal_endpoint,reaction_lifecycle=self.reaction_lifecycle)
            if route:
                slack.chat_route = {"relay": route}
            local_git=(LocalGitProposalRelay(self.audit,self.checkbox,self.checkbox,principal=principal,
                    session_resolver=session,peer_uid=self.sandbox_uid,repositories=self.local_git_repositories,
                    policy_path=self.local_git_policy,state_directory=self.local_git_quarantine)
                if self.local_git_repositories is not None else None)
            model=GovernedModel(self.audit,self.checkbox,self.checkbox,endpoint=self.model_endpoint,
                token=self.model_token,allow_loopback_fixture=self.allow_loopback_fixture,
                model_audit_capture=self.model_audit_capture,session_resolver=session)
            relay=ModelRelay(model,self.audit,principal=principal)
            web=WebReadRelay(self.audit,peer_uid=self.sandbox_uid,principal=principal,
                             allow_loopback_fixture=self.allow_loopback_fixture,session_resolver=session,
                             body_capture=self.web_body_capture)
            note=(DecisionNoteRelay(self.audit,self.checkbox,self.checkbox,principal=principal,session_id=None,
                                    peer_uid=self.sandbox_uid,session_ledger=ledger,session_resolver=session,
                                    source_resolver=scope.event_for_message_id)
                  if ledger is not None else None)
            github=executor_relay=supervisor=command=objects_supervisor=None
            rules=rules_executor_relay=rules_supervisor=None
            skills_routes=[]; github_outboxes=[]
            if self.github_repository is not None:
                queue_suffix='' if conversation is None else '-'+hashlib.sha256(
                    conversation.storage_key.encode('ascii')).hexdigest()[:32]
                def queues(name):
                    # Keep the previous actor's queue fenced until its work is reconciled.
                    return name+queue_suffix,name+'-app'+queue_suffix
                workspace_queue,workspace_paired=queues('workspace')
                github_outbox=await PostgresGitHubOutbox.open(self.inbox_secret,self.github_repository,self.audit,
                    principal=principal,queue=workspace_queue,paired_queue=workspace_paired,session_resolver=session,
                    allow_insecure_loopback_fixture=self.allow_loopback_fixture)
                stack.push_async_callback(github_outbox.close)
                github_outboxes.append(github_outbox)
                supervisor=GitHubOutboxSupervisor(github_outbox,self.audit)
                if self.workspace_refresh:
                    fetcher=WorkspaceGitFetch(self.github_repository,self.audit,principal=principal,
                        directory=Path(paths.state)/'workspace-objects',fixture_remote=self.workspace_refresh_fixture_remote,
                        allow_file_fixture=self.workspace_refresh_fixture_remote is not None,session_resolver=session)
                    objects_supervisor=WorkspaceSyncSupervisor(WorkspaceSyncCoordinator(fetcher,worker))
                github=GitHubRelay(self.github_repository,self.audit,principal=principal,outbox=github_outbox,
                                   workspace_refresh=objects_supervisor)
                executor_relay=GitHubRelay(self.github_repository,self.audit,principal=principal,outbox=github_outbox,
                                           workspace_refresh=objects_supervisor)
                executor=GhExecutorClient(paths.gh_executor,owner=self.github_repository.owner,
                    repository=self.github_repository.repository,peer_uid=self.gh_executor_uid)
                additional=()
                if self.rules_repository is not None:
                    rules_queue,rules_paired=queues('requirements')
                    rules_outbox=await PostgresGitHubOutbox.open(self.inbox_secret,self.rules_repository,self.audit,
                        principal=principal,queue=rules_queue,paired_queue=rules_paired,session_resolver=session,
                        allow_insecure_loopback_fixture=self.allow_loopback_fixture)
                    stack.push_async_callback(rules_outbox.close)
                    github_outboxes.append(rules_outbox)
                    rules_fetcher=WorkspaceGitFetch(self.rules_repository,self.audit,principal=principal,
                        directory=Path(paths.state)/'rules-objects')
                    rules=GitHubRelay(self.rules_repository,self.audit,principal=principal,outbox=rules_outbox,
                                      pinned_fetcher=rules_fetcher)
                    rules_executor_relay=GitHubRelay(self.rules_repository,self.audit,principal=principal,outbox=rules_outbox)
                    rules_supervisor=GitHubOutboxSupervisor(rules_outbox,self.audit)
                    additional=(GhExecutorClient(paths.gh_rules_executor,owner=self.rules_repository.owner,
                        repository=self.rules_repository.repository,peer_uid=self.gh_executor_uid),)
                if self.skills_repository is not None:
                    skills_queue,skills_paired=queues('shared-skills')
                    skills_outbox=await PostgresGitHubOutbox.open(self.inbox_secret,self.skills_repository,self.audit,
                        principal=principal,queue=skills_queue,paired_queue=skills_paired,session_resolver=session,
                        allow_insecure_loopback_fixture=self.allow_loopback_fixture)
                    stack.push_async_callback(skills_outbox.close)
                    github_outboxes.append(skills_outbox)
                    skills_fetcher=WorkspaceGitFetch(self.skills_repository,self.audit,principal=principal,
                        directory=Path(paths.state)/'skills-objects')
                    skills=GitHubRelay(self.skills_repository,self.audit,principal=principal,outbox=skills_outbox,
                                       pinned_fetcher=skills_fetcher)
                    skills_executor=GitHubRelay(self.skills_repository,self.audit,principal=principal,outbox=skills_outbox)
                    skills_routes.append(ProtectedProposal('skills',skills,paths.skills_proposal,
                        GitHubOutboxSupervisor(skills_outbox,self.audit),skills_executor,paths.gh_skills_relay))
                    additional+=(GhExecutorClient(paths.gh_skills_executor,owner=self.skills_repository.owner,
                        repository=self.skills_repository.repository,peer_uid=self.gh_executor_uid),)
                paths_by_name={route.name:route for route in paths.extra_skills}
                for repository in self.additional_skills_repositories:
                    name=skill_route_name(repository.owner,repository.repository)
                    route=paths_by_name[name]
                    queue,paired=queues(name)
                    route_outbox=await PostgresGitHubOutbox.open(self.inbox_secret,repository,self.audit,
                        principal=principal,queue=queue,paired_queue=paired,session_resolver=session,
                        allow_insecure_loopback_fixture=self.allow_loopback_fixture)
                    stack.push_async_callback(route_outbox.close)
                    github_outboxes.append(route_outbox)
                    fetcher=WorkspaceGitFetch(repository,self.audit,principal=principal,
                        directory=Path(paths.state)/(name+'-objects'))
                    proposal=GitHubRelay(repository,self.audit,principal=principal,outbox=route_outbox,pinned_fetcher=fetcher)
                    execution=GitHubRelay(repository,self.audit,principal=principal,outbox=route_outbox)
                    skills_routes.append(ProtectedProposal(name,proposal,route.proposal,
                        GitHubOutboxSupervisor(route_outbox,self.audit),execution,route.relay))
                    additional+=(GhExecutorClient(route.executor,owner=repository.owner,
                        repository=repository.repository,peer_uid=self.gh_executor_uid),)
                account_runner=(GitHubAccount(self.audit,self.checkbox,self.checkbox,principal=principal,
                    session_resolver=session,binary=self.account_gh_binary,binary_sha256=self.account_gh_sha256,
                    token=self.github_repository.token,allow_issue_create=principal in self.github_account_issue_principals,
                    repositories=tuple(repo for repo in (self.github_repository,self.rules_repository,
                        self.skills_repository,*self.additional_skills_repositories) if repo is not None))
                    if principal in self.github_account_principals else None)
                command=GhCommandGateway(executor,self.audit,principal=principal,owner=self.github_repository.owner,
                    repository=self.github_repository.repository,sandbox_uid=self.sandbox_uid,
                    additional_executors=additional,account_runner=account_runner,
                    start_executor=start_worker if defer_worker else None)
            history=(WorkerAuditHistoryRelay(self.audit,self.checkbox,self.checkbox,principal=principal,
                    session_resolver=session,peer_uid=self.sandbox_uid,github_outboxes=tuple(github_outboxes))
                    if self.enable_worker_history else None)
            slack.web_reader = web
            if (os.environ.get("MAPLE_IMAGE_MODEL") and
                    os.environ.get("MAPLE_IMAGE_PRINCIPAL", principal) == principal):
                slack.image_alias = os.environ["MAPLE_IMAGE_MODEL"]
                slack.image_model = model
            slack.plugin_profiles = optional
            panes = getattr(self, "view_panes", None)
            if panes:
                # Revocation is account-wide even for an older thread without a View mount.
                slack.revoke_plugin_panes = panes.revoke_owner
            if self.initial_modules_for:
                selected = optional.base | chosen if optional else await self.initial_modules_for(principal)
                if selected is None:
                    raise ValueError("Cannot verify active plugins")
                slack.active_plugins = frozenset(selected)
                if os.environ.get("MAPLE_CALENDAR_FEEDS"):
                    slack.calendar_plugins = selected
                if panes and "maple-view" in selected:
                    slack.view_panes = panes
            runtime=InkBoxRuntime(None,self.checkbox,None,relay,slack,self.audit,
                state_directory=paths.state,audit_socket=None,model_socket=paths.model,
                chat_model_socket=paths.chat_model,
                health_socket=paths.health,health_state_directory=paths.health_state,
                sandbox_uid=self.sandbox_uid,sandbox_gid=self.sandbox_gid,web_relay=web,web_socket=paths.web,
                note_relay=note,note_socket=paths.note,
                history_relay=history,history_socket=paths.history,
                local_git_relay=local_git,local_git_socket=paths.local_git,
                github_relay=github,github_socket=paths.github,github_supervisor=supervisor,
                workspace_objects_supervisor=objects_supervisor,
                gh_command_gateway=command,gh_command_socket=paths.gh_command,
                gh_executor_relay=executor_relay,gh_executor_relay_socket=paths.gh_relay,
                rules_proposal_relay=rules,rules_proposal_socket=paths.rules_proposal,
                rules_proposal_supervisor=rules_supervisor,gh_rules_executor_relay=rules_executor_relay,
                gh_rules_executor_relay_socket=paths.gh_rules_relay,
                gh_executor_gid=self.gh_executor_gid,
                additional_proposals=tuple(skills_routes),
                shared_services=True,allow_same_uid_fixture=self.allow_same_uid_fixture,
                start_worker=start_worker if defer_worker else None)
            await self.audit.record('shared_user_provision_result',json.dumps({
                'principal':principal,'user_id':user_id,'thread_id':native_thread},ensure_ascii=True).encode())
            self.active[runtime_key]=(principal,stack.pop_all())
            return runtime
        except BaseException:
            await stack.aclose()
            self.paths.pop(runtime_key,None)
            raise
        finally:
            self.starting.discard(runtime_key)

    async def release(self,user_id,*,conversation=None):
        """Close the stores and resources of the selected runtime."""
        runtime_key=user_id if conversation is None else (user_id,conversation)
        entry=self.active.get(runtime_key)
        if entry is not None:
            principal,stack=entry
            await stack.aclose()
            self.active.pop(runtime_key,None)
            self.paths.pop(runtime_key,None)
            await self.audit.record('shared_user_release_result',json.dumps({
                'principal':principal,'user_id':user_id},ensure_ascii=True).encode())
