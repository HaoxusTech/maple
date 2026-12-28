"""Supervise one configured CheckBox process and its trusted dependencies.

The host must protect all mounts, authenticate policy and role UIDs, isolate
the Sandbox, and provide the InkBox audit, requirements and model-relay services.
"""

import asyncio
import fcntl
import json
import os
from pathlib import Path
import stat
import uuid

from .audit_latch import AuditLatch
from .checkbox_audit import CheckBoxAuditClient
from .checkbox_audit_outbox import CheckBoxAuditOutbox
from .checkbox_audit_outbox_postgres import PostgresAuditOutbox
from .checkbox_transport import CheckBoxServer, _path
from .governance_agent_reviewer import GovernanceAgentReviewer
from .governance_git_cache import GitObjectCacheClient
from .governance_requirements_reader import GitHubRequirementsReader
from .governance_requirements_watch import LocalRequirementsReader, PullingRequirements, WholeRequirementsReader
from .github_rules_gateway import GitHubRulesClient
from .local_git_repository import ReadOnlyGitRepository, TrustedGitRepository
from .local_requirements_evidence import PostgresApprovalLookup
from .local_requirements_identity import TrustedRulesBootstrap
from .private_storage import private_directory
from .trusted_secret import read_private_bytes
from .worker_transport import _json


def _lease(directory):
    directory = private_directory(directory, require_absolute=True)
    descriptor = os.open(directory/'checkbox-service.lock', os.O_CREAT | os.O_RDWR | os.O_NONBLOCK |
                         os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
                or info.st_mode & 0o077):
            raise ValueError('CheckBox service lease is unsafe')
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return descriptor, directory
    except BaseException:
        os.close(descriptor)
        raise


def _remove_socket(parent, name, *, expected=None):
    try: info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError: return
    if (expected is None or not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid()
            or (info.st_dev,info.st_ino) != expected):
        raise ValueError('CheckBox socket path is not owned by this service')
    os.unlink(name, dir_fd=parent)


def _marker(directory, path):
    try:
        descriptor = os.open(directory/'checkbox-socket.json', os.O_RDONLY | os.O_NONBLOCK |
                             os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
                or info.st_mode & 0o077 or info.st_size > 4096):
            raise ValueError('CheckBox socket record is unsafe')
        data = os.read(descriptor, 4097)
        value = _json(data)
        if (not isinstance(value, dict) or set(value) != {'path','device','inode'} or value['path'] != str(path)
                or type(value['device']) is not int or type(value['inode']) is not int
                or value['device'] < 0 or value['inode'] <= 0):
            raise ValueError('CheckBox socket record is invalid')
        return value['device'], value['inode']
    finally:
        os.close(descriptor)


def _save_marker(directory, path, identity):
    temporary = directory/('.checkbox-socket-' + uuid.uuid4().hex)
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(descriptor, 'wb') as output:
        raw = json.dumps({'path':str(path),'device':identity[0],'inode':identity[1]}, separators=(',', ':')).encode()
        if output.write(raw) != len(raw): raise OSError('CheckBox socket record write was incomplete')
        output.flush(); os.fsync(output.fileno())
    os.replace(temporary, directory/'checkbox-socket.json')
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try: os.fsync(descriptor)
    finally: os.close(descriptor)


async def serve(*, state_directory, review_socket, audit_socket, repository_id, branch, human_reviewers,
                inkbox_uid, stop, github_rules_socket, requirements_git_socket, requirements_repository,
                governance_session_factory=None, governance_factory_builder=None, ready=None,
                rules_refresh_interval=30.0, rules_notification_interval=1.0, audit_peer_uid=None,
                audit_outbox_postgres_secret_file=None, allow_insecure_loopback_fixture=False,
                delegated_bootstrap=None, session_scope_secret_file=None, session_history_secret_file=None,
                session_scope_team_id=None, review_audit_capture='metadata-v1', development_allow_all=False,
                worker_history_only=False, local_rules_bootstrap_file=None,
                local_rules_audit_secret_file=None, local_rules_owner_uid=None):
    """Serve audited reviews, using an explicitly selected stage-one reviewer if requested."""
    if type(development_allow_all) is not bool: raise ValueError('Invalid reviewer mode')
    if type(worker_history_only) is not bool: raise ValueError('Invalid worker history mode')
    if review_audit_capture not in ('metadata-v1','raw-v1'): raise ValueError('Invalid review audit capture')
    context_settings=(session_scope_secret_file,session_history_secret_file,session_scope_team_id)
    if worker_history_only and (not development_allow_all or any(value is None for value in context_settings)):
        raise ValueError('Worker history requires stage-one review and complete scope settings')
    if any(value is not None for value in context_settings) and (
            any(value is None for value in context_settings)
            or not (allow_insecure_loopback_fixture or worker_history_only)):
        raise ValueError('Session review context requires all settings and fixture lifecycle isolation')
    if review_socket is None or audit_socket is None:
        raise ValueError('Review and audit sockets are required')
    local_settings=(local_rules_bootstrap_file,local_rules_audit_secret_file,local_rules_owner_uid)
    local_rules=any(value is not None for value in local_settings)
    github_rules=not local_rules and (not development_allow_all or any(value is not None for value in
        (repository_id,branch,github_rules_socket,requirements_git_socket)) or bool(human_reviewers))
    if development_allow_all:
        if any(value is not None for value in
               (governance_session_factory,governance_factory_builder,delegated_bootstrap)):
            raise ValueError('Development allow-all cannot be combined with a governance agent or delegated review')
        if not (local_rules or github_rules) and requirements_repository is not None:
            raise ValueError('Development requirements need a complete trusted source')
    else:
        if ((governance_session_factory is None)==(governance_factory_builder is None)
                or not callable(governance_session_factory or governance_factory_builder)):
            raise ValueError('An isolated governance session factory is required')
    if local_rules:
        if (any(value is None for value in (*local_settings,requirements_repository))
                or any(value is not None for value in (repository_id,branch,github_rules_socket,
                                                       requirements_git_socket,delegated_bootstrap))
                or human_reviewers or type(local_rules_owner_uid) is not int or local_rules_owner_uid<0
                or local_rules_owner_uid==os.getuid() and not allow_insecure_loopback_fixture):
            raise ValueError('Local requirements need a separate owner, protected bootstrap and audit reader')
        paths=[_path(path) for path in (review_socket,audit_socket)]
        requirements_repository=_path(requirements_repository)
    elif github_rules:
        if (any(value is None for value in (repository_id,branch,github_rules_socket,
                                           requirements_git_socket,requirements_repository)) or not human_reviewers):
            raise ValueError('Complete human-reviewed GitHub requirements configuration is required')
        paths=[_path(path) for path in (review_socket,audit_socket,github_rules_socket,requirements_git_socket)]
        requirements_repository=_path(requirements_repository)
    else:
        paths=[_path(path) for path in (review_socket,audit_socket)]
    if audit_peer_uid is None: audit_peer_uid=inkbox_uid
    if type(audit_peer_uid) is not int or audit_peer_uid<0:
        raise ValueError('A trusted audit service UID is required')
    if (len(set(paths)) != len(paths) or requirements_repository in paths or not isinstance(stop,asyncio.Event)
            or (ready is not None and not isinstance(ready,asyncio.Event))):
        raise ValueError('Distinct sockets and lifecycle events are required')
    lease, directory = _lease(state_directory)
    parent = server = None
    handlers = set()
    identity = None
    outbox = audit = watcher_task = local_lookup = None
    watcher_stop = asyncio.Event()
    try:
        client=CheckBoxAuditClient(paths[1],peer_uid=audit_peer_uid)
        if audit_outbox_postgres_secret_file is not None:
            if os.path.lexists(directory/'audit-outbox'):
                raise ValueError('Reconcile and archive the legacy SQLite audit outbox before switching to PostgreSQL')
            outbox=await PostgresAuditOutbox.open(audit_outbox_postgres_secret_file,client,
                                                 allow_insecure_loopback_fixture=allow_insecure_loopback_fixture)
        else:
            outbox=CheckBoxAuditOutbox(directory/'audit-outbox',client)
        await outbox.flush()
        audit = AuditLatch(outbox)
        if not development_allow_all:
            if governance_factory_builder is not None:
                governance_session_factory=governance_factory_builder(audit)
                if (not callable(governance_session_factory)
                        or getattr(governance_session_factory,'audit',audit) is not audit):
                    raise ValueError('Governance session factory does not share the trusted audit')
            if getattr(governance_session_factory,'review_audit_capture',review_audit_capture)!=review_audit_capture:
                raise ValueError('Governance session and reviewer capture policies differ')
        if local_rules:
            value=_json(read_private_bytes(local_rules_bootstrap_file,limit=4096))
            if not isinstance(value,dict) or set(value)!={'repository','revision','tree','provenance_sha256'}:
                raise ValueError('Invalid protected local requirements bootstrap')
            local_bootstrap=TrustedRulesBootstrap(**value)
            try:
                local_repository=ReadOnlyGitRepository(requirements_repository,owner_uid=local_rules_owner_uid)
            except ValueError:
                if not allow_insecure_loopback_fixture or local_rules_owner_uid!=os.getuid(): raise
                local_repository=TrustedGitRepository(requirements_repository)
            local_lookup=await PostgresApprovalLookup.open(local_rules_audit_secret_file,
                allow_insecure_loopback_fixture=allow_insecure_loopback_fixture)
            reader=LocalRequirementsReader(local_repository,local_lookup,local_bootstrap,audit,
                inkbox_uid=inkbox_uid,allow_same_owner_fixture=allow_insecure_loopback_fixture)
        elif github_rules:
            source=GitHubRulesClient(paths[2],peer_uid=inkbox_uid)
            evidence=GitHubRequirementsReader(source,audit,repository_id=repository_id,
                branch=branch,human_reviewers=human_reviewers,delegated_bootstrap=delegated_bootstrap)
            cache=GitObjectCacheClient(paths[3],peer_uid=inkbox_uid)
            reader=WholeRequirementsReader(evidence,cache,requirements_repository,audit,trusted_foreign_owner=True)
        if local_rules or github_rules:
            rules=PullingRequirements(reader,audit,interval=rules_refresh_interval,
                                      notification_interval=rules_notification_interval)
            policy_ready=asyncio.Event()
            watcher_task=asyncio.create_task(rules.run(watcher_stop,ready=policy_ready))
            policy_wait=asyncio.create_task(policy_ready.wait())
            stopping=asyncio.create_task(stop.wait())
            try:
                done,_=await asyncio.wait((watcher_task,policy_wait,stopping),return_when=asyncio.FIRST_COMPLETED)
                if watcher_task in done:
                    await watcher_task
                    raise RuntimeError('Rules watcher stopped unexpectedly')
                if stopping in done: return
            finally:
                for task in (policy_wait,stopping): task.cancel()
                await asyncio.gather(policy_wait,stopping,return_exceptions=True)
        if development_allow_all:
            from .development_reviewer import DevelopmentReviewer, DevelopmentRules
            if not (local_rules or github_rules): rules=DevelopmentRules(audit)
            reviewer=DevelopmentReviewer(audit)
        else:
            reviewer=GovernanceAgentReviewer(governance_session_factory,audit,
                                              review_audit_capture=review_audit_capture)
        await rules.load_current()
        previous = _marker(directory, paths[0])
        await audit.record('checkbox_service_start', json.dumps({'socket':str(paths[0]),
            'reviewer_mode':'development_allow_all' if development_allow_all else 'governance_agent'}).encode())
        parent = os.open(paths[0].parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        if os.path.lexists(paths[0]):
            await audit.record('checkbox_service_stale_socket_intent', json.dumps({
                'socket':str(paths[0]),'recorded_identity':previous}).encode())
        _remove_socket(parent, paths[0].name, expected=previous)
        binder=None
        if session_scope_secret_file is not None:
            from .review_scope_postgres import PostgresReviewScopeResolver
            from .session_review_context import SharedSessionReviewBinder
            resolver=PostgresReviewScopeResolver(session_scope_secret_file,team_id=session_scope_team_id,
                allow_insecure_loopback_fixture=allow_insecure_loopback_fixture,
                require_immutable_sessions=worker_history_only)
            binder=SharedSessionReviewBinder(audit,resolver,session_history_secret_file,checkbox_uid=os.getuid(),
                inkbox_uid=inkbox_uid,
                allow_insecure_loopback_fixture=allow_insecure_loopback_fixture)
        checkbox = CheckBoxServer(reviewer, rules, audit, peer_uid=inkbox_uid,
            context_binder=None if worker_history_only else binder,
            history_binder=binder if worker_history_only else None)
        original_handle = checkbox.handle
        async def tracked(reader, writer):
            task = asyncio.current_task(); handlers.add(task)
            try: await original_handle(reader, writer)
            finally: handlers.discard(task)
        checkbox.handle = tracked
        server = await checkbox.listen(paths[0])
        info = os.stat(paths[0].name, dir_fd=parent, follow_symlinks=False)
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
            raise ValueError('Bound CheckBox socket identity is invalid')
        identity = (info.st_dev,info.st_ino)
        _save_marker(directory, paths[0], identity)
        await audit.record('checkbox_service_socket_bound', json.dumps({'socket':str(paths[0]),
                            'device':identity[0],'inode':identity[1]}).encode())
        await audit.record('checkbox_service_ready', json.dumps({'socket':str(paths[0])}).encode())
        if ready is not None: ready.set()
        while not stop.is_set():
            if audit.failed: raise OSError('CheckBox audit path is unavailable')
            if watcher_task is not None and watcher_task.done():
                await watcher_task
                raise RuntimeError('Rules watcher stopped unexpectedly')
            try: await asyncio.wait_for(stop.wait(), .25)
            except TimeoutError: pass
        if audit.failed: raise OSError('CheckBox audit path is unavailable')
        await audit.record('checkbox_service_stopping', b'{}')
    except BaseException as error:
        if audit is not None and not audit.failed:
            await audit.record('checkbox_service_failure', json.dumps({'type':type(error).__name__}).encode())
        raise
    finally:
        try:
            watcher_stop.set()
            if watcher_task is not None:
                watcher_task.cancel()
                await asyncio.gather(watcher_task, return_exceptions=True)
            if server is not None:
                server.close()
                for task in tuple(handlers): task.cancel()
                await asyncio.gather(*tuple(handlers), return_exceptions=True)
                await server.wait_closed()
            if parent is not None and identity is not None:
                try:
                    if audit is not None and not audit.failed:
                        await audit.record('checkbox_service_socket_remove_intent', json.dumps({
                            'socket':str(paths[0]),'device':identity[0],'inode':identity[1]}).encode())
                finally:
                    _remove_socket(parent, paths[0].name, expected=identity)
                if audit is not None and not audit.failed:
                    await audit.record('checkbox_service_socket_remove_outcome', b'{}')
            if audit is not None and audit.failed: raise OSError('CheckBox audit path is unavailable')
        finally:
            try:
                if local_lookup is not None: await local_lookup.close()
            finally:
                if parent is not None: os.close(parent)
                try:
                    if outbox is not None: await outbox.close()
                finally:
                    os.close(lease)
