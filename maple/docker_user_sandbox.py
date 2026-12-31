"""Provision principal-bound worker and chat containers on a trusted Docker host.

Only the trusted host runs Docker. Sandboxes receive their own socket directories
and native home, plus the shared workspace; they never receive Docker access.
"""

import asyncio
from contextlib import asynccontextmanager
from collections import OrderedDict
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import uuid
from weakref import WeakValueDictionary

from .audit_latch import AuditLatch
from .cancellation import finish_on_cancel
from .github_repository import _NAME
from .local_git_iam import LocalGitPolicy
from .mapped_root_ids import reserve as reserve_mapped_root_ids
from .native_user_sessions import SlackConversation
from .shared_user_runtime import SkillRoutePaths, UserRuntimePaths
from .skill_routes import skill_route_name
from .slack_ingress import verified_email
from .tui import codex_model_options
from .workspace_worktrees import principal_worktree_id


_NAMESPACE = re.compile(r'[a-z][a-z0-9-]{0,30}\Z')
_VOLUME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]*\Z')
_IMAGE = re.compile(r'sha256:[0-9a-f]{64}\Z')
_REVISION = re.compile(r'[0-9a-f]{40}\Z')
_CONTAINER = re.compile(r'[0-9a-f]{64}\Z')
_SLACK_USER = re.compile(r'[UW][A-Z0-9]{1,31}\Z')
_MODEL = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:/-]{0,255}\Z')


def _directory(path, *, owner, mode, group=None):
    """Create or verify a host-owned directory without following a final link."""
    try:
        path.mkdir(mode=mode)
        if group is not None:
            os.chown(path, -1, group, follow_symlinks=False)
        os.chmod(path, mode, follow_symlinks=False)
    except FileExistsError:
        pass
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != owner
            or stat.S_IMODE(info.st_mode) != mode
            or (group is not None and info.st_gid != group)):
        raise ValueError('Per-user host directory is not owned and isolated as configured')


def _claim(directory):
    descriptor=os.open(directory/'provision.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        info=os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_nlink!=1 or info.st_mode&0o077):
            raise ValueError('Sandbox provision lock is unsafe')
        try: fcntl.flock(descriptor,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: raise ValueError('Native home is already in use') from None
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


class DockerUserSandbox:
    """Create isolated native and chat runtimes with a persistent user workspace.

    The configured host root is private to InkBox. Each worker receives only its
    own worker/relay subdirectories, not the parent or another user's sockets.
    The host must mount this root at the same absolute path visible to Docker.
    Existing legacy homes require an explicit principal and volume mapping.
    """

    def __init__(self, audit, *, root, namespace, image, workspace_volume, persona_volume,
                 worker_package, chat_package, persona_revision, model, sandbox_uid, sandbox_gid,
                 socket_gid, inkbox_uid, shared_main='/workspace/main',
                 native_reasoning_effort=None, chat_reasoning_effort=None, native_questions=False,
                 reasoning_model=None, chat_model=None,
                 legacy_principal=None, legacy_home=None, legacy_worktree=None,
                 gh_binary=None, gh_sha256=None, gh_executor_uid=None, gh_executor_gid=None,
                 github_owner=None, github_repository=None, rules_owner=None, rules_repository=None,
                 skills_owner=None, skills_repository=None, session_notes=False, additional_skills=(), worker_history=False,
                 local_git=False, local_git_policy=None, approved_skills_volume=None,
                 approved_skills_manifest_sha256=None, approved_skills_uid=None,
                 approved_skill_profiles=None,
                 docker='/usr/bin/docker', docker_socket='/var/run/docker.sock', mapped_root_worker=False):
        if (not isinstance(audit, AuditLatch) or not isinstance(namespace, str) or not _NAMESPACE.fullmatch(namespace)
                or not isinstance(image, str) or not _IMAGE.fullmatch(image)
                or not isinstance(workspace_volume, str) or not _VOLUME.fullmatch(workspace_volume)
                or (persona_volume is None) != (persona_revision is None)
                or persona_volume is not None and (
                    not isinstance(persona_volume, str) or not _VOLUME.fullmatch(persona_volume)
                    or workspace_volume == persona_volume or not isinstance(persona_revision, str)
                    or not _REVISION.fullmatch(persona_revision))
                or not isinstance(model, str) or not _MODEL.fullmatch(model)
                or any(type(value) is not int or value < 0 for value in
                       (sandbox_uid, sandbox_gid, socket_gid, inkbox_uid))
                or sandbox_uid == 0 or sandbox_uid == inkbox_uid or inkbox_uid != os.getuid()
                or type(native_questions) is not bool or type(session_notes) is not bool
                or type(worker_history) is not bool or worker_history and not session_notes
                or type(local_git) is not bool or type(mapped_root_worker) is not bool
                or mapped_root_worker and (not 1<=socket_gid<65534 or socket_gid==sandbox_gid
                    or any(1073741824<=value<1610612736 for value in
                           (sandbox_uid,sandbox_gid,socket_gid,inkbox_uid)))):
            raise ValueError('Trusted Docker image, roles, workspace and persona are required')
        codex_model_options(reasoning_model, native_reasoning_effort)
        codex_model_options(chat_model, chat_reasoning_effort)
        self.reasoning_model=reasoning_model
        self.chat_model=chat_model or model
        paths = [Path(value) for value in (root, worker_package, chat_package, docker, docker_socket)]
        if any(not path.is_absolute() or '..' in path.parts or any(c in str(path) for c in (',', '\n', '\r', '\0'))
               for path in paths):
            raise ValueError('Canonical absolute host paths are required')
        for path in paths[:3]:
            if path.resolve(strict=True) != path or not path.is_dir():
                raise ValueError('Trusted host directories must be canonical')
        if any(paths[0] == package or paths[0] in package.parents or package in paths[0].parents
               for package in paths[1:3]):
            raise ValueError('Codex packages must not expose the host runtime root')
        info = paths[0].stat()
        if info.st_uid != inkbox_uid or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError('The host runtime root must be private to InkBox')
        if any(not (package / 'bin' / 'codex').is_file() for package in paths[1:3]):
            raise ValueError('Both pinned Codex packages must be available')
        gh=(gh_binary,gh_sha256,gh_executor_uid,gh_executor_gid,github_owner,github_repository)
        if any(value is not None for value in gh) and not all(value is not None for value in gh):
            raise ValueError('A complete per-user gh executor configuration is required')
        self.gh_binary=None
        if gh_binary is not None:
            binary=Path(gh_binary)
            if (not binary.is_absolute() or '..' in binary.parts or any(c in str(binary) for c in (',','\n','\r','\0'))
                    or binary.resolve(strict=True)!=binary or not binary.is_file() or not os.access(binary,os.X_OK)
                    or paths[0] in binary.parents or not isinstance(gh_sha256,str)
                    or re.fullmatch(r'[0-9a-f]{64}',gh_sha256) is None
                    or type(gh_executor_uid) is not int or gh_executor_uid<=0
                    or gh_executor_uid in (sandbox_uid,inkbox_uid)
                    or mapped_root_worker and 1073741824<=gh_executor_uid<1610612736
                    or type(gh_executor_gid) is not int or gh_executor_gid<=0
                    or mapped_root_worker and 1073741824<=gh_executor_gid<1610612736
                    or gh_executor_gid in (sandbox_gid,socket_gid,os.getgid())
                    or os.getuid()!=0 and gh_executor_gid not in os.getgroups()
                    or not isinstance(github_owner,str) or not _NAME.fullmatch(github_owner)
                    or not isinstance(github_repository,str) or not _NAME.fullmatch(github_repository)):
                raise ValueError('A pinned gh binary and isolated executor identity are required')
            self.gh_binary=binary
        self.gh_sha256,self.gh_uid,self.gh_gid=gh_sha256,gh_executor_uid,gh_executor_gid
        self.github_owner,self.github_repository=github_owner,github_repository
        if not isinstance(additional_skills,(tuple,list)) or any(
                not isinstance(route,(tuple,list)) or len(route)!=2 for route in additional_skills):
            raise ValueError('Additional skill repositories must be owner/repository pairs')
        additional_skills=tuple(tuple(route) for route in additional_skills)
        protected=((rules_owner,rules_repository),(skills_owner,skills_repository),*additional_skills)
        identities={(github_owner.casefold(),github_repository.casefold())} if self.gh_binary is not None else set()
        for route in protected:
            if any(value is not None for value in route):
                if (self.gh_binary is None or not all(isinstance(value,str) and _NAME.fullmatch(value) for value in route)
                        or tuple(value.casefold() for value in route) in identities):
                    raise ValueError('A distinct protected repository and gh executor are required')
                identities.add(tuple(value.casefold() for value in route))
        self.rules_owner,self.rules_repository=protected[0]
        self.skills_owner,self.skills_repository=protected[1]
        self.additional_skills=additional_skills
        if len({skill_route_name(*route) for route in additional_skills})!=len(additional_skills):
            raise ValueError('Additional skills route identifiers collide')
        main = Path(shared_main)
        if not main.is_absolute() or '..' in main.parts or not main.is_relative_to('/workspace'):
            raise ValueError('Shared main must be within the workspace')
        legacy = (legacy_principal, legacy_home, legacy_worktree)
        if any(value is not None for value in legacy):
            if (not all(isinstance(value, str) and value for value in legacy)
                    or verified_email(legacy_principal).casefold() != legacy_principal
                    or not _VOLUME.fullmatch(legacy_home) or legacy_home in (workspace_volume, persona_volume, approved_skills_volume)):
                raise ValueError('Legacy principal, home and worktree must be configured together')
            old = Path(legacy_worktree)
            if not old.is_absolute() or '..' in old.parts or not old.is_relative_to('/workspace'):
                raise ValueError('Legacy worktree must be within the workspace')
        self.audit, self.root, self.namespace, self.image = audit, paths[0], namespace, image
        self.workspace, self.persona = workspace_volume, persona_volume
        approved=(approved_skills_volume,approved_skills_manifest_sha256,approved_skills_uid)
        self.approved_skills=approved
        def check_snapshot(snapshot):
            volume,digest,uid=snapshot
            if (not isinstance(volume,str) or not _VOLUME.fullmatch(volume)
                    or volume in (workspace_volume,persona_volume,legacy_home)
                    or not isinstance(digest,str) or re.fullmatch(r'[0-9a-f]{64}',digest) is None
                    or type(uid) is not int or not 0<=uid<=4294967294
                    or uid==sandbox_uid or mapped_root_worker and 1073741824<=uid<1610612736):
                raise ValueError('A distinct approved-skill volume, digest and trusted producer are required')

        if any(value is not None for value in approved):
            check_snapshot(approved)
        self._check_skill_snapshot=check_snapshot
        self.approved_skill_profiles,self.alternatives=self._parse_approved_skill_profiles(
            {} if approved_skill_profiles is None else approved_skill_profiles)
        self._chats = {}
        self._chat_locks = WeakValueDictionary()
        # Each catalog read is already capped at 1 MiB by _docker.
        self._chat_modules = OrderedDict()
        self.profile_cache_limit = 64
        self._chat_modules_lock=asyncio.Lock()
        if approved[0] is not None:
            from .approved_skills import verify_runtime
            from .tui import runtime_pin
            verify_runtime(paths[1]/'bin/codex',runtime_pin())
        self.worker_package, self.chat_package, self.docker, self.docker_socket = paths[1:]
        self.revision, self.model = persona_revision, model
        self.native_reasoning_effort, self.chat_reasoning_effort = native_reasoning_effort, chat_reasoning_effort
        self.native_questions = native_questions
        self.session_notes = session_notes
        self.worker_history = worker_history
        self.mapped_root_worker = mapped_root_worker
        self.local_git = local_git
        if local_git_policy is not None and not local_git:
            raise ValueError('A local Git policy requires local Git')
        self.local_git_policy = Path(local_git_policy) if local_git_policy is not None else None
        self.uid, self.gid, self.socket_gid, self.inkbox_uid = sandbox_uid, sandbox_gid, socket_gid, inkbox_uid
        self.shared_main = str(main)
        self.legacy_principal, self.legacy_home, self.legacy_worktree = legacy

    def _parse_approved_skill_profiles(self, profiles):
        if not isinstance(profiles,dict):
            raise ValueError('Approved skill profiles must be keyed by verified principal')
        if profiles and self.approved_skills[0] is None:
            raise ValueError('Per-user skill profiles require an approved default snapshot')
        result, alternatives = {}, {}
        volumes = {self.approved_skills[0]}
        for principal, value in profiles.items():
            entries = value if isinstance(value, list) else [value]
            if principal != verified_email(principal).casefold() or not entries:
                raise ValueError("Invalid approved skill profile")
            snapshots = []
            for entry in entries:
                if not isinstance(entry, dict) or set(entry) != {"volume","manifest_sha256","uid"}:
                    raise ValueError("Invalid approved skill profile")
                snapshot = (entry["volume"],entry["manifest_sha256"],entry["uid"])
                self._check_skill_snapshot(snapshot)
                if snapshot[0] in volumes:
                    raise ValueError("Each approved skill profile must have its own volume")
                volumes.add(snapshot[0])
                snapshots.append(snapshot)
            result[principal] = snapshots[0]
            if isinstance(value, list):
                alternatives[principal] = tuple(snapshots[1:])
        return result, alternatives

    def _profiles(self, principal):
        primary = self.approved_skill_profiles.get(principal,self.approved_skills)
        return (primary, *self.alternatives.get(principal, ()))

    async def stage_skill_profile(self, principal, manifest_sha256, configured_profiles):
        """Select a configured, already prepared profile for the next worker."""
        selected,alternatives=self._parse_approved_skill_profiles(configured_profiles)
        if principal in alternatives or principal in self.alternatives:
            raise ValueError("Change multi-profile installations during a deployment")
        snapshot=selected.get(principal,self.approved_skills)
        if snapshot[0] is None or snapshot[1]!=manifest_sha256:
            raise ValueError('The requested plugin profile is not configured')
        await self._check_profile_volume(principal,snapshot[0],personal=principal in selected)
        if any(other!=principal and current[0]==snapshot[0]
               for other in self.approved_skill_profiles for current in self._profiles(other)):
            raise ValueError('The selected profile volume belongs to another user')
        previous=self.approved_skill_profiles.get(principal)
        if principal in selected:
            self.approved_skill_profiles[principal]=snapshot
        else:
            self.approved_skill_profiles.pop(principal,None)

        def restore():
            if previous is None:
                self.approved_skill_profiles.pop(principal,None)
            else:
                self.approved_skill_profiles[principal]=previous

        return restore

    async def _check_profile_volume(self, principal, volume, *, personal):
        info=json.loads(await self._docker('volume','inspect',volume))
        required={'maple.deployment':self.namespace,'maple.principal':principal_worktree_id(principal),
                  'maple.role':'approved-skills'} if personal else {}
        if (len(info)!=1 or info[0].get('Name')!=volume
                or any((info[0].get('Labels') or {}).get(name)!=value for name,value in required.items())):
            raise ValueError('Approved-skill profile volume belongs to a different principal or deployment')

    @staticmethod
    def _runtime_key(principal, conversation):
        key = principal_worktree_id(principal)
        if conversation is None:
            return key
        if not isinstance(conversation, SlackConversation):
            raise ValueError('A trusted Slack conversation is required')
        return hashlib.sha256(f'{key}:{conversation.storage_key}'.encode('ascii')).hexdigest()[:32]

    def paths_for(self, *, principal, user_id, conversation=None):
        if (not isinstance(principal, str) or verified_email(principal).casefold() != principal
                or not isinstance(user_id, str) or not _SLACK_USER.fullmatch(user_id)):
            raise ValueError('A verified principal and Slack user are required')
        root = self.root / self._runtime_key(principal, conversation)
        shared = self.root / principal_worktree_id(principal)
        composer = shared / "mw" / "composer.sock" if conversation else root / "worker" / "composer.sock"
        chat_model = shared / "models" / root.name if conversation else root / "chat" / "model.sock"
        worker, relay, private = root / 'worker', root / 'relay', root / 'private'
        github=({'github':relay/'github.sock','gh_command':relay/'gh.sock',
                 'gh_executor':root/'gh'/'executor.sock','gh_relay':root/'gh-relay'/'github.sock'}
                if self.gh_binary is not None else {})
        if self.rules_owner is not None:
            github.update(rules_proposal=relay/'rules.sock',gh_rules_executor=root/'gh-rules'/'executor.sock',
                          gh_rules_relay=root/'gh-rules-relay'/'github.sock')
        if self.skills_owner is not None:
            github.update(skills_proposal=relay/'skills.sock',gh_skills_executor=root/'gh-skills'/'executor.sock',
                          gh_skills_relay=root/'gh-skills-relay'/'github.sock')
        extra=[]
        for owner,repository in self.additional_skills:
            digest=skill_route_name(owner,repository).removeprefix('skills-')
            extra.append(SkillRoutePaths(owner,repository,relay/('s'+digest),
                root/('e'+digest)/'e',root/('r'+digest)/'r'))
        return UserRuntimePaths(worker=worker / 'worker.sock', events=worker / 'events.sock',
            composer=composer, model=relay / 'model.sock', web=relay / 'web.sock',
            chat_model=chat_model,
            health=relay / 'health.sock', state=private / 'inkbox', health_state=private / 'health',
            note=relay / 'notes.sock' if self.session_notes else None,
            history=relay / 'history.sock' if self.worker_history else None,
            local_git=root / 'lg' / 'git.sock' if self.local_git else None,extra_skills=tuple(extra),**github)

    async def optional_plugin(self, principal, installed):
        """Index approved selections by their actual module sets, never by chat input."""
        from .plugin_choices import Profiles
        if principal not in self.approved_skill_profiles:
            return None
        snapshots = self._profiles(principal)
        if not installed and principal not in self.alternatives:
            return None
        catalog = {}
        base = await self.initial_chat_modules(principal, use_default=True, catalog=catalog)
        if base is None:
            raise ValueError("Unavailable default profile")
        base = frozenset(base)
        selections = {frozenset(): self.approved_skills[1]}
        for snapshot in snapshots:
            modules = await self.initial_chat_modules(principal, snapshot=snapshot, catalog=catalog)
            if modules is None:
                raise ValueError("Unavailable plugin profile")
            added = frozenset(modules) - base
            if (not base.issubset(modules) or not added or not added.issubset(installed)
                    or (principal not in self.alternatives and len(added) != 1)):
                if principal not in self.alternatives:
                    return None
                raise ValueError("Inconsistent optional plugin profile")
            if added in selections:
                raise ValueError("Ambiguous plugin selection")
            selections[added] = snapshot[1]
        return Profiles(base, selections, tuple(entry["metadata"] for entry in catalog.values()
                                                if entry["metadata"] is not None))

    async def initial_chat_modules(self, principal, *, use_default=False, snapshot=None, catalog=None):
        """Verify the mounted profile without starting a native worker."""
        snapshot=snapshot or (self.approved_skills if use_default else self._profiles(principal)[0])
        volume,digest,uid=snapshot
        if volume is None:
            return []
        async with self._chat_modules_lock:
            if snapshot not in (self.approved_skills, *self._profiles(principal)):
                raise ValueError("Unconfigured snapshot")
            key = (principal if snapshot != self.approved_skills else None, snapshot)
            if key not in self._chat_modules:
                try:
                    await self._check_profile_volume(principal,volume,personal=snapshot!=self.approved_skills)
                    raw=await self._docker('run','--rm','--network','none','--read-only','--cap-drop','ALL',
                        '--security-opt','no-new-privileges','--user',f'{self.uid}:{self.gid}',
                        '--mount',f'type=volume,source={volume},target=/approved-skills,readonly,volume-nocopy',
                        '--entrypoint','python3',self.image,'-c',
                        'import json,sys; from maple.approved_skills import verified_profile_catalog; '
                        'print(json.dumps(verified_profile_catalog(sys.argv[1],sys.argv[2],int(sys.argv[3]))))',
                        '/approved-skills',digest,str(uid))
                    modules=json.loads(raw)
                    from .approved_skills import validate_profile_catalog
                    validate_profile_catalog(modules)
                except (OSError,TimeoutError,RuntimeError,ValueError) as error:
                    await self._record('chat_profile_unavailable',principal=principal,
                                       manifest_sha256=digest,error=type(error).__name__)
                    return None
                if len(self._chat_modules) >= self.profile_cache_limit:
                    self._chat_modules.popitem(last=False)
                self._chat_modules[key] = modules
                await self._record('chat_profile_verified',principal=principal,
                                   manifest_sha256=digest,modules=sorted(modules))
            self._chat_modules.move_to_end(key)
            modules = self._chat_modules[key]
            if catalog is not None:
                for name, entry in modules.items():
                    if catalog.setdefault(name, entry) != entry:
                        raise ValueError("A plugin must have the same approved pin across profiles")
            return list(modules)

    async def _docker(self, *arguments, timeout=30):
        process = await asyncio.create_subprocess_exec(str(self.docker), '--host', 'unix://' + str(self.docker_socket),
            *arguments, env={'PATH':'/usr/bin:/bin', 'HOME':'/nonexistent', 'DOCKER_CONFIG':'/nonexistent',
                             'LANG':'C.UTF-8'}, stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        try:
            output, error = await asyncio.wait_for(process.communicate(), timeout)
            if process.returncode or len(output) > 1024 * 1024 or len(error) > 1024 * 1024:
                raise RuntimeError('Docker operation was not confirmed')
            return output.decode('utf-8').strip()
        except BaseException:
            if process.returncode is None:
                process.kill()
                await process.wait()
            raise

    async def _record(self, kind, **values):
        await self.audit.record(kind, json.dumps(values, ensure_ascii=True, separators=(',', ':')).encode())

    def _prepare(self, paths):
        root = paths.worker.parent.parent
        _directory(root, owner=self.inkbox_uid, mode=0o700)
        if paths.composer.parent != paths.worker.parent:
            _directory(paths.composer.parent.parent, owner=self.inkbox_uid, mode=0o700)
            _directory(paths.composer.parent, owner=self.inkbox_uid, mode=0o2770, group=self.socket_gid)
        _directory(paths.worker.parent, owner=self.inkbox_uid, mode=0o2770, group=self.socket_gid)
        _directory(paths.model.parent, owner=self.inkbox_uid, mode=0o750, group=self.socket_gid)
        _directory(paths.chat_model.parent, owner=self.inkbox_uid, mode=0o750, group=self.socket_gid)
        _directory(paths.state.parent, owner=self.inkbox_uid, mode=0o700)
        _directory(paths.state, owner=self.inkbox_uid, mode=0o700)
        _directory(paths.health_state, owner=self.inkbox_uid, mode=0o700)
        if paths.local_git is not None:
            _directory(paths.local_git.parent,owner=self.inkbox_uid,mode=0o750,group=self.socket_gid)
        if paths.gh_executor is not None:
            _directory(paths.gh_executor.parent,owner=self.inkbox_uid,mode=0o2770,group=self.gh_gid)
            _directory(paths.gh_relay.parent,owner=self.inkbox_uid,mode=0o750,group=self.gh_gid)
        for executor,relay in ((paths.gh_rules_executor,paths.gh_rules_relay),
                               (paths.gh_skills_executor,paths.gh_skills_relay)):
            if executor is not None:
                _directory(executor.parent,owner=self.inkbox_uid,mode=0o2770,group=self.gh_gid)
                _directory(relay.parent,owner=self.inkbox_uid,mode=0o750,group=self.gh_gid)
        for route in paths.extra_skills:
            _directory(route.executor.parent,owner=self.inkbox_uid,mode=0o2770,group=self.gh_gid)
            _directory(route.relay.parent,owner=self.inkbox_uid,mode=0o750,group=self.gh_gid)

    def _command(self, *, role, name, home, paths, principal, thread, attempt, system=None, subid_base=None,
                 conversation_volume=None, profile=None):
        key = principal_worktree_id(principal)
        if role in ('gh','gh-rules','gh-skills') or role.startswith('gh-skills-'):
            routes={'gh':(paths.gh_executor,paths.gh_relay,self.github_owner,self.github_repository),
                    'gh-rules':(paths.gh_rules_executor,paths.gh_rules_relay,self.rules_owner,self.rules_repository),
                    'gh-skills':(paths.gh_skills_executor,paths.gh_skills_relay,self.skills_owner,self.skills_repository)}
            if role.startswith('gh-skills-'):
                matches=[item for item in paths.extra_skills if 'gh-'+item.name==role]
                if len(matches)!=1: raise ValueError('Unknown skills executor')
                item=matches[0]; executor,relay,owner,repository=item.executor,item.relay,item.owner,item.repository
            else:
                executor,relay,owner,repository=routes[role]
            return ['create','--name',name,'--label','maple.deployment='+self.namespace,
                '--label','maple.principal='+key,'--label','maple.role='+role,'--label','maple.attempt='+attempt,
                '--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
                '--user',f'{self.gh_uid}:{self.gh_gid}',
                '--tmpfs',f'/tmp:rw,nosuid,nodev,noexec,uid={self.gh_uid},gid={self.gh_gid},mode=0700',
                '--workdir','/opt/maple','--env','HOME=/tmp','--env','TMPDIR=/tmp',
                '--mount',f'type=bind,source={self.gh_binary},target=/opt/gh,readonly',
                '--mount',f'type=bind,source={executor.parent},target=/gh',
                '--mount',f'type=bind,source={relay.parent},target=/gh-relay,readonly',
                self.image,'python3','-m','scripts.run_gh_executor_service','--binary','/opt/gh',
                '--binary-sha256',self.gh_sha256,'--relay-socket','/gh-relay/'+relay.name,
                '--command-socket','/gh/'+executor.name,'--state-directory','/gh/state',
                '--inkbox-uid',str(self.inkbox_uid),'--socket-gid',str(self.gh_gid),
                '--owner',owner,'--repository',repository]
        package = self.worker_package if role == 'worker' else self.chat_package
        model_directory = paths.model.parent if role == 'worker' else paths.chat_model.parent
        socket_dir = paths.composer.parent if role == "chat" else paths.worker.parent
        command = ['create', '--name', name, '--label', 'maple.deployment=' + self.namespace,
            '--label', 'maple.principal=' + key, '--label', 'maple.role=' + role, '--label', 'maple.attempt=' + attempt,
            '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
            '--user', f'{self.uid}:{self.gid}', '--group-add', str(self.socket_gid),
            '--tmpfs', '/tmp:rw,nosuid,size=536870912,mode=1777', '--workdir', '/opt/maple',
            '--env', 'HOME=/home/maple', '--env', 'TMPDIR=/tmp',
            '--mount', f'type=volume,source={home},target=/home/maple',
            '--mount', f'type=bind,source={socket_dir},target=/worker',
            '--mount', f'type=bind,source={model_directory},target=/relay,readonly']
        if role == 'worker' or self.persona is not None:
            command += ['--mount', f'type=bind,source={package},target=/codex,readonly']
        if role == 'chat' and self.persona is not None:
            command += ['--mount', f'type=volume,source={self.persona},target=/persona,readonly']
        runtime_state = '/home/maple'
        if conversation_volume is not None and role == 'worker':
            command += ['--mount',f'type=volume,source={conversation_volume},target=/conversation']
            runtime_state = '/conversation'
        if role == 'chat' and conversation_volume is not None:
            runtime_state = '/tmp'
        approved_volume,approved_digest,approved_uid=profile or self.approved_skill_profiles.get(principal,self.approved_skills)
        if approved_volume is not None:
            command += ['--mount',f'type=volume,source={approved_volume},target=/approved-skills,readonly']
            if role == 'chat':
                command += ['--env','MAPLE_SKILL_SNAPSHOT='+json.dumps([approved_digest,approved_uid])]
        if role == 'worker':
            mapped=self.mapped_root_worker
            if mapped:
                if not isinstance(system,str) or not _VOLUME.fullmatch(system) or type(subid_base) is not int:
                    raise ValueError('A private worker system volume and identity range are required')
                user_index=command.index('--user')
                command[user_index:user_index+4]=['--user','0:0']
                cap_index=command.index('--security-opt')
                capabilities=('SETUID','SETGID','SYS_ADMIN','SYS_CHROOT','DAC_OVERRIDE','CHOWN','FOWNER')
                command[cap_index:cap_index]=[part for cap in capabilities for part in ('--cap-add',cap)]
                tmp_index=command.index('--tmpfs')
                command[tmp_index+1]='/tmp:rw,exec,nosuid,size=1073741824,mode=1777'
                command += ['--mount',f'type=volume,source={system},target=/system']
            command += ['--mount', f'type=volume,source={self.workspace},target=/workspace']
            if paths.local_git is not None:
                command += ['--mount',f'type=bind,source={paths.local_git.parent},target=/local-git-relay,readonly']
            args = ['python3', '-m', 'scripts.run_sandbox_service', '--binary', '/codex/bin/codex',
                '--state-directory', runtime_state+'/worker-state', '--native-home', runtime_state+'/worker-home',
                '--home', '/home/maple', '--worker-socket', '/worker/worker.sock',
                '--event-socket', '/worker/events.sock', '--model-socket', '/relay/model.sock',
                '--model-port', '18437', '--audit-health-socket', '/relay/health.sock',
                '--collector-uid', str(65534 if mapped else self.inkbox_uid),
                '--inkbox-uid', str(65534 if mapped else self.inkbox_uid),
                '--inkbox-gid', str(self.socket_gid), '--web-socket', '/relay/web.sock',
                '--enable-terminal-control', '--native-model', self.model]
            if approved_volume is not None:
                args += ['--approved-skills-directory','/approved-skills',
                         '--approved-skills-manifest-sha256',approved_digest,
                         '--approved-skills-uid',str(65534 if mapped else approved_uid)]
            if self.native_reasoning_effort is not None:
                args += ['--native-reasoning-effort', self.native_reasoning_effort]
            if self.reasoning_model is not None:
                args += ['--native-reasoning-model', self.reasoning_model]
            if self.native_questions:
                args += ['--enable-native-questions']
            if paths.note is not None: args += ['--note-socket','/relay/notes.sock']
            if paths.history is not None: args += ['--history-socket','/relay/history.sock']
            if paths.local_git is not None:
                args += ['--local-git-socket','/local-git-relay/git.sock']
                if self.local_git_policy is not None:
                    mappings=LocalGitPolicy.load(self.local_git_policy).workspace_submodules(principal)
                    if mappings:
                        args += ['--local-submodules',json.dumps(mappings,ensure_ascii=True,separators=(',',':'))]
            if paths.gh_command is not None: args += ['--gh-socket','/relay/gh.sock']
            if paths.rules_proposal is not None: args += ['--rules-socket','/relay/rules.sock']
            if paths.skills_proposal is not None: args += ['--skills-socket','/relay/skills.sock']
            if paths.extra_skills and paths.skills_proposal is not None:
                args += ['--additional-skills-route',self.skills_owner+'/'+self.skills_repository+'=/relay/skills.sock']
            for route in paths.extra_skills:
                args += ['--additional-skills-route',route.owner+'/'+route.repository+'=/relay/'+route.proposal.name]
            if principal == self.legacy_principal:
                args += ['--worktree', self.legacy_worktree]
            else:
                args += ['--workspace-root', '/workspace', '--workspace-principal', principal,
                         '--configure-model-bridge']
                if self.shared_main != '/workspace/main':
                    args += ['--shared-main-worktree', self.shared_main]
            if thread is not None:
                args += ['--resume-thread', thread]
            if mapped:
                bootstrap=['/usr/bin/python3','-I','/opt/maple/scripts/run_mapped_worker.py',
                           '--uid',str(self.uid),'--gid',str(self.gid),
                           '--socket-gid',str(self.socket_gid),'--subid-base',str(subid_base),'--image',self.image]
                if conversation_volume is not None:
                    bootstrap.append('--conversation')
                args=[*bootstrap,'--',*args]
        else:
            args = ['python3', '-m', 'maple.sandbox_chat', '--uid', str(self.inkbox_uid),
                    '--gid', str(self.socket_gid), '--model', self.chat_model]
            if conversation_volume is not None:
                args.append('--shared-chat')
            if self.chat_reasoning_effort:
                args += ['--effort', self.chat_reasoning_effort]
        return [*command, self.image, *args]

    async def _find_owned(self,name,*,principal,role,attempt=None):
        """Read back a deterministic name before cleaning a Docker object."""
        result=await self._docker('ps','-a','--no-trunc','--filter','name=^/'+name+'$','--format','{{.ID}}')
        identifiers=result.splitlines()
        if not identifiers: return None
        if len(identifiers)!=1 or not _CONTAINER.fullmatch(identifiers[0]):
            raise ValueError('Sandbox container identity is ambiguous')
        items=json.loads(await self._docker('inspect',identifiers[0]))
        if not isinstance(items,list) or len(items)!=1: raise ValueError('Sandbox container identity is invalid')
        item=items[0]; labels=item.get('Config',{}).get('Labels') or {}
        if (item.get('Id')!=identifiers[0] or item.get('Name','').lstrip('/')!=name
                or labels.get('maple.deployment')!=self.namespace
                or labels.get('maple.principal')!=principal_worktree_id(principal)
                or labels.get('maple.role')!=role or (attempt is not None and labels.get('maple.attempt')!=attempt)):
            raise ValueError('Sandbox container is not owned by this provisioner')
        return item

    async def _wait_gh(self,path):
        """Wait for the isolated executor's authenticated command socket."""
        async with asyncio.timeout(20):
            while True:
                try:
                    _,writer=await asyncio.open_unix_connection(path)
                except (FileNotFoundError,ConnectionRefusedError,PermissionError):
                    await asyncio.sleep(.1)
                    continue
                try:
                    peer=writer.get_extra_info('socket')
                    if peer is None or struct.unpack('3i',peer.getsockopt(
                            socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))[1]!=self.gh_uid:
                        raise ValueError('Untrusted gh executor peer')
                    return
                finally:
                    writer.close()
                    try: await writer.wait_closed()
                    except (BrokenPipeError,ConnectionResetError): pass

    @asynccontextmanager
    async def provision(self, *, principal, user_id, native_thread, paths, conversation=None, defer_worker=False, use_default_profile=False, profile_digest=None):
        if paths != self.paths_for(principal=principal, user_id=user_id, conversation=conversation):
            raise ValueError('Per-user paths differ from the trusted host mapping')
        if type(defer_worker) is not bool:
            raise ValueError('Deferred native startup must be explicit')
        if native_thread is not None:
            try:
                if str(uuid.UUID(native_thread)) != native_thread:
                    raise ValueError()
            except (ValueError, TypeError, AttributeError):
                raise ValueError('Saved native session ID is invalid') from None
        key = principal_worktree_id(principal)
        home = self.legacy_home if principal == self.legacy_principal else f'{self.namespace}-{key}-home'
        profile=self.approved_skills if use_default_profile else self.approved_skill_profiles.get(principal,self.approved_skills)
        if profile_digest is not None:
            candidates = (self.approved_skills, *self._profiles(principal))
            profile = next((p for p in candidates if p[1] == profile_digest), None)
            if profile is None:
                raise ValueError("Unknown account plugin selection")
        approved_volume=profile[0]
        if home in (self.workspace, self.persona, approved_volume):
            raise ValueError('Native home must be distinct from the shared volumes')
        roles=('worker','chat')
        if self.gh_binary is not None: roles+=('gh',)
        if self.rules_owner is not None: roles+=('gh-rules',)
        if self.skills_owner is not None: roles+=('gh-skills',)
        roles+=tuple('gh-'+route.name for route in paths.extra_skills)
        runtime_key = self._runtime_key(principal, conversation)
        conversation_volume = None if conversation is None else f'{self.namespace}-{runtime_key}-conversation'
        names = {role:f'{self.namespace}-{runtime_key}-{role}' for role in roles}
        if conversation is not None:
            names["chat"] = f"{self.namespace}-{key}-mw"
        self._prepare(paths)
        lease=_claim(paths.state.parent)
        try:
            async with self._provision_locked(principal=principal,user_id=user_id,native_thread=native_thread,
                                               paths=paths,key=key,home=home,names=names,
                                               defer_worker=defer_worker, conversation_volume=conversation_volume, profile=profile) as start_worker:
                yield start_worker
        finally:
            os.close(lease)

    def _check_composer(self, paths):
        # The marker is in the chat container's tmpfs. Under the conversation
        # lease, retire the old endpoint before a replacement binds its own.
        try:
            info = paths.composer.lstat()
        except FileNotFoundError:
            return
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != self.uid:
            raise ValueError('Conversation composer socket identity is invalid')

    async def remove_conversation_volume(self, *, principal, user_id, conversation):
        """Remove only an unattached, deployment-owned Slack conversation volume."""
        paths=self.paths_for(principal=principal,user_id=user_id,conversation=conversation)
        key=principal_worktree_id(principal)
        volume=f'{self.namespace}-{self._runtime_key(principal,conversation)}-conversation'
        self._prepare(paths)
        lease=_claim(paths.state.parent)
        try:
            if volume in await self._volume_names(volume):
                await self._check_conversation_volume(volume,key)
                if await self._docker('volume','rm',volume)!=volume:
                    raise RuntimeError('Conversation volume deletion was not confirmed')
        finally:
            os.close(lease)

    async def _volume_names(self, *names):
        # Apply an anchored name filter on the Docker host. A full volume
        # listing can exceed the command output cap even for one new chat.
        pattern = "|".join(re.escape(item) for item in names if item)
        output = await self._docker("volume", "ls", "--filter", f"name=^({pattern})$", "--format", "{{.Name}}")
        return set(output.splitlines())

    async def _check_conversation_volume(self, volume, key):
        info=json.loads(await self._docker('volume','inspect',volume))
        if not isinstance(info,list) or len(info)!=1 or info[0].get('Name')!=volume:
            raise ValueError('Conversation volume identity is invalid')
        labels=info[0].get('Labels') or {}
        if (labels.get('maple.deployment')!=self.namespace or labels.get('maple.principal')!=key
                or labels.get('maple.role')!='conversation'):
            raise ValueError('Conversation volume belongs to another deployment or principal')

    async def _check_volume_users(self, volume, key, *, shared):
        identifiers = (await self._docker('ps','--no-trunc','--filter','volume='+volume,'--format','{{.ID}}')).splitlines()
        if not identifiers:
            return
        if not shared or any(not _CONTAINER.fullmatch(value) for value in identifiers):
            raise ValueError('Worker volume is already in use')
        attached = json.loads(await self._docker('inspect',*identifiers))
        if len(attached)!=len(identifiers):
            raise ValueError('Worker volume ownership is unconfirmed')
        for item in attached:
            labels = item.get('Config',{}).get('Labels') or {}
            if (labels.get('maple.deployment')!=self.namespace or labels.get('maple.principal')!=key
                    or labels.get('maple.role') not in ('worker','chat')):
                raise ValueError('Worker volume is in use outside its verified principal')

    @asynccontextmanager
    async def _provision_locked(self, *, principal, user_id, native_thread, paths, key, home, names, defer_worker,
                                conversation_volume, profile):
        volumes = await self._volume_names(self.workspace, self.persona, profile[0], home,
                                           conversation_volume, f'{self.namespace}-{key}-system')
        if self.workspace not in volumes or self.persona is not None and self.persona not in volumes:
            raise ValueError('The shared workspace and persona volumes must already exist')
        approved_volume,approved_digest,_=profile
        if approved_volume is not None and approved_volume not in volumes:
            raise ValueError('The approved-skill snapshot volume must already exist')
        if profile!=self.approved_skills:
            await self._check_profile_volume(principal,approved_volume,personal=True)
        if home not in volumes:
            if native_thread is not None or principal == self.legacy_principal:
                raise ValueError('The saved native home is unavailable')
            created = await self._docker('volume', 'create', '--label', 'maple.deployment=' + self.namespace,
                                         '--label', 'maple.principal=' + key, home)
            if created != home:
                raise RuntimeError('Native home volume creation was not confirmed')
        info = json.loads(await self._docker('volume', 'inspect', home))
        if not isinstance(info, list) or len(info) != 1 or info[0].get('Name') != home:
            raise ValueError('Native home volume identity is invalid')
        labels = info[0].get('Labels') or {}
        if principal != self.legacy_principal and (labels.get('maple.deployment') != self.namespace
                                                   or labels.get('maple.principal') != key):
            raise ValueError('Native home belongs to a different deployment or principal')
        scoped = conversation_volume is not None
        await self._check_volume_users(home,key,shared=scoped)
        async def prepare_conversation():
            if conversation_volume not in volumes:
                if native_thread is not None:
                    raise ValueError('The saved conversation volume is unavailable')
                created=await self._docker('volume','create','--label','maple.deployment='+self.namespace,
                    '--label','maple.principal='+key,'--label','maple.role=conversation',conversation_volume)
                if created!=conversation_volume:
                    raise RuntimeError('Conversation volume creation was not confirmed')
            await self._check_conversation_volume(conversation_volume,key)
            await self._check_volume_users(conversation_volume,key,shared=False)
        async def prepare_worker_system():
            if not self.mapped_root_worker:
                return None,None
            system=f'{self.namespace}-{key}-system'
            if system in (home,self.workspace,self.persona,approved_volume):
                raise ValueError('Worker system volume must be separate')
            allocation=self.root/'mapped-root-ids'/'ranges.json'
            if not allocation.exists() and await self._docker(
                    'volume', 'ls', '--filter', 'name=^'+self.namespace+'-.*-system$', '--format', '{{.Name}}'):
                raise ValueError('Mapped worker identity allocations are missing; preserve existing system volumes')
            subid_base=reserve_mapped_root_ids(allocation.parent,key)
            if system not in volumes:
                created=await self._docker('volume','create','--label','maple.deployment='+self.namespace,
                    '--label','maple.principal='+key,'--label','maple.role=worker-system',
                    '--label','maple.subid-base='+str(subid_base),system)
                if created!=system: raise RuntimeError('Worker system volume creation was not confirmed')
            info=json.loads(await self._docker('volume','inspect',system))
            if not isinstance(info,list) or len(info)!=1 or info[0].get('Name')!=system:
                raise ValueError('Worker system volume identity is invalid')
            labels=info[0].get('Labels') or {}
            if (labels.get('maple.deployment')!=self.namespace or labels.get('maple.principal')!=key
                    or labels.get('maple.role')!='worker-system'
                    or labels.get('maple.subid-base')!=str(subid_base)):
                raise ValueError('Worker system volume belongs to another user or identity range')
            await self._check_volume_users(system,key,shared=scoped)
            return system,subid_base
        containers=[]; attempted=[]; attempt=uuid.uuid4().hex
        gh_paths={'gh':paths.gh_executor,'gh-rules':paths.gh_rules_executor,'gh-skills':paths.gh_skills_executor}
        gh_paths.update(('gh-'+route.name,route.executor) for route in paths.extra_skills)

        async def launch(roles):
            if scoped and 'worker' in roles:
                await prepare_conversation()
            system,subid_base=await prepare_worker_system() if 'worker' in roles else (None,None)
            for role in roles:
                previous=await self._find_owned(names[role],principal=principal,role=role)
                if previous is not None:
                    if previous.get('State',{}).get('Running') is not False:
                        raise ValueError('Previous Sandbox container is still running')
                    await self._record('sandbox_user_stale_container',principal=principal,user_id=user_id,
                                       container=previous['Id'])
                    await self._docker('rm','--force',previous['Id'])
            if scoped and 'chat' in roles:
                self._check_composer(paths)
                paths.composer.unlink(missing_ok=True)
            await self._record('sandbox_user_start_intent', principal=principal, user_id=user_id,
                               native_thread=native_thread, home=home, system=system,
                               conversation_volume=conversation_volume,
                               roles=list(roles),
                               mapped_root=self.mapped_root_worker, subid_base=subid_base,
                               approved_skills_manifest_sha256=approved_digest)
            first=len(containers)
            for role in roles:
                name=names[role]
                attempted.append((role,name))
                async def create_one():
                    container=await self._docker(*self._command(role=role,name=name,home=home,paths=paths,
                        principal=principal,thread=native_thread,attempt=attempt,system=system,subid_base=subid_base,
                        conversation_volume=conversation_volume,profile=profile))
                    if not _CONTAINER.fullmatch(container): raise ValueError('Docker container identity is invalid')
                    containers.append(container)
                await finish_on_cancel(create_one())
            for container in containers[first:]:
                if await self._docker('start', container) != container:
                    raise RuntimeError('Sandbox start was not confirmed')
            for role in roles:
                path=gh_paths.get(role)
                if path is not None:
                    await self._wait_gh(path)
                    item=await self._find_owned(names[role],principal=principal,role=role,attempt=attempt)
                    if item is None or item.get('State',{}).get('Running') is not True:
                        raise RuntimeError('The gh executor did not remain running')
            await self._record('sandbox_user_started',principal=principal,user_id=user_id,
                               roles=list(roles),containers=containers[first:])

        start_lock=asyncio.Lock()
        closed=False
        ready={}
        executors={str(path):role for role,path in gh_paths.items() if path is not None and role in names}

        async def start_worker(*, executor_path=None):
            role='worker' if executor_path is None else executors.get(executor_path)
            if role is None:
                raise ValueError('Unconfigured executor socket')
            async with start_lock:
                if closed or ready.get(role) is False:
                    raise RuntimeError('Worker startup is unavailable for this runtime')
                if role not in ready:
                    # Do not repeat partial provisioning if startup fails or is cancelled.
                    ready[role]=False
                    await launch((role,))
                    ready[role]=True

        # A concurrent thread may borrow this user's chat process, never
        # another user's home or another profile. Its CW remains thread-local.
        chat_lock = self._chat_locks.setdefault(key, asyncio.Lock())
        borrowed_chat = False
        try:
            if scoped:
                async with chat_lock:
                    if key in self._chats:
                        current, owner, refs = self._chats[key]
                        if current != profile:
                            raise RuntimeError("An active chat uses a different plugin selection")
                        self._chats[key] = current, owner, refs + 1
                    else:
                        await launch(("chat",))
                        attempted.pop()
                        containers.pop()
                        self._chats[key] = profile, attempt, 1
                    borrowed_chat = True
                if not defer_worker:
                    await launch(tuple(r for r in names if r != "chat"))
            else:
                await launch(('chat',) if defer_worker else tuple(names))
            yield start_worker if defer_worker else None
        finally:
            closed=True
            async def cleanup():
                async with start_lock:
                    pass
                errors=[]
                for role,name in reversed(attempted):
                    try:
                        item=await self._find_owned(name,principal=principal,role=role,attempt=attempt)
                        if item is not None: await self._docker('rm','--force',item['Id'])
                    except Exception as error: errors.append(error)
                if borrowed_chat:
                    async with chat_lock:
                        current, owner, refs = self._chats[key]
                        if refs > 1:
                            self._chats[key] = current, owner, refs - 1
                        else:
                            del self._chats[key]
                            try:
                                item = await self._find_owned(names["chat"], principal=principal,
                                                              role="chat", attempt=owner)
                                if item is not None:
                                    await self._docker("rm", "--force", item["Id"])
                                    containers.append(item["Id"])
                            except Exception as error:
                                errors.append(error)
                if attempted or containers:
                    await self._record('sandbox_user_stopped' if not errors else 'sandbox_user_cleanup_failure',
                                       principal=principal, user_id=user_id, containers=containers)
                if errors: raise RuntimeError('Sandbox container cleanup was not confirmed') from errors[0]
            await finish_on_cancel(cleanup())
