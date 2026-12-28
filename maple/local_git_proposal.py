"""Review and retain an ordinary Git bundle as a proposal or workspace publication.

The caller must authenticate the worker and its human principal, capture the
bundle from the Sandbox, and keep the repository and state outside the Sandbox.
This component is not a network endpoint or a human-approval workflow.
"""

import asyncio
import base64
from collections.abc import Mapping
import hashlib
import json
from pathlib import Path
import re
import tempfile

from .audit_latch import AuditLatch
from .cancellation import finish_on_cancel
from .local_git_iam import LocalGitPolicy, _REPOSITORY
from .local_git_repository import TrustedGitRepository
from .mediation import CapturedFile, EffectNotApplied, Mediator, _native_session_id
from .private_storage import private_directory
from .publication_text import decode_publication_text
from .slack_ingress import verified_email


_BUNDLE_LIMIT = 512 * 1024
_REVIEW_LIMIT = 512 * 1024
_OBJECT_LIMIT = 512
_COMMIT_LIMIT = 64


class LocalGitProposalDenied(PermissionError):
    """The configured repository permissions do not allow a proposal."""


def _encode(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True, separators=(',', ':')).encode()


def _tree(repo, commit):
    raw = repo._git('ls-tree', '-r', '-t', '-z', '--full-tree', commit, limit=8 * 1024 * 1024)[1]
    if raw and not raw.endswith(b'\0'):
        raise ValueError('Git tree listing is incomplete')
    result = {}
    for row in raw.split(b'\0'):
        if not row:
            continue
        try:
            metadata, path = row.split(b'\t', 1)
            mode, kind, oid = metadata.decode('ascii').split(' ')
            path = path.decode('utf-8')
            if (not path or any(part in ('', '.', '..', '.git') for part in path.split('/'))
                    or '\0' in path or len(path.encode('utf-8')) > 4096
                    or not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', oid)
                    or (mode, kind) not in (('100644', 'blob'), ('100755', 'blob'),
                                            ('120000', 'blob'), ('160000', 'commit'), ('040000', 'tree'))):
                raise ValueError
        except (ValueError, UnicodeError):
            raise ValueError('Git proposal tree is invalid') from None
        if path in result:
            raise ValueError('Git proposal tree contains duplicate paths')
        result[path] = (mode, kind, oid)
    return result


def _capture(repo, base, candidate, *, allow_gitlinks=False):
    """Capture every new commit and blob, including intermediate history."""
    commits = repo._git('rev-list', '--reverse', candidate, '^' + base, limit=64 * 1024)[1].splitlines()
    objects = repo._git('rev-list', '--objects', '--no-object-names', candidate, '^' + base,
                        limit=128 * 1024)[1].splitlines()
    if not commits or len(commits) > _COMMIT_LIMIT or not objects or len(objects) > _OBJECT_LIMIT:
        raise ValueError('Git proposal exceeds the supported review size')
    try:
        new_objects = {value.decode('ascii') for value in objects}
        if any(not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', oid) for oid in new_objects):
            raise ValueError
    except (ValueError, UnicodeError):
        raise ValueError('Git proposal object list is invalid') from None
    base_tree = _tree(repo, base)
    base_links = {path: entry for path, entry in base_tree.items() if entry[1] == 'commit'}
    paths = {}
    changes = []
    change_bytes = 0
    gitlinks = set()
    modules_changed = False
    for raw in commits:
        commit = raw.decode('ascii')
        tree = _tree(repo, commit)
        links = {path: entry for path, entry in tree.items() if entry[1] == 'commit'}
        modules_changed |= tree.get('.gitmodules') != base_tree.get('.gitmodules')
        if links != base_links:
            if not allow_gitlinks or set(links) != set(base_links):
                raise ValueError('Gitlink changes require a configured protected repository')
            for path in links:
                if links[path] != base_links[path]:
                    gitlinks.add((path, base_links[path][2], links[path][2]))
            if len(gitlinks) > 64:
                raise ValueError('Git proposal contains too many gitlink changes')
        for path, (mode, kind, oid) in tree.items():
            if kind == 'blob' and (oid in new_objects or base_tree.get(path) != (mode, kind, oid)):
                paths.setdefault(oid, set()).add(path)
        for path in sorted(set(base_tree) | set(tree)):
            entry = tree.get(path)
            if entry != base_tree.get(path):
                change_bytes += len(path.encode('utf-8')) + len(commit) + 160
                if change_bytes > _REVIEW_LIMIT or len(changes) >= 4096:
                    raise ValueError('Git proposal exceeds the supported review size')
                changes.append({'commit': commit, 'path': path, 'entry': entry})
    if gitlinks and modules_changed:
        raise ValueError('Gitlink publication cannot also change .gitmodules')
    # A copied or renamed blob may already exist in the base. It is still
    # review material when an intermediate commit publishes it at a new path.
    objects = list(objects) + [oid.encode('ascii') for oid in sorted(set(paths) - new_objects)]
    if len(objects) > _OBJECT_LIMIT:
        raise ValueError('Git proposal exceeds the supported review size')
    files = []
    manifest = []
    total = 0
    for raw in objects:
        try:
            oid = raw.decode('ascii')
            if not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', oid):
                raise ValueError
            kind = repo._git('cat-file', '-t', oid)[1].decode('ascii').strip()
            if kind == 'tree':
                continue
            if kind not in ('commit', 'blob'):
                raise ValueError
            size = int(repo._git('cat-file', '-s', oid)[1])
            if size > _REVIEW_LIMIT or total + size > _REVIEW_LIMIT:
                raise ValueError('Git proposal exceeds the supported review size')
            content = repo._git('cat-file', kind, oid, limit=_REVIEW_LIMIT)[1]
            if len(content) != size:
                raise ValueError
            decode_publication_text(content)
            object_paths = sorted(paths.get(oid, ())) if kind == 'blob' else []
            if kind == 'blob' and not object_paths:
                raise ValueError
        except (ValueError, UnicodeError, OverflowError):
            raise ValueError('Git proposal contains unsupported content or exceeds the review size') from None
        total += size
        files.append(CapturedFile('/local-git/' + kind + '/' + oid, content))
        manifest.append({'oid': oid, 'kind': kind, 'paths': object_paths})
    diff = repo._git('diff', '--no-ext-diff', '--no-textconv', '--no-renames', '--no-color',
                     base, candidate, '--', limit=_REVIEW_LIMIT)[1]
    if total + len(diff) > _REVIEW_LIMIT:
        raise ValueError('Git proposal exceeds the supported review size')
    decode_publication_text(diff)
    files.append(CapturedFile('/local-git/diff', diff))
    captured = {'objects': manifest, 'changes': changes}
    if gitlinks:
        captured['gitlinks'] = [{'path': path, 'base': old, 'candidate': new}
                                for path, old, new in sorted(gitlinks)]
    return captured, tuple(files)


class LocalGitProposals(TrustedGitRepository):
    """Stage one CheckBox-reviewed proposal without updating protected main."""

    def __init__(self, repository, *, name, policy_path, state_directory, audit, rules_loader, checkbox,
                 native_session_id, session_resolver=None, repositories=None):
        self.policy_path = Path(policy_path)
        self.native_session_id = _native_session_id(native_session_id)
        if (not self.policy_path.is_absolute() or '..' in self.policy_path.parts
                or not isinstance(name, str) or not name or not isinstance(audit, AuditLatch)
                or self.native_session_id is None
                or session_resolver is not None and not callable(session_resolver)
                or getattr(rules_loader, 'audit', None) is not audit
                or not callable(getattr(rules_loader, 'load_current', None))
                or getattr(checkbox, 'audit', audit) is not audit
                or not callable(getattr(checkbox, 'review', None))):
            raise ValueError('Trusted policy, audit and CheckBox are required')
        self.name, self.audit, self.rules_loader, self.checkbox = name, audit, rules_loader, checkbox
        self.session_resolver = session_resolver
        self.state_directory = private_directory(state_directory, require_absolute=True)
        super().__init__(repository)
        if repositories is not None and not isinstance(repositories, Mapping):
            raise ValueError('Trusted Git repository mappings are required')
        self.repositories = {}
        for key, value in (repositories or {}).items():
            try:
                path = Path(value)
                if (not isinstance(key, str) or not _REPOSITORY.fullmatch(key) or '..' in key
                        or not path.is_absolute() or '..' in path.parts or path in self.repositories.values()):
                    raise ValueError
            except (TypeError, ValueError):
                raise ValueError('Invalid trusted Git repository mapping') from None
            self.repositories[key] = path
        if self.repositories and self.repositories.get(self.name) != self.repository:
            raise ValueError('The workspace repository mapping does not match')

    def _resolve_gitlinks(self, principal, links):
        # Workspace content cannot choose which protected repository it trusts.
        if not links:
            return []
        policy = LocalGitPolicy.load(self.policy_path)
        protected = {}
        resolved = []
        for link in links:
            name = policy.protected_submodule(self.name, link['path'])
            if (name not in self.repositories or not policy.is_protected(name)
                    or not policy.allows_operation(name, principal, 'read')):
                raise ValueError('The protected Gitlink source is not authorized')
            if name not in protected:
                repo = TrustedGitRepository(self.repositories[name])
                if repo._git('symbolic-ref', '-q', 'refs/heads/main', allowed=(0, 1))[0] == 0:
                    raise ValueError('Symbolic protected refs are not allowed')
                head = repo._git('rev-parse', '--verify', 'refs/heads/main')[1].decode('ascii').strip()
                protected[name] = repo, head
            repo, head = protected[name]
            if (head != link['candidate']
                    or repo._git('merge-base', '--is-ancestor', link['base'], head, allowed=(0, 1))[0] != 0):
                raise ValueError('Gitlink must advance from its existing pin to protected main')
            resolved.append({**link, 'repository': name})
        return resolved

    def _authorized(self, principal, *, publish=False):
        policy = LocalGitPolicy.load(self.policy_path)
        return policy.allows_operation(self.name, principal, 'publish' if publish else 'write')

    async def propose(self, *, principal, base, proposal_ref, bundle, publish=False):
        """Review a bundle and optionally publish an authorized workspace change."""
        principal = verified_email(principal).casefold()
        if (type(publish) is not bool or not isinstance(bundle, bytes) or not 0 < len(bundle) <= _BUNDLE_LIMIT
                or not isinstance(proposal_ref, str) or not proposal_ref.startswith('refs/heads/proposals/')
                or len(proposal_ref) > 256 or not proposal_ref.isascii()
                or not isinstance(base, str) or not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', base)):
            raise ValueError('A bounded Git bundle, base and proposal branch are required')
        await self.audit.record('local_git_proposal_request', _encode({'principal': principal, 'repository': self.name,
            'base': base, 'proposal_ref': proposal_ref, 'native_session_id': self.native_session_id,
            'bundle_base64': base64.b64encode(bundle).decode('ascii'), 'publish': publish}))
        if not self._authorized(principal, publish=publish):
            await self.audit.record('local_git_proposal_denied', _encode({'principal': principal, 'repository': self.name,
                                                                          'native_session_id': self.native_session_id}))
            raise LocalGitProposalDenied('Proposal creation is not authorized for this repository')
        return await finish_on_cancel(self._propose(principal, base, proposal_ref, bundle, publish))

    def _prepare(self, root, base, proposal_ref, bundle, publish):
        self._repository()
        self._git('check-ref-format', proposal_ref)
        if self._git('symbolic-ref', '-q', 'refs/heads/main', allowed=(0, 1))[0] == 0:
            raise ValueError('Symbolic protected refs are not allowed')
        if self._git('rev-parse', '--verify', 'refs/heads/main')[1].decode('ascii').strip() != base:
            raise ValueError('The proposal base is no longer current')
        algorithm = self._git('rev-parse', '--show-object-format')[1].decode('ascii').strip()
        if algorithm not in ('sha1', 'sha256') or len(base) != (40 if algorithm == 'sha1' else 64):
            raise ValueError('The proposal base uses the wrong Git object format')
        quarantine = root / 'quarantine.git'
        # Git's shared clone reads existing objects from the trusted repository
        # without copying its history; new bundle objects stay in quarantine.
        self._git('-c', 'protocol.file.allow=always', 'clone', '--bare', '--shared', '--quiet', '--no-tags',
                  '--template=/dev/null', '--', str(self.repository), str(quarantine))
        quarantine.chmod(0o700)
        repo = TrustedGitRepository(quarantine)
        if repo._git('rev-parse', '--verify', 'refs/heads/main')[1].decode('ascii').strip() != base:
            raise ValueError('The proposal base changed during capture')
        path = root / 'proposal.bundle'
        path.touch(mode=0o600)
        path.write_bytes(bundle)
        heads = repo._git('bundle', 'list-heads', str(path), limit=4096)[1].splitlines()
        if len(heads) != 1:
            raise ValueError('The bundle must contain exactly one proposal branch')
        try:
            candidate, advertised = heads[0].decode('ascii').split(' ')
            if advertised != proposal_ref or not re.fullmatch(r'[0-9a-f]{%d}' % len(base), candidate):
                raise ValueError
        except (ValueError, UnicodeError):
            raise ValueError('The bundle does not contain the requested proposal branch') from None
        repo._git('bundle', 'verify', str(path))
        repo._git('-c', 'fetch.fsckObjects=true', '-c', 'protocol.file.allow=always', 'fetch', '--quiet', '--no-tags',
                  '--no-write-fetch-head', '--no-recurse-submodules', '--', str(path),
                  proposal_ref + ':' + proposal_ref)
        if (repo._git('rev-parse', '--verify', proposal_ref)[1].decode('ascii').strip() != candidate
                or repo._git('cat-file', '-t', candidate)[1] != b'commit\n'
                or repo._git('merge-base', '--is-ancestor', base, candidate, allowed=(0, 1))[0] != 0):
            raise ValueError('The proposal must descend from the reviewed base')
        manifest, files = _capture(repo, base, candidate, allow_gitlinks=publish)
        return quarantine, candidate, manifest, files

    async def _propose(self, principal, base, proposal_ref, bundle, publish):
        with tempfile.TemporaryDirectory(prefix='proposal-', dir=self.state_directory) as temporary:
            root = Path(temporary)
            quarantine, candidate, manifest, files = await asyncio.to_thread(
                self._prepare, root, base, proposal_ref, bundle, publish)
            pending_links = manifest.get('gitlinks', [])
            resolved_links = await asyncio.to_thread(self._resolve_gitlinks, principal, pending_links)
            if resolved_links:
                manifest['gitlinks'] = resolved_links
            request = _encode({'operation': 'local_git_publication' if publish else 'local_git_proposal',
                'repository': self.name, 'base': base,
                'candidate': candidate, 'proposal_ref': proposal_ref,
                'bundle_sha256': hashlib.sha256(bundle).hexdigest(), **manifest})
            if len(request) + sum(len(item.content) for item in files) > _REVIEW_LIMIT:
                raise ValueError('Git proposal exceeds the supported review size')
            parent = self

            class Executor:
                async def execute(self, material):
                    if (material.bound.request != request or material.bound.principal != principal
                            or material.files != files):
                        raise EffectNotApplied('The reviewed proposal changed')
                    if parent.session_resolver is not None:
                        try:
                            current = await parent.session_resolver()
                        except Exception:
                            raise EffectNotApplied('The native session is unavailable') from None
                        if current != parent.native_session_id:
                            raise EffectNotApplied('The native session changed')
                    try:
                        authorized = parent._authorized(principal, publish=publish)
                    except ValueError:
                        raise EffectNotApplied('Proposal authorization is unavailable') from None
                    if not authorized:
                        raise EffectNotApplied('Proposal authorization changed')
                    try:
                        current_links = await asyncio.to_thread(parent._resolve_gitlinks, principal, pending_links)
                    except Exception:
                        raise EffectNotApplied('Protected Gitlink authorization is unavailable') from None
                    if current_links != resolved_links:
                        raise EffectNotApplied('Protected Gitlink authorization changed')
                    def apply():
                        parent._repository()
                        parent._git('-c', 'fetch.fsckObjects=true', '-c', 'protocol.file.allow=always',
                            'fetch', '--quiet', '--no-tags',
                            '--no-write-fetch-head', '--no-recurse-submodules', '--', str(quarantine), proposal_ref)
                        main_update = ('update refs/heads/main ' + candidate + ' ' + base if publish
                                       else 'verify refs/heads/main ' + base)
                        transaction = ('start\n' + main_update + '\ncreate ' + proposal_ref + ' '
                                       + candidate + '\nprepare\ncommit\n').encode('ascii')
                        parent._git('update-ref', '--no-deref', '--stdin', input=transaction)
                    await asyncio.to_thread(apply)
                    return _encode({'repository': parent.name, 'base': base, 'candidate': candidate,
                                    'proposal_ref': proposal_ref})

            return await Mediator(self.audit, self.rules_loader, self.checkbox, Executor(),
                                  native_session_id=self.native_session_id).handle(
                principal=principal, request=request, files=files)
