"""Deployment-controlled permissions for trusted local Git operations.

The caller must authenticate human identities before checking this policy.
This module grants no filesystem access and is not a Slack or Git transport.
"""

import re
from types import MappingProxyType

from .slack_ingress import InvalidIngress, verified_email
from .trusted_secret import read_private_bytes
from .worker_transport import _json


_REPOSITORY = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\Z')
_HUMAN_ACTIONS = frozenset(('read', 'write', 'approve'))
_WORKER_ACTIONS = frozenset(('read', 'write', 'publish'))
_POLICY_LIMIT = 64 * 1024


def _actions(value, allowed):
    if (not isinstance(value, list) or any(not isinstance(item, str) or item not in allowed for item in value)
            or len(set(value)) != len(value)):
        raise ValueError('Invalid local Git permissions')
    return frozenset(value)


class LocalGitPolicy:
    """An immutable snapshot of explicit, per-repository permission grants."""

    def __init__(self, value):
        if not isinstance(value, dict) or set(value) != {'repositories'} or not isinstance(value['repositories'], dict):
            raise ValueError('Invalid local Git policy')
        repositories = {}
        for name, entry in value['repositories'].items():
            if (not isinstance(name, str) or not _REPOSITORY.fullmatch(name) or '..' in name
                    or not isinstance(entry, dict) or not {'humans', 'worker'} <= set(entry)
                    or set(entry) - {'humans', 'worker', 'kind', 'submodules'}
                    or not isinstance(entry['humans'], dict)):
                raise ValueError('Invalid local Git repository policy')
            kind = entry.get('kind', 'protected')
            if kind not in ('workspace', 'protected'):
                raise ValueError('Invalid local Git repository kind')
            humans = {}
            for principal, grants in entry['humans'].items():
                try:
                    email = verified_email(principal).casefold()
                except InvalidIngress:
                    raise ValueError('Invalid local Git human identity') from None
                if email in humans:
                    raise ValueError('Duplicate local Git human identity')
                humans[email] = _actions(grants, _HUMAN_ACTIONS)
            worker = _actions(entry['worker'], _WORKER_ACTIONS)
            if 'publish' in worker and kind != 'workspace':
                raise ValueError('Only workspace repositories may grant worker publication')
            links = entry.get('submodules', {})
            if not isinstance(links, dict) or 'submodules' in entry and kind != 'workspace':
                raise ValueError('Only workspace repositories may map submodules')
            for path, target in links.items():
                if (not isinstance(path, str) or not path or path.startswith(('/', '-')) or '\\' in path
                        or len(path.encode('utf-8')) > 4096 or '\0' in path
                        or any(part in ('', '.', '..', '.git') for part in path.split('/'))
                        or not isinstance(target, str) or not _REPOSITORY.fullmatch(target) or '..' in target):
                    raise ValueError('Invalid workspace submodule mapping')
            repositories[name] = (MappingProxyType(humans), worker, kind, MappingProxyType(dict(links)))
        for name, (_, _, _, links) in repositories.items():
            if any(target == name or target not in repositories or repositories[target][2] != 'protected'
                   for target in links.values()):
                raise ValueError('Workspace submodules must name protected repositories')
        self._repositories = MappingProxyType(repositories)

    @classmethod
    def load(cls, path):
        """Load a protected policy file controlled by the trusted deployment."""
        try:
            return cls(_json(read_private_bytes(path, limit=_POLICY_LIMIT)))
        except (OSError, UnicodeError, ValueError, TypeError, RecursionError):
            raise ValueError('Local Git policy is invalid or unavailable') from None

    def is_protected(self, repository):
        # The policy does not allow the worker to publish to this kind of repo.
        entry = self._repositories.get(repository) if isinstance(repository, str) else None
        return entry is not None and entry[2] == 'protected'

    def contains_repository(self, repository):
        return isinstance(repository,str) and repository in self._repositories

    def protected_submodule(self, repository, path):
        # The deployment, not workspace content, selects the protected source.
        entry = self._repositories.get(repository) if isinstance(repository, str) else None
        return entry[3].get(path) if entry is not None and isinstance(path, str) else None

    def allows_operation(self, repository, principal, action):
        """One decision for both Git backends. Only workspace publishing uses a service-only grant."""
        if action not in ('read', 'write', 'publish'):
            return False
        required = ('read',) if action == 'read' else ('read', 'write')
        return (all(self.allows_worker(repository, op) and self.allows_human(repository, principal, op)
                    for op in required)
                and (action != 'publish' or self.allows_worker(repository, 'publish')))

    def workspace_submodules(self, principal):
        """Only expose readable pins. Identical mappings need no extra selection."""
        mappings = [{path: repo for path, repo in entry[3].items()
                     if self.allows_operation(repo, principal, 'read')}
                    for name, entry in self._repositories.items()
                    if entry[2] == 'workspace' and self.allows_operation(name, principal, 'read')]
        if not mappings:
            return {}
        if any(item != mappings[0] for item in mappings[1:]):
            raise ValueError('The authorized workspace mapping is ambiguous')
        return mappings[0]

    def allows_human(self, repository, principal, action):
        """Check an already-authenticated human, defaulting to denial."""
        if not isinstance(repository, str) or not isinstance(action, str) or action not in _HUMAN_ACTIONS:
            return False
        try:
            principal = verified_email(principal).casefold()
        except InvalidIngress:
            return False
        entry = self._repositories.get(repository)
        return entry is not None and action in entry[0].get(principal, ())

    def allows_worker(self, repository, action):
        """Check the worker service; a worker can never approve as a human."""
        if not isinstance(repository, str) or not isinstance(action, str) or action not in _WORKER_ACTIONS:
            return False
        entry = self._repositories.get(repository)
        return entry is not None and action in entry[1]
