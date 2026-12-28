"""Review and return the exact current main of a trusted local Git repository."""

import asyncio
import base64
import hashlib
import json
from pathlib import Path
import re
import tempfile

from .audit_latch import AuditLatch
from .local_git_iam import LocalGitPolicy
from .local_git_proposal import _BUNDLE_LIMIT
from .local_git_repository import TrustedGitRepository
from .mediation import EffectNotApplied, Mediator, _native_session_id
from .private_storage import private_directory
from .slack_ingress import verified_email


def _encode(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True, separators=(',', ':')).encode()


class LocalGitFetchDenied(PermissionError):
    """Local repository permissions do not permit this read."""


class LocalGitFetch(TrustedGitRepository):
    """Return a reviewed Git bundle without giving the Sandbox repository access."""

    def __init__(self, repository, *, name, policy_path, state_directory, audit, rules_loader, checkbox,
                 native_session_id, session_resolver):
        self.policy_path = Path(policy_path)
        self.native_session_id = _native_session_id(native_session_id)
        if (not self.policy_path.is_absolute() or '..' in self.policy_path.parts
                or not isinstance(name, str) or not name or not isinstance(audit, AuditLatch)
                or self.native_session_id is None or not callable(session_resolver)
                or getattr(rules_loader, 'audit', None) is not audit
                or not callable(getattr(rules_loader, 'load_current', None))
                or getattr(checkbox, 'audit', None) is not audit or not callable(getattr(checkbox, 'review', None))):
            raise ValueError('Trusted policy, audit, session and CheckBox are required')
        self.name, self.audit, self.rules_loader, self.checkbox = name, audit, rules_loader, checkbox
        self.session_resolver = session_resolver
        self.state_directory = private_directory(state_directory, require_absolute=True)
        super().__init__(repository)

    def _authorized(self, principal):
        policy = LocalGitPolicy.load(self.policy_path)
        return policy.allows_operation(self.name, principal, 'read')

    def _main(self):
        self._repository()
        if self._git('symbolic-ref', '-q', 'refs/heads/main', allowed=(0, 1))[0] == 0:
            raise ValueError('Symbolic protected refs are not allowed')
        revision = self._git('rev-parse', '--verify', 'refs/heads/main')[1].decode('ascii').strip()
        if (not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', revision)
                or self._git('cat-file', '-t', revision)[1] != b'commit\n'):
            raise ValueError('The repository main is unavailable')
        return revision

    async def fetch(self, *, principal):
        principal = verified_email(principal).casefold()
        await self.audit.record('local_git_fetch_request', _encode({'principal': principal, 'repository': self.name,
                                                                    'native_session_id': self.native_session_id}))
        if not self._authorized(principal):
            await self.audit.record('local_git_fetch_denied', _encode({'principal': principal, 'repository': self.name,
                                                                       'native_session_id': self.native_session_id}))
            raise LocalGitFetchDenied('Repository read is not authorized')
        revision = await asyncio.to_thread(self._main)
        request = _encode({'operation': 'local_git_fetch', 'repository': self.name, 'revision': revision})
        parent = self

        class Executor:
            async def execute(self, material):
                if material.bound.principal != principal or material.bound.request != request or material.files:
                    raise EffectNotApplied('The reviewed repository read changed')
                try:
                    current_session = await parent.session_resolver()
                    authorized = parent._authorized(principal)
                except Exception:
                    raise EffectNotApplied('Repository read authorization is unavailable') from None
                if current_session != parent.native_session_id or not authorized:
                    raise EffectNotApplied('Repository read authorization or session changed')
                def capture():
                    if parent._main() != revision:
                        raise ValueError('Repository main changed during review')
                    with tempfile.TemporaryDirectory(prefix='fetch-', dir=parent.state_directory) as temporary:
                        path = Path(temporary) / 'main.bundle'
                        parent._git('bundle', 'create', str(path), 'refs/heads/main')
                        heads = parent._git('bundle', 'list-heads', str(path))[1].splitlines()
                        if heads != [(revision + ' refs/heads/main').encode('ascii')]:
                            raise ValueError('The Git bundle differs from the reviewed revision')
                        with path.open('rb') as stream:
                            content = stream.read(_BUNDLE_LIMIT + 1)
                        if not 0 < len(content) <= _BUNDLE_LIMIT:
                            raise ValueError('Repository bundle exceeds the supported size')
                    return content
                try:
                    bundle = await asyncio.to_thread(capture)
                except Exception:
                    raise EffectNotApplied('Repository snapshot could not be captured') from None
                try:
                    if await parent.session_resolver() != parent.native_session_id or not parent._authorized(principal):
                        raise ValueError
                except Exception:
                    raise EffectNotApplied('Repository read authorization or session changed') from None
                return _encode({'repository': parent.name, 'revision': revision,
                    'sha256': hashlib.sha256(bundle).hexdigest(),
                    'bundle_base64': base64.b64encode(bundle).decode('ascii')})

        return await Mediator(self.audit, self.rules_loader, self.checkbox, Executor(),
                              native_session_id=self.native_session_id).handle(principal=principal, request=request)
