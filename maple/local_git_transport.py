"""A principal-bound worker socket for governed local Git reads and proposals.

The host must isolate each socket and resource-limit the Git quarantine before
exposing this transport. It does not provide human approval or durable retry.
"""

import asyncio
import base64
import hashlib
import os
from pathlib import Path
import re
import struct
from types import MappingProxyType

from .audit_latch import AuditLatch
from .checkbox_transport import _peer
from .deadlines import CHECKBOX_CLIENT_SECONDS
from .local_git_iam import _REPOSITORY
from .local_git_isolation import require_git_quarantine
from .local_git_fetch import LocalGitFetch, LocalGitFetchDenied
from .local_git_proposal import LocalGitProposalDenied, LocalGitProposals, _BUNDLE_LIMIT
from .mediation import EffectUncertain, _native_session_id
from .model_relay import _encode, _parse, _write
from .slack_ingress import verified_email
from .worker_transport import _close


_FRAME_LIMIT = 4 * ((_BUNDLE_LIMIT + 2) // 3) + 4096
_TIMEOUT = CHECKBOX_CLIENT_SECONDS + 90


async def _read(reader, observed):
    async def take(size):
        data = bytearray()
        while len(data) < size:
            chunk = await reader.read(size - len(data))
            if not chunk:
                raise EOFError('Local Git frame ended early')
            data.extend(chunk)
            observed.extend(chunk)
        return bytes(data)
    size = struct.unpack('!I', await take(4))[0]
    if not 0 < size <= _FRAME_LIMIT:
        raise ValueError('Invalid local Git frame size')
    return await take(size)


class LocalGitOutcomeUncertain(EffectUncertain):
    """A proposal or publication may have happened; do not blindly repeat it."""


class LocalGitReadUnavailable(Exception):
    """A local Git read could not be confirmed and may be requested again."""


class LocalGitProposalRelay:
    """Review one worker's request using only host-selected identity and session."""

    def __init__(self, audit, rules_loader, checkbox, *, principal, session_resolver, peer_uid,
                 repositories, policy_path, state_directory):
        principal = verified_email(principal).casefold()
        if (not isinstance(audit, AuditLatch) or getattr(rules_loader, 'audit', None) is not audit
                or getattr(checkbox, 'audit', None) is not audit or not callable(session_resolver)
                or getattr(session_resolver, 'principal', None) != principal
                or type(peer_uid) is not int or peer_uid < 0
                or not isinstance(repositories, dict) or not repositories):
            raise ValueError('Trusted Git relay dependencies are required')
        paths = {}
        for name, path in repositories.items():
            path = Path(path)
            if (not isinstance(name, str) or not _REPOSITORY.fullmatch(name) or '..' in name
                    or not path.is_absolute() or '..' in path.parts or path in paths.values()):
                raise ValueError('Invalid local Git repository configuration')
            paths[name] = path
        self.audit, self.rules_loader, self.checkbox = audit, rules_loader, checkbox
        self.principal, self.session_resolver, self.peer_uid = principal, session_resolver, peer_uid
        self.repositories = MappingProxyType(paths)
        self.policy_path, self.state_directory = Path(policy_path), Path(state_directory)

    async def handle(self, reader, writer):
        observed = bytearray()
        complete = False
        try:
            if self.audit.failed:
                raise OSError('Audit is unavailable')
            if _peer(writer) != self.peer_uid:
                await self.audit.record('local_git_relay_peer_refused', _encode({'principal': self.principal}))
                return
            require_git_quarantine(self.state_directory)
            async with asyncio.timeout(30):
                raw = await _read(reader, observed)
            complete = True
            await self.audit.record('local_git_relay_ingress', _encode({'principal': self.principal,
                'raw_base64': base64.b64encode(raw).decode('ascii')}))
            value = _parse(raw)
            if (not isinstance(value, dict) or not isinstance(value.get('repository'), str)
                    or value['repository'] not in self.repositories):
                raise ValueError('Invalid local Git request')
            fetching = set(value) == {'operation', 'repository'} and value['operation'] == 'fetch'
            proposing = (set(value) == {'repository', 'base', 'proposal_ref', 'bundle_base64'}
                         and isinstance(value['bundle_base64'], str))
            publishing = (set(value) == {'operation', 'repository', 'base', 'proposal_ref', 'bundle_base64'}
                          and value['operation'] == 'publish' and isinstance(value['bundle_base64'], str))
            if not fetching and not proposing and not publishing:
                raise ValueError('Invalid local Git request')
            session = _native_session_id(await self.session_resolver())
            if session is None:
                raise ValueError('A current native session is required')
            common = dict(name=value['repository'],
                policy_path=self.policy_path, state_directory=self.state_directory, audit=self.audit,
                rules_loader=self.rules_loader, checkbox=self.checkbox, native_session_id=session,
                session_resolver=self.session_resolver)
            try:
                if fetching:
                    operation = LocalGitFetch(self.repositories[value['repository']], **common)
                    result = await operation.fetch(principal=self.principal)
                else:
                    bundle = base64.b64decode(value['bundle_base64'], validate=True)
                    if not 0 < len(bundle) <= _BUNDLE_LIMIT:
                        raise ValueError('Invalid local Git bundle size')
                    operation = LocalGitProposals(self.repositories[value['repository']], repositories=self.repositories, **common)
                    result = await operation.propose(principal=self.principal, base=value['base'],
                                                     proposal_ref=value['proposal_ref'], bundle=bundle, publish=publishing)
            except (LocalGitProposalDenied, LocalGitFetchDenied):
                await _write(writer, _encode({'type': 'denied', 'reason': 'Local Git operation is not authorized',
                                              'retryable': False}))
                return
            if result.decision:
                response = {'type': 'result', 'request_id': result.request_id,
                            'snapshot' if fetching else
                            'publication' if publishing else 'proposal': _parse(result.output)}
            else:
                response = {'type': 'denied', 'reason': result.reason, 'retryable': result.retryable}
            await self.audit.record('local_git_relay_result', _encode({'principal': self.principal,
                    'native_session_id': session, 'request_id': result.request_id, 'decision': result.decision,
                    'operation': 'fetch' if fetching else
                                 'publish' if publishing else 'propose'}))
            await _write(writer, _encode(response))
        except asyncio.CancelledError:
            if not self.audit.failed:
                await self.audit.record('local_git_relay_cancelled', _encode({'principal': self.principal,
                    'complete': complete,
                    'raw_base64': base64.b64encode(observed).decode('ascii') if not complete else ''}))
            raise
        except Exception as error:
            try:
                if not self.audit.failed:
                    await self.audit.record('local_git_relay_failure', _encode({'principal': self.principal,
                        'type': type(error).__name__, 'complete': complete,
                        'raw_base64': base64.b64encode(observed).decode('ascii') if not complete else ''}))
                await _write(writer, _encode({'type': 'error', 'reason': 'Local Git operation was not confirmed'}))
            except Exception:
                pass
        finally:
            await _close(writer)

    async def listen(self, path):
        require_git_quarantine(self.state_directory)
        path = Path(path)
        if not path.is_absolute() or '..' in path.parts or os.path.lexists(path):
            raise ValueError('A fresh absolute local Git socket is required')
        server = await asyncio.start_unix_server(self.handle, path=str(path))
        try:
            os.chmod(path, 0o600)
            return server
        except BaseException:
            server.close()
            await server.wait_closed()
            raise


class LocalGitProposalClient:
    """Exchange ordinary Git bundles with the host-selected InkBox socket."""

    def __init__(self, path, *, peer_uid):
        path = Path(path)
        if not path.is_absolute() or '..' in path.parts or type(peer_uid) is not int or peer_uid < 0:
            raise ValueError('A local Git socket and trusted InkBox UID are required')
        self.path, self.peer_uid = str(path), peer_uid

    async def _exchange(self, request):
        writer = None
        try:
            async with asyncio.timeout(_TIMEOUT):
                reader, writer = await asyncio.open_unix_connection(self.path)
                if _peer(writer) != self.peer_uid:
                    raise ValueError('Untrusted local Git relay peer')
                await _write(writer, _encode(request))
                return _parse(await _read(reader, bytearray()))
        finally:
            if writer is not None:
                await _close(writer)

    @staticmethod
    def _denied(result):
        return (isinstance(result, dict) and set(result) == {'type', 'reason', 'retryable'}
                and result['type'] == 'denied' and isinstance(result['reason'], str)
                and result['reason'] and type(result['retryable']) is bool)

    async def fetch(self, *, repository):
        if not isinstance(repository, str) or not _REPOSITORY.fullmatch(repository) or '..' in repository:
            raise ValueError('A repository name is required')
        try:
            result = await self._exchange({'operation': 'fetch', 'repository': repository})
            if self._denied(result):
                return result
            if (not isinstance(result, dict) or set(result) != {'type', 'request_id', 'snapshot'}
                    or result['type'] != 'result' or not isinstance(result['request_id'], str)
                    or not isinstance(result['snapshot'], dict)
                    or set(result['snapshot']) != {'repository', 'revision', 'sha256', 'bundle_base64'}):
                raise ValueError('Invalid local Git snapshot response')
            snapshot = result['snapshot']
            if (snapshot['repository'] != repository or not isinstance(snapshot['revision'], str)
                    or not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', snapshot['revision'])
                    or not isinstance(snapshot['sha256'], str)
                    or not re.fullmatch(r'[0-9a-f]{64}', snapshot['sha256'])
                    or not isinstance(snapshot['bundle_base64'], str)):
                raise ValueError('Invalid local Git snapshot metadata')
            bundle = base64.b64decode(snapshot.pop('bundle_base64'), validate=True)
            if not 0 < len(bundle) <= _BUNDLE_LIMIT or hashlib.sha256(bundle).hexdigest() != snapshot['sha256']:
                raise ValueError('Invalid local Git snapshot bytes')
            snapshot['bundle'] = bundle
            return result
        except asyncio.CancelledError:
            raise
        except Exception:
            raise LocalGitReadUnavailable('Repository snapshot was not confirmed; request it again') from None

    async def propose(self, *, repository, base, proposal_ref, bundle, publish=False):
        if (type(publish) is not bool or not isinstance(repository, str)
                or not _REPOSITORY.fullmatch(repository) or '..' in repository
                or not isinstance(base, str) or not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', base)
                or not isinstance(proposal_ref, str) or not proposal_ref.startswith('refs/heads/proposals/')
                or len(proposal_ref) > 256 or not proposal_ref.isascii()
                or not isinstance(bundle, bytes) or not 0 < len(bundle) <= _BUNDLE_LIMIT):
            raise ValueError('A repository, exact base, proposal branch and bounded bundle are required')
        try:
            request = {'repository': repository, 'base': base, 'proposal_ref': proposal_ref,
                       'bundle_base64': base64.b64encode(bundle).decode('ascii')}
            if publish:
                request['operation'] = 'publish'
            result = await self._exchange(request)
            if self._denied(result):
                return result
            result_key = 'publication' if publish else 'proposal'
            if (not isinstance(result, dict) or set(result) != {'type', 'request_id', result_key}
                    or result['type'] != 'result' or not isinstance(result['request_id'], str)
                    or not isinstance(result[result_key], dict)
                    or set(result[result_key]) != {'repository', 'base', 'proposal_ref', 'candidate'}
                    or any(result[result_key].get(key) != value for key, value in
                           (('repository', repository), ('base', base), ('proposal_ref', proposal_ref)))
                    or not isinstance(result[result_key]['candidate'], str)
                    or not re.fullmatch(r'[0-9a-f]{%d}' % len(base), result[result_key]['candidate'])):
                raise ValueError('Invalid local Git proposal response')
            return result
        except asyncio.CancelledError:
            raise
        except Exception:
            raise LocalGitOutcomeUncertain('Git outcome was not confirmed; inspect the audit before retrying') from None
