"""A trusted, audited Git ref operation for an already-reviewed proposal.

This is a local primitive, not a Slack endpoint. Its trusted resolver must
authenticate the human and confirm the exact displayed diff and interaction.
The caller must ensure the proposal passed CheckBox. The repository and policy
must be in trusted storage inaccessible to the Sandbox.
"""

import asyncio
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import uuid

from .audit_latch import AuditLatch
from .cancellation import finish_on_cancel
from .local_git_iam import LocalGitPolicy
from .local_git_repository import TrustedGitRepository
from .mediation import EffectUncertain, _native_session_id
from .slack_ingress import verified_email
from .worker_transport import _json


_EVENT = re.compile(r'[A-Za-z0-9._:-]{1,256}\Z')
_APPROVAL_REF = 'refs/maple/approved/main'
_APPROVAL_HISTORY = 'refs/maple/approvals/'


def parse_approval_evidence(raw, *, repository, oid=None):
    """Validate the shape of an approval reference; authentication is separate."""
    fields = {'version', 'repository', 'base', 'candidate', 'governance_request_id',
              'approval_sequence', 'previous_approval'}
    try:
        if not isinstance(raw, bytes) or len(raw) > 8192:
            raise ValueError
        if oid is not None:
            if not isinstance(oid, str) or not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', oid):
                raise ValueError
            content = b'blob ' + str(len(raw)).encode('ascii') + b'\0' + raw
            digest = hashlib.sha1(content).hexdigest() if len(oid) == 40 else hashlib.sha256(content).hexdigest()
            if digest != oid:
                raise ValueError
        value = _json(raw)
        if (not isinstance(value, dict) or set(value) != fields or type(value['version']) is not int
                or value['version'] != 1 or value['repository'] != repository
                or not isinstance(value['base'], str) or not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', value['base'])
                or not isinstance(value['candidate'], str)
                or not re.fullmatch(r'[0-9a-f]{%d}' % len(value['base']), value['candidate'])
                or value['base'] == value['candidate'] or type(value['approval_sequence']) is not int
                or value['approval_sequence'] <= 0
                or not isinstance(value['governance_request_id'], str)
                or str(uuid.UUID(value['governance_request_id'])) != value['governance_request_id']
                or value['previous_approval'] is not None and (not isinstance(value['previous_approval'], str)
                    or not re.fullmatch(r'[0-9a-f]{%d}' % len(value['base']), value['previous_approval']))):
            raise ValueError
        return value
    except (AttributeError, KeyError, TypeError, ValueError, UnicodeError, RecursionError):
        raise ValueError('Invalid local Git approval evidence') from None


class LocalGitConflict(ValueError):
    """The reviewed proposal or its base is no longer current."""


@dataclass(frozen=True)
class HumanGitApproval:
    """Evidence supplied by a trusted, authenticated interaction resolver."""

    principal: str
    interaction_id: str
    repository: str
    proposal_ref: str
    base: str
    candidate: str
    governance_request_id: str | None = None
    native_session_id: str | None = None
    interaction_sequence: int | None = None
    request_sequence: int | None = None
    decision_sequence: int | None = None


class LocalGitReview(TrustedGitRepository):
    """Advance one protected main only for an authorized human's exact review."""

    def __init__(self, repository, *, name, policy_path, audit, approval_resolver):
        self.policy_path = Path(policy_path)
        if (not self.policy_path.is_absolute() or '..' in self.policy_path.parts
                or not isinstance(name, str) or not name or not isinstance(audit, AuditLatch)
                or getattr(approval_resolver, 'audit', None) is not audit
                or not callable(getattr(approval_resolver, 'resolve', None))):
            raise ValueError('Trusted Git repository, policy, audit and approval resolver are required')
        self.name, self.audit, self.approval_resolver = name, audit, approval_resolver
        super().__init__(repository)

    def _validate_identifiers(self, proposal_ref, base, candidate):
        """Validate Git arguments without requiring an unchanged live ref."""
        if (not isinstance(proposal_ref, str) or not proposal_ref.startswith('refs/heads/proposals/')
                or len(proposal_ref) > 256):
            raise ValueError('A protected proposal branch is required')
        try:
            proposal_ref.encode('ascii')
        except UnicodeError:
            raise ValueError('A protected proposal branch is required') from None
        self._git('check-ref-format', proposal_ref)
        algorithm = self._git('rev-parse', '--show-object-format')[1].decode('ascii').strip()
        length = {'sha1': 40, 'sha256': 64}.get(algorithm)
        if (length is None or any(not isinstance(value, str)
                or not re.fullmatch('[0-9a-f]{%d}' % length, value) for value in (base, candidate))
                or base == candidate):
            raise ValueError('Exact base and candidate commits are required')

    def _validate(self, proposal_ref, base, candidate):
        self._repository()
        self._validate_identifiers(proposal_ref, base, candidate)
        for ref in ('refs/heads/main', proposal_ref):
            if self._git('symbolic-ref', '-q', ref, allowed=(0, 1))[0] == 0:
                raise ValueError('Symbolic protected refs are not allowed')
        if (self._git('rev-parse', '--verify', proposal_ref)[1].decode('ascii').strip() != candidate
                or self._git('cat-file', '-t', base)[1] != b'commit\n'
                or self._git('cat-file', '-t', candidate)[1] != b'commit\n'
                or self._git('merge-base', '--is-ancestor', base, candidate, allowed=(0, 1))[0] != 0):
            raise LocalGitConflict('The proposal or its base changed; review the new diff')
        current = self._git('rev-parse', '--verify', 'refs/heads/main')[1].decode('ascii').strip()
        if current != base:
            if current == candidate or self._git('merge-base', '--is-ancestor', candidate, current, allowed=(0, 1))[0] == 0:
                raise EffectUncertain('The proposal may already be integrated; reconcile the audit')
            raise LocalGitConflict('The proposal or its base changed; review the new diff')

    async def approve(self, *, interaction, proposal_ref, base, candidate):
        """Record an authorized review and atomically advance main.

        The trusted resolver authenticates the human and confirms the exact
        previously displayed diff; this method does not authenticate Slack.
        """
        approval = await self.approval_resolver.resolve(interaction)
        if (not isinstance(approval, HumanGitApproval)
                or (approval.repository, approval.proposal_ref, approval.base, approval.candidate)
                   != (self.name, proposal_ref, base, candidate)
                or not isinstance(approval.interaction_id, str) or not _EVENT.fullmatch(approval.interaction_id)):
            raise ValueError('A matching trusted review interaction is required')
        if approval.governance_request_id is not None:
            try:
                if (not isinstance(approval.governance_request_id, str)
                        or str(uuid.UUID(approval.governance_request_id)) != approval.governance_request_id):
                    raise ValueError
            except (ValueError, AttributeError, TypeError):
                raise ValueError('A canonical governance request ID is required') from None
        if ((approval.governance_request_id is None) != (approval.native_session_id is None)
                or any((approval.governance_request_id is None) != (value is None) for value in
                       (approval.interaction_sequence, approval.request_sequence, approval.decision_sequence))):
            raise ValueError('Governance request, decision, native session and interaction must be bound together')
        _native_session_id(approval.native_session_id)
        if approval.interaction_sequence is not None and (
                any(type(value) is not int for value in (approval.interaction_sequence, approval.request_sequence,
                                                          approval.decision_sequence))
                or not 0 < approval.interaction_sequence < approval.request_sequence < approval.decision_sequence):
            raise ValueError('Ordered interaction and governance audit sequences are required')
        principal = verified_email(approval.principal).casefold()
        interaction_id = approval.interaction_id
        policy = LocalGitPolicy.load(self.policy_path)
        if not (policy.allows_human(self.name, principal, 'read')
                and policy.allows_human(self.name, principal, 'approve')):
            await self.audit.record('local_git_approval_denied', json.dumps(
                {'repository': self.name, 'principal': principal, 'interaction_id': interaction_id}).encode())
            raise PermissionError('Human review is not authorized for this repository')
        event = {'repository': self.name, 'principal': principal, 'interaction_id': interaction_id,
                 'proposal_ref': proposal_ref, 'base': base, 'candidate': candidate}
        if approval.governance_request_id is not None:
            event['governance_request_id'] = approval.governance_request_id
            event['native_session_id'] = approval.native_session_id
            event['interaction_sequence'] = approval.interaction_sequence
            event['request_sequence'] = approval.request_sequence
            event['decision_sequence'] = approval.decision_sequence
        try:
            await asyncio.to_thread(self._validate, proposal_ref, base, candidate)
        except (LocalGitConflict, EffectUncertain) as error:
            await self.audit.record('local_git_review_not_started', json.dumps(
                {**event, 'outcome': 'uncertain' if isinstance(error, EffectUncertain) else 'stale'},
                sort_keys=True).encode())
            raise
        sequence = await self.audit.record('local_git_approval', json.dumps(event, sort_keys=True).encode())
        if type(sequence) is not int or sequence <= 0:
            raise OSError('Human approval audit was not confirmed')
        if approval.decision_sequence is not None and approval.decision_sequence >= sequence:
            raise OSError('Governance decision must be recorded before approval')
        # Reload after recording the review so a revoked grant cannot start a merge.
        try:
            policy = LocalGitPolicy.load(self.policy_path)
            if not (policy.allows_human(self.name, principal, 'read')
                    and policy.allows_human(self.name, principal, 'approve')):
                raise PermissionError('Human review authorization changed')
        except (OSError, ValueError, PermissionError):
            await self.audit.record('local_git_merge', json.dumps(
                {**event, 'approval_sequence': sequence, 'outcome': 'not_applied'}, sort_keys=True).encode())
            raise
        async def apply_and_record():
            try:
                def apply():
                    marker = ''
                    if approval.governance_request_id is not None:
                        if self._git('symbolic-ref', '-q', _APPROVAL_REF, allowed=(0, 1))[0] == 0:
                            raise ValueError('Symbolic approval refs are not allowed')
                        code, old = self._git('rev-parse', '--verify', '--quiet', _APPROVAL_REF, allowed=(0, 1))
                        if code == 0:
                            previous_oid = old.decode('ascii').strip()
                            if (not re.fullmatch('[0-9a-f]{%d}' % len(base), previous_oid)
                                    or self._git('cat-file', '-t', previous_oid)[1] != b'blob\n'):
                                raise ValueError('The previous approval ref is invalid')
                            previous = parse_approval_evidence(self._git('cat-file', 'blob', previous_oid, limit=8192)[1],
                                                               repository=self.name, oid=previous_oid)
                            historical = self._git('rev-parse', '--verify', '--quiet', _APPROVAL_HISTORY + base,
                                                   allowed=(0, 1))
                            if (not isinstance(previous, dict) or previous.get('candidate') != base
                                    or historical != (0, (previous_oid + '\n').encode('ascii'))):
                                raise ValueError('The previous approval ref does not match the base')
                        evidence = json.dumps({'version': 1, 'repository': self.name, 'base': base,
                                               'candidate': candidate, 'governance_request_id': approval.governance_request_id,
                                               'approval_sequence': sequence,
                                               'previous_approval': previous_oid if code == 0 else None},
                                              ensure_ascii=True, sort_keys=True, separators=(',', ':')).encode()
                        parse_approval_evidence(evidence, repository=self.name)
                        oid = self._git('hash-object', '-w', '--stdin', input=evidence)[1].decode('ascii').strip()
                        if not re.fullmatch('[0-9a-f]{%d}' % len(base), oid):
                            raise ValueError('Approval evidence object is invalid')
                        parse_approval_evidence(evidence, repository=self.name, oid=oid)
                        marker = ('create ' + _APPROVAL_HISTORY + candidate + ' ' + oid + '\n' +
                                  (('update ' + _APPROVAL_REF + ' ' + oid + ' ' + previous_oid + '\n') if code == 0
                                   else ('create ' + _APPROVAL_REF + ' ' + oid + '\n')))
                    transaction = ('start\nverify ' + proposal_ref + ' ' + candidate + '\n'
                                   'update refs/heads/main ' + candidate + ' ' + base + '\n' + marker +
                                   'prepare\ncommit\n').encode('ascii')
                    self._git('update-ref', '--no-deref', '--stdin', input=transaction)
                await asyncio.to_thread(apply)
            except Exception:
                await self.audit.record('local_git_merge', json.dumps(
                    {**event, 'approval_sequence': sequence, 'outcome': 'uncertain'}, sort_keys=True).encode())
                raise
            outcome = await self.audit.record('local_git_merge', json.dumps(
                {**event, 'approval_sequence': sequence, 'outcome': 'merged'}, sort_keys=True).encode())
            if type(outcome) is not int or outcome <= 0:
                raise OSError('Git merge audit was not confirmed')
            return outcome
        try:
            outcome = await finish_on_cancel(apply_and_record())
        except BaseException as error:
            if isinstance(error, asyncio.CancelledError):
                raise
            raise EffectUncertain('The Git merge outcome must be reconciled') from None
        return {'base': base, 'candidate': candidate, 'approval_sequence': sequence, 'audit_sequence': outcome}
