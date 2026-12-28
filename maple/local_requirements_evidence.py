"""Verify local Git approval history against exact, trusted audit records."""

import asyncio
import base64
import hashlib
import json
import re

from .governor_schema import parse_decision
from .local_git_question import QUESTION_ID, matches_review_question, review_question_from_objects
from .local_git_review import parse_approval_evidence
from .local_requirements_identity import TrustedRulesBootstrap, VerifiedLocalRequirements
from .mediation import CapturedFile, _native_session_id
from .postgres_config import postgres_dsn
from .request_binding import BoundRequest
from .session_audit_history import MAX_GIT_APPROVAL_READ_BYTES, _READER_CHECK
from .slack_ingress import verified_email
from .trusted_secret import read_secret
from .worker_transport import _json


_MAX_AUDIT_RECORD = 2 * 1024 * 1024
_MAX_APPROVALS = 10000


class PostgresApprovalLookup:
    """Retrieve a few exact audit records using a read-only PostgreSQL role."""

    def __init__(self, connection):
        self.connection = connection
        self.lock = asyncio.Lock()

    @classmethod
    async def open(cls, secret_path, *, allow_insecure_loopback_fixture=False):
        import asyncpg
        connection = None
        try:
            dsn = postgres_dsn(read_secret(secret_path),
                               allow_insecure_loopback_fixture=allow_insecure_loopback_fixture)
            connection = await asyncpg.connect(dsn, timeout=10, command_timeout=15,
                server_settings={'application_name': 'maple-requirements-approval-reader'})
            role = await connection.fetchrow(_READER_CHECK)
            if (role is None or not role['schema_usage'] or not role['can_select']
                    or any(role[key] for key in ('schema_create', 'can_insert', 'can_update', 'can_update_column',
                        'can_delete', 'can_truncate', 'can_trigger', 'owns_table', 'superuser', 'bypass_rls'))):
                raise ValueError('Approval audit role must be read-only')
            return cls(connection)
        except BaseException:
            if connection is not None:
                await connection.close()
            raise

    async def read(self, sequences):
        if (not isinstance(sequences, tuple) or not 1 <= len(sequences) <= 4
                or any(type(item) is not int or not 0 < item < 2**63 for item in sequences)
                or len(set(sequences)) != len(sequences)):
            raise ValueError('A small set of audit sequence numbers is required')
        async with self.lock:
            async with self.connection.transaction(readonly=True):
                rows = await self.connection.fetch(
                    'SELECT sequence,kind,raw FROM maple_checkbox_audit.observations '
                    'WHERE sequence=ANY($1::bigint[]) AND octet_length(raw)<=$2',
                    list(sequences), _MAX_AUDIT_RECORD)
        return {row['sequence']: (row['sequence'], row['kind'], bytes(row['raw'])) for row in rows}

    async def close(self):
        await self.connection.close()


class ScopedApprovalLookup:
    """Read one approval through CheckBox's existing session-scoped channel."""

    def __init__(self, checkbox, *, principal, native_session_id):
        if (not callable(getattr(checkbox, 'history', None))
                or verified_email(principal).casefold() != principal
                or _native_session_id(native_session_id) is None):
            raise ValueError('A scoped CheckBox history client is required')
        self.checkbox, self.principal, self.native_session_id = checkbox, principal, native_session_id
        self.approval_sequence, self.session_id, self.records = None, None, {}

    async def _read(self, sequence):
        chunks = bytearray()
        size = digest = None
        while size is None or len(chunks) < size:
            response = await self.checkbox.history(principal=self.principal, native_thread=self.native_session_id,
                query={'operation': 'git_approval', 'approval_sequence': self.approval_sequence,
                       'record_sequence': sequence, 'offset': len(chunks), 'length': MAX_GIT_APPROVAL_READ_BYTES})
            if (not isinstance(response, dict) or response.get('native_thread') != self.native_session_id
                    or not isinstance(response.get('session_id'), str) or not response['session_id']
                    or type(response.get('watermark')) is not int or response['watermark'] < sequence
                    or response['watermark'] < self.approval_sequence):
                raise ValueError('Scoped approval evidence is unavailable')
            if self.session_id is None: self.session_id = response['session_id']
            if response['session_id'] != self.session_id:
                raise ValueError('The session changed while reading approval evidence')
            value = response.get('result')
            if (not isinstance(value, dict) or set(value) != {'sequence', 'bytes', 'sha256', 'offset', 'data_base64'}
                    or type(value['sequence']) is not int or value['sequence'] != sequence
                    or type(value['offset']) is not int or value['offset'] != len(chunks)
                    or type(value['bytes']) is not int or not 1 <= value['bytes'] <= _MAX_AUDIT_RECORD
                    or not isinstance(value['sha256'], str) or not re.fullmatch(r'[0-9a-f]{64}', value['sha256'])
                    or not isinstance(value['data_base64'], str)):
                raise ValueError('Invalid scoped approval evidence')
            if size is None: size, digest = value['bytes'], value['sha256']
            if (value['bytes'], value['sha256']) != (size, digest):
                raise ValueError('Approval evidence changed while reading')
            data = base64.b64decode(value['data_base64'], validate=True)
            if len(data) != min(MAX_GIT_APPROVAL_READ_BYTES, size - len(chunks)):
                raise ValueError('Invalid scoped approval evidence chunk')
            chunks.extend(data)
        raw = bytes(chunks)
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError('Approval evidence digest differs')
        return sequence, 'checkbox_observation', raw

    async def read(self, sequences):
        if (not isinstance(sequences, tuple) or not 1 <= len(sequences) <= 4
                or any(type(item) is not int or not 0 < item < 2**63 for item in sequences)
                or len(set(sequences)) != len(sequences)):
            raise ValueError('A small set of audit sequence numbers is required')
        if self.approval_sequence is None:
            if len(sequences) != 1:
                raise ValueError('The approval sequence must be read first')
            self.approval_sequence = sequences[0]
        for sequence in sequences:
            if sequence not in self.records:
                self.records[sequence] = await self._read(sequence)
        return {sequence: self.records[sequence] for sequence in sequences}


def _observation(row, *, sequence, kind, uid):
    if (not isinstance(row, tuple) or len(row) != 3 or row[0] != sequence or row[1] != 'checkbox_observation'
            or not isinstance(row[2], bytes) or len(row[2]) > _MAX_AUDIT_RECORD):
        raise ValueError('An exact trusted audit observation is required')
    outer = _json(row[2])
    if (not isinstance(outer, dict) or set(outer) != {'id', 'uid', 'kind', 'raw_base64'}
            or not isinstance(outer['id'], str) or not re.fullmatch(r'[0-9a-f]{32}', outer['id'])
            or type(outer['uid']) is not int or outer['uid'] != uid or outer['kind'] != kind
            or not isinstance(outer['raw_base64'], str)):
        raise ValueError('The audit observation has an untrusted source')
    value = _json(base64.b64decode(outer['raw_base64'], validate=True))
    if not isinstance(value, dict):
        raise ValueError('The audit observation is invalid')
    return value


def _refs(repo):
    for ref in ('refs/heads/main', 'refs/maple/approved/main'):
        if repo._git('symbolic-ref', '-q', ref, allowed=(0, 1))[0] == 0:
            raise ValueError('Symbolic requirements refs are unsupported')
    main = repo._git('rev-parse', '--verify', 'refs/heads/main')[1].decode('ascii').strip()
    code, raw = repo._git('rev-parse', '--verify', '--quiet', 'refs/maple/approved/main', allowed=(0, 1))
    marker = raw.decode('ascii').strip() if code == 0 else None
    if (not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', main)
            or marker is not None and not re.fullmatch(r'[0-9a-f]{%d}' % len(main), marker)):
        raise ValueError('Local Git refs must use one supported object format')
    return main, marker


def _marker(repo, oid, repository):
    if repo._git('cat-file', '-t', oid)[1] != b'blob\n':
        raise ValueError('Approval evidence is not a Git blob')
    raw = repo._git('cat-file', 'blob', oid, limit=8192)[1]
    value = parse_approval_evidence(raw, repository=repository, oid=oid)
    ref = 'refs/maple/approvals/' + value['candidate']
    if (repo._git('symbolic-ref', '-q', ref, allowed=(0, 1))[0] == 0
            or repo._git('rev-parse', '--verify', ref)[1] != (oid + '\n').encode('ascii')):
        raise ValueError('The retained approval ref does not match its evidence')
    return value


async def verify_local_git_approval(repo, lookup, *, marker, repository, inkbox_uid):
    """Verify a marker and its exact human and CheckBox records.

    The caller must authenticate the repository and audit lookup. This checks
    the approval evidence, but does not by itself prove the ref update remains
    in the current history or reconcile an interrupted interaction.
    """
    if (not isinstance(repository, str) or not repository or type(inkbox_uid) is not int or inkbox_uid < 0
            or not callable(getattr(repo, '_git', None)) or not callable(getattr(lookup, 'read', None))):
        raise ValueError('A trusted repository, audit reader and producer are required')
    evidence = await asyncio.to_thread(_marker, repo, marker, repository)
    approval_seq = evidence['approval_sequence']
    rows = await lookup.read((approval_seq,))
    approval = _observation(rows.get(approval_seq), sequence=approval_seq, kind='local_git_approval', uid=inkbox_uid)
    expected_fields = {'repository', 'principal', 'interaction_id', 'proposal_ref', 'base', 'candidate',
                       'governance_request_id', 'native_session_id', 'interaction_sequence',
                       'request_sequence', 'decision_sequence'}
    if (set(approval) != expected_fields
            or any(approval.get(key) != evidence[key] for key in ('repository', 'base', 'candidate',
                                                                  'governance_request_id'))
            or verified_email(approval['principal']).casefold() != approval['principal']
            or _native_session_id(approval['native_session_id']) is None):
        raise ValueError('The approval does not match its Git evidence')
    interaction_seq, request_seq, decision_seq = (approval[key] for key in
        ('interaction_sequence', 'request_sequence', 'decision_sequence'))
    if (any(type(value) is not int for value in (interaction_seq, request_seq, decision_seq))
            or not 0 < interaction_seq < request_seq < decision_seq < approval_seq):
        raise ValueError('The approval records are not in order')
    rows = await lookup.read((interaction_seq, request_seq, decision_seq))
    interaction = _observation(rows.get(interaction_seq), sequence=interaction_seq,
                               kind='slack_question_submission_resolved', uid=inkbox_uid)
    request = _observation(rows.get(request_seq), sequence=request_seq, kind='agent_request', uid=inkbox_uid)
    decision = _observation(rows.get(decision_seq), sequence=decision_seq, kind='checkbox_decision', uid=inkbox_uid)
    if (set(request) != {'request_id', 'principal', 'request_base64', 'justification_base64', 'files',
                         'native_session_id'}
            or not isinstance(request['files'], list)
            or any(not isinstance(item, dict) or set(item) != {'path', 'content_base64'}
                   for item in request['files'])
            or set(decision) != {'request_id', 'digest', 'principal', 'rules_revision',
                                 'requirements_identity', 'decision', 'explaination', 'mutating',
                                 'native_session_id'}):
        raise ValueError('The mediated Git review evidence is malformed')
    parsed_decision = parse_decision(json.dumps(
        {key: decision[key] for key in ('decision', 'explaination', 'mutating')},
        ensure_ascii=True, allow_nan=False).encode())
    if (interaction.get('principal') != approval['principal']
            or interaction.get('interaction_id') != approval['interaction_id']
            or interaction.get('native_thread') != approval['native_session_id']
            or interaction.get('answers') != {'answers': {QUESTION_ID: {'answers': ['APPROVE']}}}):
        raise ValueError('A matching human Slack approval is required')
    question, files = await asyncio.to_thread(review_question_from_objects, repo,
        repository=repository, proposal_ref=approval['proposal_ref'],
        base=approval['base'], candidate=approval['candidate'])
    questions = interaction.get('questions')
    if (not isinstance(questions, list) or len(questions) != 1
            or not matches_review_question(questions[0], question)):
        raise ValueError('The human did not receive the complete matching Git review')
    request_id = approval['governance_request_id']
    expected_request = {'operation': 'local_git_human_approval', **{key: approval[key] for key in
        ('repository', 'proposal_ref', 'base', 'candidate', 'principal', 'interaction_id', 'native_session_id')}}
    original = base64.b64decode(request['request_base64'], validate=True)
    justification = base64.b64decode(request['justification_base64'], validate=True)
    captured = tuple(CapturedFile(item['path'], base64.b64decode(item['content_base64'], validate=True))
                     for item in request['files'])
    if (request.get('request_id') != request_id or request.get('principal') != approval['principal']
            or request.get('native_session_id') != approval['native_session_id']
            or _json(original) != expected_request or captured != files
            or decision.get('request_id') != request_id or decision.get('principal') != approval['principal']
            or decision.get('native_session_id') != approval['native_session_id'] or not parsed_decision.decision):
        raise ValueError('The CheckBox request or decision does not match the approval')
    bound = BoundRequest(original, justification, approval['principal'], decision['rules_revision'],
                         tuple(item.identity() for item in captured), decision['requirements_identity'])
    if decision.get('digest') != bound.digest():
        raise ValueError('The CheckBox decision is not bound to this Git review')
    return evidence, approval


async def verify_local_git_effect(repo, lookup, *, expected, inkbox_uid):
    """Prove one exact approved merge remains in the protected Git history.

    The caller authenticates the repository and lookup and obtains ``expected``
    from the retained interaction. This is read-only: it neither reapplies the
    change nor settles the interaction or its user-visible notice.
    """
    fields = {'repository', 'proposal_ref', 'base', 'candidate', 'principal',
              'interaction_id', 'native_session_id'}
    if (not isinstance(expected, dict) or set(expected) != fields
            or any(not isinstance(expected[key], str) or not expected[key] for key in fields)
            or verified_email(expected['principal']).casefold() != expected['principal']
            or _native_session_id(expected['native_session_id']) is None):
        raise ValueError('The exact retained interaction is required')
    main, marker = await asyncio.to_thread(_refs, repo)
    candidate = expected['candidate']
    if (marker is None or not re.fullmatch(r'[0-9a-f]{%d}' % len(main), candidate)
            or not re.fullmatch(r'[0-9a-f]{%d}' % len(main), expected['base'])):
        raise ValueError('The protected Git history is unavailable')
    original_marker, current, seen = marker, main, set()
    for _ in range(_MAX_APPROVALS):
        if marker in seen:
            raise ValueError('The approval history contains a cycle')
        seen.add(marker)
        evidence = await asyncio.to_thread(_marker, repo, marker, expected['repository'])
        if evidence['candidate'] != current:
            raise ValueError('Approval evidence does not match protected Git history')
        if current == candidate:
            evidence, approval = await verify_local_git_approval(
                repo, lookup, marker=marker, repository=expected['repository'], inkbox_uid=inkbox_uid)
            if any(approval[key] != expected[key] for key in fields):
                raise ValueError('The approval does not match the retained interaction')
            if await asyncio.to_thread(lambda: repo._git(
                    'merge-base', '--is-ancestor', candidate, main, allowed=(0, 1))[0]) != 0:
                raise ValueError('The approved candidate is not in protected main')
            if (await asyncio.to_thread(_refs, repo) != (main, original_marker)
                    or await asyncio.to_thread(_marker, repo, marker, expected['repository']) != evidence):
                raise ValueError('Protected Git history changed during verification')
            return {'repository': expected['repository'], 'base': evidence['base'], 'candidate': candidate,
                    'principal': approval['principal'], 'interaction_id': approval['interaction_id'],
                    'native_session_id': approval['native_session_id'], 'proposal_ref': approval['proposal_ref'],
                    'approval_sequence': evidence['approval_sequence'],
                    **{key: approval[key] for key in ('interaction_sequence', 'request_sequence', 'decision_sequence')},
                    'governance_request_id': evidence['governance_request_id'], 'main': main}
        current, marker = evidence['base'], evidence['previous_approval']
        if marker is None:
            break
    raise ValueError('The approved candidate is not in protected Git history')


async def verify_local_requirements(repo, lookup, *, bootstrap, inkbox_uid):
    """Check every approved commit back to a separately trusted bootstrap.

    The caller owns the repository and read-only audit connection and must
    authenticate `bootstrap` before calling. A Git ref or a record alone is not
    approval. This function neither activates a snapshot nor accepts a webhook.
    """
    if (not isinstance(bootstrap, TrustedRulesBootstrap) or type(inkbox_uid) is not int or inkbox_uid < 0
            or not callable(getattr(repo, '_git', None)) or not callable(getattr(lookup, 'read', None))):
        raise ValueError('A trusted repository, audit reader and bootstrap are required')
    main, marker = await asyncio.to_thread(_refs, repo)
    if marker is None:
        if main != bootstrap.revision:
            raise ValueError('The current requirements have no approval evidence')
        tree = await asyncio.to_thread(lambda: repo._git('rev-parse', '--verify', main + '^{tree}')[1].decode('ascii').strip())
        if tree != bootstrap.tree or await asyncio.to_thread(_refs, repo) != (main, None):
            raise ValueError('The bootstrap tree differs or requirements changed during verification')
        return VerifiedLocalRequirements(bootstrap.repository, main, tree, None, None, bootstrap)
    current, seen, first, initial_marker = main, set(), None, marker
    for _ in range(_MAX_APPROVALS):
        if marker in seen:
            raise ValueError('The approval history contains a cycle')
        seen.add(marker)
        evidence, _ = await verify_local_git_approval(repo, lookup, marker=marker,
                                                        repository=bootstrap.repository, inkbox_uid=inkbox_uid)
        if evidence['candidate'] != current:
            raise ValueError('Approval evidence does not match the requirements revision')
        if first is None:
            first = evidence
        current, marker = evidence['base'], evidence['previous_approval']
        if marker is None:
            if current != bootstrap.revision:
                raise ValueError('The approval chain does not reach the trusted bootstrap')
            break
    else:
        raise ValueError('The approval history exceeds the supported limit')
    bootstrap_tree = await asyncio.to_thread(lambda: repo._git('rev-parse', '--verify',
                                                               bootstrap.revision + '^{tree}')[1].decode('ascii').strip())
    if bootstrap_tree != bootstrap.tree:
        raise ValueError('The bootstrap tree differs')
    tree = await asyncio.to_thread(lambda: repo._git('rev-parse', '--verify', main + '^{tree}')[1].decode('ascii').strip())
    if await asyncio.to_thread(_refs, repo) != (main, initial_marker):
        raise ValueError('Requirements changed during verification')
    return VerifiedLocalRequirements(bootstrap.repository, main, tree, first['approval_sequence'],
                                     first['governance_request_id'], bootstrap)
