"""Exercise the trusted Git approval primitive against real local repositories."""

import asyncio
from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import tempfile
import tracemalloc
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from urllib.parse import urlsplit
import uuid

from maple.audit_latch import AuditLatch
from maple.local_git_repository import ReadOnlyGitRepository
from maple.local_git_review import HumanGitApproval, LocalGitConflict, LocalGitReview, parse_approval_evidence
from maple.mediation import EffectUncertain


def git(*args, cwd=None):
    return subprocess.run(['/usr/bin/git', *map(str, args)], cwd=cwd, check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.decode().strip()


class Audit:
    def __init__(self):
        self.rows = []
        self.fail = None
        self.after = None

    async def record(self, kind, raw):
        if self.fail == kind:
            raise OSError('fixture audit failure')
        self.rows.append((kind, json.loads(raw)))
        if self.after is not None:
            await self.after(kind)
        return len(self.rows)


class ApprovalResolver:
    def __init__(self, audit, approval):
        self.audit, self.approval = audit, approval

    async def resolve(self, interaction):
        if interaction != 'confirmed-human-interaction':
            raise ValueError('No confirmed interaction')
        return self.approval


class LocalGitReviewTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.source = root / 'worker'
        self.repo = root / 'trusted.git'
        self.source.mkdir()
        git('init', '--quiet', cwd=self.source)
        git('config', 'user.name', 'Fixture', cwd=self.source)
        git('config', 'user.email', 'fixture@example.org', cwd=self.source)
        (self.source / 'rules.md').write_text('before\n')
        git('add', 'rules.md', cwd=self.source)
        git('commit', '--quiet', '-m', 'base', cwd=self.source)
        self.base = git('rev-parse', 'HEAD', cwd=self.source)
        git('init', '--bare', '--quiet', self.repo)
        self.repo.chmod(0o750)
        git('--git-dir', self.repo, 'fetch', '--quiet', self.source, self.base + ':refs/heads/main')
        (self.source / 'rules.md').write_text('after\n')
        git('add', 'rules.md', cwd=self.source)
        git('commit', '--quiet', '-m', 'proposal', cwd=self.source)
        self.head = git('rev-parse', 'HEAD', cwd=self.source)
        self.ref = 'refs/heads/proposals/fixture'
        git('--git-dir', self.repo, 'fetch', '--quiet', self.source, self.head + ':' + self.ref)
        self.path = root / 'policy.json'
        self.policy = {'repositories': {'maple-governance': {
            'humans': {'reviewer@example.org': ['read', 'approve'],
                       'writer@example.org': ['read', 'write']},
            'worker': ['read', 'write']}}}
        self.write_policy()
        self.sink = Audit()
        self.audit = AuditLatch(self.sink)
        self.resolver = ApprovalResolver(self.audit, HumanGitApproval(
            'reviewer@example.org', 'interaction:fixture-1', 'maple-governance', self.ref, self.base, self.head))
        self.review = LocalGitReview(self.repo, name='maple-governance', policy_path=self.path, audit=self.audit,
                                     approval_resolver=self.resolver)

    def write_policy(self):
        self.path.write_text(json.dumps(self.policy), encoding='utf-8')
        self.path.chmod(0o600)

    def test_requirements_git_reader_requires_the_trusted_owner_and_a_read_only_mount(self):
        with self.assertRaises(ValueError):
            ReadOnlyGitRepository(self.repo, owner_uid=os.getuid())
        with patch('maple.local_git_repository.os.statvfs', return_value=SimpleNamespace(f_flag=os.ST_RDONLY)):
            with self.assertRaises(ValueError):
                ReadOnlyGitRepository(self.repo, owner_uid=os.getuid()+1)
            repository=ReadOnlyGitRepository(self.repo, owner_uid=os.getuid())
            self.assertEqual(repository._git('rev-parse','--verify','refs/heads/main')[1].decode().strip(),self.base)
            self.assertIn(self.ref.encode(),repository._git('for-each-ref','--format=%(refname)',self.ref)[1])
            self.assertEqual(repository._git('merge-base','--is-ancestor',self.base,self.head,allowed=(0,1))[0],0)
            with self.assertRaises(ValueError):
                repository._git('update-ref','refs/heads/main',self.head)

    def current(self):
        return git('--git-dir', self.repo, 'rev-parse', 'refs/heads/main')

    async def approve(self, **changes):
        args = {'interaction': 'confirmed-human-interaction',
                'proposal_ref': self.ref, 'base': self.base, 'candidate': self.head}
        return await self.review.approve(**(args | changes))

    async def test_authorized_review_advances_exact_proposal_and_records_outcome(self):
        result = await self.approve()
        self.assertEqual(self.current(), self.head)
        self.assertEqual([kind for kind, _ in self.sink.rows], ['local_git_approval', 'local_git_merge'])
        self.assertEqual(self.sink.rows[0][1]['principal'], 'reviewer@example.org')
        self.assertEqual((self.sink.rows[0][1]['base'], self.sink.rows[0][1]['candidate']), (self.base, self.head))
        self.assertEqual(result['approval_sequence'], 1)
        self.assertEqual(result['audit_sequence'], 2)

    async def test_writer_and_unknown_human_cannot_approve(self):
        for principal in ('writer@example.org', 'unknown@example.org'):
            self.resolver.approval = replace(self.resolver.approval, principal=principal)
            with self.subTest(principal=principal), self.assertRaises(PermissionError):
                await self.approve()
        self.assertEqual(self.current(), self.base)
        self.assertEqual([kind for kind, _ in self.sink.rows], ['local_git_approval_denied'] * 2)

    async def test_approval_without_read_access_cannot_merge(self):
        self.policy['repositories']['maple-governance']['humans']['reviewer@example.org'] = ['approve']
        self.write_policy()
        with self.assertRaises(PermissionError):
            await self.approve()
        self.assertEqual(self.current(), self.base)

    async def test_noncanonical_governance_request_id_cannot_authorize_a_merge(self):
        self.resolver.approval = replace(self.resolver.approval, governance_request_id='untrusted-request')
        with self.assertRaises(ValueError):
            await self.approve()
        self.assertEqual(self.current(), self.base)
        self.assertEqual(self.sink.rows, [])

    async def test_approved_revisions_retain_a_linked_git_evidence_chain(self):
        session = str(uuid.uuid4())
        interaction_sequence = await self.audit.record('slack_question_submission_resolved', b'{}')
        request_sequence = await self.audit.record('agent_request', b'{}')
        decision_sequence = await self.audit.record('checkbox_decision', b'{}')
        self.resolver.approval = replace(self.resolver.approval, governance_request_id=str(uuid.uuid4()),
            native_session_id=session, interaction_sequence=interaction_sequence,
            request_sequence=request_sequence, decision_sequence=decision_sequence)
        await self.approve()
        first_head = self.head
        first_oid = git('--git-dir', self.repo, 'rev-parse', 'refs/maple/approved/main')
        self.assertEqual(git('--git-dir', self.repo, 'rev-parse', 'refs/maple/approvals/' + first_head), first_oid)
        first = json.loads(git('--git-dir', self.repo, 'cat-file', 'blob', first_oid))
        self.assertEqual(first['candidate'], first_head)
        self.assertIsNone(first['previous_approval'])
        (self.source / 'rules.md').write_text('second\n')
        git('add', 'rules.md', cwd=self.source)
        git('commit', '--quiet', '-m', 'second proposal', cwd=self.source)
        next_head = git('rev-parse', 'HEAD', cwd=self.source)
        next_ref = 'refs/heads/proposals/second'
        git('--git-dir', self.repo, 'fetch', '--quiet', self.source, next_head + ':' + next_ref)
        interaction_sequence = await self.audit.record('slack_question_submission_resolved', b'{}')
        request_sequence = await self.audit.record('agent_request', b'{}')
        decision_sequence = await self.audit.record('checkbox_decision', b'{}')
        self.resolver.approval = replace(self.resolver.approval, proposal_ref=next_ref, base=first_head,
            candidate=next_head, governance_request_id=str(uuid.uuid4()), interaction_sequence=interaction_sequence,
            request_sequence=request_sequence, decision_sequence=decision_sequence)
        await self.approve(proposal_ref=next_ref, base=first_head, candidate=next_head)
        next_oid = git('--git-dir', self.repo, 'rev-parse', 'refs/maple/approved/main')
        second = json.loads(git('--git-dir', self.repo, 'cat-file', 'blob', next_oid))
        self.assertEqual(second['previous_approval'], first_oid)
        self.assertEqual(git('--git-dir', self.repo, 'rev-parse', 'refs/maple/approvals/' + first_head), first_oid)
        self.assertEqual(git('--git-dir', self.repo, 'rev-parse', 'refs/maple/approvals/' + next_head), next_oid)

    async def test_approval_reference_validation_rejects_malformed_or_cross_repository_evidence(self):
        interaction_sequence = await self.audit.record('slack_question_submission_resolved', b'{}')
        request_sequence = await self.audit.record('agent_request', b'{}')
        decision_sequence = await self.audit.record('checkbox_decision', b'{}')
        self.resolver.approval = replace(self.resolver.approval, governance_request_id=str(uuid.uuid4()),
            native_session_id=str(uuid.uuid4()), interaction_sequence=interaction_sequence,
            request_sequence=request_sequence, decision_sequence=decision_sequence)
        await self.approve()
        raw = git('--git-dir', self.repo, 'cat-file', 'blob', 'refs/maple/approved/main').encode()
        oid = git('--git-dir', self.repo, 'rev-parse', 'refs/maple/approved/main')
        evidence = parse_approval_evidence(raw, repository='maple-governance', oid=oid)
        for key, invalid in (('repository', 'other'), ('approval_sequence', 0), ('candidate', 'x' * 40),
                             ('governance_request_id', 'invalid'),
                             ('previous_approval', 'invalid')):
            value = dict(evidence)
            value[key] = invalid
            with self.subTest(key=key), self.assertRaises(ValueError):
                parse_approval_evidence(json.dumps(value).encode(), repository='maple-governance')
        with self.assertRaises(ValueError):
            parse_approval_evidence(raw, repository='other')
        with self.assertRaises(ValueError):
            parse_approval_evidence(raw, repository='maple-governance', oid='0' * 40)
        with self.assertRaises(ValueError):
            parse_approval_evidence(b'{"version":1,"version":1}', repository='maple-governance')

    async def test_already_integrated_proposal_requires_reconciliation(self):
        git('--git-dir', self.repo, 'update-ref', 'refs/heads/main', self.head, self.base)
        with self.assertRaises(EffectUncertain):
            await self.approve()
        self.assertEqual(self.current(), self.head)
        self.assertEqual(self.sink.rows[-1][1]['outcome'], 'uncertain')

    async def test_changed_base_or_proposal_requires_a_new_review(self):
        git('checkout', '--quiet', '-b', 'other', self.base, cwd=self.source)
        (self.source / 'other.md').write_text('other change\n')
        git('add', 'other.md', cwd=self.source)
        git('commit', '--quiet', '-m', 'other', cwd=self.source)
        other = git('rev-parse', 'HEAD', cwd=self.source)
        git('--git-dir', self.repo, 'fetch', '--quiet', self.source, other + ':refs/heads/other')
        git('--git-dir', self.repo, 'update-ref', 'refs/heads/main', other, self.base)
        with self.assertRaises(LocalGitConflict):
            await self.approve()
        self.assertEqual(self.current(), other)
        self.assertEqual(self.sink.rows[-1][1]['outcome'], 'stale')
        git('--git-dir', self.repo, 'update-ref', 'refs/heads/main', self.base, other)
        git('--git-dir', self.repo, 'update-ref', self.ref, self.base, self.head)
        with self.assertRaises(LocalGitConflict):
            await self.approve()
        self.assertEqual(self.current(), self.base)

    async def test_ref_change_during_approval_cannot_merge_an_unreviewed_revision(self):
        async def change_ref(kind):
            if kind == 'local_git_approval':
                git('--git-dir', self.repo, 'update-ref', self.ref, self.base, self.head)
        self.sink.after = change_ref
        with self.assertRaises(EffectUncertain):
            await self.approve()
        self.assertEqual(self.current(), self.base)
        self.assertEqual(self.sink.rows[-1][1]['outcome'], 'uncertain')

    async def test_main_change_during_approval_is_not_overwritten(self):
        async def change_main(kind):
            if kind == 'local_git_approval':
                git('--git-dir', self.repo, 'update-ref', 'refs/heads/main', self.head, self.base)
        self.sink.after = change_main
        with self.assertRaises(EffectUncertain):
            await self.approve()
        self.assertEqual(self.current(), self.head)
        self.assertEqual(self.sink.rows[-1][1]['outcome'], 'uncertain')

    async def test_non_proposal_and_symbolic_branches_cannot_be_approved(self):
        self.resolver.approval = replace(self.resolver.approval, proposal_ref='refs/heads/main')
        with self.assertRaises(ValueError):
            await self.approve(proposal_ref='refs/heads/main')
        alias = 'refs/heads/proposals/alias'
        git('--git-dir', self.repo, 'symbolic-ref', alias, self.ref)
        self.resolver.approval = replace(self.resolver.approval, proposal_ref=alias)
        with self.assertRaises(ValueError):
            await self.approve(proposal_ref=alias)
        self.assertEqual(self.current(), self.base)

    async def test_unconfirmed_or_mismatched_review_evidence_is_rejected(self):
        with self.assertRaises(ValueError):
            await self.approve(interaction='unconfirmed')
        self.resolver.approval = replace(self.resolver.approval, candidate=self.base)
        with self.assertRaises(ValueError):
            await self.approve()
        self.assertEqual(self.current(), self.base)
        self.assertEqual(self.sink.rows, [])

    async def test_revoked_permission_is_checked_before_the_effect(self):
        async def revoke(kind):
            if kind == 'local_git_approval':
                self.policy['repositories']['maple-governance']['humans']['reviewer@example.org'] = ['read']
                self.write_policy()
        self.sink.after = revoke
        with self.assertRaises(PermissionError):
            await self.approve()
        self.assertEqual(self.current(), self.base)
        self.assertEqual(self.sink.rows[-1][1]['outcome'], 'not_applied')

    async def test_failed_audit_before_merge_stops_the_effect(self):
        self.sink.fail = 'local_git_approval'
        with self.assertRaises(OSError):
            await self.approve()
        self.assertEqual(self.current(), self.base)

    async def test_failed_outcome_audit_reports_uncertainty_after_merge(self):
        self.sink.fail = 'local_git_merge'
        with self.assertRaises(EffectUncertain):
            await self.approve()
        self.assertEqual(self.current(), self.head)

    async def test_cancellation_waits_for_the_merge_outcome_to_be_recorded(self):
        reached = asyncio.Event()
        release = asyncio.Event()

        async def pause(kind):
            if kind == 'local_git_merge':
                reached.set()
                await release.wait()
        self.sink.after = pause
        task = asyncio.create_task(self.approve())
        await asyncio.wait_for(reached.wait(), 5)
        task.cancel()
        release.set()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertEqual(self.current(), self.head)
        self.assertEqual([kind for kind, _ in self.sink.rows], ['local_git_approval', 'local_git_merge'])

    @unittest.skipUnless(os.environ.get('MAPLE_TEST_PG_ADMIN'), 'A disposable PostgreSQL fixture is required')
    async def test_approval_and_outcome_reach_the_postgresql_audit(self):
        import asyncpg
        from maple.checkbox_postgres import CheckBoxPostgresAudit

        uri = os.environ['MAPLE_TEST_PG_ADMIN']
        parsed = urlsplit(uri)
        if (parsed.scheme not in ('postgres', 'postgresql') or parsed.hostname != '127.0.0.1'
                or parsed.username != 'postgres' or parsed.path != '/maple_audit_fixture'
                or parsed.query != 'sslmode=disable' or parsed.port is None):
            raise ValueError('A dedicated loopback fixture administrator is required')
        suffix = uuid.uuid4().hex
        database, role = 'maple_local_git_' + suffix, 'maple_local_git_writer_' + suffix
        admin = await asyncpg.connect(uri)
        owner = journal = None
        created_role = created_database = False
        try:
            await admin.execute(f'CREATE ROLE "{role}" LOGIN PASSWORD \'fixture-password\'')
            created_role = True
            await admin.execute(f'CREATE DATABASE "{database}"')
            created_database = True
            owner = await asyncpg.connect(uri, database=database)
            migration = Path(__file__).resolve().parents[1] / 'config' / 'checkbox-postgres.sql'
            await owner.execute(migration.read_text())
            await owner.execute(f'''
                GRANT USAGE ON SCHEMA maple_checkbox_audit TO "{role}";
                GRANT INSERT ON maple_checkbox_audit.observations TO "{role}";
                GRANT SELECT(sequence) ON maple_checkbox_audit.observations TO "{role}";
                GRANT USAGE ON ALL SEQUENCES IN SCHEMA maple_checkbox_audit TO "{role}";
            ''')
            secret = self.path.parent / 'audit-uri'
            secret.write_text(f'postgresql://{role}:fixture-password@127.0.0.1:{parsed.port}/'
                              f'{database}?sslmode=disable', encoding='ascii')
            secret.chmod(0o600)
            journal = await CheckBoxPostgresAudit.open(secret, allow_insecure_loopback_fixture=True)
            audit = AuditLatch(journal)
            resolver = ApprovalResolver(audit, self.resolver.approval)
            self.review = LocalGitReview(self.repo, name='maple-governance', policy_path=self.path,
                                         audit=audit, approval_resolver=resolver)
            result = await self.approve()
            rows = await owner.fetch('SELECT sequence,kind,raw FROM maple_checkbox_audit.observations ORDER BY sequence')
            self.assertEqual([row['kind'] for row in rows], ['local_git_approval', 'local_git_merge'])
            self.assertEqual(json.loads(bytes(rows[0]['raw']))['candidate'], self.head)
            self.assertEqual(json.loads(bytes(rows[1]['raw']))['outcome'], 'merged')
            self.assertEqual(result['audit_sequence'], rows[1]['sequence'])
            self.assertEqual(self.current(), self.head)
        finally:
            if journal is not None:
                await journal.close()
            if owner is not None:
                await owner.close()
            if created_database:
                await admin.execute(f'DROP DATABASE "{database}"')
            if created_role:
                await admin.execute(f'DROP ROLE "{role}"')
            await admin.close()

    def test_repository_must_not_be_writable_by_other_users(self):
        self.repo.chmod(0o777)
        with self.assertRaises(ValueError):
            LocalGitReview(self.repo, name='maple-governance', policy_path=self.path, audit=self.audit,
                           approval_resolver=self.resolver)

    def test_git_output_limit_stops_large_output_before_it_is_buffered(self):
        large = self.source / 'large-blob'
        with large.open('wb') as stream:
            for _ in range(16):
                stream.write(b'x' * (1024 * 1024))
        oid = git('--git-dir', self.repo, 'hash-object', '-w', large)
        tracemalloc.start()
        try:
            with self.assertRaises(ValueError):
                self.review._git('cat-file', 'blob', oid, limit=1024)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 2 * 1024 * 1024)


if __name__ == '__main__':
    unittest.main()
