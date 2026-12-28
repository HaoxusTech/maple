"""Exercise local Git proposal review with real repositories and no Git host."""

import asyncio
import base64
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from urllib.parse import urlsplit
import uuid

from maple.audit_latch import AuditLatch
from maple.local_git_proposal import LocalGitProposals
from maple.local_git_review import HumanGitApproval, LocalGitReview
from maple.mediation import EffectNotApplied, EffectUncertain
from test_local_git_review import ApprovalResolver, Audit, git
from test_mediation import CheckBox, Loader


class LocalGitProposalTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.source, self.repo = root / 'worker', root / 'trusted.git'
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
        self.ref = 'refs/heads/proposals/fixture'
        git('checkout', '--quiet', '-b', 'proposals/fixture', cwd=self.source)
        (self.source / 'rules.md').write_text('after\n')
        git('add', 'rules.md', cwd=self.source)
        git('commit', '--quiet', '-m', 'proposal', cwd=self.source)
        self.head = git('rev-parse', 'HEAD', cwd=self.source)
        self.policy = root / 'policy.json'
        self.policy.write_text(json.dumps({'repositories': {'maple-governance': {
            'humans': {'writer@example.org': ['read', 'write'], 'reviewer@example.org': ['read', 'approve']},
            'worker': ['read', 'write']}}}))
        self.policy.chmod(0o600)
        self.state = root / 'state'
        self.state.mkdir(mode=0o700)
        self.sink = Audit()
        self.audit = AuditLatch(self.sink)
        self.checkbox = CheckBox()
        self.session_id = str(uuid.uuid4())
        self.proposals = LocalGitProposals(self.repo, name='maple-governance', policy_path=self.policy,
            state_directory=self.state, audit=self.audit, rules_loader=Loader(self.audit), checkbox=self.checkbox,
            native_session_id=self.session_id)

    def bundle(self):
        path = Path(self.temp.name) / 'proposal.bundle'
        git('bundle', 'create', path, self.ref, '^' + self.base, cwd=self.source)
        return path.read_bytes()

    def ref_exists(self, ref):
        return subprocess.run(['/usr/bin/git', '--git-dir', str(self.repo), 'show-ref', '--verify', '--quiet', ref],
                              check=False).returncode == 0

    async def propose(self, **changes):
        values = {'principal': 'writer@example.org', 'base': self.base, 'proposal_ref': self.ref,
                  'bundle': self.bundle()}
        return await self.proposals.propose(**(values | changes))

    def enable_workspace_publication(self):
        value=json.loads(self.policy.read_text())
        value['repositories']['maple-workspace']={
            'kind':'workspace','humans':{'writer@example.org':['read','write']},
            'worker':['read','write','publish']}
        self.policy.write_text(json.dumps(value))
        self.proposals=LocalGitProposals(self.repo,name='maple-workspace',policy_path=self.policy,
            state_directory=self.state,audit=self.audit,rules_loader=Loader(self.audit),checkbox=self.checkbox,
            native_session_id=self.session_id)

    async def test_only_an_explicit_workspace_grant_can_publish_a_reviewed_change(self):
        with self.assertRaises(PermissionError):
            await self.propose(publish=True)
        self.assertEqual(self.checkbox.material, [])
        self.enable_workspace_publication()
        result=await self.propose(publish=True)
        self.assertTrue(result.decision)
        self.assertEqual(git('--git-dir',self.repo,'rev-parse','refs/heads/main'),self.head)
        self.assertEqual(git('--git-dir',self.repo,'rev-parse',self.ref),self.head)
        request=json.loads(self.checkbox.material[-1].bound.request)
        self.assertEqual((request['operation'],request['repository'],request['base'],request['candidate']),
                         ('local_git_publication','maple-workspace',self.base,self.head))
        self.assertTrue(any(item.path=='/local-git/diff' for item in self.checkbox.material[-1].files))

    async def test_denied_or_revoked_workspace_publication_does_not_move_main(self):
        self.enable_workspace_publication()
        self.checkbox.raw=b'{"decision":false,"explaination":"Denied","mutating":true}'
        self.assertFalse((await self.propose(publish=True)).decision)
        self.assertFalse(self.ref_exists(self.ref))
        self.assertEqual(git('--git-dir',self.repo,'rev-parse','refs/heads/main'),self.base)
        self.checkbox.raw=b'{"decision":true,"explaination":"Allowed","mutating":true}'
        original=self.checkbox.review
        async def revoke(material):
            result=await original(material)
            value=json.loads(self.policy.read_text())
            value['repositories']['maple-workspace']['worker'].remove('publish')
            self.policy.write_text(json.dumps(value))
            return result
        self.checkbox.review=revoke
        with self.assertRaises(EffectNotApplied):
            await self.propose(publish=True)
        self.assertFalse(self.ref_exists(self.ref))
        self.assertEqual(git('--git-dir',self.repo,'rev-parse','refs/heads/main'),self.base)

    async def test_workspace_publication_rejects_binary_in_intermediate_commits(self):
        self.enable_workspace_publication()
        (self.source/'artifact.bin').write_bytes(b'\x00\x01binary')
        git('add','artifact.bin',cwd=self.source)
        git('commit','--quiet','-m','temporary binary',cwd=self.source)
        git('rm','--quiet','artifact.bin',cwd=self.source)
        git('commit','--quiet','-m','remove binary',cwd=self.source)
        with self.assertRaises(ValueError):
            await self.propose(publish=True)
        self.assertEqual(git('--git-dir',self.repo,'rev-parse','refs/heads/main'),self.base)

    async def test_concurrent_workspace_publications_do_not_overwrite_one_another(self):
        self.enable_workspace_publication()
        bundle=self.bundle()
        results=await asyncio.gather(self.propose(bundle=bundle,publish=True),
                                     self.propose(bundle=bundle,publish=True),return_exceptions=True)
        self.assertEqual(sum(getattr(result,'decision',False) is True for result in results),1)
        self.assertEqual(sum(isinstance(result,(EffectUncertain,ValueError)) for result in results),1)
        self.assertEqual(git('--git-dir',self.repo,'rev-parse','refs/heads/main'),self.head)

    async def test_governed_proposal_can_be_approved_by_a_distinct_human(self):
        result = await self.propose()
        self.assertTrue(result.decision)
        self.assertEqual(git('--git-dir', self.repo, 'rev-parse', self.ref), self.head)
        self.assertEqual(git('--git-dir', self.repo, 'rev-parse', 'refs/heads/main'), self.base)
        material = self.checkbox.material[-1]
        self.assertEqual(material.native_session_id, self.session_id)
        self.assertTrue(any(item.content == b'after\n' for item in material.files))
        self.assertTrue(any(item.path == '/local-git/diff' and b'+after' in item.content for item in material.files))
        self.assertEqual(json.loads(material.bound.request)['candidate'], self.head)
        approval = HumanGitApproval('reviewer@example.org', 'interaction:fixture', 'maple-governance',
                                    self.ref, self.base, self.head)
        resolver = ApprovalResolver(self.audit, approval)
        review = LocalGitReview(self.repo, name='maple-governance', policy_path=self.policy,
                                audit=self.audit, approval_resolver=resolver)
        await review.approve(interaction='confirmed-human-interaction', proposal_ref=self.ref,
                             base=self.base, candidate=self.head)
        self.assertEqual(git('--git-dir', self.repo, 'rev-parse', 'refs/heads/main'), self.head)
        self.assertIn('checkbox_decision', [kind for kind, _ in self.sink.rows])
        self.assertIn('local_git_merge', [kind for kind, _ in self.sink.rows])

    async def test_checkbox_denial_does_not_publish_the_proposal(self):
        self.checkbox.raw = b'{"decision":false,"explaination":"Denied","mutating":true}'
        result = await self.propose()
        self.assertFalse(result.decision)
        self.assertFalse(self.ref_exists(self.ref))
        self.assertEqual(git('--git-dir', self.repo, 'rev-parse', 'refs/heads/main'), self.base)
        self.assertNotEqual(subprocess.run(['/usr/bin/git', '--git-dir', str(self.repo), 'cat-file', '-e', self.head],
                                           check=False, stderr=subprocess.DEVNULL).returncode, 0)

    async def test_human_without_write_permission_cannot_propose(self):
        with self.assertRaises(PermissionError):
            await self.propose(principal='reviewer@example.org')
        self.assertFalse(self.ref_exists(self.ref))
        self.assertEqual(self.checkbox.material, [])

    async def test_a_trusted_native_session_is_required(self):
        with self.assertRaises(ValueError):
            LocalGitProposals(self.repo, name='maple-governance', policy_path=self.policy,
                state_directory=self.state, audit=self.audit, rules_loader=Loader(self.audit),
                checkbox=self.checkbox, native_session_id=None)

    async def test_binary_in_intermediate_history_is_rejected_even_when_removed(self):
        (self.source / 'image.bin').write_bytes(b'\x00\x01binary')
        git('add', 'image.bin', cwd=self.source)
        git('commit', '--quiet', '-m', 'temporary binary', cwd=self.source)
        git('rm', '--quiet', 'image.bin', cwd=self.source)
        git('commit', '--quiet', '-m', 'remove binary', cwd=self.source)
        with self.assertRaises(ValueError):
            await self.propose()
        self.assertFalse(self.ref_exists(self.ref))
        self.assertEqual(self.checkbox.material, [])

    async def test_revoked_worker_write_prevents_a_reviewed_proposal_from_being_created(self):
        original = self.checkbox.review
        async def revoke(material):
            result = await original(material)
            policy = json.loads(self.policy.read_text())
            policy['repositories']['maple-governance']['worker'] = ['read']
            self.policy.write_text(json.dumps(policy))
            return result
        self.checkbox.review = revoke
        with self.assertRaises(EffectNotApplied):
            await self.propose()
        self.assertFalse(self.ref_exists(self.ref))
        self.assertEqual(git('--git-dir', self.repo, 'rev-parse', 'refs/heads/main'), self.base)

    async def test_intermediate_copy_of_a_base_blob_is_included_for_review(self):
        (self.source / 'temporary-copy.md').write_text('before\n')
        git('add', 'temporary-copy.md', cwd=self.source)
        git('commit', '--quiet', '-m', 'copy existing content', cwd=self.source)
        git('rm', '--quiet', 'temporary-copy.md', cwd=self.source)
        git('commit', '--quiet', '-m', 'remove temporary copy', cwd=self.source)
        result = await self.propose()
        self.assertTrue(result.decision)
        material = self.checkbox.material[-1]
        self.assertTrue(any(item.content == b'before\n' for item in material.files))
        changes = json.loads(material.bound.request)['changes']
        self.assertTrue(any(item['path'] == 'temporary-copy.md' for item in changes))

    async def test_a_different_bundle_branch_cannot_be_substituted(self):
        with self.assertRaises(ValueError):
            await self.propose(proposal_ref='refs/heads/proposals/different')
        self.assertFalse(self.ref_exists(self.ref))
        self.assertEqual(self.checkbox.material, [])

    async def test_changed_main_during_review_cannot_create_the_proposal_ref(self):
        git('checkout', '--quiet', '-b', 'other', self.base, cwd=self.source)
        (self.source / 'other.md').write_text('different\n')
        git('add', 'other.md', cwd=self.source)
        git('commit', '--quiet', '-m', 'other', cwd=self.source)
        other = git('rev-parse', 'HEAD', cwd=self.source)
        git('--git-dir', self.repo, 'fetch', '--quiet', self.source, other + ':refs/heads/other')
        original = self.checkbox.review
        async def move_main(material):
            result = await original(material)
            git('--git-dir', self.repo, 'update-ref', 'refs/heads/main', other, self.base)
            return result
        self.checkbox.review = move_main
        with self.assertRaises(EffectUncertain):
            await self.propose()
        self.assertFalse(self.ref_exists(self.ref))
        self.assertEqual(git('--git-dir', self.repo, 'rev-parse', 'refs/heads/main'), other)

    async def test_concurrent_proposals_cannot_replace_each_other(self):
        bundle = self.bundle()
        results = await asyncio.gather(self.propose(bundle=bundle), self.propose(bundle=bundle),
                                       return_exceptions=True)
        self.assertEqual(sum(getattr(result, 'decision', False) is True for result in results), 1)
        self.assertEqual(sum(isinstance(result, EffectUncertain) for result in results), 1)
        self.assertEqual(git('--git-dir', self.repo, 'rev-parse', self.ref), self.head)
        self.assertEqual(git('--git-dir', self.repo, 'rev-parse', 'refs/heads/main'), self.base)

    async def test_sha256_repository_accepts_a_matching_bundle(self):
        root = Path(self.temp.name)
        source, repo = root / 'sha256-worker', root / 'sha256.git'
        source.mkdir()
        git('init', '--quiet', '--object-format=sha256', cwd=source)
        git('config', 'user.name', 'Fixture', cwd=source)
        git('config', 'user.email', 'fixture@example.org', cwd=source)
        (source / 'rules.md').write_text('before\n')
        git('add', 'rules.md', cwd=source)
        git('commit', '--quiet', '-m', 'base', cwd=source)
        base = git('rev-parse', 'HEAD', cwd=source)
        git('init', '--bare', '--quiet', '--object-format=sha256', repo)
        repo.chmod(0o750)
        git('--git-dir', repo, 'fetch', '--quiet', source, base + ':refs/heads/main')
        git('checkout', '--quiet', '-b', 'proposals/sha256', cwd=source)
        (source / 'rules.md').write_text('after\n')
        git('add', 'rules.md', cwd=source)
        git('commit', '--quiet', '-m', 'proposal', cwd=source)
        head = git('rev-parse', 'HEAD', cwd=source)
        bundle = root / 'sha256.bundle'
        git('bundle', 'create', bundle, 'refs/heads/proposals/sha256', '^' + base, cwd=source)
        proposals = LocalGitProposals(repo, name='maple-governance', policy_path=self.policy,
            state_directory=self.state, audit=self.audit, rules_loader=Loader(self.audit), checkbox=self.checkbox,
            native_session_id=self.session_id)
        result = await proposals.propose(principal='writer@example.org', base=base,
            proposal_ref='refs/heads/proposals/sha256', bundle=bundle.read_bytes())
        self.assertTrue(result.decision)
        self.assertEqual(git('--git-dir', repo, 'rev-parse', 'refs/heads/proposals/sha256'), head)

    @unittest.skipUnless(os.environ.get('MAPLE_TEST_PG_ADMIN'), 'A disposable PostgreSQL fixture is required')
    async def test_proposal_decision_and_human_review_reach_postgresql_audit(self):
        import asyncpg
        from maple.checkbox_postgres import CheckBoxPostgresAudit

        uri = os.environ['MAPLE_TEST_PG_ADMIN']
        parsed = urlsplit(uri)
        if (parsed.scheme not in ('postgres', 'postgresql') or parsed.hostname != '127.0.0.1'
                or parsed.username != 'postgres' or parsed.path != '/maple_audit_fixture'
                or parsed.query != 'sslmode=disable' or parsed.port is None):
            raise ValueError('A dedicated loopback fixture administrator is required')
        suffix = uuid.uuid4().hex
        database, role = 'maple_proposal_' + suffix, 'maple_proposal_writer_' + suffix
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
            secret = Path(self.temp.name) / 'audit-uri'
            secret.write_text(f'postgresql://{role}:fixture-password@127.0.0.1:{parsed.port}/'
                              f'{database}?sslmode=disable', encoding='ascii')
            secret.chmod(0o600)
            journal = await CheckBoxPostgresAudit.open(secret, allow_insecure_loopback_fixture=True)
            audit = AuditLatch(journal)
            proposals = LocalGitProposals(self.repo, name='maple-governance', policy_path=self.policy,
                state_directory=self.state, audit=audit, rules_loader=Loader(audit), checkbox=self.checkbox,
                native_session_id=self.session_id)
            bundle = self.bundle()
            result = await proposals.propose(principal='writer@example.org', base=self.base,
                                              proposal_ref=self.ref, bundle=bundle)
            self.assertTrue(result.decision)
            approval = HumanGitApproval('reviewer@example.org', 'interaction:fixture', 'maple-governance',
                                        self.ref, self.base, self.head)
            review = LocalGitReview(self.repo, name='maple-governance', policy_path=self.policy, audit=audit,
                                    approval_resolver=ApprovalResolver(audit, approval))
            await review.approve(interaction='confirmed-human-interaction', proposal_ref=self.ref,
                                 base=self.base, candidate=self.head)
            rows = await owner.fetch('SELECT kind,raw FROM maple_checkbox_audit.observations ORDER BY sequence')
            events = [(row['kind'], json.loads(bytes(row['raw']))) for row in rows]
            request = next(value for kind, value in events if kind == 'local_git_proposal_request')
            self.assertEqual(base64.b64decode(request['bundle_base64']), bundle)
            self.assertEqual(request['native_session_id'], self.session_id)
            self.assertTrue(any(kind == 'checkbox_decision' and value['decision'] is True for kind, value in events))
            self.assertTrue(any(kind == 'effect_result' for kind, _ in events))
            self.assertTrue(any(kind == 'local_git_merge' and value['outcome'] == 'merged' for kind, value in events))
            self.assertEqual(git('--git-dir', self.repo, 'rev-parse', 'refs/heads/main'), self.head)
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


if __name__ == '__main__':
    unittest.main()
