"""Exercise workspace submodule pin publication through trusted local Git."""

import json
import os
from pathlib import Path
import tempfile
import unittest
import uuid

from maple.audit_latch import AuditLatch
from maple.local_git_proposal import LocalGitProposals
from maple.local_git_transport import LocalGitProposalClient, LocalGitProposalRelay
from maple.mediation import EffectNotApplied
from test_local_git_review import Audit, git
from test_mediation import CheckBox, Loader


class LocalWorkspaceGitlinkTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.skills = root / 'skills'
        self.skills.mkdir()
        git('init', '-qb', 'main', cwd=self.skills)
        git('config', 'user.name', 'Fixture', cwd=self.skills)
        git('config', 'user.email', 'fixture@example.org', cwd=self.skills)
        (self.skills / 'SKILL.md').write_text('old\n')
        git('add', 'SKILL.md', cwd=self.skills)
        git('commit', '-qm', 'old', cwd=self.skills)
        self.old = git('rev-parse', 'HEAD', cwd=self.skills)
        (self.skills / 'SKILL.md').write_text('new\n')
        git('commit', '-qam', 'new', cwd=self.skills)
        self.new = git('rev-parse', 'HEAD', cwd=self.skills)
        self.protected = root / 'skills.git'
        git('init', '--bare', '-q', self.protected)
        self.protected.chmod(0o750)
        git('--git-dir', self.protected, 'fetch', '-q', self.skills, self.new + ':refs/heads/main')

        self.source = root / 'workspace'
        self.source.mkdir()
        git('init', '-qb', 'main', cwd=self.source)
        git('config', 'user.name', 'Fixture', cwd=self.source)
        git('config', 'user.email', 'fixture@example.org', cwd=self.source)
        (self.source / 'README.md').write_text('workspace\n')
        (self.source / '.gitmodules').write_text(
            '[submodule "shared"]\n\tpath = .agents/shared-skills\n\turl = ../skills.git\n')
        git('add', 'README.md', '.gitmodules', cwd=self.source)
        self.pin(self.old)
        git('commit', '-qm', 'workspace base', cwd=self.source)
        self.base = git('rev-parse', 'HEAD', cwd=self.source)
        self.repo = root / 'workspace.git'
        git('init', '--bare', '-q', self.repo)
        self.repo.chmod(0o750)
        git('--git-dir', self.repo, 'fetch', '-q', self.source, self.base + ':refs/heads/main')
        self.ref = 'refs/heads/proposals/fixture'
        git('checkout', '-qb', 'proposals/fixture', cwd=self.source)
        self.pin(self.new)
        git('commit', '-qm', 'advance skills pin', cwd=self.source)
        self.head = git('rev-parse', 'HEAD', cwd=self.source)
        self.policy = root / 'policy.json'
        self.policy_value = {'repositories': {
            'workspace': {'kind': 'workspace', 'humans': {'writer@example.org': ['read', 'write']},
                          'worker': ['read', 'write', 'publish'],
                          'submodules': {'.agents/shared-skills': 'skills'}},
            'skills': {'kind': 'protected', 'humans': {'writer@example.org': ['read']},
                       'worker': ['read', 'write']}}}
        self.write_policy()
        self.state = root / 'state'
        self.state.mkdir(mode=0o700)
        self.audit = AuditLatch(Audit())
        self.checkbox = CheckBox()
        self.repositories = {'workspace': self.repo, 'skills': self.protected}
        self.proposals = LocalGitProposals(
            self.repo, name='workspace', policy_path=self.policy, state_directory=self.state,
            audit=self.audit, rules_loader=Loader(self.audit), checkbox=self.checkbox,
            native_session_id=str(uuid.uuid4()), repositories=self.repositories)

    def pin(self, oid, path='.agents/shared-skills'):
        git('update-index', '--add', '--cacheinfo', '160000,' + oid + ',' + path, cwd=self.source)

    def write_policy(self):
        self.policy.write_text(json.dumps(self.policy_value))
        self.policy.chmod(0o600)

    def bundle(self):
        path = Path(self.tmp.name) / 'candidate.bundle'
        path.unlink(missing_ok=True)
        git('bundle', 'create', path, self.ref, '^' + self.base, cwd=self.source)
        return path.read_bytes()

    def main(self):
        return git('--git-dir', self.repo, 'rev-parse', 'refs/heads/main')

    async def publish(self, **kwargs):
        return await self.proposals.propose(
            principal='writer@example.org', base=self.base, proposal_ref=self.ref,
            bundle=self.bundle(), publish=True, **kwargs)

    async def test_publishes_current_protected_main_and_captures_identity(self):
        result = await self.publish()
        self.assertTrue(result.decision)
        self.assertEqual(self.main(), self.head)
        request = json.loads(self.checkbox.material[-1].bound.request)
        self.assertEqual(request['gitlinks'], [{
            'path': '.agents/shared-skills', 'repository': 'skills', 'base': self.old, 'candidate': self.new}])
        diff = next(f.content for f in self.checkbox.material[-1].files if f.path == '/local-git/diff')
        self.assertIn(self.new.encode(), diff)

    async def test_unpublished_revision_does_not_reach_checkbox(self):
        (self.skills / 'SKILL.md').write_text('unapproved\n')
        git('commit', '-qam', 'unapproved', cwd=self.skills)
        self.pin(git('rev-parse', 'HEAD', cwd=self.skills))
        git('commit', '-qm', 'unapproved pin', cwd=self.source)
        with self.assertRaises(ValueError):
            await self.publish()
        self.assertEqual(self.main(), self.base)
        self.assertEqual(self.checkbox.material, [])

    async def test_intermediate_gitmodules_changes_are_rejected(self):
        modules = self.source / '.gitmodules'
        original = modules.read_text()
        modules.write_text(original.replace('../skills.git', '../different.git'))
        git('add', '.gitmodules', cwd=self.source)
        git('commit', '-qm', 'temporary module change', cwd=self.source)
        modules.write_text(original)
        git('add', '.gitmodules', cwd=self.source)
        git('commit', '-qm', 'restore module', cwd=self.source)
        with self.assertRaises(ValueError):
            await self.publish()
        self.assertEqual(self.main(), self.base)
        self.assertEqual(self.checkbox.material, [])

    async def test_intermediate_added_gitlink_is_rejected(self):
        self.pin(self.new, '.agents/other')
        git('commit', '-qm', 'temporary link', cwd=self.source)
        git('update-index', '--force-remove', '.agents/other', cwd=self.source)
        git('commit', '-qm', 'remove link', cwd=self.source)
        with self.assertRaises(ValueError):
            await self.publish()
        self.assertEqual(self.main(), self.base)
        self.assertEqual(self.checkbox.material, [])

    async def test_workspace_repository_cannot_attest_a_protected_pin(self):
        self.policy_value['repositories']['skills']['kind'] = 'workspace'
        self.write_policy()
        with self.assertRaises(ValueError):
            await self.publish()
        self.assertEqual(self.main(), self.base)
        self.assertEqual(self.checkbox.material, [])

    @unittest.skipUnless(os.environ.get('MAPLE_TEST_GIT_QUARANTINE'), 'bounded quarantine required')
    async def test_principal_bound_relay_publishes_using_the_registered_repositories(self):
        class Session:
            principal = 'writer@example.org'
            async def __call__(inner):
                return self.proposals.native_session_id

        self.checkbox.audit = self.audit
        path = Path(self.tmp.name) / 'relay.sock'
        relay = LocalGitProposalRelay(
            self.audit, Loader(self.audit), self.checkbox, principal='writer@example.org',
            session_resolver=Session(), peer_uid=os.getuid(), repositories=self.repositories,
            policy_path=self.policy, state_directory=Path(os.environ['MAPLE_TEST_GIT_QUARANTINE']))
        server = await relay.listen(path)
        try:
            client = LocalGitProposalClient(path, peer_uid=os.getuid())
            result = await client.propose(repository='workspace', base=self.base, proposal_ref=self.ref,
                                          bundle=self.bundle(), publish=True)
        finally:
            server.close()
            await server.wait_closed()
        self.assertEqual(result['type'], 'result')
        self.assertEqual(self.main(), self.head)
        request = json.loads(self.checkbox.material[-1].bound.request)
        self.assertEqual(request['gitlinks'][0]['repository'], 'skills')

    async def test_unmapped_path_is_rejected(self):
        self.policy_value['repositories']['workspace']['submodules'] = {}
        self.write_policy()
        with self.assertRaises(ValueError):
            await self.publish()
        self.assertEqual(self.main(), self.base)
        self.assertEqual(self.checkbox.material, [])

    async def test_a_forked_protected_repository_cannot_replace_the_mapped_source(self):
        git('checkout', '-qb', 'fork', self.old, cwd=self.skills)
        (self.skills / 'SKILL.md').write_text('other repository\n')
        git('commit', '-qam', 'fork', cwd=self.skills)
        other_head = git('rev-parse', 'HEAD', cwd=self.skills)
        other = Path(self.tmp.name) / 'other.git'
        git('init', '--bare', '-q', other)
        other.chmod(0o750)
        git('--git-dir', other, 'fetch', '-q', self.skills, other_head + ':refs/heads/main')
        self.repositories['other'] = other
        self.proposals.repositories['other'] = other
        self.policy_value['repositories']['other'] = {
            'humans': {'writer@example.org': ['read']}, 'worker': ['read']}
        self.write_policy()
        self.pin(other_head)
        git('commit', '--amend', '-qm', 'other protected repository', cwd=self.source)
        with self.assertRaises(ValueError):
            await self.publish()
        self.assertEqual(self.main(), self.base)
        self.assertEqual(self.checkbox.material, [])

    async def test_protected_read_authorization_is_required(self):
        self.policy_value['repositories']['skills']['humans']['writer@example.org'] = []
        self.write_policy()
        with self.assertRaises(ValueError):
            await self.publish()
        self.assertEqual(self.main(), self.base)
        self.assertEqual(self.checkbox.material, [])

    async def test_changed_protected_main_during_review_does_not_publish(self):
        original = self.checkbox.review
        async def advance(material):
            decision = await original(material)
            (self.skills / 'SKILL.md').write_text('later\n')
            git('commit', '-qam', 'later', cwd=self.skills)
            later = git('rev-parse', 'HEAD', cwd=self.skills)
            git('--git-dir', self.protected, 'fetch', '-q', self.skills,
                later + ':refs/heads/main')
            return decision
        self.checkbox.review = advance
        with self.assertRaises(EffectNotApplied):
            await self.publish()
        self.assertEqual(self.main(), self.base)

    async def test_protected_read_revoked_during_review_does_not_publish(self):
        original = self.checkbox.review
        async def revoke(material):
            decision = await original(material)
            self.policy_value['repositories']['skills']['worker'] = ['write']
            self.write_policy()
            return decision
        self.checkbox.review = revoke
        with self.assertRaises(EffectNotApplied):
            await self.publish()
        self.assertEqual(self.main(), self.base)


if __name__ == '__main__':
    unittest.main()
