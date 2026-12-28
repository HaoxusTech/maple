"""Local Git grants are explicit, repository-scoped and deployment-controlled."""

import json
import os
from pathlib import Path
import tempfile
import unittest

from maple.local_git_iam import LocalGitPolicy


def policy():
    return {'repositories': {
        'maple-governance': {
            'humans': {'reviewer@example.org': ['read', 'approve'],
                       'writer@example.org': ['read', 'write']},
            'worker': ['read', 'write']},
        'maple-workspace': {
            'humans': {'writer@example.org': ['read', 'write']},
            'worker': ['read', 'write']}}}


class LocalGitPolicyTest(unittest.TestCase):
    def test_permissions_are_explicit_per_human_repository_and_action(self):
        grants = LocalGitPolicy(policy())
        self.assertTrue(grants.allows_human('maple-governance', 'Reviewer@EXAMPLE.ORG', 'approve'))
        self.assertTrue(grants.allows_human('maple-governance', 'writer@example.org', 'write'))
        self.assertFalse(grants.allows_human('maple-governance', 'writer@example.org', 'approve'))
        self.assertFalse(grants.allows_human('maple-workspace', 'reviewer@example.org', 'read'))
        self.assertFalse(grants.allows_human('missing', 'reviewer@example.org', 'read'))
        self.assertFalse(grants.allows_human('maple-governance', 'reviewer@example.org', 'admin'))
        self.assertFalse(grants.allows_human('maple-governance', 'not-an-email', 'approve'))
        self.assertTrue(grants.allows_worker('maple-governance', 'write'))
        self.assertFalse(grants.allows_worker('maple-governance', 'approve'))
        self.assertTrue(grants.is_protected('maple-governance'))
        self.assertTrue(grants.is_protected('maple-workspace'))
        self.assertFalse(grants.is_protected('missing'))
        value = policy()
        value['repositories']['maple-workspace']['kind'] = 'workspace'
        self.assertFalse(LocalGitPolicy(value).is_protected('maple-workspace'))

    def test_a_worker_cannot_be_granted_human_approval(self):
        value = policy()
        value['repositories']['maple-governance']['worker'].append('approve')
        with self.assertRaises(ValueError):
            LocalGitPolicy(value)

    def test_publication_requires_an_explicit_workspace_kind_and_worker_grant(self):
        value = policy()
        entry = value['repositories']['maple-workspace']
        entry['worker'].append('publish')
        with self.assertRaises(ValueError):
            LocalGitPolicy(value)
        entry['kind'] = 'protected'
        with self.assertRaises(ValueError):
            LocalGitPolicy(value)
        entry['kind'] = 'workspace'
        self.assertTrue(LocalGitPolicy(value).allows_worker('maple-workspace', 'publish'))

    def test_workspace_submodule_mappings_are_explicit_and_protected(self):
        value = policy()
        workspace = value['repositories']['maple-workspace']
        workspace['kind'] = 'workspace'
        workspace['submodules'] = {'.agents/shared-skills': 'maple-governance'}
        grants = LocalGitPolicy(value)
        self.assertEqual(grants.protected_submodule('maple-workspace', '.agents/shared-skills'),
                         'maple-governance')
        self.assertIsNone(grants.protected_submodule('maple-workspace', '.agents/other'))
        for mapping in ({'../escape': 'maple-governance'}, {'.agents/shared-skills': 'missing'},
                        {'.agents/shared-skills': 'maple-workspace'}):
            with self.subTest(mapping=mapping):
                workspace['submodules'] = mapping
                with self.assertRaises(ValueError):
                    LocalGitPolicy(value)
        workspace['submodules'] = {'.agents/shared-skills': 'maple-governance'}
        workspace['kind'] = 'protected'
        with self.assertRaises(ValueError):
            LocalGitPolicy(value)

    def test_automatic_mapping_is_selected_only_for_an_authorized_workspace(self):
        value = policy()
        workspace = value['repositories']['maple-workspace']
        workspace['kind'] = 'workspace'
        workspace['submodules'] = {'governance-requirements': 'maple-governance'}
        grants = LocalGitPolicy(value)
        self.assertEqual(grants.workspace_submodules('writer@example.org'),
                         {'governance-requirements': 'maple-governance'})
        self.assertEqual(grants.workspace_submodules('reviewer@example.org'), {})
        workspace['worker'].remove('read')
        self.assertEqual(LocalGitPolicy(value).workspace_submodules('writer@example.org'), {})
        workspace['worker'].append('read')
        value['repositories']['second-workspace'] = dict(workspace)
        self.assertEqual(LocalGitPolicy(value).workspace_submodules('writer@example.org'),
                         {'governance-requirements': 'maple-governance'})
        value['repositories']['second-workspace']['submodules'] = {}
        with self.assertRaisesRegex(ValueError, 'ambiguous'):
            LocalGitPolicy(value).workspace_submodules('writer@example.org')

    def test_repository_reads_do_not_require_write_or_grant_approval(self):
        grants = LocalGitPolicy(policy())
        principal = 'reviewer@example.org'
        self.assertTrue(grants.allows_operation('maple-governance', principal, 'read'))
        for op in ('write','publish','approve'):
            self.assertFalse(grants.allows_operation('maple-governance', principal, op))
        self.assertFalse(grants.allows_operation('maple-governance', 'writer@example.org', 'publish'))

    def test_policy_snapshot_does_not_change_with_the_input_mapping(self):
        value = policy()
        grants = LocalGitPolicy(value)
        value['repositories']['maple-governance']['humans']['writer@example.org'].append('approve')
        self.assertFalse(grants.allows_human('maple-governance', 'writer@example.org', 'approve'))

    def test_invalid_or_ambiguous_configuration_is_rejected(self):
        bad = [
            {'repositories': {'../rules': {'humans': {}, 'worker': []}}},
            {'repositories': {'rules': {'humans': {'invalid': ['read']}, 'worker': []}}},
            {'repositories': {'rules': {'humans': {'x@example.org': ['read', 'read']}, 'worker': []}}},
            {'repositories': {'rules': {'humans': {'x@example.org': ['admin']}, 'worker': []}}},
            {'repositories': {'rules': {'humans': {'x@example.org': ['read'],
                                                   'X@EXAMPLE.ORG': ['approve']}, 'worker': []}}},
            {'repositories': {'rules': {'humans': {}, 'worker': ['*']}}},
            {'repositories': {'rules': {'humans': {}, 'worker': [], 'extra': True}}},
        ]
        for value in bad:
            with self.subTest(value=value), self.assertRaises(ValueError):
                LocalGitPolicy(value)

    def test_protected_file_can_be_reloaded_after_grants_change(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'policy.json'
            value = policy()
            path.write_text(json.dumps(value, indent=2), encoding='utf-8')
            path.chmod(0o600)
            self.assertTrue(LocalGitPolicy.load(path).allows_human('maple-governance', 'reviewer@example.org', 'approve'))
            value['repositories']['maple-governance']['humans']['reviewer@example.org'] = ['read']
            path.write_text(json.dumps(value, indent=2), encoding='utf-8')
            self.assertFalse(LocalGitPolicy.load(path).allows_human('maple-governance', 'reviewer@example.org', 'approve'))

    def test_insecure_symlink_duplicate_keys_and_non_file_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'policy.json'
            path.write_text(json.dumps(policy()), encoding='utf-8')
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                LocalGitPolicy.load(path)
            path.chmod(0o600)
            link = Path(directory) / 'link'
            link.symlink_to(path)
            with self.assertRaises(ValueError):
                LocalGitPolicy.load(link)
            path.write_text('{"repositories": {}, "repositories": {}}', encoding='utf-8')
            with self.assertRaises(ValueError):
                LocalGitPolicy.load(path)
            fifo = Path(directory) / 'fifo'
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                LocalGitPolicy.load(fifo)


if __name__ == '__main__':
    unittest.main()
