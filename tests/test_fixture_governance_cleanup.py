"""The local qualification may remove only its own review containers."""

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from maple.governance_docker_factory import _DOCKER, _ENV
from scripts.qualify_local_codex_roles import cleanup_fixture_governance, require_local_fixture_docker


@unittest.skipUnless(getattr(os, 'geteuid', lambda: -1)() == 0 and os.name == 'posix',
                     'The fixture requires a root-owned Linux temporary directory')
class FixtureGovernanceCleanupTest(unittest.TestCase):
    def test_fixture_requires_the_factory_local_docker_context(self):
        with patch.dict(os.environ,{'PATH':'/usr/bin:/bin'},clear=True), \
             patch('scripts.qualify_local_codex_roles.shutil.which',return_value='/usr/bin/docker'), \
             patch('scripts.qualify_local_codex_roles.subprocess.check_output',
                   side_effect=['default\n','unix:///var/run/docker.sock\n']) as check:
            require_local_fixture_docker()
            self.assertEqual(check.call_count,2)
        with patch.dict(os.environ,{'DOCKER_HOST':'tcp://elsewhere:2375'},clear=True), \
             patch('scripts.qualify_local_codex_roles.subprocess.check_output') as check:
            with self.assertRaises(ValueError): require_local_fixture_docker()
            check.assert_not_called()
        with patch.dict(os.environ,{'PATH':'/usr/bin:/bin'},clear=True), \
             patch('scripts.qualify_local_codex_roles.shutil.which',return_value='/usr/bin/docker'), \
             patch('scripts.qualify_local_codex_roles.subprocess.check_output',
                   side_effect=['remote\n','unix:///var/run/docker.sock\n']):
            with self.assertRaises(ValueError): require_local_fixture_docker()

    def test_removes_only_exactly_owned_review_container(self):
        with tempfile.TemporaryDirectory(prefix='maple-local-model-config-',dir='/tmp') as temporary:
            root=Path(temporary).resolve(); own='a'*64; unrelated='b'*64; key='c'*32
            def inspect(identifier, **_kwargs):
                container_id=identifier[-1]
                parent=root if container_id==own else Path('/tmp/unrelated-fixture')
                return json.dumps([{'Id':container_id,'Name':'/maple-governance-review-'+key,
                    'Config':{'Labels':{'maple.governance.review':key}},
                    'Mounts':[{'Destination':'/channel','Source':str(parent/'g'/'channels'/key)}]}]).encode()
            with patch.dict(os.environ,{'DOCKER_HOST':'tcp://elsewhere:2375','DOCKER_CONTEXT':'elsewhere'}), \
                    patch('scripts.qualify_local_codex_roles.subprocess.run') as run, \
                    patch('scripts.qualify_local_codex_roles.subprocess.check_output',side_effect=inspect) as inspect_call:
                run.return_value.stdout=own+'\n'+unrelated+'\n'
                cleanup_fixture_governance(root)
            self.assertEqual(run.call_count,2)
            self.assertEqual(run.call_args.args[0],[*_DOCKER,'rm','--force',own])
            self.assertTrue(all(call.kwargs['env']==_ENV for call in run.call_args_list))
            self.assertTrue(all(call.kwargs['env']==_ENV for call in inspect_call.call_args_list))

    def test_refuses_ambiguous_container_identity(self):
        with tempfile.TemporaryDirectory(prefix='maple-local-model-config-',dir='/tmp') as temporary:
            root=Path(temporary).resolve(); identifier='a'*64; key='c'*32
            info={'Id':identifier,'Name':'/maple-governance-review-'+key,
                  'Config':{'Labels':{'maple.governance.review':'d'*32}},
                  'Mounts':[{'Destination':'/channel','Source':str(root/'g'/'channels'/key)}]}
            with patch('scripts.qualify_local_codex_roles.subprocess.run') as run, \
                    patch('scripts.qualify_local_codex_roles.subprocess.check_output',
                          return_value=json.dumps([info]).encode()):
                run.return_value.stdout=identifier+'\n'
                with self.assertRaisesRegex(RuntimeError,'ambiguous'):
                    cleanup_fixture_governance(root)
            self.assertEqual(run.call_count,1)

    def test_refuses_unowned_root_before_querying_docker(self):
        with tempfile.TemporaryDirectory(dir='/tmp') as temporary, \
                patch('scripts.qualify_local_codex_roles.subprocess.run') as run:
            with self.assertRaisesRegex(ValueError,'not owned'):
                cleanup_fixture_governance(temporary)
            run.assert_not_called()
