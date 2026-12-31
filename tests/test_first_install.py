"""First setup uses only the committed public source and an empty workspace."""

from contextlib import redirect_stderr
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts import first_install as setup


class FirstInstallTest(unittest.TestCase):
    def test_workspace_starts_with_main_and_refuses_reinitialization(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            workspace, template = root / 'workspace', root / 'template'
            workspace.mkdir()
            template.mkdir()
            (template / 'AGENTS.md').write_text('Deployment guidance')
            template.chmod(0o555)
            try:
                setup.seed_workspace(workspace, template)
            finally:
                template.chmod(0o755)

            def git(*args):
                return subprocess.check_output(['git', '-C', workspace / 'deployment.git', *args],
                                               text=True).strip()
            self.assertEqual(git('rev-parse', '--is-bare-repository'), 'true')
            self.assertEqual(git('show', 'main:AGENTS.md'), 'Deployment guidance')
            self.assertEqual(git('remote'), '')
            before = git('rev-parse', 'HEAD')
            with self.assertRaises(setup.SetupError):
                setup.seed_workspace(workspace, template)
            self.assertEqual(git('rev-parse', 'HEAD'), before)

    @unittest.skipUnless(sys.platform == 'linux', 'The runtime worktree helper uses Linux file locks.')
    def test_runtime_can_reopen_the_seeded_workspace_without_losing_changes(self):
        from maple.workspace_worktrees import prepare

        with tempfile.TemporaryDirectory() as temp:
            workspace = Path(temp).resolve()
            setup.seed_workspace(workspace, setup.ROOT / 'templates/deployment-workspace')
            first = prepare(workspace, 'a' * 32)
            session = Path(first['session_worktree'])
            self.assertTrue((session / 'AGENTS.md').is_file())
            (session / 'unfinished.txt').write_text('pending')
            self.assertEqual(prepare(workspace, 'a' * 32), first)
            self.assertEqual((session / 'unfinished.txt').read_text(), 'pending')

    def test_existing_volume_stops_before_build(self):
        with patch.object(setup, '_output', return_value='other\nexample-workspace'), \
                patch('scripts.build_deployment.build') as build:
            with self.assertRaisesRegex(setup.SetupError, 'already exists'):
                setup.prepare('example', 'a' * 40)
            build.assert_not_called()

    def test_concurrent_volume_creation_cannot_seed_someone_elses_workspace(self):
        head = 'a' * 40
        with patch.object(setup, '_output', side_effect=['', 'sha256:' + 'b' * 64 + ' ' + head,
                                                         'example-workspace', 'another-attempt']) as run, \
                patch('scripts.build_deployment.build'):
            with self.assertRaisesRegex(setup.SetupError, 'Preserve'):
                setup.prepare('example', head)
            self.assertFalse(any('run' in c.args[0] for c in run.call_args_list))

    def test_missing_git_never_echoes_tool_details(self):
        messages = io.StringIO()
        with patch.object(setup.platform, 'system', return_value='Linux'), \
                patch.object(setup.platform, 'machine', return_value='x86_64'), \
                patch.object(subprocess, 'check_output', side_effect=OSError('sensitive detail')), \
                redirect_stderr(messages):
            self.assertEqual(setup.main(['check']), 1)
        self.assertIn('Install Git', messages.getvalue())
        self.assertNotIn('sensitive detail', messages.getvalue())

    def test_shallow_clone_gives_recovery_command(self):
        with patch.object(setup.platform, 'system', return_value='Linux'), \
                patch.object(setup.platform, 'machine', return_value='x86_64'), \
                patch.object(setup, '_output', return_value='true'):
            with self.assertRaisesRegex(setup.SetupError, 'fetch --unshallow'):
                setup.check()
