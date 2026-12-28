"""Qualify the private editor with a real checkout and a mixed index."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


@unittest.skipUnless(os.name == 'posix', 'The worker runs in a POSIX sandbox')
class PrivateRecordEditTest(unittest.TestCase):
    def test_only_the_requested_replacement_is_committed(self):
        script = Path(__file__).resolve().parents[1] / 'scripts' / 'private_record_edit.py'
        with tempfile.TemporaryDirectory() as home:
            repo = Path(home) / 'records'
            repo.mkdir()
            env = {**os.environ, 'HOME': home}

            def git(*args):
                return subprocess.check_output(['git', '-C', str(repo), *args], env=env, text=True)

            git('init', '-q')
            git('config', 'user.name', 'Fixture')
            git('config', 'user.email', 'fixture@example.invalid')
            record = repo / 'portfolio.md'
            checklist = repo / 'checklist.txt'
            record.write_text('QALDG: 1.25\nnotes: baseline\n', encoding='utf-8')
            checklist.write_text('baseline\n', encoding='utf-8')
            git('add', '.')
            git('commit', '-qm', 'Baseline')
            base = git('rev-parse', 'HEAD')
            record.write_text('QALDG: 1.25\nnotes: staged draft\n', encoding='utf-8')
            checklist.write_text('staged checklist\n', encoding='utf-8')
            git('add', '.')
            record.write_text('QALDG: 1.25\nnotes: staged draft\nkeep unstaged scratch\n', encoding='utf-8')

            command = [sys.executable, str(script), str(repo), record.name, 'QALDG: 1.25', 'QALDG: 2.75']
            result = json.loads(subprocess.check_output(command, env=env, text=True))

            self.assertEqual(result['revision'], git('rev-parse', 'HEAD').strip())
            self.assertEqual(git('rev-parse', 'HEAD^'), base)
            self.assertEqual(git('diff', '--name-only', base.strip(), 'HEAD'), 'portfolio.md\n')
            self.assertEqual(git('show', 'HEAD:portfolio.md'), 'QALDG: 2.75\nnotes: baseline\n')
            self.assertEqual(git('show', ':portfolio.md'), 'QALDG: 2.75\nnotes: staged draft\n')
            self.assertEqual(git('show', ':checklist.txt'), 'staged checklist\n')
            self.assertEqual(record.read_text(), 'QALDG: 2.75\nnotes: staged draft\nkeep unstaged scratch\n')

            def state():
                return git('rev-parse', 'HEAD'), (repo / '.git' / 'index').read_bytes(), record.read_bytes()

            saved = state()
            self.assertNotEqual(subprocess.run(command, env=env, capture_output=True).returncode, 0)
            self.assertEqual(state(), saved)
            self.assertFalse((repo / '.git' / 'index.lock').exists())
