"""Ensure fixture cleanup attempts all owned resources after errors."""

import json
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from scripts.qualify_role_journey import cleanup


class CleanupTest(unittest.TestCase):
    def test_failures_do_not_skip_other_owned_resources_or_remove_foreign_ones(self):
        calls = []
        def fake(command, **_):
            calls.append(command)
            name = command[-1]
            if command[1:3] == ['inspect', '--format']:
                if name == 'gone': return SimpleNamespace(returncode=1, stdout='', stderr='No such object')
                return SimpleNamespace(returncode=0, stdout='other' if name == 'foreign' else 'owner', stderr='')
            if command[1:3] == ['volume', 'inspect']:
                if name == 'broken': raise subprocess.TimeoutExpired(command, 15)
                return SimpleNamespace(returncode=0, stdout=json.dumps([{'Labels':{'maple.test.owner':'owner'}}]), stderr='')
            if command[1:3] == ['rm', '-f']:
                return SimpleNamespace(returncode=1, stdout='', stderr='fixture removal failure')
            return SimpleNamespace(returncode=0, stdout='', stderr='')
        with patch('scripts.qualify_role_journey.subprocess.run', side_effect=fake):
            with self.assertRaisesRegex(RuntimeError, 'cleanup incomplete'):
                cleanup(('stuck','foreign','gone'), ('first','second','broken'), 'owner')
        self.assertIn(['docker','rm','-f','stuck'], calls)
        self.assertNotIn(['docker','rm','-f','foreign'], calls)
        self.assertIn(['docker','volume','rm','second'], calls)
        self.assertIn(['docker','volume','rm','first'], calls)


if __name__ == '__main__': unittest.main()
