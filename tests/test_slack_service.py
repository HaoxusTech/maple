"""Trusted Slack service credential and setup checks."""

import os
from pathlib import Path
import tempfile
import unittest

from maple.slack_service import SlackService, read_token


class SlackServiceTest(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(self.tmp) / 'credentials'; self.root.mkdir(mode=0o700)
        self.path = self.root / 'token'
        self.path.write_text('xoxb-fixture-secret\n'); self.path.chmod(0o600)

    def test_owner_only_file_is_loaded_and_wrong_type_is_rejected(self):
        self.assertEqual(read_token(self.path, 'xoxb-'), 'xoxb-fixture-secret')
        with self.assertRaises(ValueError): read_token(self.path, 'xapp-')
        with self.assertRaises(ValueError): read_token('relative', 'xoxb-')
        self.path.write_text('xoxb-fixture\nsecond-line')
        with self.assertRaises(ValueError): read_token(self.path, 'xoxb-')

    def test_shared_symlink_and_hardlink_files_are_rejected(self):
        self.path.chmod(0o644)
        with self.assertRaises(ValueError): read_token(self.path, 'xoxb-')
        self.path.chmod(0o600)
        symlink = self.root / 'symlink'; symlink.symlink_to(self.path)
        with self.assertRaises(OSError): read_token(symlink, 'xoxb-')
        hardlink = self.root / 'hardlink'; os.link(self.path, hardlink)
        with self.assertRaises(ValueError): read_token(self.path, 'xoxb-')

    def test_service_rejects_relative_worker_path(self):
        with self.assertRaises(ValueError):
            SlackService(None, None, None, bot_token='xoxb-fixture', team_id='T1', bot_id='B1',
                         principal='owner@example.org', worker_socket='relative.sock')


if __name__ == '__main__': unittest.main()
