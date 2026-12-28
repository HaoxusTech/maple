"""Cron startup preserves the worker's authorized socket group."""

import os
from pathlib import Path
import tempfile
import time
import unittest

from scripts.run_mapped_worker import _prepare_cron


class MappedCronSetupTest(unittest.TestCase):
    def setUp(self):
        self.tmp=self.enterContext(tempfile.TemporaryDirectory()); root=Path(self.tmp)
        self.group=root/'group'; self.group.write_text('root:x:0:\nusers:x:100:alice\n',encoding='utf-8')
        self.spool=root/'spool'; self.spool.mkdir()

    def test_root_is_added_to_a_dedicated_socket_group_and_setup_is_idempotent(self):
        _prepare_cron(self.group,self.spool,10010)
        text=self.group.read_text(encoding='utf-8')
        self.assertIn('maple-socket-10010:x:10010:root\n',text)
        self.assertLess(self.spool.stat().st_mtime,time.time()-3)
        _prepare_cron(self.group,self.spool,10010)
        self.assertEqual(self.group.read_text(encoding='utf-8'),text)

    def test_existing_group_gets_root_without_losing_members(self):
        self.group.write_text('root:x:0:\nrelay:x:10010:alice,bob\n',encoding='utf-8')
        _prepare_cron(self.group,self.spool,10010)
        self.assertIn('relay:x:10010:alice,bob,root\n',self.group.read_text(encoding='utf-8'))

    def test_ambiguous_or_unsafe_group_file_is_refused(self):
        self.group.write_text('a:x:10010:\nb:x:10010:\n',encoding='utf-8')
        with self.assertRaises(ValueError): _prepare_cron(self.group,self.spool,10010)
        self.group.write_text('root:x:0:\n',encoding='utf-8'); self.group.chmod(0o666)
        with self.assertRaises(ValueError): _prepare_cron(self.group,self.spool,10010)
