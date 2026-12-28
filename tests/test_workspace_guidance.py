"""Read only the selected worktree's ordinary guidance file."""

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from maple.agent import ControlRefused
from maple.workspace_guidance import MAX_GUIDANCE_BYTES, read_user_profile, read_workspace_guidance


class UserProfileReadTest(unittest.TestCase):
    def test_user_profile_uses_current_local_file_and_ignores_unsafe_paths(self):
        with tempfile.TemporaryDirectory() as root:
            home=Path(root).resolve()
            private=home/'private-workspace'
            self.assertIsNone(read_user_profile(private))
            private.mkdir()
            profile=private/'USER.md'
            profile.write_text('Use Ottawa for weather.', encoding='utf-8')
            self.assertEqual(read_user_profile(private),'Use Ottawa for weather.')
            profile.write_text('Use Montréal for weather.', encoding='utf-8')
            self.assertEqual(read_user_profile(private),'Use Montréal for weather.')
            profile.write_bytes(b'x'*4097)
            self.assertIsNone(read_user_profile(private))
            profile.unlink()
            other=home/'another-profile.md'
            other.write_text('Do not read this profile.', encoding='utf-8')
            profile.symlink_to(other)
            self.assertIsNone(read_user_profile(private))


class WorkspaceGuidanceTest(unittest.TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path=self.root/'AGENTS.md'

    def test_missing_current_and_changed_guidance(self):
        self.assertIsNone(read_workspace_guidance(self.root))
        self.path.write_text('First instruction Ω',encoding='utf-8')
        self.assertEqual(read_workspace_guidance(self.root),'First instruction Ω')
        self.path.write_text('Updated instruction',encoding='utf-8')
        self.assertEqual(read_workspace_guidance(self.root),'Updated instruction')

    def test_refuses_links_non_files_invalid_text_and_oversized_files(self):
        outside=self.root/'outside'; outside.write_text('other worktree')
        self.path.symlink_to(outside)
        with self.assertRaises(ControlRefused): read_workspace_guidance(self.root)
        self.path.unlink(); self.path.mkdir()
        with self.assertRaises(ControlRefused): read_workspace_guidance(self.root)
        self.path.rmdir(); self.path.write_bytes(b'\xff')
        with self.assertRaises(ControlRefused): read_workspace_guidance(self.root)
        self.path.write_bytes(b'x'*(MAX_GUIDANCE_BYTES+1))
        with self.assertRaises(ControlRefused): read_workspace_guidance(self.root)
        self.path.unlink(); os.link(outside,self.path)
        with self.assertRaises(ControlRefused): read_workspace_guidance(self.root)

    def test_refuses_a_symlink_in_the_worktree_path(self):
        (self.root/'real').mkdir(); (self.root/'alias').symlink_to(self.root/'real',target_is_directory=True)
        with self.assertRaises(ControlRefused): read_workspace_guidance(self.root/'alias')

    def test_refuses_a_file_changed_during_capture(self):
        self.path.write_text('original')
        original=os.read; changed=False
        def mutate(fd,size):
            nonlocal changed
            data=original(fd,size)
            if not changed:
                changed=True; self.path.write_text('different content')
            return data
        with patch('maple.workspace_guidance.os.read',side_effect=mutate), self.assertRaises(ControlRefused):
            read_workspace_guidance(self.root)
