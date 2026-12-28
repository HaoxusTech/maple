"""First-party checks for exact, bounded Git-object extension export."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zlib

from maple.extension_export import ExtensionExportError, export_extension


class ExtensionExportTest(unittest.TestCase):
    def setUp(self):
        self.tmp=self.enterContext(tempfile.TemporaryDirectory()); root=Path(self.tmp)
        self.repo=root/'repo'; self.repo.mkdir(); self.destination=root/'export'
        self.env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C.UTF-8',
                  'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null','GIT_CONFIG_SYSTEM':'/dev/null'}
        self.git('init','-q')

    def git(self,*args):
        return subprocess.run(['/usr/bin/git','-C',str(self.repo),*args],env=self.env,check=True,
                              stdout=subprocess.PIPE,stderr=subprocess.PIPE).stdout.decode().strip()

    def write(self,path,content):
        target=self.repo/path; target.parent.mkdir(parents=True,exist_ok=True); target.write_bytes(content)

    def commit(self):
        self.git('add','-A')
        self.git('-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-q','-m','fixture')
        return self.git('rev-parse','HEAD')

    def test_committed_tree_ignores_dirty_untracked_and_export_attributes(self):
        self.write('.gitattributes',b'persona/SOUL.md export-ignore\n')
        self.write('persona/SOUL.md','original Ω\n'.encode('utf-8'))
        self.write('scripts/tool.sh',b'#!/bin/sh\n'); (self.repo/'scripts/tool.sh').chmod(0o755)
        revision=self.commit(); self.write('persona/SOUL.md',b'dirty'); self.write('untracked',b'ignored')
        exported=export_extension(self.repo,revision,self.destination)
        self.assertEqual((self.destination/'persona/SOUL.md').read_text(),'original Ω\n')
        self.assertTrue((self.destination/'scripts/tool.sh').stat().st_mode & 0o100)
        self.assertFalse((self.destination/'untracked').exists()); self.assertFalse((self.destination/'.git').exists())
        self.assertIn('persona/SOUL.md',[path for path,_ in exported.files])

    def test_symlink_and_nested_submodule_are_rejected_before_writes(self):
        self.write('ordinary',b'content'); (self.repo/'link').symlink_to('ordinary'); revision=self.commit()
        with self.assertRaises(ExtensionExportError): export_extension(self.repo,revision,self.destination)
        self.assertEqual(list(self.destination.iterdir()),[])
        (self.repo/'link').unlink(); self.git('add','-A')
        self.git('update-index','--add','--cacheinfo','160000,'+revision+',nested')
        self.git('-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-q','-m','gitlink')
        revision=self.git('rev-parse','HEAD')
        with self.assertRaises(ExtensionExportError): export_extension(self.repo,revision,self.destination)
        self.assertEqual(list(self.destination.iterdir()),[])

    def test_corrupt_blob_and_limits_leave_destination_empty(self):
        self.write('one',b'content'); revision=self.commit()
        with patch('maple.extension_export._FILE_LIMIT',3):
            with self.assertRaises(ExtensionExportError): export_extension(self.repo,revision,self.destination)
        self.assertEqual(list(self.destination.iterdir()),[])
        blob=self.git('rev-parse',revision+':one'); object_path=self.repo/'.git/objects'/blob[:2]/blob[2:]
        object_path.chmod(0o600); object_path.write_bytes(zlib.compress(b'blob 7\0changed'))
        with self.assertRaises(ExtensionExportError): export_extension(self.repo,revision,self.destination)
        self.assertEqual(list(self.destination.iterdir()),[])

    def test_existing_destination_is_not_overwritten(self):
        self.write('one',b'content'); revision=self.commit(); self.destination.mkdir(mode=0o700)
        (self.destination/'sentinel').write_bytes(b'keep')
        with self.assertRaises(ExtensionExportError): export_extension(self.repo,revision,self.destination)
        self.assertEqual((self.destination/'sentinel').read_bytes(),b'keep')

    def test_partial_write_failure_requires_reconciliation(self):
        self.write('one',b'content'); revision=self.commit()
        with patch('maple.extension_export.os.fsync',side_effect=OSError('fixture failure')):
            with self.assertRaises(OSError): export_extension(self.repo,revision,self.destination)
        self.assertEqual((self.destination/'one').read_bytes(),b'content')
        with self.assertRaises(ExtensionExportError): export_extension(self.repo,revision,self.destination)
