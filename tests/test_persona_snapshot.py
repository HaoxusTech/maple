"""Capture pinned persona files without trusting a mutable checkout."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import zlib

from maple.persona_snapshot import PersonaUnavailable, capture_persona


class PersonaSnapshotTest(unittest.TestCase):
    def setUp(self):
        self.tmp=self.enterContext(tempfile.TemporaryDirectory()); self.root=Path(self.tmp)/'extension'; self.root.mkdir()
        self.env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C.UTF-8',
                  'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null','GIT_CONFIG_SYSTEM':'/dev/null'}
        self.git('init','-q')

    def git(self,*args):
        return subprocess.run(['/usr/bin/git','-C',str(self.root),*args],env=self.env,check=True,
                              stdout=subprocess.PIPE,stderr=subprocess.PIPE).stdout.decode().strip()

    def write(self,path,content):
        target=self.root/path; target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes(content)

    def commit(self):
        self.git('add','-A')
        self.git('-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-q','-m','fixture')
        return self.git('rev-parse','HEAD')

    def test_exact_pin_ignores_dirty_files_new_commit_and_git_replace(self):
        self.write('persona/SOUL.md',b'Original persona\n')
        self.write('persona/sops/style.md',b'Original style\n')
        original=self.commit()
        self.write('persona/SOUL.md',b'New committed persona\n'); replacement=self.commit()
        self.write('persona/sops/style.md',b'dirty style\n')
        self.git('replace',original,replacement)
        snapshot=capture_persona(self.root,original)
        self.assertEqual(snapshot.revision,original)
        self.assertEqual(snapshot.soul,'Original persona\n')
        self.assertEqual(snapshot.sops,(('style.md','Original style\n'),))
        self.assertEqual([path for path,_ in snapshot.blobs],['persona/SOUL.md','persona/sops/style.md'])

    def test_symlink_persona_or_soul_is_rejected(self):
        self.write('outside.md',b'not a persona')
        (self.root/'persona').symlink_to('outside.md')
        revision=self.commit()
        with self.assertRaises(PersonaUnavailable): capture_persona(self.root,revision)
        (self.root/'persona').unlink(); (self.root/'persona').mkdir()
        (self.root/'persona'/'SOUL.md').symlink_to('../outside.md')
        revision=self.commit()
        with self.assertRaises(PersonaUnavailable): capture_persona(self.root,revision)

    def test_nested_or_native_context_sops_are_rejected(self):
        self.write('persona/SOUL.md',b'persona')
        self.write('persona/sops/nested/file.md',b'nested'); revision=self.commit()
        with self.assertRaises(PersonaUnavailable): capture_persona(self.root,revision)
        (self.root/'persona/sops/nested/file.md').unlink(); (self.root/'persona/sops/nested').rmdir()
        self.write('persona/sops/AGENTS.md',b'context'); revision=self.commit()
        with self.assertRaises(PersonaUnavailable): capture_persona(self.root,revision)

    def test_oversize_invalid_utf8_and_empty_soul_are_rejected(self):
        for value in (b'x'*(16*1024+1),b'\xff',b'   '):
            self.write('persona/SOUL.md',value); revision=self.commit()
            with self.assertRaises(PersonaUnavailable): capture_persona(self.root,revision)

    def test_requires_full_commit_and_absolute_repository(self):
        self.write('persona/SOUL.md',b'persona'); revision=self.commit()
        for repo,pin in ((self.root,revision[:12]),(Path('relative'),revision),(self.root,'HEAD')):
            with self.assertRaises(PersonaUnavailable): capture_persona(repo,pin)

    def test_total_sop_limit_and_symlink_are_rejected(self):
        self.write('persona/SOUL.md',b'persona')
        for name in ('one.md','two.md','three.md'): self.write('persona/sops/'+name,b'x'*(12*1024))
        revision=self.commit()
        with self.assertRaises(PersonaUnavailable): capture_persona(self.root,revision)
        for name in ('one.md','two.md','three.md'): (self.root/'persona/sops'/name).unlink()
        (self.root/'persona/sops/link.md').symlink_to('../SOUL.md'); revision=self.commit()
        with self.assertRaises(PersonaUnavailable): capture_persona(self.root,revision)

    def test_corrupted_git_blob_is_rejected(self):
        self.write('persona/SOUL.md',b'persona'); revision=self.commit()
        blob=self.git('rev-parse',revision+':persona/SOUL.md')
        object_path=self.root/'.git/objects'/blob[:2]/blob[2:]
        object_path.chmod(0o600)
        object_path.write_bytes(zlib.compress(b'blob 7\0changed'))
        with self.assertRaises(PersonaUnavailable): capture_persona(self.root,revision)

    def test_missing_object_is_not_lazily_fetched(self):
        self.write('persona/SOUL.md',b'persona'); revision=self.commit()
        blob=self.git('rev-parse',revision+':persona/SOUL.md')
        remote=Path(self.tmp)/'remote.git'
        self.git('clone','--bare','-q',str(self.root),str(remote))
        self.git('config','remote.origin.url',remote.as_uri())
        self.git('config','remote.origin.promisor','true')
        self.git('config','remote.origin.partialclonefilter','blob:none')
        self.git('config','extensions.partialClone','origin')
        object_path=self.root/'.git/objects'/blob[:2]/blob[2:]; object_path.unlink()
        with self.assertRaises(PersonaUnavailable): capture_persona(self.root,revision)
        self.assertFalse(object_path.exists())
        self.assertEqual(list((self.root/'.git/objects/pack').glob('*.pack')),[])
