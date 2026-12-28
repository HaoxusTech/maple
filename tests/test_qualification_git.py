"""Verify qualification citations against real, disposable Git repositories."""

import asyncio
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from maple.local_git_repository import TrustedGitRepository
from scripts.qualification_git import LocalEvidenceError, _main, _text
from scripts import qualification_audit as checker


@unittest.skipUnless(os.name=='posix','The trusted local Git path requires POSIX')
class QualificationGitTest(unittest.TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.repos={}; self.work={}
        for name in ('workspace','skills'):
            repo=self.root/(name+'.git'); work=self.root/name
            self.git(self.root,'init','--quiet','--bare','--initial-branch=main',str(repo))
            repo.chmod(0o700)
            self.git(self.root,'clone','--quiet',str(repo),str(work))
            self.git(work,'config','user.name','Fixture'); self.git(work,'config','user.email','fixture@example.org')
            path=('skills/example/SKILL.md' if name=='skills' else 'rules.md')
            self.write(work,path,'Original synthetic text\n')
            self.git(work,'add','.'); self.git(work,'commit','--quiet','-m','Initial fixture')
            self.git(work,'push','--quiet','origin','HEAD:refs/heads/main')
            self.repos[name]=repo;self.work[name]=work

    def reader(self,name):
        return TrustedGitRepository(self.repos[name])

    def git(self,cwd,*args):
        return subprocess.check_output(['git','-C',str(cwd),*args],stderr=subprocess.DEVNULL).decode().strip()

    def write(self,root,path,text):
        file=root/path;file.parent.mkdir(parents=True,exist_ok=True);file.write_text(text,encoding='utf-8')

    def commit(self,name,ref):
        work=self.work[name];self.git(work,'add','.');self.git(work,'commit','--quiet','-m','Synthetic change')
        self.git(work,'push','--quiet','origin','HEAD:'+ref)

    def test_skill_revision_reference_checks_real_git_content_and_identity(self):
        revision = _main(self.reader('skills'))
        path = 'skills/example/SKILL.md'
        reference = f'skills {revision}:{path}'
        config = SimpleNamespace(skills_name='skills', skills_git=str(self.repos['skills']),
                                 repository_owner_uid=os.getuid())
        workspace = self.reader('workspace')
        with patch('maple.local_git_repository.os.statvfs', return_value=SimpleNamespace(f_flag=os.ST_RDONLY)):
            result = checker.resolve_git_skill_reference(
                config, workspace, reference,
                [{'command': f'cat {path}', 'aggregatedOutput': 'Original synthetic text\n'}])
            self.assertEqual(result['source'], 'skills_git')
            self.assertTrue(result['read_during_story'])
            self.assertEqual(result['approval'], 'not established')
            self.assertFalse(checker.resolve_git_skill_reference(
                config, workspace, reference,
                [{'command': f'cat {path}', 'aggregatedOutput': 'different'}])['read_during_story'])
            for bad in (reference.replace(revision, '0' * 40),
                        reference.replace(path, 'skills/missing/SKILL.md'),
                        reference.replace(path, 'skills/../SKILL.md'),
                        reference.replace('skills ', 'other ', 1)):
                with self.subTest(reference=bad), self.assertRaises(ValueError):
                    checker.resolve_git_skill_reference(config, workspace, bad, [])
            config.skills_git = str(self.repos['workspace'])
            with self.assertRaises(ValueError):
                checker.resolve_git_skill_reference(config, workspace, reference, [])

    def test_workspace_reference_cannot_name_a_different_commit(self):
        path = 'docs/market/fixture.md'
        self.write(self.work['workspace'], path, 'Published research note.\n')
        self.commit('workspace', 'refs/heads/main')
        workspace = {'head': _main(self.reader('workspace')), 'path': path, 'passed': True}
        config = SimpleNamespace(skills_name='skills')
        def resolve(reference):
            note = {'decisions': [{'evidence': [reference]}]}
            return asyncio.run(checker.resolve_references(
                None, None, note, {}, None, None, None, workspace, {}, [], {},
                self.reader('workspace'), config))
        valid = f"workspace {workspace['head']}:{workspace['path']}"
        self.assertEqual(resolve(valid)[0], [valid])
        with self.assertRaises(ValueError):
            resolve(f"workspace {'0' * 40}:{workspace['path']}")

    def test_git_evidence_refuses_binary_and_symbolic_entries(self):
        workspace = self.work['workspace']
        (workspace / 'binary.md').write_bytes(b'fixture\0binary')
        (workspace / 'linked.md').symlink_to('rules.md')
        self.commit('workspace', 'refs/heads/main')
        reader = self.reader('workspace')
        revision = _main(reader)
        for path in ('binary.md', 'linked.md'):
            with self.subTest(path=path), self.assertRaises(LocalEvidenceError):
                _text(reader, revision, path)
