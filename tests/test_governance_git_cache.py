"""Check exact Git acquisition in a trusted, repository-bound local cache."""

import asyncio
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from maple.audit_latch import AuditLatch
from maple.governance_git_cache import GitObjectCache, GitObjectCacheClient
from maple.governance_requirements_evidence import ApprovedRequirements
from maple.governance_requirements_snapshot import capture
from test_model_relay import Audit


class GitObjectCacheTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory())); self.source=self.root/'source'; self.source.mkdir()
        env={'PATH':'/usr/bin:/bin','HOME':str(self.root),'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null'}
        def git(*args):
            return subprocess.check_output(['/usr/bin/git','-C',str(self.source),'-c','user.name=Fixture',
                '-c','user.email=fixture@example.org','-c','commit.gpgsign=false',*args],env=env).decode().strip()
        git('init','-q'); (self.source/'AGENTS.md').write_text('Review all files.\n')
        (self.source/'policy').mkdir(); (self.source/'policy'/'rule.md').write_text('Fixture requirement.\n')
        git('add','--all'); git('commit','-qm','fixture')
        self.revision,self.tree=git('rev-parse','HEAD'),git('rev-parse','HEAD^{tree}')
        self.approval=ApprovedRequirements(42,'main',self.revision,self.tree,self.revision,7,(100,))
        self.audit_store=Audit(); self.audit=AuditLatch(self.audit_store)
        self.directory=self.root/'cache'; self.directory.mkdir(mode=0o700)
        self.cache=GitObjectCache(self.directory,self.audit,owner='fixture',repository='requirements',
            peer_uid=os.getuid(),reader_gid=os.getgid(),fixture_remote=self.source.as_uri(),allow_file_fixture=True)
        self.path=self.root/'cache.sock'; self.server=await self.cache.listen(self.path)

    async def asyncTearDown(self):
        self.server.close(); await self.server.wait_closed(); self.cache.close()

    async def test_authenticated_fetch_supplies_complete_verified_tree(self):
        await GitObjectCacheClient(self.path,peer_uid=os.getuid()).ensure(self.revision,self.revision)
        snapshot=await asyncio.to_thread(capture,self.cache.repo,self.approval)
        self.assertEqual({entry.path for entry in snapshot.files},{'AGENTS.md','policy/rule.md'})
        self.assertIn('requirements_git_fetch_complete',[kind for kind,_ in self.audit_store.rows])
        self.assertEqual(self.cache.repo.stat().st_gid,os.getgid())

    async def test_prepare_creates_an_identity_bound_bare_cache_before_fetch(self):
        await self.cache.prepare()
        self.assertTrue(self.cache.repo.is_dir())
        self.assertEqual(await self.cache._git('-C',str(self.cache.repo),'rev-parse','--is-bare-repository',capture=True),
                         b'true\n')
        marker=self.cache.marker.read_bytes()
        await self.cache.prepare()
        self.assertEqual(self.cache.marker.read_bytes(),marker)
        self.assertEqual([kind for kind,_ in self.audit_store.rows],
                         ['requirements_git_prepare_intent','requirements_git_prepare_complete']*2)
        await GitObjectCacheClient(self.path,peer_uid=os.getuid()).ensure(self.revision,self.revision)
        snapshot=await asyncio.to_thread(capture,self.cache.repo,self.approval)
        self.assertEqual({entry.path for entry in snapshot.files},{'AGENTS.md','policy/rule.md'})

    async def test_prepare_refuses_partial_or_differently_bound_cache(self):
        self.cache.repo.mkdir()
        with self.assertRaises(ValueError): await self.cache.prepare()
        self.assertIn('requirements_git_prepare_failure',[kind for kind,_ in self.audit_store.rows])
        self.cache.repo.rmdir()
        await self.cache.prepare(); self.cache.close()
        self.cache=GitObjectCache(self.directory,self.audit,owner='different',repository='requirements',
            peer_uid=os.getuid(),reader_gid=os.getgid(),fixture_remote=self.source.as_uri(),allow_file_fixture=True)
        with self.assertRaises(ValueError): await self.cache.prepare()
        self.cache.close()
        with self.assertRaises(OSError): await self.cache.prepare()

    async def test_missing_or_invalid_object_never_reports_success(self):
        for revision in ('not-a-sha','f'*40):
            with self.subTest(revision=revision),self.assertRaises(ValueError):
                await GitObjectCacheClient(self.path,peer_uid=os.getuid()).ensure(revision,self.revision)
        self.assertFalse(any(kind=='requirements_git_fetch_complete' for kind,_ in self.audit_store.rows))

    async def test_untrusted_client_and_server_are_rejected(self):
        other=self.root/'other.sock'
        self.cache.peer_uid=os.getuid()+1
        with self.assertRaises((ValueError,EOFError,ConnectionError,OSError)):
            await GitObjectCacheClient(self.path,peer_uid=os.getuid()).ensure(self.revision,self.revision)
        self.assertFalse(self.cache.repo.exists())
        self.cache.peer_uid=os.getuid()
        with self.assertRaises(ValueError):
            await GitObjectCacheClient(self.path,peer_uid=os.getuid()+1).ensure(self.revision,self.revision)
        self.assertFalse(self.cache.repo.exists())

    async def test_restart_preserves_cache_and_rejects_changed_identity(self):
        await self.cache.ensure(self.revision,self.revision); self.cache.close()
        self.cache=GitObjectCache(self.directory,self.audit,owner='fixture',repository='requirements',
            peer_uid=os.getuid(),reader_gid=os.getgid(),fixture_remote=self.source.as_uri(),allow_file_fixture=True)
        await self.cache.ensure(self.revision,self.revision); self.cache.close()
        self.cache=GitObjectCache(self.directory,self.audit,owner='different',repository='requirements',
            peer_uid=os.getuid(),reader_gid=os.getgid(),fixture_remote=self.source.as_uri(),allow_file_fixture=True)
        with self.assertRaises(ValueError): await self.cache.ensure(self.revision,self.revision)

    @unittest.skipUnless(os.getuid()==0,'requires root to exercise a separate UID')
    async def test_checkbox_uid_fetches_and_captures_only_with_explicit_foreign_owner_trust(self):
        await self.cache.ensure(self.revision,self.revision)
        self.cache.peer_uid=10002
        # Permit traversal as a stand-in for a separately mounted cache. The
        # production deployment must supply an actual read-only bind mount.
        os.chmod(self.root,0o711); os.chmod(self.directory,0o711)
        child='''
import asyncio, os, sys
from maple.governance_git_cache import GitObjectCacheClient
from maple.governance_requirements_evidence import ApprovedRequirements
from maple.governance_requirements_snapshot import capture
from maple.rules_snapshot import RulesUnavailable
async def main():
    path,repo,revision,tree=sys.argv[1:]
    assert os.getuid()==10002
    await GitObjectCacheClient(path,peer_uid=0).ensure(revision,revision)
    approval=ApprovedRequirements(42,'main',revision,tree,revision,7,(100,))
    try: capture(repo,approval)
    except RulesUnavailable: pass
    else: raise AssertionError('foreign owner was trusted without opt-in')
    result=capture(repo,approval,trusted_foreign_owner=True)
    assert {item.path for item in result.files}=={'AGENTS.md','policy/rule.md'}
asyncio.run(main())
'''
        def demote():
            os.setgroups([]); os.setgid(os.getgid()); os.setuid(10002)
        process=await asyncio.create_subprocess_exec(sys.executable,'-c',child,str(self.path),str(self.cache.repo),
            self.revision,self.tree,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,preexec_fn=demote)
        stdout,stderr=await asyncio.wait_for(process.communicate(),20)
        self.assertEqual(process.returncode,0,(stdout,stderr))


if __name__=='__main__': unittest.main()
