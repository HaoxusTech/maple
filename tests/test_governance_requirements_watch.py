"""Whole-tree refresh rejects changes and keeps each decision pinned."""

import asyncio
from dataclasses import replace
import os
import subprocess
import unittest

from maple.governance_git_cache import GitObjectCache, GitObjectCacheClient
from maple.governance_requirements_watch import PullingRequirements, WholeRequirementsReader
from maple.rules_snapshot import RulesUnavailable
from test_governance_git_cache import GitObjectCacheTest


class Source:
    def __init__(self): self.version=0
    async def generation(self): return self.version


class Evidence:
    def __init__(self,source,audit,approval):
        self.source,self.audit,self.approval=source,audit,approval
        self.calls=0; self.change_after=None
    async def load_current(self):
        self.calls+=1
        if self.change_after == self.calls:
            return replace(self.approval,revision='f'*40)
        return self.approval


class RefreshTest(GitObjectCacheTest):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.source_signal=Source()
        self.evidence=Evidence(self.source_signal,self.audit,self.approval)
        self.client=GitObjectCacheClient(self.path,peer_uid=os.getuid())
        self.reader=WholeRequirementsReader(self.evidence,self.client,self.cache.repo,self.audit)

    async def test_refresh_rechecks_approval_after_fetch(self):
        self.evidence.change_after=2
        with self.assertRaises(RulesUnavailable): await self.reader.load_current()
        self.assertIn('governance_requirements_capture_failure',[kind for kind,_ in self.audit_store.rows])

    async def test_notification_invalidates_until_verified_and_old_snapshot_stays_pinned(self):
        watcher=PullingRequirements(self.reader,self.audit,interval=5,notification_interval=.01)
        stop,ready=asyncio.Event(),asyncio.Event()
        task=asyncio.create_task(watcher.run(stop,ready=ready))
        try:
            await asyncio.wait_for(ready.wait(),5)
            previous=await watcher.load_current()
            self.assertEqual(previous.approval.revision,self.revision)
            (self.source/'policy'/'rule.md').write_text('Updated fixture requirement.\n')
            env={'PATH':'/usr/bin:/bin','HOME':str(self.root),'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null'}
            def git(*args):
                return subprocess.check_output(['/usr/bin/git','-C',str(self.source),'-c','user.name=Fixture',
                    '-c','user.email=fixture@example.org','-c','commit.gpgsign=false',*args],env=env).decode().strip()
            git('add','--all'); git('commit','-qm','updated fixture')
            revision,tree=git('rev-parse','HEAD'),git('rev-parse','HEAD^{tree}')
            self.evidence.approval=replace(self.approval,revision=revision,tree=tree,reviewed_head=revision)
            self.source_signal.version+=1
            with self.assertRaises(RulesUnavailable): await watcher.load_current()
            for _ in range(500):
                if watcher.generation==1 and watcher.snapshot is not None: break
                await asyncio.sleep(.01)
            current=await watcher.load_current()
            self.assertEqual(current.approval.revision,revision)
            self.assertIsNot(previous,current)
            self.assertNotEqual(previous.files,current.files)
            self.assertEqual(previous.approval.revision,self.revision)
        finally:
            stop.set(); await asyncio.wait_for(task,5)
        with self.assertRaises(RulesUnavailable): await watcher.load_current()

    async def test_failed_refresh_invalidates_instead_of_serving_stale_rules(self):
        watcher=PullingRequirements(self.reader,self.audit,interval=5,notification_interval=.01)
        stop,ready=asyncio.Event(),asyncio.Event()
        task=asyncio.create_task(watcher.run(stop,ready=ready))
        try:
            await asyncio.wait_for(ready.wait(),5)
            self.evidence.approval=replace(self.approval,revision='f'*40)
            self.source_signal.version+=1
            with self.assertRaises(RulesUnavailable): await watcher.load_current()
            for _ in range(500):
                if any(kind=='governance_requirements_refresh_failure' for kind,_ in self.audit_store.rows): break
                await asyncio.sleep(.01)
            self.assertFalse(ready.is_set())
            with self.assertRaises(RulesUnavailable): await watcher.load_current()
        finally:
            stop.set(); await asyncio.wait_for(task,5)

    async def test_requests_wait_for_periodic_verification_without_serving_stale_rules(self):
        original=self.reader.load_current
        entered,release=asyncio.Event(),asyncio.Event()
        block=False
        async def delayed():
            if block:
                entered.set(); await release.wait()
            return await original()
        self.reader.load_current=delayed
        watcher=PullingRequirements(self.reader,self.audit,interval=.1,notification_interval=.01)
        stop,ready=asyncio.Event(),asyncio.Event()
        task=asyncio.create_task(watcher.run(stop,ready=ready))
        pending=None
        try:
            await asyncio.wait_for(ready.wait(),5)
            previous=await watcher.load_current(); block=True
            await asyncio.wait_for(entered.wait(),5)
            pending=asyncio.create_task(watcher.load_current())
            cancelled=asyncio.create_task(watcher.load_current())
            await asyncio.sleep(.02)
            self.assertFalse(pending.done())
            self.assertIsNone(watcher.snapshot)
            cancelled.cancel()
            with self.assertRaises(asyncio.CancelledError): await cancelled
            self.assertFalse(pending.done())
            release.set()
            current=await asyncio.wait_for(pending,5)
            self.assertEqual(current.approval,previous.approval)
        finally:
            release.set(); stop.set(); await asyncio.wait_for(task,5)
            if pending is not None: await asyncio.gather(pending,return_exceptions=True)

    async def test_failed_inflight_verification_releases_waiters_with_no_snapshot(self):
        original=self.reader.load_current
        entered,release=asyncio.Event(),asyncio.Event()
        block=False
        async def failing():
            if block:
                entered.set(); await release.wait(); raise ValueError('fixture failure')
            return await original()
        self.reader.load_current=failing
        watcher=PullingRequirements(self.reader,self.audit,interval=.1,notification_interval=.01)
        stop,ready=asyncio.Event(),asyncio.Event()
        task=asyncio.create_task(watcher.run(stop,ready=ready))
        pending=None
        try:
            await asyncio.wait_for(ready.wait(),5); block=True
            await asyncio.wait_for(entered.wait(),5)
            pending=asyncio.create_task(watcher.load_current())
            await asyncio.sleep(.02)
            self.assertFalse(pending.done())
            release.set()
            with self.assertRaises(RulesUnavailable): await asyncio.wait_for(pending,5)
            self.assertIsNone(watcher.snapshot)
        finally:
            release.set(); stop.set(); await asyncio.wait_for(task,5)
            if pending is not None: await asyncio.gather(pending,return_exceptions=True)

    async def test_local_fixture_requires_explicit_opt_in(self):
        with self.assertRaises(ValueError):
            GitObjectCache(self.directory,self.audit,owner='fixture',repository='requirements',
                peer_uid=os.getuid(),reader_gid=os.getgid(),fixture_remote=self.source.as_uri())

    async def test_notification_during_activation_refuses_the_old_generation(self):
        original=self.audit_store.record
        async def record(kind,raw):
            if kind=='governance_requirements_refresh' and self.source_signal.version==0:
                self.source_signal.version=1
            await original(kind,raw)
        self.audit_store.record=record
        watcher=PullingRequirements(self.reader,self.audit,interval=5,notification_interval=.01)
        stop,ready=asyncio.Event(),asyncio.Event()
        task=asyncio.create_task(watcher.run(stop,ready=ready))
        try:
            await asyncio.wait_for(ready.wait(),5)
            self.assertEqual(watcher.generation,1)
            self.assertIn('governance_requirements_refresh_failure',[kind for kind,_ in self.audit_store.rows])
        finally:
            stop.set(); await asyncio.wait_for(task,5)

    async def test_snapshot_waits_for_refresh_audit_before_becoming_available(self):
        original=self.audit_store.record
        entered,release=asyncio.Event(),asyncio.Event()
        async def delayed(kind,raw):
            if kind=='governance_requirements_refresh':
                entered.set(); await release.wait()
            await original(kind,raw)
        self.audit_store.record=delayed
        watcher=PullingRequirements(self.reader,self.audit,interval=5,notification_interval=.01)
        stop,ready=asyncio.Event(),asyncio.Event(); task=asyncio.create_task(watcher.run(stop,ready=ready))
        pending=None
        try:
            await asyncio.wait_for(entered.wait(),5)
            pending=asyncio.create_task(watcher.load_current())
            await asyncio.sleep(.02)
            self.assertFalse(ready.is_set())
            self.assertIsNone(watcher.snapshot)
            self.assertFalse(pending.done())
            release.set()
            result=await asyncio.wait_for(pending,5)
            self.assertEqual(result.approval.revision,self.revision)
            self.assertIn('governance_requirements_refresh',[kind for kind,_ in self.audit_store.rows])
        finally:
            release.set(); stop.set(); await asyncio.wait_for(task,5)
            if pending is not None: await asyncio.gather(pending,return_exceptions=True)

    async def test_failed_refresh_audit_never_exposes_snapshot(self):
        original=self.audit_store.record
        async def failing(kind,raw):
            if kind=='governance_requirements_refresh': raise OSError('audit unavailable')
            await original(kind,raw)
        self.audit_store.record=failing
        watcher=PullingRequirements(self.reader,self.audit,interval=5,notification_interval=.01)
        stop,ready=asyncio.Event(),asyncio.Event(); task=asyncio.create_task(watcher.run(stop,ready=ready))
        try:
            with self.assertRaises(OSError): await asyncio.wait_for(task,5)
            self.assertFalse(ready.is_set())
            self.assertIsNone(watcher.snapshot)
            with self.assertRaises(RulesUnavailable): await asyncio.wait_for(watcher.load_current(),5)
        finally:
            stop.set()


if __name__=='__main__': unittest.main()
