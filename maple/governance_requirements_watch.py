"""Pull, verify and atomically expose whole governance-requirements snapshots."""

import asyncio
import json
import math
from pathlib import Path
import time

from .governance_requirements_evidence import ApprovedRequirements
from .governance_requirements_snapshot import RequirementsSnapshot, capture
from .local_git_repository import ReadOnlyGitRepository, TrustedGitRepository
from .local_requirements_evidence import _refs, verify_local_requirements
from .local_requirements_identity import TrustedRulesBootstrap
from .rules_snapshot import RulesUnavailable


class WholeRequirementsReader:
    """Bind reviewed metadata to independently hashed Git objects."""

    def __init__(self,evidence,cache,repository,audit,*,trusted_foreign_owner=False):
        path=Path(repository)
        if (getattr(evidence,'audit',None) is not audit or not callable(getattr(evidence,'load_current',None))
                or not callable(getattr(getattr(evidence,'source',None),'generation',None))
                or not callable(getattr(cache,'ensure',None)) or not callable(getattr(audit,'record',None))
                or not path.is_absolute() or '..' in path.parts or type(trusted_foreign_owner) is not bool):
            raise ValueError('Trusted requirements evidence, cache and audit are required')
        self.evidence,self.cache,self.repository,self.audit=evidence,cache,path,audit
        self.source=evidence.source
        self.trusted_foreign_owner=trusted_foreign_owner
        self.lock=asyncio.Lock()

    async def load_current(self):
        async with self.lock:
            try:
                before=await self.evidence.load_current()
                if not isinstance(before,ApprovedRequirements): raise ValueError('Approval evidence is invalid')
                await self.cache.ensure(before.revision,before.reviewed_head)
                snapshot=await asyncio.to_thread(capture,self.repository,before,
                                                 trusted_foreign_owner=self.trusted_foreign_owner)
                after=await self.evidence.load_current()
                if before!=after: raise ValueError('Approved requirements changed during capture')
                await self.audit.record('governance_requirements_captured',json.dumps({
                    'repository_id':before.repository_id,'revision':before.revision,'tree':before.tree,
                    'manifest_sha256':snapshot.manifest_sha256,'files':len(snapshot.files)},
                    ensure_ascii=True,separators=(',',':')).encode())
                return snapshot
            except asyncio.CancelledError:
                raise
            except Exception as error:
                await self.audit.record('governance_requirements_capture_failure',json.dumps(
                    {'type':type(error).__name__},ensure_ascii=True).encode())
                raise RulesUnavailable('Whole requirements could not be captured') from None


class LocalRequirementsReader:
    """Capture a local rules tree only after its approval chain verifies."""

    def __init__(self, repository, lookup, bootstrap, audit, *, inkbox_uid, allow_same_owner_fixture=False):
        if (not isinstance(repository, TrustedGitRepository) or not isinstance(bootstrap, TrustedRulesBootstrap)
                or not callable(getattr(lookup, 'read', None)) or not callable(getattr(audit, 'record', None))
                or type(inkbox_uid) is not int or inkbox_uid < 0 or type(allow_same_owner_fixture) is not bool
                or not isinstance(repository, ReadOnlyGitRepository) and not allow_same_owner_fixture):
            raise ValueError('A trusted local repository, approval reader, bootstrap and audit are required')
        self.repository, self.lookup, self.bootstrap, self.audit = repository, lookup, bootstrap, audit
        self.inkbox_uid = inkbox_uid
        self.source = self
        self.lock = asyncio.Lock()

    async def generation(self):
        main, marker = await asyncio.to_thread(_refs, self.repository)
        return main + ':' + (marker or '-')

    async def load_current(self):
        async with self.lock:
            try:
                before = await self.generation()
                approval = await verify_local_requirements(self.repository, self.lookup, bootstrap=self.bootstrap,
                                                           inkbox_uid=self.inkbox_uid)
                snapshot = await asyncio.to_thread(capture, self.repository.repository, approval,
                    trusted_foreign_owner=isinstance(self.repository, ReadOnlyGitRepository))
                if await self.generation() != before:
                    raise ValueError('Approved requirements changed during capture')
                await self.audit.record('governance_requirements_captured', json.dumps({
                    'repository': approval.repository, 'revision': approval.revision, 'tree': approval.tree,
                    'manifest_sha256': snapshot.manifest_sha256, 'files': len(snapshot.files)},
                    ensure_ascii=True, separators=(',', ':')).encode())
                return snapshot
            except asyncio.CancelledError:
                raise
            except Exception as error:
                await self.audit.record('governance_requirements_capture_failure', json.dumps(
                    {'type': type(error).__name__}, ensure_ascii=True).encode())
                raise RulesUnavailable('Whole local requirements could not be captured') from None


class PullingRequirements:
    """Expose a current snapshot only while approval and notification agree."""

    def __init__(self,reader,audit,*,interval=30.0,notification_interval=1.0):
        if (not isinstance(reader,(WholeRequirementsReader,LocalRequirementsReader)) or reader.audit is not audit
                or type(interval) not in (int,float) or not math.isfinite(interval) or interval<=0
                or type(notification_interval) not in (int,float) or not math.isfinite(notification_interval)
                or not 0<notification_interval<=interval):
            raise ValueError('Requirements reader, audit and positive intervals are required')
        self.reader,self.audit=reader,audit
        self.interval,self.notification_interval=interval,notification_interval
        self.snapshot,self.generation,self.expiry,self.started=None,None,0,False
        self.refresh_complete=asyncio.Event()
        self.refresh_complete.set()
        self.wake_requested=asyncio.Event()

    def wake(self):
        """Request an early verified pull; the signal is not approval evidence."""
        self.wake_requested.set()

    async def load_current(self):
        # Do not serve an old tree while its replacement is being verified.
        # Wait for the in-flight verification instead of refusing requests
        # merely because a periodic refresh is in progress.
        await self.refresh_complete.wait()
        snapshot,generation=self.snapshot,self.generation
        if snapshot is None or time.monotonic()>=self.expiry:
            raise RulesUnavailable('Current requirements are unavailable')
        try: observed=await self.reader.source.generation()
        except Exception:
            self.snapshot=None
            raise RulesUnavailable('Requirements notification is unavailable') from None
        if (self.snapshot is not snapshot or observed!=generation or time.monotonic()>=self.expiry):
            if self.snapshot is snapshot: self.snapshot=None
            raise RulesUnavailable('Requirements changed or expired')
        return snapshot

    async def run(self,stop,*,ready=None):
        if self.started or not isinstance(stop,asyncio.Event) or (ready is not None and not isinstance(ready,asyncio.Event)):
            raise ValueError('Fresh watcher and lifecycle events required')
        self.started=True; next_pull=0.0
        try:
            while not stop.is_set():
                refreshing=False
                try:
                    observed=await self.reader.source.generation()
                    if self.generation!=observed or time.monotonic()>=next_pull or self.snapshot is None:
                        self.refresh_complete.clear(); refreshing=True
                        self.snapshot=None
                        if ready is not None: ready.clear()
                        snapshot=await self.reader.load_current()
                        if not isinstance(snapshot,RequirementsSnapshot): raise ValueError('Invalid requirements snapshot')
                        if await self.reader.source.generation()!=observed:
                            raise RulesUnavailable('Requirements changed during pull')
                        await self.audit.record('governance_requirements_refresh',json.dumps({
                            'revision':snapshot.approval.revision,'tree':snapshot.approval.tree,
                            'manifest_sha256':snapshot.manifest_sha256,'generation':observed},
                            ensure_ascii=True,separators=(',',':')).encode())
                        if await self.reader.source.generation()!=observed:
                            raise RulesUnavailable('Requirements changed during activation')
                        self.snapshot,self.generation,self.expiry=snapshot,observed,time.monotonic()+self.interval*2
                        next_pull=time.monotonic()+self.interval
                        if ready is not None: ready.set()
                except asyncio.CancelledError:
                    raise
                except Exception as error:
                    self.snapshot=None
                    if ready is not None: ready.clear()
                    await self.audit.record('governance_requirements_refresh_failure',json.dumps(
                        {'type':type(error).__name__},ensure_ascii=True).encode())
                finally:
                    if refreshing: self.refresh_complete.set()
                waiters=(asyncio.create_task(stop.wait()),asyncio.create_task(self.wake_requested.wait()))
                try:
                    await asyncio.wait(waiters,timeout=self.notification_interval,return_when=asyncio.FIRST_COMPLETED)
                    if waiters[1].done() and waiters[1].result(): self.wake_requested.clear()
                finally:
                    for task in waiters: task.cancel()
                    await asyncio.gather(*waiters,return_exceptions=True)
        finally:
            self.snapshot=None
            if ready is not None: ready.clear()
