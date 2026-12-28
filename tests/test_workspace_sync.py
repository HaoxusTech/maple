"""Exercise retained workspace objects with real Git repositories."""

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

from maple.agent import ControlRefused, UncertainDelivery
from maple.live import NativeSession
from maple.worker_transport import WorkerClient, WorkerServer, _read, _write
from maple.workspace_sync import import_workspace_objects, SHARED_MAIN_REF


def git(root, *args):
    return subprocess.check_output(['/usr/bin/git','-C',str(root),*args],stderr=subprocess.PIPE).decode().strip()


class Audit:
    def __init__(self): self.rows=[]; self.fail=None
    async def record(self,kind,raw):
        if self.fail == kind: raise OSError('audit unavailable')
        self.rows.append((kind,json.loads(raw)))


class Worker:
    workspace_object_base=NativeSession.workspace_object_base
    workspace_has_shared_revision=NativeSession.workspace_has_shared_revision
    import_workspace_objects=NativeSession.import_workspace_objects
    def __init__(self, worktree):
        self.worktree=worktree; self.input_lock=asyncio.Lock()
        self.workspace_objects_lock=asyncio.Lock()
        self.active=False; self.inputs=[]
    def ensure_ready(self): pass
    async def send(self,text,correlation):
        async with self.input_lock:
            self.inputs.append(text)
            return {'accepted':True}


class WorkspaceSyncTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp=self.enterContext(tempfile.TemporaryDirectory()); self.root=Path(self.tmp)
        self.seed=self.root/'seed'; self.seed.mkdir(); git(self.seed,'init','-qb','main')
        (self.seed/'AGENTS.md').write_text('original\n')
        git(self.seed,'add','AGENTS.md')
        git(self.seed,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','base')
        self.base=git(self.seed,'rev-parse','HEAD')
        self.work=self.root/'work'; git(self.seed,'worktree','add','--detach',str(self.work),self.base)
        (self.seed/'AGENTS.md').write_text('updated\n'); git(self.seed,'add','AGENTS.md')
        git(self.seed,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','update')
        self.target=git(self.seed,'rev-parse','HEAD')
        self.audit=Audit(); self.worker=Worker(self.work); self.socket=self.root/'worker.sock'
        self.listener=WorkerServer(self.worker); self.server=await self.listener.listen(self.socket)
        self.client=WorkerClient(self.socket,self.audit)

    async def asyncTearDown(self):
        self.server.close(); await self.server.wait_closed()


    async def test_object_import_preserves_dirty_active_worktree_and_accepts_input(self):
        separate=self.root/'object-worker'; separate.mkdir(); git(separate,'init','-qb','main')
        git(separate,'fetch','-q',str(self.seed),self.base); git(separate,'checkout','-q','-B','main','FETCH_HEAD')
        git(self.seed,'update-ref','refs/maple/export',self.target)
        bundle=self.root/'objects.bundle'; git(self.seed,'bundle','create',str(bundle),'refs/maple/export','^'+self.base)
        content=bundle.read_bytes()
        (separate/'AGENTS.md').write_text('unfinished local work\n'); (separate/'untracked').write_text('preserve me\n')
        self.worker.worktree=separate; self.worker.active=True
        index=Path(git(separate,'rev-parse','--path-format=absolute','--git-path','index'))
        fetch_head=Path(git(separate,'rev-parse','--path-format=absolute','--git-path','FETCH_HEAD'))
        before_index=index.read_bytes(); before_fetch=fetch_head.read_bytes()
        before_refs=set(git(separate,'for-each-ref','--format=%(refname) %(objectname)').splitlines())
        self.assertEqual(await self.client.workspace_object_base('object-base'),self.base)
        entered=threading.Event(); release=threading.Event()
        def slow(*args):
            entered.set()
            if not release.wait(10): raise RuntimeError('fixture import timed out')
            return import_workspace_objects(*args)
        with patch('maple.workspace_sync.import_workspace_objects',side_effect=slow):
            task=asyncio.create_task(self.client.import_workspace_objects(self.base,self.target,content,'object-import'))
            try:
                self.assertTrue(await asyncio.to_thread(entered.wait,5))
                self.assertEqual(await asyncio.wait_for(self.client.send('new user input','send-during-import'),2),
                                 {'accepted':True})
            finally: release.set()
            self.assertEqual(await task,'Shared workspace revision is retained.')
        self.assertEqual(git(separate,'cat-file','-t',self.target),'commit')
        self.assertEqual(git(separate,'rev-parse','HEAD'),self.base)
        self.assertEqual(index.read_bytes(),before_index); self.assertEqual(fetch_head.read_bytes(),before_fetch)
        self.assertEqual(set(git(separate,'for-each-ref','--format=%(refname) %(objectname)').splitlines()),
                         before_refs | {SHARED_MAIN_REF+' '+self.target})
        self.assertEqual((separate/'AGENTS.md').read_text(),'unfinished local work\n')
        self.assertEqual((separate/'untracked').read_text(),'preserve me\n')
        git(separate,'gc','--prune=now','--quiet')
        self.assertTrue(await self.client.workspace_has_shared_revision(self.target,'after-gc'))
        self.assertEqual(git(separate,'cat-file','-t',self.target),'commit')

    async def test_empty_object_refresh_retains_base_and_refuses_symbolic_or_stale_ref(self):
        separate=self.root/'empty-worker'; separate.mkdir(); git(separate,'init','-qb','main')
        git(separate,'fetch','-q',str(self.seed),self.base); git(separate,'checkout','-q','-B','main','FETCH_HEAD')
        self.worker.worktree=separate; self.worker.active=True
        self.assertFalse(await self.client.workspace_has_shared_revision(self.base,'before-ref'))
        self.assertEqual(await self.client.import_workspace_objects(self.base,self.base,b'','empty-import'),
                         'Shared workspace revision is retained.')
        self.assertTrue(await self.client.workspace_has_shared_revision(self.base,'after-ref'))
        with self.assertRaises(ValueError):
            await self.client.import_workspace_objects(self.base,self.target,b'','invalid-empty')
        git(self.seed,'update-ref','refs/maple/export',self.target)
        bundle=self.root/'newer.bundle'; git(self.seed,'bundle','create',str(bundle),'refs/maple/export','^'+self.base)
        await self.client.import_workspace_objects(self.base,self.target,bundle.read_bytes(),'newer')
        with self.assertRaises(ControlRefused):
            await self.client.import_workspace_objects(self.base,self.base,b'','stale')
        self.assertEqual(git(separate,'rev-parse',SHARED_MAIN_REF),self.target)
        self.assertEqual(await self.client.workspace_object_base('retained-base'),self.target)
        git(separate,'symbolic-ref',SHARED_MAIN_REF,'refs/heads/main')
        self.assertFalse(await self.client.workspace_has_shared_revision(self.base,'symbolic-check'))
        with self.assertRaises(ControlRefused):
            await self.client.workspace_object_base('symbolic-base')
        with self.assertRaises(ControlRefused):
            await self.client.import_workspace_objects(self.base,self.base,b'','symbolic')
        self.assertEqual(git(separate,'symbolic-ref',SHARED_MAIN_REF),'refs/heads/main')
        self.assertEqual(git(separate,'rev-parse','HEAD'),self.base)

    async def test_concurrent_imports_keep_newest_revision_and_both_worktrees(self):
        separate=self.root/'shared-worker'; separate.mkdir(); git(separate,'init','-qb','main')
        git(separate,'fetch','-q',str(self.seed),self.base); git(separate,'checkout','-q','-B','main','FETCH_HEAD')
        other=self.root/'other-worker'; git(separate,'worktree','add','-qb','sessions/other',str(other),self.base)
        (separate/'AGENTS.md').write_text('first user draft\n')
        (other/'AGENTS.md').write_text('second user draft\n')
        git(self.seed,'update-ref','refs/maple/export',self.target)
        older=self.root/'older.bundle'; git(self.seed,'bundle','create',str(older),'refs/maple/export','^'+self.base)
        (self.seed/'new.txt').write_text('latest\n'); git(self.seed,'add','new.txt')
        git(self.seed,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','newer')
        newest=git(self.seed,'rev-parse','HEAD'); git(self.seed,'update-ref','refs/maple/export',newest)
        newer=self.root/'newest.bundle'; git(self.seed,'bundle','create',str(newer),'refs/maple/export','^'+self.base)
        older_bytes=older.read_bytes(); newer_bytes=newer.read_bytes()
        barrier=threading.Barrier(2); seen=set(); lock=threading.Lock(); original=subprocess.Popen
        def racing(command,*args,**kwargs):
            if 'update-ref' in command and '--no-deref' in command and SHARED_MAIN_REF in command:
                identity=threading.get_ident()
                with lock:
                    first=identity not in seen; seen.add(identity)
                if first: barrier.wait(10)
            return original(command,*args,**kwargs)
        with patch('maple.workspace_sync.subprocess.Popen',side_effect=racing):
            result=await asyncio.gather(
                asyncio.to_thread(import_workspace_objects,separate,self.base,self.target,older_bytes,
                                  hashlib.sha256(older_bytes).hexdigest()),
                asyncio.to_thread(import_workspace_objects,other,self.base,newest,newer_bytes,
                                  hashlib.sha256(newer_bytes).hexdigest()),return_exceptions=True)
        self.assertEqual(len(seen),2)
        self.assertTrue(result[0]=='Shared workspace revision is retained.' or isinstance(result[0],UncertainDelivery))
        self.assertEqual(result[1],'Shared workspace revision is retained.')
        self.assertEqual(git(separate,'rev-parse',SHARED_MAIN_REF),newest)
        self.assertEqual(git(other,'rev-parse',SHARED_MAIN_REF),newest)
        self.assertEqual(git(separate,'rev-parse','HEAD'),self.base)
        self.assertEqual(git(other,'rev-parse','HEAD'),self.base)
        self.assertEqual((separate/'AGENTS.md').read_text(),'first user draft\n')
        self.assertEqual((other/'AGENTS.md').read_text(),'second user draft\n')

    async def test_unconfirmed_object_import_can_retry_the_retained_revision(self):
        separate=self.root/'retry-worker'; separate.mkdir(); git(separate,'init','-qb','main')
        git(separate,'fetch','-q',str(self.seed),self.base); git(separate,'checkout','-q','-B','main','FETCH_HEAD')
        git(self.seed,'update-ref','refs/maple/export',self.target)
        bundle=self.root/'retry.bundle'; git(self.seed,'bundle','create',str(bundle),'refs/maple/export','^'+self.base)
        self.worker.worktree=separate; self.audit.fail='worker_transport_response'
        with self.assertRaises(UncertainDelivery):
            await self.client.import_workspace_objects(self.base,self.target,bundle.read_bytes(),'lost-response')
        self.assertEqual(git(separate,'rev-parse',SHARED_MAIN_REF),self.target)
        self.assertEqual(git(separate,'rev-parse','HEAD'),self.base)
        self.audit.fail=None
        self.assertEqual(await self.client.import_workspace_objects(self.base,self.target,bundle.read_bytes(),'retry'),
                         'Shared workspace revision is retained.')
        self.assertTrue(await self.client.workspace_has_shared_revision(self.target,'confirmed'))

    async def test_empty_import_reports_uncertain_if_ref_confirmation_fails(self):
        separate=self.root/'uncertain-ref'; separate.mkdir(); git(separate,'init','-qb','main')
        git(separate,'fetch','-q',str(self.seed),self.base); git(separate,'checkout','-q','-B','main','FETCH_HEAD')
        original=subprocess.Popen; attempted=False
        def fail_confirmation(command,*args,**kwargs):
            nonlocal attempted
            if 'update-ref' in command and SHARED_MAIN_REF in command:
                attempted=True
            elif attempted and 'cat-file' in command:
                raise OSError('fixture lost confirmation')
            return original(command,*args,**kwargs)
        digest=hashlib.sha256(b'').hexdigest()
        with patch('maple.workspace_sync.subprocess.Popen',side_effect=fail_confirmation):
            with self.assertRaisesRegex(UncertainDelivery,'could not be confirmed'):
                import_workspace_objects(separate,self.base,self.base,b'',digest)
        self.assertTrue(attempted)
        self.assertEqual(git(separate,'rev-parse',SHARED_MAIN_REF),self.base)
        self.assertEqual(import_workspace_objects(separate,self.base,self.base,b'',digest),
                         'Shared workspace revision is retained.')

    async def test_old_object_only_protocol_cannot_claim_a_retained_revision(self):
        async def old_response(*args,**kwargs): return 'Workspace Git objects are available.'
        with patch.object(self.client,'_submit',side_effect=old_response):
            with self.assertRaises(UncertainDelivery):
                await self.client.import_workspace_objects(self.base,self.base,b'','old-worker')
        with self.assertRaises(UncertainDelivery):
            await self.client._submit({'operation':'workspace_has_object','target':self.base,
                                       'correlation':'old-client'},'old-client')

    async def test_divergent_shared_ref_is_preserved_after_object_import(self):
        separate=self.root/'divergent-worker'; separate.mkdir(); git(separate,'init','-qb','main')
        git(separate,'fetch','-q',str(self.seed),self.base); git(separate,'checkout','-q','-B','main','FETCH_HEAD')
        git(self.seed,'update-ref','refs/maple/export',self.target)
        bundle=self.root/'divergent.bundle'; git(self.seed,'bundle','create',str(bundle),'refs/maple/export','^'+self.base)
        git(self.seed,'checkout','-q','--detach',self.base)
        (self.seed/'diverged.txt').write_text('other history\n'); git(self.seed,'add','diverged.txt')
        git(self.seed,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','diverged')
        divergent=git(self.seed,'rev-parse','HEAD'); git(separate,'fetch','-q',str(self.seed),divergent)
        git(separate,'update-ref',SHARED_MAIN_REF,divergent)
        (separate/'AGENTS.md').write_text('preserve local work\n')
        content=bundle.read_bytes()
        with self.assertRaisesRegex(UncertainDelivery,'not retained'):
            import_workspace_objects(separate,self.base,self.target,content,hashlib.sha256(content).hexdigest())
        self.assertEqual(git(separate,'rev-parse',SHARED_MAIN_REF),divergent)
        self.assertEqual(git(separate,'rev-parse','HEAD'),self.base)
        self.assertEqual((separate/'AGENTS.md').read_text(),'preserve local work\n')

    async def test_object_import_rejects_wrong_digest_and_target_without_checkout_changes(self):
        separate=self.root/'reject-worker'; separate.mkdir(); git(separate,'init','-qb','main')
        git(separate,'fetch','-q',str(self.seed),self.base); git(separate,'checkout','-q','-B','main','FETCH_HEAD')
        git(self.seed,'update-ref','refs/maple/export',self.target)
        bundle=self.root/'reject.bundle'; git(self.seed,'bundle','create',str(bundle),'refs/maple/export','^'+self.base)
        content=bundle.read_bytes(); digest=hashlib.sha256(content).hexdigest()
        (separate/'AGENTS.md').write_text('preserve dirty state\n')
        before=git(separate,'for-each-ref','--format=%(refname) %(objectname)')
        with self.assertRaises(ValueError):
            import_workspace_objects(separate,self.base,self.target,content,'0'*64)
        with self.assertRaises(ControlRefused):
            import_workspace_objects(separate,self.base,self.base,content,digest)
        self.assertEqual(git(separate,'for-each-ref','--format=%(refname) %(objectname)'),before)
        self.assertEqual(git(separate,'rev-parse','HEAD'),self.base)
        self.assertEqual((separate/'AGENTS.md').read_text(),'preserve dirty state\n')

    async def test_object_import_requires_the_expected_proposal_ref(self):
        separate=self.root/'ref-check-worker'; separate.mkdir(); git(separate,'init','-qb','main')
        git(separate,'fetch','-q',str(self.seed),self.base); git(separate,'checkout','-q','-B','main','FETCH_HEAD')
        git(self.seed,'update-ref','refs/maple/export',self.target)
        bundle=self.root/'ref-check.bundle'; git(self.seed,'bundle','create',str(bundle),'refs/maple/export','^'+self.base)
        content=bundle.read_bytes(); digest=hashlib.sha256(content).hexdigest()
        before=git(separate,'for-each-ref','--format=%(refname) %(objectname)')
        with self.assertRaisesRegex(ControlRefused,'does not identify'):
            import_workspace_objects(separate,self.base,self.target,content,digest,
                                     bundle_ref='refs/heads/proposals/different')
        with self.assertRaises(ValueError):
            import_workspace_objects(separate,self.base,self.target,content,digest,bundle_ref='refs/heads/main')
        self.assertEqual(git(separate,'for-each-ref','--format=%(refname) %(objectname)'),before)
        self.assertEqual(git(separate,'rev-parse','HEAD'),self.base)


    async def test_streamed_bundle_is_audited_and_imported_by_the_worker(self):
        separate=self.root/'separate'; separate.mkdir(); git(separate,'init','-qb','main')
        git(separate,'fetch','-q',str(self.seed),self.base); git(separate,'checkout','-q','--detach',self.base)
        (self.seed/'large.txt').write_bytes(base64.b64encode(os.urandom(240000)))
        git(self.seed,'add','large.txt')
        git(self.seed,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','large text')
        target=git(self.seed,'rev-parse','HEAD'); git(self.seed,'update-ref','refs/maple/export',target)
        bundle=self.root/'fixture.bundle'; git(self.seed,'bundle','create',str(bundle),'refs/maple/export','^'+self.base)
        content=bundle.read_bytes(); self.assertGreater(len(content),128*1024)
        self.worker.worktree=separate
        self.assertEqual(await self.client.import_workspace_objects(self.base,target,content,'stream'),
                         'Shared workspace revision is retained.')
        self.assertEqual(git(separate,'rev-parse','HEAD'),self.base)
        self.assertEqual(git(separate,'rev-parse',SHARED_MAIN_REF),target)
        records=[row for kind,row in self.audit.rows if kind=='worker_transport_bundle_chunk_intent']
        self.assertGreater(len(records),1)
        self.assertEqual([row['offset'] for row in records],list(range(0,len(content),128*1024)))
        self.assertEqual(b''.join(base64.b64decode(row['raw_base64']) for row in records),content)
        self.assertEqual(git(separate,'status','--porcelain'),'')

    async def test_new_input_can_start_while_bundle_is_still_streaming(self):
        async def send(text,correlation):
            async with self.worker.input_lock:
                self.worker.active=True; self.worker.inputs.append(text)
                return {'accepted':True}
        self.worker.send=send
        git(self.seed,'update-ref','refs/maple/export',self.target)
        bundle=self.root/'streaming.bundle'; git(self.seed,'bundle','create',str(bundle),'refs/maple/export','^'+self.base)
        content=bundle.read_bytes(); split=len(content)//2
        reader,writer=await asyncio.open_unix_connection(self.socket)
        header={'operation':'import_workspace_objects','expected':self.base,'target':self.target,
                'size':len(content),'sha256':hashlib.sha256(content).hexdigest(),'correlation':'partial'}
        try:
            await _write(writer,json.dumps(header).encode()); await _write(writer,content[:split])
            self.assertEqual(await asyncio.wait_for(self.client.send('new Slack input','incoming'),2),{'accepted':True})
            await _write(writer,content[split:])
            response=json.loads(await _read(reader))
            self.assertEqual(response,{'ok':True,'result':'Shared workspace revision is retained.'})
            self.assertEqual(git(self.work,'rev-parse','HEAD'),self.base)
            self.assertEqual(git(self.work,'rev-parse',SHARED_MAIN_REF),self.target)
        finally:
            writer.close(); await writer.wait_closed()

    async def test_corrupt_stream_and_chunk_audit_failure_do_not_update(self):
        content=b'fixture bundle bytes'; reader,writer=await asyncio.open_unix_connection(self.socket)
        header={'operation':'import_workspace_objects','expected':self.base,'target':self.target,
                'size':len(content),'sha256':'0'*64,'correlation':'corrupt'}
        try:
            await _write(writer,json.dumps(header).encode()); await _write(writer,content)
            self.assertEqual(json.loads(await _read(reader)),{'ok':False})
        finally:
            writer.close(); await writer.wait_closed()
        self.audit.fail='worker_transport_bundle_chunk_intent'
        with self.assertRaises(UncertainDelivery):
            await self.client.import_workspace_objects(self.base,self.target,content,'audit-failure')
        self.assertEqual(git(self.work,'rev-parse','HEAD'),self.base)

    async def test_midstream_audit_failure_discards_partial_bundle_and_keeps_worker_responsive(self):
        content=os.urandom(200000); original=self.audit.record; count=0; invoked=[]
        async def audit(kind,raw):
            nonlocal count
            if kind=='worker_transport_bundle_chunk_intent':
                count+=1
                if count==2:
                    async with asyncio.timeout(2):
                        while not self.listener.bundle_lock.locked(): await asyncio.sleep(.01)
                    raise OSError('fixture audit failure')
            await original(kind,raw)
        async def unexpected(*args): invoked.append(args); return 'unexpected'
        self.audit.record=audit; self.worker.import_workspace_objects=unexpected
        with self.assertRaises(UncertainDelivery):
            await self.client.import_workspace_objects(self.base,self.target,content,'partial-audit')
        async with asyncio.timeout(2):
            while self.listener.bundle_lock.locked(): await asyncio.sleep(.01)
        self.assertEqual(invoked,[])
        self.assertEqual(await self.client.send('still responsive','next'),{'accepted':True})
        self.assertEqual(git(self.work,'rev-parse','HEAD'),self.base)
