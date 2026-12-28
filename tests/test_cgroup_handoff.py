"""Exercise authenticated cgroup descriptor handoff with isolated fixture processes."""

import asyncio
import array
import base64
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import unittest
import uuid
from urllib.parse import urlsplit
from unittest.mock import patch

from maple.audit_latch import AuditLatch
from maple.cgroup_handoff import _alive, _process_group, _recvmsg, acquire_configured, serve_once
from maple.namespace import boot_id, start_time
from maple.checkbox_audit import CheckBoxAuditServer
from maple.checkbox_postgres import CheckBoxPostgresAudit
from test_model_relay import Audit


class HandoffConfigurationTest(unittest.IsolatedAsyncioTestCase):
    async def test_incomplete_and_ambiguous_configuration_is_refused(self):
        for descriptor, path, uid in ((3, '/tmp/handoff', 0), (None, '/tmp/handoff', None), (None, None, 0)):
            with self.subTest(descriptor=descriptor,path=path,uid=uid), self.assertRaises(ValueError):
                await acquire_configured(descriptor,path,uid)
        self.assertEqual(await acquire_configured(None,None,None),(None,False))

    async def test_exited_but_unreaped_process_is_not_a_live_identity(self):
        pid=os.fork()
        if pid==0: os._exit(0)
        descriptor=os.pidfd_open(pid)
        try:
            for _ in range(500):
                observed=os.waitid(os.P_PID,pid,os.WEXITED | os.WNOHANG | os.WNOWAIT)
                if observed is not None: break
                await asyncio.sleep(0.01)
            else: self.fail('Fixture process did not exit')
            with self.assertRaises(ProcessLookupError): _alive(descriptor)
        finally:
            os.close(descriptor); os.waitpid(pid,0)

    async def test_cancellation_after_receive_closes_unclaimed_descriptor(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'fixture'; path.touch(); descriptor=os.open(path,os.O_RDONLY)
            left,right=socket.socketpair(); left.setblocking(False); loop=asyncio.get_running_loop()
            original=loop.add_reader; task=None
            def add_reader(number, callback, *args):
                def ready():
                    callback(*args)
                    task.cancel()
                return original(number,ready)
            try:
                with patch.object(loop,'add_reader',side_effect=add_reader):
                    task=asyncio.create_task(_recvmsg(left))
                    await asyncio.sleep(0)
                    right.sendmsg([b'P'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[descriptor]))])
                    with self.assertRaises(asyncio.CancelledError): await task
                matches=[]
                for item in Path('/proc/self/fd').iterdir():
                    try: link=os.readlink(item)
                    except FileNotFoundError: continue
                    if link==str(path): matches.append(item)
                self.assertEqual(len(matches),1)
            finally:
                os.close(descriptor); left.close(); right.close()


@unittest.skipUnless(os.environ.get('MAPLE_TEST_CGROUP') == '1', 'Opt in on a disposable cgroup v2 host')
class HandoffTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        if os.geteuid() != 0: self.fail('The opted-in fixture requires root')
        self.uid=int(os.environ.get('MAPLE_TEST_CGROUP_UID','10000'))
        self.gid=int(os.environ.get('MAPLE_TEST_CGROUP_GID','10000'))
        if self.uid<=0 or self.gid<=0: self.fail('A non-root fixture identity is required')
        self.temp=self.enterContext(tempfile.TemporaryDirectory(prefix='maple-handoff-test-'))
        os.chown(self.temp,0,self.gid); os.chmod(self.temp,0o750)
        self.socket=Path(self.temp)/'handoff.sock'; self.processes=[]; self.server=None; self.group=None
        self.raw=Audit(); self.audit=AuditLatch(self.raw)

    async def asyncTearDown(self):
        if self.server is not None and not self.server.done():
            self.server.cancel(); await asyncio.gather(self.server,return_exceptions=True)
        for process in self.processes:
            if process.returncode is None:
                process.kill(); await process.wait()
        if self.group is not None and self.group.exists():
            try: (self.group/'cgroup.kill').write_text('1')
            except OSError: pass
            for _ in range(500):
                if 'populated 0' in (self.group/'cgroup.events').read_text(): break
                await asyncio.sleep(0.01)
            self.group.rmdir()

    async def client(self,source,*args):
        def drop(): os.setgroups([]); os.setgid(self.gid); os.setuid(self.uid)
        env={**os.environ,'PYTHONPATH':str(Path.cwd())}
        process=await asyncio.create_subprocess_exec('/usr/bin/python3','-u','-c',source,*map(str,args),
            stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,
            preexec_fn=drop,env=env)
        self.processes.append(process)
        self.assertEqual(await asyncio.wait_for(process.stdout.readline(),5),b'READY\n')
        return process

    async def start(self,client,*,audit=None):
        parent=_process_group(client.pid); self.group=parent/('maple-handoff-fixture-'+uuid.uuid4().hex)
        self.group.mkdir()
        self.server=asyncio.create_task(serve_once(path=self.socket,group=self.group,peer_pid=client.pid,
            peer_uid=self.uid,peer_start_time=start_time(client.pid),peer_boot_id=boot_id(),
            principal='fixture@example.org',session_id='fixture-session',socket_gid=self.gid,
            audit=audit or self.audit,timeout=10))
        for _ in range(500):
            if self.socket.exists(): return
            if self.server.done(): await self.server
            await asyncio.sleep(0.01)
        self.fail('Handoff socket did not appear')

    async def test_same_uid_wrong_pid_is_refused_then_bound_worker_receives_descriptor(self):
        source=r'''
import asyncio,os,sys
from maple.cgroup_handoff import receive
print('READY',flush=True); sys.stdin.readline()
async def run():
 fd=await receive(path=sys.argv[1],host_uid=0,timeout=5)
 try:
  os.write(fd,b'0')
  print(open('/proc/self/cgroup').read().strip(),flush=True)
 finally: os.close(fd)
asyncio.run(run())
'''
        worker=await self.client(source,self.socket)
        await self.start(worker)
        attacker=r'''
import socket,sys
print('READY',flush=True); sys.stdin.readline()
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); s.settimeout(3); s.connect(sys.argv[1]); s.sendall(b'P')
try: print('RESPONSE',repr(s.recv(1)),flush=True)
except OSError: print('REFUSED',flush=True)
s.close()
'''
        other=await self.client(attacker,self.socket)
        other.stdin.write(b'go\n'); await other.stdin.drain()
        await asyncio.wait_for(other.wait(),5)
        self.assertTrue(any(kind=='cgroup_handoff_peer_refused' for kind,_ in self.raw.rows))
        worker.stdin.write(b'go\n'); await worker.stdin.drain()
        line=await asyncio.wait_for(worker.stdout.readline(),5)
        self.assertIn(self.group.name.encode(),line)
        self.assertEqual(await asyncio.wait_for(worker.wait(),5),0)
        await asyncio.wait_for(self.server,5)
        kinds=[kind for kind,_ in self.raw.rows]
        self.assertLess(kinds.index('cgroup_handoff_delivery_intent'),kinds.index('cgroup_handoff_delivery_observed'))
        self.assertFalse(self.socket.exists())

    async def test_audit_failure_prevents_descriptor_delivery(self):
        source=r'''
import asyncio,sys
from maple.cgroup_handoff import receive
print('READY',flush=True); sys.stdin.readline()
asyncio.run(receive(path=sys.argv[1],host_uid=0,timeout=5))
'''
        worker=await self.client(source,self.socket); await self.start(worker)
        self.raw.fail='cgroup_handoff_delivery_intent'
        worker.stdin.write(b'go\n'); await worker.stdin.drain()
        with self.assertRaises(OSError): await asyncio.wait_for(self.server,5)
        self.assertNotEqual(await asyncio.wait_for(worker.wait(),5),0)
        self.assertEqual((self.group/'cgroup.procs').read_text().strip(),'')
        self.assertFalse(self.socket.exists())

    async def test_unconfirmed_delivery_audit_prevents_worker_using_received_descriptor(self):
        source=r'''
import asyncio,os,sys
from maple.cgroup_handoff import receive
print('READY',flush=True); sys.stdin.readline()
async def run():
 try: await receive(path=sys.argv[1],host_uid=0,timeout=5)
 except ValueError: pass
 else: raise RuntimeError('Unconfirmed transfer was accepted')
 for name in os.listdir('/proc/self/fd'):
  try: link=os.readlink('/proc/self/fd/'+name)
  except FileNotFoundError: continue
  if link.endswith('/cgroup.procs'): raise RuntimeError('Unconfirmed capability leaked')
 print('REFUSED',flush=True)
asyncio.run(run())
'''
        worker=await self.client(source,self.socket); await self.start(worker)
        self.raw.fail='cgroup_handoff_delivery_observed'
        worker.stdin.write(b'go\n'); await worker.stdin.drain()
        with self.assertRaises(OSError): await asyncio.wait_for(self.server,5)
        self.assertEqual(await asyncio.wait_for(worker.stdout.readline(),5),b'REFUSED\n')
        self.assertEqual(await asyncio.wait_for(worker.wait(),5),0)
        self.assertEqual((self.group/'cgroup.procs').read_text().strip(),'')
        self.assertTrue(any(kind=='cgroup_handoff_delivery_intent' for kind,_ in self.raw.rows))

    async def test_group_populated_during_audit_is_refused_before_delivery(self):
        source=r'''
import asyncio,sys
from maple.cgroup_handoff import receive
print('READY',flush=True); sys.stdin.readline()
asyncio.run(receive(path=sys.argv[1],host_uid=0,timeout=5))
'''
        worker=await self.client(source,self.socket)
        other=await self.client("import sys; print('READY',flush=True); sys.stdin.readline()")
        test=self
        class PopulateOnIntent(Audit):
            async def record(self,kind,raw):
                await super().record(kind,raw)
                if kind=='cgroup_handoff_delivery_intent':
                    (test.group/'cgroup.procs').write_text(str(other.pid))
        await self.start(worker,audit=AuditLatch(PopulateOnIntent()))
        worker.stdin.write(b'go\n'); await worker.stdin.drain()
        with self.assertRaisesRegex(ValueError,'changed after audit'): await asyncio.wait_for(self.server,5)
        self.assertNotEqual(await asyncio.wait_for(worker.wait(),5),0)
        self.assertIn(str(other.pid),(self.group/'cgroup.procs').read_text().split())

    async def test_group_replaced_during_audit_is_refused_before_delivery(self):
        source=r'''
import asyncio,sys
from maple.cgroup_handoff import receive
print('READY',flush=True); sys.stdin.readline()
asyncio.run(receive(path=sys.argv[1],host_uid=0,timeout=5))
'''
        worker=await self.client(source,self.socket); test=self
        class ReplaceOnIntent(Audit):
            async def record(self,kind,raw):
                await super().record(kind,raw)
                if kind=='cgroup_handoff_delivery_intent':
                    test.group.rmdir(); test.group.mkdir()
        await self.start(worker,audit=AuditLatch(ReplaceOnIntent()))
        worker.stdin.write(b'go\n'); await worker.stdin.drain()
        with self.assertRaisesRegex(ValueError,'changed after audit'): await asyncio.wait_for(self.server,5)
        self.assertNotEqual(await asyncio.wait_for(worker.wait(),5),0)
        self.assertEqual((self.group/'cgroup.procs').read_text().strip(),'')

    async def test_stale_worker_identity_is_refused_before_binding_socket(self):
        worker=await self.client("import sys; print('READY',flush=True); sys.stdin.readline()")
        self.group=_process_group(worker.pid)/('maple-handoff-fixture-'+uuid.uuid4().hex); self.group.mkdir()
        with self.assertRaisesRegex(ValueError,'identity changed'):
            await serve_once(path=self.socket,group=self.group,peer_pid=worker.pid,peer_uid=self.uid,
                peer_start_time=str(int(start_time(worker.pid))+1),peer_boot_id=boot_id(),
                principal='fixture@example.org',session_id='fixture-session',socket_gid=self.gid,
                audit=self.audit,timeout=5)
        self.assertFalse(self.socket.exists())

    async def test_writable_placement_group_is_refused_before_binding_socket(self):
        worker=await self.client("import sys; print('READY',flush=True); sys.stdin.readline()")
        self.group=_process_group(worker.pid)/('maple-handoff-fixture-'+uuid.uuid4().hex); self.group.mkdir()
        target=self.group/'cgroup.procs'; old=target.stat().st_mode & 0o777
        try:
            os.chmod(target,0o666)
            with self.assertRaisesRegex(ValueError,'permissions are unsafe'):
                await serve_once(path=self.socket,group=self.group,peer_pid=worker.pid,peer_uid=self.uid,
                    peer_start_time=start_time(worker.pid),peer_boot_id=boot_id(),
                    principal='fixture@example.org',session_id='fixture-session',socket_gid=self.gid,
                    audit=self.audit,timeout=5)
        finally: os.chmod(target,old)
        self.assertFalse(self.socket.exists())

    async def test_untrusted_host_is_rejected_before_capability_request(self):
        source=r'''
import asyncio,sys
from maple.cgroup_handoff import receive
print('READY',flush=True); sys.stdin.readline()
async def run():
 try: await receive(path=sys.argv[1],host_uid=1,timeout=5)
 except ValueError: print('UNTRUSTED',flush=True)
 else: raise RuntimeError('Untrusted host was accepted')
asyncio.run(run())
'''
        worker=await self.client(source,self.socket); await self.start(worker)
        worker.stdin.write(b'go\n'); await worker.stdin.drain()
        self.assertEqual(await asyncio.wait_for(worker.stdout.readline(),5),b'UNTRUSTED\n')
        self.assertEqual(await asyncio.wait_for(worker.wait(),5),0)
        self.assertFalse(any(kind=='cgroup_handoff_delivery_intent' for kind,_ in self.raw.rows))

    async def test_multiple_received_descriptors_are_refused_and_closed(self):
        source=r'''
import asyncio,os,sys
from maple.cgroup_handoff import receive
print('READY',flush=True); sys.stdin.readline()
async def run():
 try: await receive(path=sys.argv[1],host_uid=0,timeout=5)
 except ValueError: pass
 else: raise RuntimeError('Multiple descriptors were accepted')
 for name in os.listdir('/proc/self/fd'):
  try: link=os.readlink('/proc/self/fd/'+name)
  except FileNotFoundError: continue
  if link in sys.argv[2:]: raise RuntimeError('Rejected descriptor leaked')
 print('REFUSED',flush=True)
asyncio.run(run())
'''
        first=Path(self.temp)/'first'; second=Path(self.temp)/'second'; first.touch(); second.touch()
        worker=await self.client(source,self.socket,first,second)
        listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); listener.setblocking(False)
        listener.bind(str(self.socket)); os.chown(self.socket,0,self.gid); os.chmod(self.socket,0o660); listener.listen(1)
        worker.stdin.write(b'go\n'); await worker.stdin.drain()
        connection,_=await asyncio.wait_for(asyncio.get_running_loop().sock_accept(listener),5)
        descriptors=[os.open(first,os.O_RDONLY),os.open(second,os.O_RDONLY)]
        try:
            self.assertEqual(await asyncio.wait_for(asyncio.get_running_loop().sock_recv(connection,1),5),b'P')
            connection.sendmsg([b'P'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',descriptors))])
            self.assertEqual(await asyncio.wait_for(worker.stdout.readline(),5),b'REFUSED\n')
            self.assertEqual(await asyncio.wait_for(worker.wait(),5),0)
        finally:
            for descriptor in descriptors: os.close(descriptor)
            connection.close(); listener.close(); self.socket.unlink()

    @unittest.skipUnless(os.environ.get('MAPLE_TEST_PG_ADMIN'), 'Set a disposable PostgreSQL fixture URI')
    async def test_handoff_intent_and_observed_delivery_reach_postgresql_audit_service(self):
        import asyncpg
        uri=os.environ['MAPLE_TEST_PG_ADMIN']; parsed=urlsplit(uri)
        if (parsed.hostname!='127.0.0.1' or parsed.username!='postgres' or parsed.path!='/maple_audit_fixture'
                or parsed.query!='sslmode=disable' or parsed.port is None):
            raise ValueError('A dedicated loopback fixture administrator is required')
        suffix=uuid.uuid4().hex; database='maple_handoff_fixture_'+suffix; role='maple_handoff_'+suffix
        admin=await asyncpg.connect(uri); owner=journal=listener=None; created_role=created_db=False
        try:
            await admin.execute(f'CREATE ROLE "{role}" LOGIN PASSWORD \'fixture-password\''); created_role=True
            await admin.execute(f'CREATE DATABASE "{database}"'); created_db=True
            owner=await asyncpg.connect(uri,database=database)
            await owner.execute((Path(__file__).resolve().parents[1]/'config'/'checkbox-postgres.sql').read_text())
            await owner.execute(f'GRANT USAGE ON SCHEMA maple_checkbox_audit TO "{role}"; '
                f'GRANT INSERT ON maple_checkbox_audit.observations TO "{role}"; '
                f'GRANT SELECT(sequence) ON maple_checkbox_audit.observations TO "{role}"; '
                f'GRANT USAGE ON SEQUENCE maple_checkbox_audit.observations_sequence_seq TO "{role}"')
            private=Path(self.temp)/'private'; private.mkdir(mode=0o700)
            secret=private/'writer.uri'
            secret.write_text(f'postgresql://{role}:fixture-password@127.0.0.1:{parsed.port}/'
                              f'{database}?sslmode=disable'); secret.chmod(0o600)
            journal=await CheckBoxPostgresAudit.open(secret,allow_insecure_loopback_fixture=True)
            audit_socket=Path(self.temp)/'audit.sock'
            listener=await CheckBoxAuditServer(AuditLatch(journal),peer_uid=0).listen(audit_socket)
            source=r'''
import asyncio,os,sys
from maple.cgroup_handoff import receive
print('READY',flush=True); sys.stdin.readline()
async def run():
 fd=await receive(path=sys.argv[1],host_uid=0,timeout=5)
 os.close(fd)
asyncio.run(run())
'''
            worker=await self.client(source,self.socket)
            self.group=_process_group(worker.pid)/('maple-handoff-fixture-'+uuid.uuid4().hex); self.group.mkdir()
            runner=await asyncio.create_subprocess_exec(sys.executable,'-m','scripts.run_cgroup_handoff',
                '--socket',str(self.socket),'--group',str(self.group),'--audit-socket',str(audit_socket),
                '--audit-uid','0','--peer-pid',str(worker.pid),'--peer-uid',str(self.uid),
                '--peer-start-time',start_time(worker.pid),'--peer-boot-id',boot_id(),
                '--principal','fixture@example.org','--session-id','fixture-session','--socket-gid',str(self.gid),
                '--timeout','10',stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
            self.processes.append(runner)
            for _ in range(500):
                if self.socket.exists(): break
                if runner.returncode is not None:
                    self.fail('Handoff service exited: '+(await runner.stderr.read()).decode())
                await asyncio.sleep(0.01)
            else: self.fail('Handoff service socket did not appear')
            worker.stdin.write(b'go\n'); await worker.stdin.drain()
            self.assertEqual(await asyncio.wait_for(worker.wait(),5),0)
            self.assertEqual(await asyncio.wait_for(runner.wait(),5),0,(await runner.stderr.read()).decode())
            rows=await owner.fetch("SELECT raw FROM maple_checkbox_audit.observations "
                                   "WHERE kind='checkbox_observation' ORDER BY sequence")
            observed=[json.loads(bytes(row['raw'])) for row in rows]
            events=[(item['kind'],json.loads(base64.b64decode(item['raw_base64']))) for item in observed]
            by_kind={kind:value for kind,value in events}
            self.assertIn('cgroup_handoff_delivery_intent',by_kind)
            self.assertIn('cgroup_handoff_delivery_observed',by_kind)
            for kind in ('cgroup_handoff_delivery_intent','cgroup_handoff_delivery_observed'):
                self.assertEqual(by_kind[kind]['principal'],'fixture@example.org')
                self.assertEqual(by_kind[kind]['session_id'],'fixture-session')
                self.assertEqual(by_kind[kind]['peer_pid'],worker.pid)
        finally:
            if listener is not None: listener.close(); await listener.wait_closed()
            if journal is not None: await journal.close()
            if owner is not None: await owner.close()
            if created_db: await admin.execute(f'DROP DATABASE "{database}"')
            if created_role: await admin.execute(f'DROP ROLE "{role}"')
            await admin.close()
