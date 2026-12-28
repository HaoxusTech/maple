"""Opt-in authenticated handoff across a disposable Docker boundary."""

import asyncio
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import uuid

from maple.audit_latch import AuditLatch
from maple.cgroup_handoff import _process_group, serve_once
from maple.namespace import boot_id, start_time
from test_model_relay import Audit


@unittest.skipUnless(os.environ.get('MAPLE_TEST_CGROUP_DOCKER'), 'Opt in with a disposable qualification image')
class ContainerHandoffTest(unittest.IsolatedAsyncioTestCase):
    async def test_host_authenticates_container_init_and_places_detached_native_descendant(self):
        await self.exercise(native=False)

    @unittest.skipUnless(os.environ.get('MAPLE_TEST_CODEX_DIR'), 'Set the pinned native Codex package directory')
    async def test_host_handoff_starts_actual_native_server_and_terminal(self):
        await self.exercise(native=True)

    async def exercise(self, *, native):
        if os.geteuid()!=0: self.fail('The opted-in fixture requires root')
        image=os.environ['MAPLE_TEST_CGROUP_DOCKER']; tag=uuid.uuid4().hex
        name='maple-handoff-fixture-'+tag[:12]; directory=None; container=None; group=None; server=None
        source=r'''
import asyncio,base64,json,os,re,sys,time
from maple.cgroup_handoff import receive
from maple.tui import Terminal
child=r"""
import os,time
pid=os.fork()
if pid==0:
 os.setsid()
 while True: time.sleep(1)
print(str(os.getpid())+' '+str(pid),flush=True)
while True: time.sleep(1)
"""
async def run():
 fd=await receive(path='/channel/handoff.sock',host_uid=0,timeout=30)
 try: terminal=Terminal([sys.executable,'-u','-c',child],'/tmp','/tmp/state',placement_fd=fd)
 finally: os.close(fd)
 try:
  generation=terminal.status()['generation']; cursor=0; data=b''; deadline=time.monotonic()+10
  while not re.search(rb'\d+ \d+',data) and time.monotonic()<deadline:
   item=terminal.read(cursor,generation,wait=1); cursor=item['next']; data+=base64.b64decode(item['data'])
   if item['eof']: break
  found=re.search(rb'(\d+) (\d+)',data)
  if not found: raise RuntimeError('native fixture failed: '+repr(data))
  print('PLACED '+json.dumps([int(found.group(1)),int(found.group(2))]),flush=True)
  await asyncio.Event().wait()
 finally: terminal.close()
asyncio.run(run())
'''
        if native:
            source=r'''
import asyncio,json,os,subprocess,types
from pathlib import Path
from maple.live import NativeSession
from scripts import run_sandbox_service
class ObservedSession(NativeSession):
 async def start(self):
  await super().start()
  async def report():
   while not Path('/tmp/native/worker.sock').exists() or not Path('/tmp/native/events.sock').exists():
    await asyncio.sleep(.05)
   pids=[self.server.status()['pid'],self.terminal.status()['pid']]
   for pid in pids:
    for name in os.listdir('/proc/'+str(pid)+'/fd'):
     try: link=os.readlink('/proc/'+str(pid)+'/fd/'+name)
     except FileNotFoundError: continue
     if link.endswith('/cgroup.procs'): raise RuntimeError('placement descriptor leaked')
   print('PLACED '+json.dumps(pids),flush=True)
  asyncio.create_task(report())
async def run():
 root=Path('/tmp/native'); root.mkdir(); work=root/'work'; work.mkdir(); home=root/'home'; home.mkdir(mode=0o700)
 subprocess.run(['/usr/bin/git','-C',str(work),'init','-q'],check=True)
 (home/'config.toml').write_text('model_provider = "maple"\nmodel = "fixture"\n'
  '[model_providers.maple]\nname = "Maple"\nbase_url = "http://127.0.0.1:13579/v1"\n'
  'wire_api = "responses"\nrequires_openai_auth = false\n'
  +f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n')
 async def health(reader,writer):
  try:
   writer.write(b'\x01\x02'); await writer.drain()
   while True:
    await asyncio.sleep(.5); writer.write(b'\x03'); await writer.drain()
  finally: writer.close(); await writer.wait_closed()
 server=await asyncio.start_unix_server(health,path=str(root/'health.sock'))
 run_sandbox_service.NativeSession=ObservedSession
 args=types.SimpleNamespace(binary='/codex/bin/codex',worktree=str(work),state_directory=str(root/'state'),
  native_home=str(home),home=str(root),worker_socket=str(root/'worker.sock'),event_socket=str(root/'events.sock'),
  model_socket=str(root/'model.sock'),model_port=13579,audit_health_socket=str(root/'health.sock'),
  collector_uid=10000,inkbox_uid=10000,inkbox_gid=10000,native_cgroup_socket='/channel/handoff.sock',
  native_cgroup_host_uid=0)
 try:
  await run_sandbox_service.run(args)
 finally: server.close(); await server.wait_closed()
asyncio.run(run())
'''
        try:
            directory=tempfile.mkdtemp(prefix='maple-container-handoff-')
            os.chown(directory,0,10000); os.chmod(directory,0o750)
            command=['docker','run','-d','--name',name,'--network','none','--read-only','--cap-drop','ALL',
                '--security-opt','no-new-privileges','--user','10000:10000',
                '--tmpfs','/tmp:rw,exec,nosuid,size=67108864,mode=1777',
                '--mount','type=bind,src='+directory+',dst=/channel,readonly']
            if native:
                package=Path(os.environ['MAPLE_TEST_CODEX_DIR']).resolve(strict=True)
                command+=['--mount','type=bind,src='+str(package)+',dst=/codex,readonly']
            command += [image,'python3','-u','-c',source]
            container=subprocess.check_output(command,text=True,stderr=subprocess.PIPE,timeout=20).strip()
            pid=int(subprocess.check_output(['docker','inspect','--format','{{.State.Pid}}',container],text=True).strip())
            parent=_process_group(pid)
            if container not in parent.name: self.fail('Fixture container cgroup identity did not match')
            group=parent/('maple-handoff-fixture-'+tag); group.mkdir()
            raw=Audit(); audit=AuditLatch(raw)
            server=asyncio.create_task(serve_once(path=Path(directory)/'handoff.sock',group=group,peer_pid=pid,
                peer_uid=10000,peer_start_time=start_time(pid),peer_boot_id=boot_id(),socket_gid=10000,
                principal='fixture@example.org',session_id='fixture-session',audit=audit,timeout=30))
            await asyncio.wait_for(server,30)
            expected=None
            for _ in range(200):
                logs=subprocess.check_output(['docker','logs',container],stderr=subprocess.STDOUT,text=True)
                for line in logs.splitlines():
                    if line.startswith('PLACED '): expected=set(json.loads(line[7:]))
                if expected is not None: break
                await asyncio.sleep(0.05)
            if expected is None: self.fail('Container native fixture did not start')
            observed=set()
            for host_pid in (group/'cgroup.procs').read_text().split():
                status=Path('/proc')/host_pid/'status'
                for line in status.read_text().splitlines():
                    if line.startswith('NSpid:'): observed.add(int(line.split()[-1]))
            self.assertEqual(len(expected),2)
            if native: self.assertTrue(expected.issubset(observed))
            else: self.assertEqual(observed,expected)
            self.assertTrue(any(kind=='cgroup_handoff_delivery_observed' for kind,_ in raw.rows))
        finally:
            try:
                if server is not None and not server.done():
                    server.cancel(); await asyncio.gather(server,return_exceptions=True)
                if group is not None and group.exists():
                    try: (group/'cgroup.kill').write_text('1')
                    except FileNotFoundError: pass
                    for _ in range(500):
                        try: events=(group/'cgroup.events').read_text()
                        except FileNotFoundError: break
                        if 'populated 0' in events: break
                        await asyncio.sleep(0.01)
                    try: group.rmdir()
                    except FileNotFoundError: pass
            finally:
                if container is not None:
                    subprocess.run(['docker','rm','-f',container],stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,check=True,timeout=20)
                if directory is not None: shutil.rmtree(directory)
