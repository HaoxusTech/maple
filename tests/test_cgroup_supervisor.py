"""Qualify host cgroup provisioning against an isolated Docker Sandbox."""

import asyncio
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid
from types import SimpleNamespace
from unittest.mock import patch

from maple.audit_latch import AuditLatch
from maple.cgroup_handoff import _process_group
from maple.cgroup_supervisor import (_FIELDS, _inspect, _mount_manifest, _placement_args, _validate_container,
                                    load_mount_manifest, provision)
from test_model_relay import Audit


class SupervisorValidationTest(unittest.TestCase):
    def base(self):
        return {'Id':'a'*64,'Image':'sha256:'+'b'*64,'State.Pid':123,'State.Running':True,
            'State.Paused':False,'State.Restarting':False,'State.StartedAt':'fixture',
            'HostConfig.NetworkMode':'none','HostConfig.Privileged':False,'HostConfig.ReadonlyRootfs':True,
            'HostConfig.CapDrop':['ALL'],'HostConfig.CapAdd':None,'HostConfig.PidMode':'',
            'HostConfig.CgroupnsMode':'private','HostConfig.SecurityOpt':['no-new-privileges'],'HostConfig.Tmpfs':None,
            'Config.Env':['PATH=/usr/bin:/bin'],'Mounts':[
                {'Type':'bind','Destination':'/channel','Source':'/host/channel','RW':False,'Propagation':'rprivate'}]}

    def validate(self,item):
        return _validate_container(item,container='a'*64,image='sha256:'+'b'*64,peer_uid=10000,
            socket_path=Path('/host/channel/handoff.sock'),sandbox_socket=Path('/channel/handoff.sock'),host_uid=0,
            approved_mounts=_mount_manifest([{'type':'bind','source':'/host/channel','destination':'/channel',
                                             'read_only':True,'propagation':'rprivate','name':''}]))

    def test_rejects_untrusted_environment_and_code_mount_before_start(self):
        item=self.base(); item['Config.Env'].append('LD_PRELOAD=/fixture/payload')
        with self.assertRaisesRegex(ValueError,'environment is not restricted'): self.validate(item)
        item=self.base(); item['Mounts'].append({'Type':'bind','Destination':'/opt/maple/scripts','Source':'/fixture','RW':True})
        with self.assertRaisesRegex(ValueError,'replace trusted'): self.validate(item)
        item=self.base(); item['Mounts'][0]['RW']=True
        with self.assertRaisesRegex(ValueError,'approved manifest'): self.validate(item)
        item=self.base(); item['Mounts'].append({'Type':'bind','Destination':'/extra','Source':'/host/extra',
                                                'RW':True,'Propagation':'rprivate'})
        with self.assertRaisesRegex(ValueError,'approved manifest'): self.validate(item)
        item=self.base(); item['HostConfig.Tmpfs']={'/opt/maple':'rw'}
        with self.assertRaisesRegex(ValueError,'tmpfs can shadow'): self.validate(item)
        item=self.base(); item['HostConfig.Tmpfs']={'/channel/other':'rw'}
        with self.assertRaisesRegex(ValueError,'tmpfs can shadow'): self.validate(item)

    def test_equivalent_mount_orders_have_identical_inspection(self):
        item=self.base(); item['Mounts'].append({'Type':'bind','Destination':'/fixture','Source':'/host/fixture','RW':True})
        reverse={**item,'Mounts':list(reversed(item['Mounts']))}
        def result(value):
            return SimpleNamespace(returncode=0,stdout=('\n'.join(json.dumps(value[key]) for key in _FIELDS)+'\n').encode())
        with patch('maple.cgroup_supervisor.subprocess.run',side_effect=[result(item),result(reverse)]):
            self.assertEqual(_inspect('a'*64),_inspect('a'*64))

    def test_manifest_is_owner_only_and_refuses_links(self):
        with tempfile.TemporaryDirectory(prefix='maple-mount-policy-') as directory:
            root=Path(directory); path=root/'mounts.json'
            value=[{'type':'bind','source':'/host/channel','destination':'/channel',
                    'read_only':True,'propagation':'rprivate','name':''}]
            path.write_text(json.dumps(value)); path.chmod(0o600)
            self.assertEqual(load_mount_manifest(path),value)
            path.chmod(0o644)
            with self.assertRaisesRegex(ValueError,'owner-only'): load_mount_manifest(path)
            path.chmod(0o600); link=root/'link'; link.symlink_to(path)
            with self.assertRaises(OSError): load_mount_manifest(link)

    def test_abbreviated_or_duplicate_placement_flags_are_refused(self):
        good=['--native-cgroup-socket','/channel/handoff.sock','--native-cgroup-host-uid','0']
        self.assertTrue(_placement_args(good,Path('/channel/handoff.sock'),0))
        for extra in (['--native-cgroup-sock','/other'],['--native-cgroup-host-u','1'],
                      ['--native-cgroup-fd','3'],['--native-cgroup-socket','/other']):
            with self.subTest(extra=extra),self.assertRaises(ValueError):
                _placement_args(good+extra,Path('/channel/handoff.sock'),0)


@unittest.skipUnless(os.environ.get('MAPLE_TEST_CGROUP_DOCKER') and os.environ.get('MAPLE_TEST_CODEX_DIR'),
                     'Opt in with Docker, cgroup v2 and a pinned Codex package')
class DockerSupervisorTest(unittest.IsolatedAsyncioTestCase):
    async def test_provisions_a_pinned_sandbox_and_retains_state_without_replaying(self):
        await self.exercise(failure=None)

    async def test_audit_failure_after_creation_retains_state_and_prevents_replay(self):
        await self.exercise(failure='cgroup_provision_created')

    async def test_audit_failure_after_handoff_preserves_uncertainty_and_prevents_replay(self):
        await self.exercise(failure='cgroup_provision_handoff_observed')

    async def test_killed_supervisor_retains_created_group_and_prevents_replay(self):
        await self.exercise(failure='killed_after_create')

    async def test_new_parent_process_during_handoff_prevents_native_start(self):
        await self.exercise(failure='intruder_during_handoff')

    async def exercise(self, *, failure):
        if os.geteuid()!=0: self.fail('The opted-in fixture requires root')
        tag=uuid.uuid4().hex; name='maple-supervisor-fixture-'+tag[:12]
        directory=None; container=None; health=None; group=None; supervisor=None; intruder=None
        try:
            directory=Path(tempfile.mkdtemp(prefix='maple-supervisor-'))
            os.chown(directory,0,10000); os.chmod(directory,0o750)
            channel=directory/'channel'; channel.mkdir(); os.chown(channel,0,10000); os.chmod(channel,0o750)
            fixture=directory/'fixture'; fixture.mkdir(); os.chown(fixture,10000,10000); os.chmod(fixture,0o700)
            work=fixture/'work'; work.mkdir(); os.chown(work,10000,10000)
            home=fixture/'home'; home.mkdir(mode=0o700); os.chown(home,10000,10000)
            def drop(): os.setgroups([]); os.setgid(10000); os.setuid(10000)
            subprocess.run(['/usr/bin/git','-C',str(work),'init','-q'],preexec_fn=drop,check=True)
            config=home/'config.toml'
            config.write_text('model_provider = "maple"\nmodel = "fixture"\n'
                '[model_providers.maple]\nname = "Maple"\nbase_url = "http://127.0.0.1:13579/v1"\n'
                'wire_api = "responses"\nrequires_openai_auth = false\n'
                '[projects."/fixture/work"]\ntrust_level = "trusted"\n')
            os.chown(config,10000,10000)
            async def heartbeat(reader,writer):
                try:
                    writer.write(b'\x01\x02'); await writer.drain()
                    while True:
                        await asyncio.sleep(.5); writer.write(b'\x03'); await writer.drain()
                except (ConnectionError,OSError): pass
                finally:
                    writer.close()
                    try: await writer.wait_closed()
                    except (ConnectionError,OSError): pass
            health=await asyncio.start_unix_server(heartbeat,path=str(fixture/'health.sock'))
            os.chmod(fixture/'health.sock',0o666)
            image=os.environ['MAPLE_TEST_CGROUP_DOCKER']
            image_id=subprocess.check_output(['docker','image','inspect','--format','{{.Id}}',image],text=True).strip()
            package=Path(os.environ['MAPLE_TEST_CODEX_DIR']).resolve(strict=True)
            command=['docker','run','-d','--name',name,'--network','none','--read-only','--cap-drop','ALL',
                '--security-opt','no-new-privileges','--user','10000:10000','--cgroupns','private',
                '--tmpfs','/tmp:rw,exec,nosuid,size=67108864,mode=1777',
                '--mount','type=bind,src='+str(channel)+',dst=/channel,readonly',
                '--mount','type=bind,src='+str(fixture)+',dst=/fixture',
                '--mount','type=bind,src='+str(package)+',dst=/codex,readonly',
                '--entrypoint','/usr/bin/maple-sandbox',image,
                '--binary','/codex/bin/codex','--worktree','/fixture/work','--state-directory','/fixture/state',
                '--native-home','/fixture/home','--home','/fixture/home','--worker-socket','/fixture/worker.sock',
                '--event-socket','/fixture/events.sock','--model-socket','/fixture/model.sock',
                '--model-port','13579','--audit-health-socket','/fixture/health.sock','--collector-uid','0',
                '--inkbox-uid','10001','--inkbox-gid','10000','--native-cgroup-socket','/channel/handoff.sock',
                '--native-cgroup-host-uid','0']
            container=subprocess.check_output(command,text=True,stderr=subprocess.PIPE,timeout=20).strip()
            pid=int(subprocess.check_output(['docker','inspect','--format','{{.State.Pid}}',container],text=True).strip())
            for _ in range(200):
                try: cmdline=Path(f'/proc/{pid}/cmdline').read_bytes()
                except FileNotFoundError: self.fail('Sandbox exited before handoff')
                if b'/opt/maple/scripts/run_sandbox_service.py' in cmdline: break
                await asyncio.sleep(.05)
            else: self.fail('Trusted Sandbox entry point did not start')
            raw=Audit(); audit=AuditLatch(raw); state=directory/'state'; session=uuid.uuid4().hex
            mounts=[{'type':'bind','source':str(channel),'destination':'/channel','read_only':True,
                     'propagation':'rprivate','name':''},
                    {'type':'bind','source':str(fixture),'destination':'/fixture','read_only':False,
                     'propagation':'rprivate','name':''},
                    {'type':'bind','source':str(package),'destination':'/codex','read_only':True,
                     'propagation':'rprivate','name':''}]
            kwargs={'container':container,'image':image_id,'principal':'fixture@example.org','session_id':session,
                'peer_uid':10000,'socket_gid':10000,'socket_path':channel/'handoff.sock',
                'sandbox_socket':'/channel/handoff.sock','state_directory':state,'approved_mounts':mounts,
                'audit':audit,'timeout':20}
            with self.assertRaisesRegex(ValueError,'identity or isolation'):
                await provision(**{**kwargs,'image':'sha256:'+'0'*64})
            self.assertFalse((state/'handoff.json').exists())
            raw.fail='cgroup_provision_intent'
            with self.assertRaises(OSError): await asyncio.wait_for(provision(**kwargs),30)
            self.assertFalse((state/'handoff.json').exists())
            self.assertFalse((_process_group(pid)/('maple-native-'+session)).exists())
            raw=Audit(); audit=AuditLatch(raw); kwargs['audit']=audit
            if failure=='killed_after_create':
                source=r'''
import asyncio,json,sys
from maple.audit_latch import AuditLatch
from maple.cgroup_supervisor import provision
class Pause:
 async def record(self,kind,raw):
  if kind=='cgroup_provision_created':
   print('CREATED',flush=True)
   await asyncio.Event().wait()
asyncio.run(provision(**json.loads(sys.argv[1]),audit=AuditLatch(Pause())))
'''
                arguments={key:str(value) if isinstance(value,Path) else value for key,value in kwargs.items() if key!='audit'}
                supervisor=await asyncio.create_subprocess_exec(sys.executable,'-u','-c',source,json.dumps(arguments),
                    stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
                line=await asyncio.wait_for(supervisor.stdout.readline(),20)
                if line!=b'CREATED\n':
                    if supervisor.returncode is None: supervisor.kill(); await supervisor.wait()
                    self.fail('Fixture supervisor did not reach creation: '+(await supervisor.stderr.read()).decode())
                supervisor.kill(); await supervisor.wait()
                group=_process_group(pid)/('maple-native-'+session)
                self.assertEqual(json.loads((state/'handoff.json').read_text())['phase'],'created')
                identity=(group.stat().st_dev,group.stat().st_ino)
                with self.assertRaisesRegex(RuntimeError,'requires reconciliation'): await provision(**kwargs)
                self.assertEqual((group.stat().st_dev,group.stat().st_ino),identity)
                self.assertEqual((group/'cgroup.procs').read_text().strip(),'')
                self.assertFalse((fixture/'worker.sock').exists())
                return
            if failure=='intruder_during_handoff':
                test=self
                class IntrudingAudit(Audit):
                    async def record(self,kind,raw):
                        nonlocal intruder
                        await super().record(kind,raw)
                        if kind=='cgroup_handoff_delivery_intent':
                            intruder=subprocess.Popen(['docker','exec',container,'sleep','30'],
                                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                            parent=_process_group(pid)
                            for _ in range(500):
                                if len((parent/'cgroup.procs').read_text().split())>1: return
                                await asyncio.sleep(.01)
                            test.fail('Fixture extra process did not start')
                kwargs['audit']=AuditLatch(IntrudingAudit())
                with self.assertRaisesRegex(ValueError,'unexpected processes'):
                    await asyncio.wait_for(provision(**kwargs),30)
                self.assertEqual(json.loads((state/'handoff.json').read_text())['phase'],'created')
                self.assertFalse((fixture/'worker.sock').exists())
                return
            if failure is not None:
                raw.fail=failure
                with self.assertRaises(OSError): await asyncio.wait_for(provision(**kwargs),30)
                group=_process_group(pid)/('maple-native-'+session)
                self.assertEqual(json.loads((state/'handoff.json').read_text())['phase'],'created')
                identity=(group.stat().st_dev,group.stat().st_ino)
                if failure=='cgroup_provision_created':
                    self.assertEqual((group/'cgroup.procs').read_text().strip(),'')
                    self.assertFalse((fixture/'worker.sock').exists())
                else:
                    for _ in range(300):
                        if (fixture/'worker.sock').exists() and (fixture/'events.sock').exists(): break
                        await asyncio.sleep(.05)
                    else: self.fail('Sandbox worker did not start after the unconfirmed handoff')
                    self.assertGreaterEqual(len((group/'cgroup.procs').read_text().split()),2)
                with self.assertRaisesRegex(RuntimeError,'requires reconciliation'): await provision(**kwargs)
                self.assertEqual((group.stat().st_dev,group.stat().st_ino),identity)
                return
            result=await asyncio.wait_for(provision(**kwargs),30); group=Path(result['group'])
            self.assertEqual(json.loads((state/'handoff.json').read_text())['phase'],'handed_off')
            for _ in range(300):
                if (fixture/'worker.sock').exists() and (fixture/'events.sock').exists(): break
                await asyncio.sleep(.05)
            else: self.fail('Sandbox worker sockets did not start')
            pids=[int(value) for value in (group/'cgroup.procs').read_text().split()]
            names=[Path(f'/proc/{value}/comm').read_text().strip() for value in pids]
            self.assertGreaterEqual(names.count('codex'),2)
            identity=(group.stat().st_dev,group.stat().st_ino)
            with self.assertRaisesRegex(RuntimeError,'requires reconciliation'): await provision(**kwargs)
            self.assertEqual((group.stat().st_dev,group.stat().st_ino),identity)
            other={**kwargs,'session_id':uuid.uuid4().hex,'state_directory':directory/'other-state'}
            with self.assertRaisesRegex(ValueError,'other processes or child groups'): await provision(**other)
            self.assertFalse((directory/'other-state'/'handoff.json').exists())
            self.assertEqual((group.stat().st_dev,group.stat().st_ino),identity)
            self.assertTrue(any(kind=='cgroup_provision_handoff_observed' for kind,_ in raw.rows))
        finally:
            if supervisor is not None and supervisor.returncode is None:
                supervisor.kill(); await supervisor.wait()
            if group is not None and group.exists():
                try: (group/'cgroup.kill').write_text('1')
                except FileNotFoundError: pass
            if container is not None:
                subprocess.run(['docker','rm','-f',container],stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,check=True,timeout=20)
            if intruder is not None:
                try: intruder.wait(timeout=5)
                except subprocess.TimeoutExpired: intruder.kill(); intruder.wait(timeout=5)
            if health is not None: health.close(); await health.wait_closed()
            if directory is not None: shutil.rmtree(directory)
