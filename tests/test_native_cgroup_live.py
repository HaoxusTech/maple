"""Opt-in placement check with an actual pinned Codex process and local fixtures."""

import asyncio
import json
import os
from pathlib import Path
import subprocess
import shutil
import tempfile
import time
import unittest
import uuid

from maple.live import NativeSession


@unittest.skipUnless(os.environ.get('MAPLE_TEST_CGROUP') == '1' and os.environ.get('MAPLE_TEST_CODEX'),
                     'Opt in on a disposable cgroup host with a pinned Codex binary')
class NativeCgroupTest(unittest.IsolatedAsyncioTestCase):

    async def test_failed_start_releases_placement_capability_without_starting_native_process(self):
        if os.geteuid() != 0: self.fail('The opted-in fixture requires root')
        group = Path('/sys/fs/cgroup') / ('maple-native-fixture-' + uuid.uuid4().hex)
        group.mkdir(mode=0o700); fd = None; worker = None; directory = None
        try:
            directory = tempfile.mkdtemp(prefix='maple-native-placement-')
            root=Path(directory); work=root/'work'; work.mkdir(); home=root/'home'; home.mkdir(mode=0o700)
            fd=os.open(group/'cgroup.procs',os.O_WRONLY | os.O_CLOEXEC)
            worker=NativeSession('/usr/bin/false',work,root/'state',home,
                environment={'HOME':str(root),'PATH':'/usr/bin:/bin'},placement_fd=fd)
            os.close(fd); fd=None
            with self.assertRaises(subprocess.CalledProcessError): await worker.start()
            self.assertTrue(worker.closed); self.assertIsNone(worker.placement_fd)
            self.assertEqual((group/'cgroup.procs').read_text().strip(),'')
            for item in Path('/proc/self/fd').iterdir():
                try: destination=os.readlink(item)
                except FileNotFoundError: continue
                self.assertNotEqual(destination,str(group/'cgroup.procs'))
            worker=None
        finally:
            if worker is not None: await worker.close()
            if fd is not None: os.close(fd)
            group.rmdir()
            if directory is not None: shutil.rmtree(directory)

    async def test_actual_native_server_and_tui_are_placed_without_receiving_the_descriptor(self):
        if os.geteuid() != 0: self.fail('The opted-in fixture requires root')
        binary = Path(os.environ['MAPLE_TEST_CODEX']).resolve(strict=True)
        group = Path('/sys/fs/cgroup') / ('maple-native-fixture-' + uuid.uuid4().hex)
        group.mkdir(mode=0o700); worker = None; fd = None; directory = None
        try:
            directory = tempfile.mkdtemp(prefix='maple-native-placement-')
            root = Path(directory); work = root/'work'; work.mkdir(); home = root/'native-home'; home.mkdir(mode=0o700)
            subprocess.run(['/usr/bin/git', '-C', str(work), 'init', '-q'], check=True)
            (home/'config.toml').write_text('model_provider = "maple"\nmodel = "fixture"\n'
                '[model_providers.maple]\nname = "Maple"\nbase_url = "http://127.0.0.1:9/v1"\n'
                'wire_api = "responses"\nrequires_openai_auth = false\n'
                + f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n')
            log=root/'invocations.jsonl'; wrapper=root/'codex'
            wrapper.write_text('#!/usr/bin/python3\n'
                'import json,os,sys\n'
                'links=[]\n'
                'for name in os.listdir("/proc/self/fd"):\n'
                ' try: links.append(os.readlink("/proc/self/fd/"+name))\n'
                ' except FileNotFoundError: pass\n'
                f'with open({str(log)!r},"a") as out:\n'
                ' out.write(json.dumps({"args":sys.argv[1:],"group":open("/proc/self/cgroup").read(),'
                '"leaked":any(item.endswith("/cgroup.procs") for item in links)})+"\\n")\n'
                f'os.execv({str(binary)!r},[{str(binary)!r},*sys.argv[1:]])\n')
            wrapper.chmod(0o755)
            fd = os.open(group/'cgroup.procs', os.O_WRONLY | os.O_CLOEXEC)
            worker = NativeSession(wrapper, work, root/'state', home,
                environment={'HOME':str(root), 'PATH':f'{binary.parent}:/usr/bin:/bin', 'LANG':'C.UTF-8'},
                placement_fd=fd)
            os.close(fd); fd = None
            await worker.start()
            invocations=[json.loads(line) for line in log.read_text().splitlines()]
            self.assertEqual(len(invocations),4)
            self.assertEqual(invocations[0]['args'],['--version'])
            self.assertEqual(invocations[1]['args'][0],'app-server')
            self.assertEqual(invocations[2]['args'],['--version'])
            self.assertIn('--remote',invocations[3]['args'])
            for item in invocations:
                self.assertIn(group.name,item['group'])
                self.assertFalse(item['leaked'])
            pids = {worker.server.status()['pid'], worker.terminal.status()['pid']}
            self.assertEqual(len(pids), 2)
            self.assertTrue(pids.issubset({int(pid) for pid in (group/'cgroup.procs').read_text().split()}))
            for pid in pids:
                for item in (Path('/proc')/str(pid)/'fd').iterdir():
                    try: destination = os.readlink(item)
                    except FileNotFoundError: continue
                    self.assertFalse(destination.endswith('/cgroup.procs'))
            self.assertIsNone(worker.placement_fd)
            for item in Path('/proc/self/fd').iterdir():
                try: destination = os.readlink(item)
                except FileNotFoundError: continue
                self.assertNotEqual(destination, str(group/'cgroup.procs'))
            await worker.close(); worker = None
        finally:
            if worker is not None: await worker.close()
            if fd is not None: os.close(fd)
            try: (group/'cgroup.kill').write_text('1')
            except OSError: pass
            deadline=time.monotonic()+5
            while 'populated 0' not in (group/'cgroup.events').read_text() and time.monotonic()<deadline:
                await asyncio.sleep(0.01)
            group.rmdir()
            if directory is not None: shutil.rmtree(directory)
