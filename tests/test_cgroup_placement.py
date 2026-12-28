"""Verify native process placement with a disposable cgroup v2 fixture."""

import os
from pathlib import Path
import select
import shutil
import subprocess
import tempfile
import time
import unittest
import uuid

from maple.cgroup_placement import duplicate_cgroup_procs
from maple.tui import Terminal, codex_command, verify_version


class PlacementValidationTest(unittest.TestCase):
    def test_regular_file_named_cgroup_procs_is_not_a_capability(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'cgroup.procs'
            path.write_text('')
            fd = os.open(path, os.O_WRONLY)
            try:
                with self.assertRaisesRegex(ValueError, 'cgroup v2'):
                    duplicate_cgroup_procs(fd)
            finally:
                os.close(fd)

    def test_invalid_descriptor_types_are_refused(self):
        for value in (None, True, -1, '3'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                duplicate_cgroup_procs(value)

    def test_invalid_placement_never_executes_command_and_releases_terminal_lease(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); descriptor_path = root / 'cgroup.procs'; descriptor_path.touch()
            fd = os.open(descriptor_path, os.O_WRONLY)
            try:
                with self.assertRaises(ValueError):
                    Terminal(['/usr/bin/touch', str(root/'effect')], root, root/'state', placement_fd=fd)
                self.assertFalse((root/'effect').exists())
                terminal = Terminal(['/usr/bin/true'], root, root/'state')
                terminal.close()
            finally:
                os.close(fd)

    def test_invalid_placement_never_executes_native_version_probe(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); fake=root/'cgroup.procs'; fake.touch(); binary=root/'codex'
            binary.write_text('#!/bin/sh\ntouch "'+str(root/'effect')+'"\n')
            binary.chmod(0o755); fd=os.open(fake,os.O_WRONLY)
            try:
                with self.assertRaises(ValueError): verify_version(binary,placement_fd=fd)
                with self.assertRaises(ValueError): codex_command(binary,root,placement_fd=fd)
                self.assertFalse((root/'effect').exists())
            finally:
                os.close(fd)


@unittest.skipUnless(os.environ.get('MAPLE_TEST_CGROUP') == '1', 'Opt in on a disposable cgroup v2 host')
class CgroupPlacementTest(unittest.TestCase):
    def test_terminal_places_both_native_processes_and_detached_descendants_before_exec(self):
        if os.geteuid() != 0: self.fail('The opted-in fixture requires root')
        uid = int(os.environ.get('MAPLE_TEST_CGROUP_UID', '10000'))
        gid = int(os.environ.get('MAPLE_TEST_CGROUP_GID', '10000'))
        if uid <= 0 or gid <= 0: self.fail('The fixture requires a non-root identity')
        group = Path('/sys/fs/cgroup') / ('maple-placement-fixture-' + uuid.uuid4().hex)
        group.mkdir(mode=0o700)
        fd = None; runner = None; directory = None
        try:
            directory = tempfile.mkdtemp(prefix='maple-placement-')
            os.chown(directory, uid, gid); os.chmod(directory, 0o700)
            fd = os.open(group / 'cgroup.procs', os.O_WRONLY | os.O_CLOEXEC)
            child = r'''
import os,sys,time
for name in os.listdir('/proc/self/fd'):
 try: link=os.readlink('/proc/self/fd/'+name)
 except FileNotFoundError: continue
 if link.endswith('/cgroup.procs'): raise SystemExit('placement descriptor leaked')
pid=os.fork()
if pid==0:
 os.setsid()
 while True: time.sleep(1)
print(str(os.getpid())+' '+str(pid),flush=True)
while True: time.sleep(1)
'''
            harness = r'''
import base64,os,re,sys,time
from pathlib import Path
from maple.tui import Terminal
root=Path(sys.argv[1]); fd=int(sys.argv[2]); child=sys.argv[3]; terminals=[]
try:
 for n in range(2):
  term=Terminal([sys.executable,'-u','-c',child,str(fd)],root,root/('state'+str(n)),placement_fd=fd)
  terminals.append(term); generation=term.status()['generation']; cursor=0; data=b''; deadline=time.monotonic()+10
  while not re.search(rb'\d+ \d+',data) and time.monotonic()<deadline:
   item=term.read(cursor,generation,wait=1); cursor=item['next']; data+=base64.b64decode(item['data'])
   if item['eof']: break
  found=re.search(rb'(\d+) (\d+)',data)
  if found is None: raise RuntimeError('native fixture did not start: '+repr(data))
  print(found.group(1).decode()+' '+found.group(2).decode(),flush=True)
 sys.stdin.readline()
finally:
 for term in terminals: term.close()
'''
            def unprivileged():
                os.setgroups([]); os.setgid(gid); os.setuid(uid)
            env = {**os.environ, 'PYTHONPATH':str(Path.cwd())}
            runner = subprocess.Popen(['/usr/bin/python3', '-u', '-c', harness, directory, str(fd), child],
                pass_fds=(fd,), preexec_fn=unprivileged, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, env=env)
            output=b''; deadline=time.monotonic()+15
            while output.count(b'\n') < 2:
                remaining=max(0,deadline-time.monotonic())
                ready, _, _ = select.select([runner.stdout], [], [], remaining)
                if not ready: self.fail('Fixture did not start within the timeout')
                chunk=os.read(runner.stdout.fileno(),4096)
                if not chunk: self.fail('Fixture exited before starting: '+runner.stderr.read().decode())
                output+=chunk
            observed={int(item) for item in output.split()}
            self.assertEqual(len(observed), 4)
            self.assertEqual({int(item) for item in (group / 'cgroup.procs').read_text().split()}, observed)
            self.assertNotIn(runner.pid, observed)
            runner.stdin.write(b'\n'); runner.stdin.flush()
            runner.wait(timeout=15)
            self.assertEqual(runner.returncode, 0, runner.stderr.read().decode())
        finally:
            if runner is not None and runner.poll() is None:
                runner.kill(); runner.wait(timeout=5)
            if runner is not None:
                for stream in (runner.stdin, runner.stdout, runner.stderr):
                    if stream is not None: stream.close()
            if fd is not None: os.close(fd)
            try: (group / 'cgroup.kill').write_text('1')
            except OSError: pass
            deadline = time.monotonic()+5
            while 'populated 0' not in (group/'cgroup.events').read_text() and time.monotonic()<deadline:
                time.sleep(0.01)
            group.rmdir()
            if directory is not None: shutil.rmtree(directory)
