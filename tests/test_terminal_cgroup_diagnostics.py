"""Bounded diagnostics for the disposable terminal-cgroup qualification."""

import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from scripts.qualify_terminal_multiplexer_cgroup import draft_visible, observe_proxy_reconnection, read_report


class TerminalCgroupDiagnosticsTest(unittest.TestCase):
    def test_draft_must_be_in_the_composer_not_scrollback(self):
        self.assertTrue(draft_visible(['earlier text','› unsent follow-up fixture  ','footer'],'unsent follow-up fixture'))
        self.assertFalse(draft_visible(['› unsent follow-up fixture','› ','footer'],'unsent follow-up fixture'))

    def test_observer_requires_the_bound_peer_and_cleans_its_fixture_socket(self):
        temporary=tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        root=Path(temporary.name); state=root/'state'; state.mkdir()
        observer=state/'obs-123456abcdef.sock'
        stale=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); stale.bind(str(observer)); stale.close()
        group=root/'group'; group.mkdir(); (group/'cgroup.procs').write_text(str(os.getpid()))
        group_fd=os.open(group,os.O_RDONLY|os.O_DIRECTORY); self.addCleanup(os.close,group_fd)
        def reconnect():
            deadline=time.monotonic()+5
            while time.monotonic()<deadline:
                client=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
                try:
                    client.connect(str(observer))
                    client.sendall(b'GET / HTTP/1.1\r\nUpgrade: websocket\r\n\r\n')
                    return
                except (FileNotFoundError,ConnectionRefusedError):
                    time.sleep(.01)
                finally:
                    client.close()
        thread=threading.Thread(target=reconnect); thread.start()
        try:
            observe_proxy_reconnection(root/'tmux.sock',group_fd,os.getuid(),os.getgid(),os.getpid())
        finally:
            thread.join(timeout=6)
        self.assertFalse(thread.is_alive())
        self.assertFalse(observer.exists())

    def run_child(self,code):
        read_fd,write_fd=os.pipe()
        manager=subprocess.Popen([sys.executable,'-c',code,str(write_fd)],pass_fds=(write_fd,),
                                 stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        os.close(write_fd)
        self.addCleanup(os.close,read_fd)
        self.addCleanup(manager.stderr.close)
        self.addCleanup(self.stop,manager)
        return manager,read_fd

    @staticmethod
    def stop(manager):
        if manager.poll() is None: manager.kill()
        manager.wait(timeout=5)

    def test_failure_retains_only_the_tail_without_blocking_a_noisy_child(self):
        manager,fd=self.run_child("import os,sys; os.write(2,b'x'*100000+b'END'); os.close(int(sys.argv[1]))")
        with self.assertRaisesRegex(RuntimeError,'report was incomplete') as caught:
            read_report(manager,fd,timeout=5)
        notes=caught.exception.__notes__
        self.assertEqual(len(notes),1)
        self.assertTrue(notes[0].endswith('END'))
        self.assertLessEqual(len(notes[0]),8192+40)

    def test_valid_report_is_returned_while_stderr_is_drained(self):
        manager,fd=self.run_child("import os,sys; os.write(2,b'warning'); os.write(int(sys.argv[1]),b'{}\\n')")
        self.assertEqual(read_report(manager,fd,timeout=5),b'{}\n')


if __name__=='__main__':
    unittest.main()
