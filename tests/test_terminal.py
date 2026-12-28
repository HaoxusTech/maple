"""First-party checks of the real terminal owner, without a model or chat service."""

import base64
import os
from pathlib import Path
import re
import signal
import sys
import tempfile
import time
import unittest
from unittest import mock

from maple.tui import Terminal


class TerminalTest(unittest.TestCase):
    def test_persistent_terminal_accepts_input_and_streams_actual_output(self):
        child = (
            "import base64,sys,termios; "
            "a=termios.tcgetattr(0); a[3] &= ~termios.ECHO; termios.tcsetattr(0,termios.TCSANOW,a); "
            "print('READY',flush=True); "
            "line=sys.stdin.buffer.readline(); "
            "print('RECEIVED:'+base64.b64encode(line).decode(),flush=True)"
        )
        temporary = self.enterContext(tempfile.TemporaryDirectory())
        state = Path(temporary) / "state"
        terminal = Terminal([sys.executable, "-u", "-c", child], temporary, state)
        self.addCleanup(terminal.close)
        generation = terminal.status()["generation"]
        cursor = 0
        output = bytearray()

        def read_until(marker):
            nonlocal cursor
            deadline = time.monotonic() + 10
            while marker not in output and time.monotonic() < deadline:
                result = terminal.read(cursor, generation, wait=1)
                cursor = result["next"]
                output.extend(base64.b64decode(result["data"]))
                if result["eof"]:
                    break
            self.assertIn(marker, output)

        read_until(b"READY")
        self.assertEqual(terminal.send("hello Maple")["state"], "written")
        expected = base64.b64encode(b"\x1b[200~hello Maple\x1b[201~\n")
        read_until(b"RECEIVED:" + expected)
        with self.assertRaisesRegex(ValueError, "generation changed"):
            terminal.read(0, "a-different-generation")

    def test_terminal_refuses_concurrent_owner(self):
        temporary = self.enterContext(tempfile.TemporaryDirectory())
        state = Path(temporary) / "state"
        terminal = Terminal([sys.executable, "-c", "import time; time.sleep(30)"], temporary, state)
        self.addCleanup(terminal.close)
        with self.assertRaisesRegex(RuntimeError, "terminal owner"):
            Terminal([sys.executable, "-c", "pass"], temporary, state)

    def test_close_releases_locks_when_descendant_ignores_termination(self):
        child = (
            "import os,signal,time; pid=os.fork(); "
            "exec(\"if pid == 0:\\n"
            " signal.signal(signal.SIGTERM, signal.SIG_IGN)\\n"
            " signal.signal(signal.SIGHUP, signal.SIG_IGN)\\n"
            " print('DESCENDANT:%d' % os.getpid(), flush=True)\\n"
            " while True: time.sleep(1)\\n"
            "else:\\n"
            " while True: time.sleep(1)\")"
        )
        temporary = self.enterContext(tempfile.TemporaryDirectory())
        state = Path(temporary) / "state"
        terminal = Terminal([sys.executable, "-u", "-c", child], temporary, state)
        self.addCleanup(terminal.close)
        generation = terminal.status()["generation"]
        cursor = 0
        output = bytearray()
        deadline = time.monotonic() + 10
        match = None
        while match is None and time.monotonic() < deadline:
            result = terminal.read(cursor, generation, wait=1)
            cursor = result["next"]
            output.extend(base64.b64decode(result["data"]))
            match = re.search(rb"DESCENDANT:(\d+)", output)
            if result["eof"]:
                break
        self.assertIsNotNone(match, output.decode(errors="replace"))
        descendant = int(match.group(1))
        descendant_fd = os.pidfd_open(descendant)
        self.addCleanup(os.close, descendant_fd)

        def kill_if_alive():
            try:
                signal.pidfd_send_signal(descendant_fd, signal.SIGKILL)
            except ProcessLookupError:
                pass

        self.addCleanup(kill_if_alive)
        terminal.close()
        replacement = Terminal([sys.executable, "-c", "pass"], temporary, state)
        self.addCleanup(replacement.close)

    def test_exited_leader_remains_waitable_until_group_is_signalled(self):
        temporary = self.enterContext(tempfile.TemporaryDirectory())
        terminal = Terminal([sys.executable, "-c", "raise SystemExit(7)"], temporary, Path(temporary) / "state")
        self.addCleanup(terminal.close)
        deadline = time.monotonic() + 10
        while terminal.status()["exit_code"] is None and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(terminal.status()["exit_code"], 7)
        pid = terminal.status()["pid"]
        original_killpg = os.killpg

        def check_identity_before_signal(group, sig):
            self.assertEqual(group, pid)
            self.assertIsNotNone(os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT))
            return original_killpg(group, sig)

        with mock.patch("maple.tui.os.killpg", side_effect=check_identity_before_signal) as kill_group:
            terminal.close()
        kill_group.assert_called_once_with(pid, signal.SIGKILL)
        with self.assertRaises(ChildProcessError):
            os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)

    def test_close_does_not_signal_when_identity_was_reaped_elsewhere(self):
        temporary = self.enterContext(tempfile.TemporaryDirectory())
        terminal = Terminal([sys.executable, "-c", "pass"], temporary, Path(temporary) / "state")
        self.addCleanup(terminal.close)
        os.waitpid(terminal.status()["pid"], 0)
        with mock.patch("maple.tui.os.killpg") as kill_group:
            with self.assertRaisesRegex(RuntimeError, "identity lost"):
                terminal.close()
        kill_group.assert_not_called()
        with self.assertRaisesRegex(RuntimeError, "identity lost"):
            terminal.status()


if __name__ == "__main__":
    unittest.main()
