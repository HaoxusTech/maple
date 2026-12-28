"""Local PTY owner for a pinned native agent TUI; all terminal bytes are native.

The private Unix socket is an internal interface, not an authenticated web viewer.
Input receipts establish a terminal write, never model acceptance or durable delivery.
"""

import argparse
import base64
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pty
import re
import select
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import termios
import threading
import time
import tty
import uuid

from .namespace import claim
from .cgroup_placement import attach_current, duplicate_cgroup_procs

MAX_MESSAGE = 64 * 1024
# UTF-8 JSON can double valid text through quote/backslash escaping. Leave
# bounded room for action, generation and other request fields as well.
MAX_REQUEST = 2 * MAX_MESSAGE + 1024
KEYS = {"enter": b"\r", "tab": b"\t", "escape": b"\x1b", "up": b"\x1b[A",
        "down": b"\x1b[B", "ctrl-c": b"\x03", "ctrl-d": b"\x04"}
KEYS.update({str(digit): str(digit).encode() for digit in range(1, 10)})  # Select a numbered row.


class Terminal:
    """One PTY process, serialized input, and a bounded reconnectable byte stream."""

    def __init__(self, command, worktree, state_directory, *, columns=120, rows=40,
                 history_limit=8 * 1024 * 1024, environment=None, native_control=False, inherited_fds=(),
                 inherit_environment=True, placement_fd=None):
        self.directory = Path(state_directory).resolve()
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = self.directory.stat()
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("state directory must belong to this user and have mode 0700")
        self.lock = os.open(self.directory / "owner.lock", os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(self.lock)
            raise RuntimeError("a terminal owner still holds this session") from None
        try:
            # A standalone owner uses the canonical state directory. A TUI
            # inside NativeSession uses its distinct terminal subdirectory.
            # Retain owner.lock too, so older terminal owners remain fenced.
            self.runtime_owner = claim(self.directory, timeout=0)
        except BaseException:
            os.close(self.lock)
            raise
        self.input_lock = threading.Lock()
        self.control_lock = threading.Lock()
        self.control = None
        self.control_stream = None
        self.control_sequence = 0
        self.control_error = None
        self.control_ready = False
        self.output_lock = threading.Condition()
        self.history = bytearray()
        self.history_limit = history_limit
        self.start_offset = 0
        self.generation = str(uuid.uuid4())
        self.reader_error = None
        self.output_complete = False
        self.closed = False
        self.identity_lost = False
        self.process_lock = threading.Lock()
        self.master, slave = pty.openpty()
        os.set_blocking(self.master, False)
        control_child = None
        placement = None
        try:
            self.resize(columns, rows)
            # A runtime that passes its complete environment inherits nothing else.
            ambient = {key: value for key, value in os.environ.items() if inherit_environment
                       and (not native_control or not key.startswith("MAPLE_NATIVE_"))}
            environment = {**ambient, **(environment or {}), "TERM": "xterm-256color"}
            inherited = [self.lock, self.runtime_owner, *inherited_fds]
            if placement_fd is not None:
                placement = duplicate_cgroup_procs(placement_fd)
                inherited.append(placement)
            if native_control:
                self.control, control_child = socket.socketpair()
                self.control.settimeout(10)
                self.control_stream = self.control.makefile("rb")
                inherited.append(control_child.fileno())
                environment["MAPLE_NATIVE_CONTROL_FD"] = str(control_child.fileno())
                environment["MAPLE_NATIVE_OWNER_FD"] = str(self.lock)
            def child_setup():
                if placement is not None:
                    attach_current(placement)
                os.setsid()
                fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

            # The TUI inherits the lease, fencing a second owner even if its
            # supervisor dies before the native process has actually exited.
            self._process = subprocess.Popen(
                command, cwd=worktree, stdin=slave, stdout=slave, stderr=slave,
                preexec_fn=child_setup, pass_fds=tuple(inherited), env=environment,
            )
        except BaseException:
            if self.control_stream:
                self.control_stream.close()
            if self.control:
                self.control.close()
            os.close(self.master)
            os.close(self.lock)
            os.close(self.runtime_owner)
            raise
        finally:
            if placement is not None:
                os.close(placement)
            if control_child:
                control_child.close()
            os.close(slave)
        self.reader = threading.Thread(target=self._read, name="native-terminal", daemon=True)
        self.reader.start()

    def _read(self):
        try:
            while True:
                if self.closed:
                    break
                if not select.select([self.master], [], [], 0.25)[0]:
                    continue
                try:
                    data = os.read(self.master, 65536)
                except OSError as error:
                    if error.errno == errno.EAGAIN:
                        continue
                    if error.errno == errno.EIO:  # PTY slave closed.
                        break
                    raise
                if not data:
                    break
                with self.output_lock:
                    self.history.extend(data)
                    excess = len(self.history) - self.history_limit
                    if excess > 0:
                        del self.history[:excess]
                        self.start_offset += excess
                    self.output_lock.notify_all()
        except OSError as error:
            if not self.closed:
                self.reader_error = str(error)
        finally:
            with self.output_lock:
                self.output_complete = True
                self.output_lock.notify_all()

    def _exit_code(self):
        # waitid(WNOWAIT) observes exit without reaping the group leader. Its
        # PID remains reserved until close has signalled the process group.
        with self.process_lock:
            if self.identity_lost:
                raise RuntimeError("terminal process identity lost")
            if self._process.returncode is not None:
                return self._process.returncode
            result = os.waitid(os.P_PID, self._process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            if result is None:
                return None
            return result.si_status if result.si_code == os.CLD_EXITED else -result.si_status

    def status(self):
        with self.output_lock:
            return {"generation": self.generation, "pid": self._process.pid,
                    "exit_code": self._exit_code(), "start": self.start_offset,
                    "end": self.start_offset + len(self.history), "error": self.reader_error,
                    "output_complete": self.output_complete,
                    "native_control": self.control is not None,
                    "columns": self.columns, "rows": self.rows}

    def native(self, action, thread_id=None):
        """Forward typed input to the same TUI event loop; never retry uncertainty."""
        with self.control_lock:
            if self.control is None:
                raise RuntimeError("native control is not enabled")
            if self.control_error:
                raise RuntimeError(self.control_error)
            if self.closed or self._exit_code() is not None:
                raise RuntimeError("native terminal is not running")
            if not self.control_ready:
                if not select.select([self.control], [], [], 0.1)[0]:
                    raise RuntimeError("native control is not ready; retry status after startup")
                try:
                    hello = json.loads(self.control_stream.readline(MAX_REQUEST))
                    if hello != {"hello": "maple-native-control/1"}:
                        raise ValueError("unexpected native control handshake")
                    self.control_ready = True
                except (OSError, ValueError) as error:
                    self.control_error = "native control handshake failed; reconcile this owner"
                    raise RuntimeError(self.control_error) from error
            self.control_sequence += 1
            sequence = self.control_sequence
            payload = {"version": 1, "id": sequence, "thread_id": thread_id, "action": action}
            encoded = json.dumps(payload, ensure_ascii=False).encode() + b"\n"
            if len(encoded) > MAX_REQUEST:
                raise ValueError("native request exceeds wire limit")
            try:
                self.control.sendall(encoded)
                response = json.loads(self.control_stream.readline(2 * MAX_REQUEST))
                if response.get("id") != sequence:
                    raise ValueError("native response identity mismatch")
            except (OSError, ValueError) as error:
                self.control_error = "native delivery uncertain; reconcile this owner before further input"
                raise RuntimeError(self.control_error) from error
            if "error" in response:
                raise RuntimeError(response["error"])
            return {**response["result"], "generation": self.generation, "sequence": sequence}

    def read(self, offset, generation, *, wait=0):
        if generation != self.generation:
            raise ValueError("terminal generation changed; reconnect explicitly")
        with self.output_lock:
            if not self.start_offset <= offset <= self.start_offset + len(self.history):
                raise ValueError("output cursor expired or invalid; retained output has a gap")
            if offset == self.start_offset + len(self.history) and not self.output_complete:
                self.output_lock.wait(timeout=min(max(wait, 0), 5))
            if offset < self.start_offset:
                raise ValueError("output cursor expired; retained output has a gap")
            data = bytes(self.history[offset - self.start_offset:][:65536])
            return {"generation": self.generation, "offset": offset, "next": offset + len(data),
                    "data": base64.b64encode(data).decode(), "exit_code": self._exit_code(),
                    "eof": self.output_complete and offset + len(data) == self.start_offset + len(self.history),
                    "error": self.reader_error}

    def _write(self, data):
        with self.input_lock:
            if self.closed or self._exit_code() is not None:
                raise RuntimeError("native terminal is not running")
            # A failure after a partial write is uncertain; the caller must not retry blindly.
            remaining = memoryview(data)
            deadline = time.monotonic() + 10
            while remaining:
                if time.monotonic() >= deadline:
                    raise RuntimeError(f"terminal input uncertain: wrote {len(data) - len(remaining)} of {len(data)} bytes")
                if not select.select([], [self.master], [], 0.1)[1]:
                    continue
                try:
                    count = os.write(self.master, remaining)
                except BlockingIOError:
                    continue
                remaining = remaining[count:]
        return {"state": "written", "generation": self.generation, "bytes": len(data)}

    def send(self, text, *, queue=False):
        """Paste then press Enter/Tab; native modal focus still owns those keys.

        This is keyboard delivery, not semantic enqueue: Enter can confirm an
        active approval even when the pasted message was unrelated.
        """
        # Tab is Codex's native queue key; it is not a hold.
        return self._write(self._pasted(text) + (b"\t" if queue else b"\r"))

    def write_bytes(self, data):
        """Write bounded native terminal bytes without modifying their meaning."""
        if not isinstance(data,bytes) or not 1<=len(data)<=65536:
            raise ValueError('Terminal input must contain 1 to 65536 bytes')
        return self._write(data)

    def paste(self, text):
        """Paste without a key, for a TUI that needs Enter as a separate keystroke."""
        return self._write(self._pasted(text))

    @staticmethod
    def _pasted(text):
        encoded = text.encode("utf-8")
        if not encoded or len(encoded) > MAX_MESSAGE:
            raise ValueError("message must contain 1 to 65536 UTF-8 bytes")
        if any(ord(char) < 32 and char not in "\n\t" or ord(char) == 127 for char in text):
            raise ValueError("message contains terminal control characters")
        # Bracketed paste preserves multiline text and prevents text becoming
        # keyboard shortcuts.
        return b"\x1b[200~" + encoded + b"\x1b[201~"

    def key(self, key):
        """Press a named key, or one printable ASCII character, such as a native answer key."""
        if key in KEYS:
            return self._write(KEYS[key])
        if len(key) == 1 and key.isascii() and key.isprintable():
            return self._write(key.encode())
        raise ValueError("unknown terminal key")

    def resize(self, columns, rows):
        if not 20 <= columns <= 500 or not 5 <= rows <= 200:
            raise ValueError("terminal size outside supported range")
        with self.input_lock:
            fcntl.ioctl(self.master, termios.TIOCSWINSZ, struct.pack("HHHH", rows, columns, 0, 0))
            self.columns, self.rows = columns, rows

    def close(self):
        identity_lost = False
        with self.process_lock:
            if self.closed:
                return
            self.closed = True
            try:
                # A waitable child reserves the leader PID. Do not signal if
                # another actor unexpectedly reaped it and identity was lost.
                os.waitid(os.P_PID, self._process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            except ChildProcessError:
                identity_lost = True
                self.identity_lost = True
                # Popen must stop tracking the already-reaped child. Its
                # fallback return code is not an observed exit status.
                self._process.wait(timeout=0)
            if not identity_lost:
                try:
                    os.killpg(self._process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                self._process.wait(timeout=5)
        os.close(self.master)
        self.reader.join(timeout=2)
        if self.control_stream:
            self.control_stream.close()
        if self.control:
            self.control.close()
        os.close(self.lock)
        os.close(self.runtime_owner)
        if identity_lost:
            raise RuntimeError("terminal process identity lost; group was not signalled")


def runtime_pin():
    return json.loads((Path(__file__).resolve().parents[1] / "config/codex.lock.json").read_text())


YOLO_FLAG = "--dangerously-bypass-approvals-and-sandbox"
YOLO_APPROVAL = "never"
YOLO_SANDBOX = "dangerFullAccess"


def verify_native_package(binary):
    pin = runtime_pin()
    native = pin["native_control"]
    package = Path(binary).resolve().parent.parent
    manifest = json.loads((package / "maple-native-build.json").read_text())
    expected = {"protocol": native["protocol"], "source_revision": pin["source_revision"],
                "patch_sha256": native["patch_sha256"],
                "lock_normalized_sha256": native["lock_normalized_sha256"],
                "helper_archive_sha256": pin["platforms"][native["platform"]]["sha256"]}
    if any(manifest.get(key) != value for key, value in expected.items()):
        raise ValueError("native package provenance differs from the pinned patch")
    required = {"bin/codex", "bin/codex-code-mode-host", "codex-resources/bwrap", "codex-path/rg"}
    if not required.issubset(manifest["files"]):
        raise ValueError("native package is missing required matching helpers")
    if manifest["files"].keys() != manifest["official_files"].keys():
        raise ValueError("native package inventory differs from its official helper package")
    for name, original in manifest["official_files"].items():
        if name not in {"bin/codex", "codex-package.json"} and manifest["files"][name] != original:
            raise ValueError(f"native helper differs from the verified official package: {name}")
    if manifest["build"]["bwrap_sha256"] != manifest["official_files"]["codex-resources/bwrap"]:
        raise ValueError("native build does not declare the matching bundled-bwrap digest")
    for name, expected_hash in manifest["files"].items():
        path = (package / name).resolve()
        if not path.is_relative_to(package):
            raise ValueError("native package file escapes its installation")
        with path.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != expected_hash:
                raise ValueError(f"native package file checksum mismatch: {name}")


def verify_version(binary, *, placement_fd=None):
    pin = runtime_pin()
    if placement_fd is None:
        actual = subprocess.check_output([str(binary), "--version"], text=True).strip()
    else:
        placement = duplicate_cgroup_procs(placement_fd)
        try:
            actual = subprocess.check_output([str(binary), "--version"], text=True,
                pass_fds=(placement,), preexec_fn=lambda: attach_current(placement)).strip()
        finally:
            os.close(placement)
    if actual != f"codex-cli {pin['version']}":
        raise ValueError(f"runtime must match pinned Codex {pin['version']}")


def codex_model_options(model, reasoning_effort):
    """Select native model options without provisioning provider credentials."""
    options = []
    if model is not None:
        if not isinstance(model, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}', model):
            raise ValueError('A valid native model identifier is required')
        options.extend(['--model', model])
    if reasoning_effort is not None:
        if reasoning_effort not in ('none', 'minimal', 'low', 'medium', 'high', 'xhigh'):
            raise ValueError('A valid native reasoning effort is required')
        options.extend(['-c', 'model_reasoning_effort=' + json.dumps(reasoning_effort)])
    return options


def codex_command(binary, worktree, resume=None, *, remote=None, placement_fd=None,native_questions=False,
                  model=None,reasoning_effort=None):
    if type(native_questions) is not bool: raise ValueError('Native question setting must be boolean')
    verify_version(binary, placement_fd=placement_fd)
    connection = ["--remote", remote] if remote else ["--no-daemon"]
    command = [str(binary), *codex_model_options(model,reasoning_effort), *connection, "--no-alt-screen", "-C", str(worktree),
               "-c", 'web_search="disabled"',
               "--disable", "multi_agent", "--disable", "multi_agent_v2"]
    if native_questions: command.extend(['-c','features.default_mode_request_user_input=true'])
    # Remote resume rejects permission flags. NativeSession confirms the same
    # policy through the existing thread's supported settings API instead.
    if not (remote and resume):
        command.append(YOLO_FLAG)

    if resume:
        command.extend(["resume", str(uuid.UUID(resume))])
    return command


class RequestHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(10)
        try:
            line = self.rfile.readline(MAX_REQUEST + 1)
            if len(line) > MAX_REQUEST or not line.endswith(b"\n"):
                raise ValueError("invalid or oversized request")
            request = json.loads(line)
            terminal = self.server.terminal
            action = request["action"]
            if action in {"send", "key", "resize", "native", "clear", "stop", "answer"} and request.get("generation") != terminal.generation:
                raise ValueError("terminal generation changed; reconnect explicitly")
            if action == "status":
                result = terminal.status()
            elif action == "read":
                result = terminal.read(request["offset"], request["generation"], wait=request.get("wait", 0))
            elif action == "send":
                result = terminal.send(request["text"], queue=request.get("queue", False))
            elif action == "key":
                result = terminal.key(request["key"])
            elif action == "native":
                result = self.server.native_input(request["input"], request.get("thread_id")) if hasattr(self.server, "native_input") else terminal.native(request["input"], request.get("thread_id"))
            elif action == "clear" and hasattr(self.server, "clear_native"):
                result = self.server.clear_native()
            elif action == "stop" and hasattr(self.server, "stop_native"):
                result = self.server.stop_native()
            elif action == "answer" and hasattr(self.server, "answer_native"):
                result = self.server.answer_native(request["token"], request["result"])
            elif action == "resize":
                terminal.resize(request["columns"], request["rows"])
                result = {"state": "resized"}
            else:
                raise ValueError("unknown action")
            response = {"result": result}
        except (ValueError, KeyError, TypeError, OSError, RuntimeError) as error:
            response = {"error": str(error)}
        try:
            self.wfile.write(json.dumps(response).encode() + b"\n")
        except OSError:
            pass  # Disconnecting a viewer must not stop the TUI.


class Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    request_queue_size = 16


def request(socket_path, action, *, timeout=10, **parameters):
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(timeout)
        connection.connect(str(socket_path))
        connection.sendall(json.dumps({"action": action, **parameters}, ensure_ascii=False).encode() + b"\n")
        with connection.makefile("rb") as stream:
            result = json.loads(stream.readline(2 * MAX_REQUEST))
    if "error" in result:
        raise RuntimeError(result["error"])
    return result["result"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    serve = sub.add_parser("serve")
    serve.add_argument("--state-directory", type=Path, required=True)
    serve.add_argument("--worktree", type=Path, required=True)
    serve.add_argument("--codex", type=Path, required=True)
    serve.add_argument("--resume")
    serve.add_argument("--native-control", action="store_true")
    serve.add_argument("--deployment-root", type=Path)
    for name in ("auth-home", "broker-socket", "token-file", "provider-trust"):
        serve.add_argument("--" + name, type=Path)
    for name in ("status", "send", "key", "watch"):
        command = sub.add_parser(name)
        command.add_argument("--socket", type=Path, required=True)
        if name == "send":
            command.add_argument("--queue", action="store_true")
        if name == "key":
            command.add_argument("key", choices=KEYS)
    args = parser.parse_args()
    if args.action == "serve":
        boundary = (args.auth_home, args.broker_socket, args.token_file, args.provider_trust)
        if args.native_control:
            if not args.auth_home or any(boundary[1:]) or args.deployment_root:
                parser.error("serial native control requires --auth-home; outer broker isolation is a separate deployment concern")
            from .broker_serial import serve_native
            import asyncio
            asyncio.run(serve_native(args.codex, args.worktree, args.state_directory, args.auth_home, args.resume))
            return
        if (any(boundary) or args.deployment_root) and not all(boundary):
            parser.error("the outer native boundary requires --auth-home, --broker-socket, --token-file and --provider-trust")
        if all(boundary):
            command = ["env", f"PYTHONPATH={Path(__file__).resolve().parents[1]}",
                       sys.executable, "-m", "maple.native_auth", "run",
                       "--binary", str(args.codex.resolve()), "--workspace", str(args.worktree.resolve())]
            for name, path in zip(("auth-home", "broker-socket", "token-file", "provider-trust"), boundary):
                command.extend(["--" + name, str(path.resolve())])
            if args.resume:
                command.extend(["--resume", args.resume])
            if args.deployment_root:
                command.extend(["--deployment-root", str(args.deployment_root.resolve())])
        else:
            command = codex_command(args.codex.resolve(), args.worktree.resolve(), args.resume)
        terminal = Terminal(command,
                            args.worktree.resolve(), args.state_directory, native_control=args.native_control)
        socket_path = terminal.directory / "terminal.sock"
        try:
            socket_path.unlink(missing_ok=True)
            with Server(str(socket_path), RequestHandler) as server:
                os.chmod(socket_path, 0o600)
                server.terminal = terminal
                server.timeout = 0.25
                signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
                # Keep final output available after native exit, including for
                # readers that reconnect later. The supervisor stops this owner.
                while True:
                    server.handle_request()
        finally:
            terminal.close()
            socket_path.unlink(missing_ok=True)
    elif args.action == "watch":
        state = request(args.socket, "status")
        if state["start"]:
            parser.error("earlier terminal bytes expired; cannot replay a complete terminal")
        offset = 0
        interactive = sys.stdout.isatty()
        needs_resize = interactive

        def resized(*_):
            nonlocal needs_resize
            needs_resize = True

        previous_handler = signal.signal(signal.SIGWINCH, resized) if interactive else None
        viewer_input = sys.stdin.fileno() if interactive and sys.stdin.isatty() else None
        previous_mode = termios.tcgetattr(viewer_input) if viewer_input is not None else None
        try:
            if viewer_input is not None:
                # This is an output-only viewer. Terminal capability replies
                # must not echo over native frames or reach the operator's shell.
                tty.setcbreak(viewer_input)
            while True:
                if viewer_input is not None:
                    termios.tcflush(viewer_input, termios.TCIFLUSH)
                if needs_resize:
                    needs_resize = False
                    size = os.get_terminal_size(sys.stdout.fileno())
                    request(args.socket, "resize", columns=size.columns, rows=size.lines,
                            generation=state["generation"])
                chunk = request(args.socket, "read", offset=offset, generation=state["generation"],
                                wait=0.25 if interactive else 5)
                sys.stdout.buffer.write(base64.b64decode(chunk["data"]))
                sys.stdout.buffer.flush()
                offset = chunk["next"]
                if chunk["error"]:
                    raise RuntimeError(f"terminal output failed: {chunk['error']}")
                if chunk["eof"]:
                    break
        except KeyboardInterrupt:
            pass
        finally:
            if previous_mode is not None:
                termios.tcsetattr(viewer_input, termios.TCSAFLUSH, previous_mode)
            if interactive:
                signal.signal(signal.SIGWINCH, previous_handler)
            sys.stdout.write("\x1b[0m\x1b[?25h\x1b[?2004l\x1b[?1004l")
    elif args.action == "send":
        state = request(args.socket, "status")
        print(json.dumps(request(args.socket, "send", text=sys.stdin.read(MAX_MESSAGE + 1),
                                 queue=args.queue, generation=state["generation"])))
    elif args.action == "key":
        state = request(args.socket, "status")
        print(json.dumps(request(args.socket, "key", key=args.key, generation=state["generation"])))
    else:
        print(json.dumps(request(args.socket, "status")))


if __name__ == "__main__":
    main()
