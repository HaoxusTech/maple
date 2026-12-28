"""Exercise real, credential-free Codex startup; run inside a network-disabled container."""

import argparse
import base64
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import tempfile
import time

from maple.tui import Terminal, codex_command, verify_version


def response(process, identifier, method, params, pending):
    process.stdin.write((json.dumps({"id": identifier, "method": method, "params": params}) + "\n").encode())
    process.stdin.flush()
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        while b"\n" in pending:
            line, _, rest = pending.partition(b"\n")
            pending[:] = rest
            item = json.loads(line)
            if item.get("id") == identifier:
                if "error" in item:
                    raise RuntimeError(f"{method} failed: {item['error']}")
                return item["result"]
        ready, _, _ = select.select([process.stdout], [], [], max(0, deadline - time.monotonic()))
        if not ready:
            break
        chunk = os.read(process.stdout.fileno(), 65536)
        if not chunk:
            break
        pending.extend(chunk)
    raise RuntimeError(f"No response to {method}")


def qualify(binary):
    binary = Path(binary).resolve(strict=True)
    verify_version(binary)
    with tempfile.TemporaryDirectory(prefix="maple-qualification-", dir=Path.home()) as temporary:
        root = Path(temporary)
        home = root / "codex-home"
        home.mkdir(mode=0o700)
        workspace = root / "workspace"
        workspace.mkdir()
        environment = {"HOME": str(root), "CODEX_HOME": str(home),
                       "PATH": f"{binary.parent}:/usr/bin:/bin", "LANG": "C.UTF-8"}
        command = codex_command(binary, workspace)
        terminal = Terminal(command, workspace, root / "terminal", environment=environment,
                            inherit_environment=False)
        try:
            generation = terminal.status()["generation"]
            cursor = 0
            output = bytearray()
            deadline = time.monotonic() + 20
            while b"OpenAI Codex" not in output and time.monotonic() < deadline:
                chunk = terminal.read(cursor, generation, wait=1)
                cursor = chunk["next"]
                output.extend(base64.b64decode(chunk["data"]))
                if len(output) > 256 * 1024:
                    del output[:-256 * 1024]
                if chunk["eof"]:
                    break
            if b"OpenAI Codex" not in output or terminal.status()["exit_code"] is not None:
                raise RuntimeError("Native Codex TUI did not reach its startup screen")
        finally:
            terminal.close()

        process = subprocess.Popen([str(binary), "app-server", "--listen", "stdio://"],
                                   cwd=workspace, env=environment, stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True)
        try:
            pending = bytearray()
            response(process, 1, "initialize", {"clientInfo": {"name": "maple-qualification",
                     "title": "Maple qualification", "version": "0.1"}}, pending)
            process.stdin.write(b'{"method":"initialized","params":{}}\n')
            process.stdin.flush()
            result = response(process, 2, "thread/start", {"cwd": str(workspace),
                              "approvalPolicy": "never", "sandbox": "danger-full-access"}, pending)
            if not result["thread"]["id"] or result["approvalPolicy"] != "never" or result["sandbox"]["type"] != "dangerFullAccess":
                raise RuntimeError("Native thread did not confirm the expected YOLO settings")
        finally:
            # Do not reap before the group signal: the child PID pins its identity.
            try:
                os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            except ChildProcessError:
                raise RuntimeError("Native app-server identity was lost before cleanup") from None
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=5)
            process.stdin.close()
            process.stdout.close()
    print("Native TUI started; a separate app-server thread confirmed YOLO settings.")
    print("No prompt, model request, Slack access, resume or steering was exercised.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", help="path to the pinned native Codex executable")
    qualify(parser.parse_args().binary)
