"""WSL host only. Monitor one dedicated cloudflared Quick Tunnel, outside the chat path."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time


def run(*args):
    return subprocess.check_output(args, stderr=subprocess.STDOUT, timeout=25)


def current(container):
    started = run("docker", "inspect", "-f", "{{.State.StartedAt}}", container).decode().strip()
    logs = run("docker", "logs", "--since", started, container)
    match = re.search(rb"\|\s+(https://[a-z0-9-]{1,63}\.trycloudflare\.com)\s+\|", logs)
    return match[1].decode() if match else None


def verified(origin, asset):
    if not origin:
        return False
    try:
        body = run("curl", "-q", "--fail", "--silent", "--max-time", "7", "--max-filesize",
                   "1048576", origin + "/view-assets/pane.js")
    except subprocess.CalledProcessError:
        return False
    return body == asset


def publish(path, origin):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, mode="w") as f:
        json.dump(dict(origin=origin, checked=time.time()), f)
    os.replace(f.name, path)


def monitor(container, path):
    failures = 0
    while True:
        try:
            # An unavailable application is not a tunnel failure.
            asset = run("docker", "exec", "mv-ink", "python3", "-c",
                        "import sys,urllib.request;sys.stdout.buffer.write(urllib.request.urlopen("
                        "'http://127.0.0.1:18444/view-assets/pane.js',timeout=4).read())")
            origin = current(container)
            if asset and verified(origin, asset):
                if origin != current(container):
                    continue
                publish(path, origin)
                failures = 0
            else:
                failures += 1
                print("Public View check failed", failures, flush=True)
                if failures >= 2:
                    path.unlink(missing_ok=True)
                    run("docker", "restart", container)
                    print("Restarted View tunnel", flush=True)
                    failures = 0
        except (OSError, subprocess.SubprocessError) as error:
            print("View monitor unavailable", type(error).__name__, flush=True)
            failures = 0
        time.sleep(30)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("container")
    parser.add_argument("route", type=Path)
    args = parser.parse_args()
    monitor(args.container, args.route)
