"""Reclaim idle model file cache from the local Ollama service cgroup."""

import errno
import json
from pathlib import Path
import subprocess
import sys
from urllib.request import ProxyHandler, build_opener


def reclaim_idle_cache(unit, port):
    result = subprocess.run(
        ["systemctl", "show", "--property=ControlGroup", "--value", unit],
        check=True,
        capture_output=True,
        text=True,
    )
    group = Path(result.stdout.strip())
    if not group.is_absolute() or group == Path("/") or ".." in group.parts:
        return

    directory = Path("/sys/fs/cgroup", *group.parts[1:])
    stats = dict(line.split() for line in (directory / "memory.stat").read_text().splitlines())
    reclaim = int(stats["file"]) - int(stats["shmem"])
    if reclaim < 256 * 1024 * 1024:
        return

    opener = build_opener(ProxyHandler({}))
    with opener.open(f"http://127.0.0.1:{port}/api/ps", timeout=3) as response:
        if json.load(response)["models"] != []:
            return

    try:
        (directory / "memory.reclaim").write_text(f"{reclaim} swappiness=0\n")
    except OSError as error:
        if error.errno != errno.EAGAIN:
            raise
        # The kernel can reclaim some pages and still report a shortfall.


if __name__ == "__main__":
    reclaim_idle_cache(sys.argv[1], int(sys.argv[2]))
