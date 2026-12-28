"""Local Docker Sandbox invocation; relay and governance are not implemented here."""

import argparse
from dataclasses import dataclass
import re
import subprocess


_VOLUME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\Z")
_IMAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./:@-]*\Z")


@dataclass(frozen=True)
class BoundaryVolumes:
    """Host-selected distinct volumes; trusted volumes are never Sandbox mounts."""

    workspace: str
    home: str
    temporary: str
    inkbox_private: str
    rules: str
    checkbox_private: str
    relay: str
    checkbox_channel: str
    governor_gateway: str
    worker_channel: str

    def __post_init__(self):
        values = (self.workspace, self.home, self.temporary, self.inkbox_private,
                  self.rules, self.checkbox_private, self.relay, self.checkbox_channel, self.governor_gateway,
                  self.worker_channel)
        if any(not isinstance(value, str) or not _VOLUME.fullmatch(value) for value in values):
            raise ValueError("boundary volumes must be valid Docker volume names")
        if len(set(values)) != len(values):
            raise ValueError("shared and trusted boundary volumes must be distinct")


def _volumes(workspace, home, temporary):
    values = (workspace, home, temporary)
    if any(not _VOLUME.fullmatch(value) for value in values) or len(set(values)) != 3:
        raise ValueError("workspace, home and temporary volumes must be distinct Docker volume names")
    return values


def sandbox_command(image, workspace, home, temporary, command, *, relay=None, worker_channel=None):
    """Run an installed command inside a no-network local container.

    Image and volume names are trusted host configuration, never agent-supplied
    Docker options. The agent has no Docker socket or provisioned credentials.
    """
    volumes = _volumes(workspace, home, temporary)
    if not _IMAGE.fullmatch(image):
        raise ValueError("invalid Docker image name")
    if not command:
        raise ValueError("a Sandbox command is required")
    mounts = []
    for volume, destination in zip(volumes, ("/workspace", "/home/maple", "/tmp")):
        mounts.extend(("--mount", f"type=volume,source={volume},target={destination}"))
    if relay is not None:
        if not isinstance(relay, str) or not _VOLUME.fullmatch(relay) or relay in volumes:
            raise ValueError("relay must be a distinct Docker volume name")
        mounts.extend(("--mount", f"type=volume,source={relay},target=/relay,readonly,volume-nocopy"))
    if worker_channel is not None:
        if (not isinstance(worker_channel, str) or not _VOLUME.fullmatch(worker_channel)
                or worker_channel in volumes or worker_channel == relay):
            raise ValueError("worker channel must be a distinct Docker volume name")
        mounts.extend(("--mount", f"type=volume,source={worker_channel},target=/worker,volume-nocopy"))
    return ["docker", "run", "--rm", "--network", "none", "--read-only",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--user", "10000:10000", *(('--group-add', '10010') if relay is not None or worker_channel is not None else ()),
            "--workdir", "/workspace", "--env", "HOME=/home/maple",
            "--env", "TMPDIR=/tmp", *mounts, image, *command]


def boundary_sandbox_command(image, volumes, command):
    if not isinstance(volumes, BoundaryVolumes):
        raise ValueError("valid boundary volumes are required")
    return sandbox_command(image, volumes.workspace, volumes.home, volumes.temporary, command,
                           relay=volumes.relay, worker_channel=volumes.worker_channel)


def inkbox_mounts(workspace, home, temporary):
    """Read-only mounts for these three volumes in a trusted InkBox container."""
    mounts = []
    for volume, destination in zip(_volumes(workspace, home, temporary),
                                   ("/sandbox/workspace", "/sandbox/home/maple", "/sandbox/tmp")):
        mounts.extend(("--mount", f"type=volume,source={volume},target={destination},readonly"))
    return mounts


def inkbox_command(image, volumes, command):
    """Run a trusted process with a private volume and read-only Sandbox files.

    This launcher does not implement a relay, audit, CheckBox approval or a
    model gateway. It must not be used to serve ungoverned agent requests.
    """
    if (not isinstance(volumes, BoundaryVolumes) or not isinstance(image, str) or not _IMAGE.fullmatch(image)
            or not isinstance(command, (list, tuple)) or not command
            or any(not isinstance(part, str) or "\0" in part for part in command)):
        raise ValueError("valid image, boundary volumes and command are required")
    mounts = inkbox_mounts(volumes.workspace, volumes.home, volumes.temporary)
    mounts.extend(("--mount", f"type=volume,source={volumes.inkbox_private},target=/trusted,volume-nocopy"))
    mounts.extend(("--mount", f"type=volume,source={volumes.relay},target=/relay,volume-nocopy",
                   "--mount", f"type=volume,source={volumes.checkbox_channel},target=/check-channel,readonly,volume-nocopy",
                   "--mount", f"type=volume,source={volumes.governor_gateway},target=/governor-gateway,volume-nocopy",
                   "--mount", f"type=volume,source={volumes.worker_channel},target=/worker,readonly,volume-nocopy"))
    return ["docker", "run", "--rm", "--network", "bridge", "--read-only",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "10001:10001",
            "--group-add", "10010",
            "--workdir", "/trusted", "--env", "HOME=/trusted", "--env", "TMPDIR=/trusted",
            *mounts, image, *command]


def checkbox_command(image, volumes, command):
    """Run a separate trusted process with rules read-only and no network."""
    if (not isinstance(volumes, BoundaryVolumes) or not isinstance(image, str) or not _IMAGE.fullmatch(image)
            or not isinstance(command, (list, tuple)) or not command
            or any(not isinstance(part, str) or "\0" in part for part in command)):
        raise ValueError("valid image, boundary volumes and command are required")
    mounts = ["--mount", f"type=volume,source={volumes.rules},target=/rules,readonly,volume-nocopy",
              "--mount", f"type=volume,source={volumes.checkbox_private},target=/trusted,volume-nocopy",
              "--mount", f"type=volume,source={volumes.checkbox_channel},target=/check-channel,volume-nocopy",
              "--mount", f"type=volume,source={volumes.governor_gateway},target=/governor-gateway,readonly,volume-nocopy"]
    return ["docker", "run", "--rm", "--network", "none", "--read-only",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "10002:10010",
            "--workdir", "/trusted", "--env", "HOME=/trusted", "--env", "TMPDIR=/trusted",
            *mounts, image, *command]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--workspace-volume", required=True)
    parser.add_argument("--home-volume", required=True)
    parser.add_argument("--temporary-volume", required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    return subprocess.call(sandbox_command(args.image, args.workspace_volume,
                                           args.home_volume, args.temporary_volume, command))


if __name__ == "__main__":
    raise SystemExit(main())
