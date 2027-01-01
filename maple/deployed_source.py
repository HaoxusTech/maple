"""Read the installed Python package from its read-only checkout. The agent cannot select a ref or file."""
from dataclasses import dataclass
import os
from pathlib import Path
import re
import subprocess


def _git(root, *args):
    return subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(root), *args],
        stderr=subprocess.DEVNULL, text=True, encoding="utf8", timeout=5).strip()


@dataclass(frozen=True)
class DeployedSource:
    root: Path
    revision: str
    version: dict

    @classmethod
    def verify(cls, root, revision):
        if not re.fullmatch("[a-f0-9]{40}", revision) or _git(root, "rev-parse", "HEAD") != revision:
            raise ValueError("Source does not match the running release")
        released = _git(root, "tag", "--points-at", revision).splitlines()
        date = _git(root, "show", "-s", "--format=%cI", revision)
        # A public build number also works offline, before a release tag is created.
        # Use the committed snapshot, so restarts and rollbacks preserve the label.
        build = f"{date[:10]}.{int(revision[:10], 16)}"
        return cls(root, revision, {"build": build, "release_tags": released, "source_date": date})

    def inspect(self, query=None):
        version = dict(self.version)
        if _git(self.root, "diff", "--name-only", "--no-ext-diff", self.revision, "--", "maple/*.py"):
            version["warning"] = "Installed files differ from the build. Loaded code may differ until restart."
        if query is None:
            return version
        # Only tracked runtime code. Even a host checkout can change after boot.
        try:
            excerpts = _git(self.root, "grep", "-I", "-i", "-n", "-F", "-m", "2",
                           "-C", "3", "-e", query, "--", "maple/*.py")
        except subprocess.CalledProcessError as error:
            if error.returncode != 1:
                raise
            excerpts = ""
        return {**version, "excerpts": excerpts[:12000], "truncated": len(excerpts) > 12000}


async def running_source(host):
    """Validate the pair before opening Slack. Support host-run InkBox as well."""
    image = host.image
    pin = Path("/etc/maple-sandbox-image")
    if pin.is_file():
        if pin.read_text().strip() != image:
            raise ValueError("Wrong Sandbox image for this deployment")
        root = Path("/opt/maple-source")
        if not (root / "maple").samefile(Path(__file__).parent):
            raise ValueError("InkBox must run the inspected Maple package")
        revision = os.environ["MAPLE_REVISION"]
    else:
        root = Path(__file__).resolve().parents[1]
        revision = _git(root, "rev-parse", "HEAD")
        if _git(root, "status", "--porcelain", "--", "maple", "scripts", "config"):
            raise ValueError("Host runtime differs from its committed source")
    identity = await host._docker("image", "inspect", "--format",
                                  '{{index .Config.Labels "maple.role"}} '
                                  '{{index .Config.Labels "org.opencontainers.image.revision"}}', image)
    if identity.strip() != "sandbox " + revision:
        raise ValueError("Sandbox and InkBox must use the same deployment revision")
    return DeployedSource.verify(root, revision)
