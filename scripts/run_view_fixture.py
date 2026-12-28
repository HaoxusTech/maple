"""Exercise the local Maple View profile. Use synthetic approvals in a disposable directory only."""

from pathlib import Path
import sys, shutil, subprocess, tempfile, os
from maple.approved_skills import prepare, ApprovedRequirements


def fixture(base):
    repo = base / "repo"
    (repo / "skills/base").mkdir(parents=True)
    (repo / "skills/base/SKILL.md").write_text("---\nname: base\ndescription: Test profile\n---\n")
    for module in ("maple-view", "maple-syrup"):
        shutil.copytree(
            Path("plugins") / module / "modules" / module,
            repo / "modules" / module,
            ignore=shutil.ignore_patterns("__pycache__"),
        )

    def git(*args):
        return subprocess.check_output(
            ["git", "-C", str(repo), *args], stderr=subprocess.PIPE, text=True
        ).strip()

    git("init", "-q")
    git("add", "-A")
    git(
        "-c",
        "user.name=Test",
        "-c",
        "user.email=local@example.invalid",
        "commit",
        "-qm",
        "Synthetic combined test profile",
    )
    rev = git("rev-parse", "HEAD")
    approval = ApprovedRequirements(1, "main", rev, git("rev-parse", "HEAD^{tree}"), rev, 1, (100,))
    a = prepare(
        repo,
        approval,
        base / "profiles",
        modules={n: (repo, approval) for n in ("maple-view", "maple-syrup")},
    )
    return a.directory, a.manifest_sha256, os.getuid()


if __name__ == "__main__":
    (image,) = sys.argv[1:]
    if image.startswith("-"):
        raise ValueError("Expected the name of a local Maple Python image")
    with tempfile.TemporaryDirectory(prefix="view-approved-") as temp:
        root, digest, owner = fixture(Path(temp))
        subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--pull=never",
                "--network",
                "none",
                "--read-only",
                "--tmpfs",
                "/home/maple:uid=10001,gid=10001,mode=0700",
                "--tmpfs",
                "/tmp:mode=1777",
                "--user",
                "10001:10001",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "-e",
                "HOME=/home/maple",
                "-e",
                "PYTHONPATH=/candidate:/candidate/tests",
                "-v",
                f"{root}:/approved-skills:ro",
                "-v",
                f"{Path.cwd()}:/candidate:ro",
                "-w",
                "/candidate",
                "--entrypoint",
                "python3",
                image,
                "-B",
                "scripts/qualify_maple_view.py",
                digest,
                str(owner),
            ],
            check=True,
        )
