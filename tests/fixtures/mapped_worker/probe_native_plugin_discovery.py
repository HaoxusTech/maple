"""Compare native plugin installation and skill discovery on the same binary."""

import argparse
import asyncio
import json
import os
from pathlib import Path
import subprocess
import tempfile

from maple.approved_skills import prepare
from maple.governance_requirements_evidence import ApprovedRequirements


def write_skill(root, name):
    path = root / name / "SKILL.md"
    path.parent.mkdir(parents=True)
    path.write_text(f"---\nname: {name}\ndescription: Synthetic discovery probe\n---\n")


def commit_fixture(repository, repository_id):
    def git(*args):
        return subprocess.check_output(["git", "-C", repository, *args], text=True).strip()

    git("init", "--quiet")
    git("add", ".")
    git("-c", "user.name=Maple Fixture", "-c", "user.email=fixture@example.invalid",
        "commit", "--quiet", "-m", "Synthetic skills")
    revision = git("rev-parse", "HEAD")
    return ApprovedRequirements(repository_id, "main", revision, git("rev-parse", "HEAD^{tree}"),
                                revision, 1, (1,))


async def catalog(binary, cwd, environment):
    server = await asyncio.create_subprocess_exec(
        binary, "app-server", cwd=cwd, env=environment,
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )

    async def send(message):
        server.stdin.write(json.dumps(message).encode() + b"\n")
        await server.stdin.drain()

    async def request(number, method, params):
        await send({"id": number, "method": method, "params": params})
        async with asyncio.timeout(20):
            while line := await server.stdout.readline():
                message = json.loads(line)
                if message.get("id") == number:
                    if "error" in message:
                        raise RuntimeError(message["error"])
                    return message["result"]
            raise RuntimeError(f"Native server stopped during {method}")

    try:
        await request(1, "initialize", {"clientInfo": {"name": "maple-plugin-probe", "version": "1"}})
        await send({"method": "initialized"})
        return await request(2, "skills/list", {"cwds": [str(cwd)], "forceReload": True})
    finally:
        if server.returncode is None:
            server.terminate()
        await server.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="maple-plugin-discovery-") as temporary:
        root = Path(temporary)
        home = root / "home"
        (home / ".codex").mkdir(parents=True)
        worktree = root / "workspace"
        worktree.mkdir()
        package = root / "package"
        manifest = package / ".codex-plugin" / "plugin.json"
        manifest.parent.mkdir(parents=True)
        manifest.write_text(json.dumps({
            "name": "probe-module", "version": "1.0.0",
            "description": "Synthetic fixture plugin",
        }))
        market = package / ".agents/plugins/marketplace.json"
        market.parent.mkdir(parents=True)
        market.write_text(json.dumps({"name": "probe-market", "plugins": [{
            "name": "probe-module", "source": {"source": "local", "path": "./"},
            "policy": {"installation": "AVAILABLE", "authentication": "ON_INSTALL"},
            "category": "Productivity",
        }]}))
        write_skill(package / "skills", "probe-plugin-skill")
        base = root / "base"
        write_skill(base / "skills", "probe-approved-skill")
        base_approval = commit_fixture(base, 1)
        plugin_approval = commit_fixture(package, 2)
        disabled = prepare(base, base_approval, root / "profiles")
        enabled = prepare(base, base_approval, root / "profiles",
                          modules={"probe-module": (package, plugin_approval)})

        environment = {"HOME": str(home), "CODEX_HOME": str(home / ".codex"),
                       "PATH": os.defpath, "LANG": "C.UTF-8"}
        for command in (("marketplace", "add", str(package)), ("add", "probe-module@probe-market")):
            subprocess.run([binary, "plugin", *command], cwd=worktree, env=environment,
                           stdout=subprocess.DEVNULL, check=True, timeout=30)
        ordinary = json.dumps(asyncio.run(catalog(binary, worktree, environment)))
        def with_profile(profile):
            return json.dumps(asyncio.run(catalog(binary, worktree, {
                **environment, "MAPLE_APPROVED_SKILLS_ROOT": str(profile.directory / "skills"),
            })))

        approved = with_profile(disabled)
        selected = with_profile(enabled)
        again = with_profile(disabled)
        assert "probe-plugin-skill" in ordinary, ordinary
        assert all("probe-approved-skill" in result for result in (approved, selected, again))
        assert "probe-plugin-skill" not in approved
        assert "probe-plugin-skill" in selected
        assert "probe-plugin-skill" not in again
        print(json.dumps({"native_plugin_visible_without_override": True,
                          "approved_skill_visible_with_override": True,
                          "installed_plugin_visible_with_base_profile": False,
                          "selected_plugin_visible_with_enabled_profile": True,
                          "selected_plugin_hidden_after_restoring_base_profile": True}))


if __name__ == "__main__":
    main()
