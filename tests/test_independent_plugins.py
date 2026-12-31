"""Exercise an operator's private profile with no network, credentials or live accounts."""

from dataclasses import replace
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from maple.plugin_choices import Profiles, inventory
from scripts.plugin_catalog import inspect_plugin


NAME = "studio-hours"
TEMPLATE = Path(__file__).resolve().parents[1] / "templates/plugin"


def commit(repo, repository_id):
    """Synthetic review evidence for the local fixture only."""
    from maple.governance_requirements_evidence import ApprovedRequirements

    def git(*args):
        return subprocess.check_output(["/usr/bin/git", "-C", repo, *args], text=True).strip()

    git("init", "--quiet")
    git("add", ".")
    git("-c", "user.name=Example", "-c", "user.email=operator@example.invalid",
        "commit", "--quiet", "-m", "Example package")
    pin = git("rev-parse", "HEAD")
    return ApprovedRequirements(repository_id, "main", pin, git("rev-parse", "HEAD^{tree}"),
                                pin, 7, (100,))


@unittest.skipUnless(sys.platform == "linux", "The trusted profile producer runs on Linux")
class IndependentPluginTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.base = self.root / "base"
        (self.base / "skills/core").mkdir(parents=True)
        (self.base / "skills/core/SKILL.md").write_text("Core skill")
        self.approved = commit(self.base, 1)
        self.plugin = shutil.copytree(TEMPLATE, self.root / "independent")
        self.first = commit(self.plugin, 2)
        self.audit = SimpleNamespace(record=AsyncMock())
        self.profiles = self.root / "profiles"

    async def install(self, approval, requested):
        from maple.approved_skills import prepare_current
        from maple.governance_requirements_reader import GitHubRequirementsReader

        def reader(accepted):
            instance = GitHubRequirementsReader({}, self.audit, repository_id=accepted.repository_id,
                                                branch="main", human_reviewers=frozenset({100}))
            instance.load_current = AsyncMock(return_value=accepted)
            return instance

        return await prepare_current(reader(self.approved), self.base, self.approved.revision,
                                     self.profiles, self.audit, independent={NAME},
                                     modules={NAME: (reader(approval), self.plugin, requested)})

    def view(self, result):
        from maple.approved_skills import verified_chat_profile, verified_profile_catalog

        args = result.directory, result.manifest_sha256, 0
        # No privileged read-only mount in this test. Exercise actual manifest decoding.
        with patch("maple.approved_skills.validate", return_value=result.directory / "skills"):
            entry = verified_profile_catalog(*args)[NAME]
            enabled, _, metadata = verified_chat_profile(*args, include_metadata=True)
        self.assertEqual(entry["repository"], 2)
        self.assertEqual(metadata, [entry["metadata"]])
        self.assertEqual(set(enabled), {NAME})
        return entry

    async def test_update_rollback_selection_and_removal(self):
        from maple.approved_skills import prepare

        base = prepare(self.base, self.approved, self.profiles)
        installed = await self.install(self.first, self.first.revision)
        original = self.view(installed)
        managed = prepare(self.base, self.approved, self.profiles, modules={NAME: (self.plugin, self.first)})
        from maple.approved_skills import MANIFEST
        self.assertNotIn("metadata", json.loads((managed.directory / MANIFEST).read_bytes())["modules"][NAME])
        manifest = self.plugin / "manifest.json"
        data = json.loads(manifest.read_bytes())
        data[0].update(description="Updated description", schedules=[{}], tools={}, worker_model="other")
        manifest.write_text(json.dumps(data))
        update = commit(self.plugin, 2)
        manifest.write_text("Unreviewed draft")
        with self.assertRaisesRegex(ValueError, "workspace pin"):
            await self.install(self.first, update.revision)
        upgraded = await self.install(update, update.revision)
        current = self.view(upgraded)
        self.assertEqual(current["revision"], update.revision)
        self.assertEqual(current["metadata"], dict(original["metadata"], description="Updated description"))
        self.assertEqual(self.view(installed), original)
        self.assertNotEqual(installed.manifest_sha256, upgraded.manifest_sha256)
        self.assertEqual(manifest.read_text(), "Unreviewed draft")
        self.assertFalse((base.directory / "skills" / NAME).exists())
        choices = {frozenset(): base.manifest_sha256, frozenset({NAME}): installed.manifest_sha256}
        profiles = Profiles(frozenset(), choices, (original["metadata"],))
        for chosen in (frozenset(), frozenset({NAME})):
            listed = inventory({NAME}, chosen, profiles, chosen)
            entry, = [item for item in listed if item["id"] == NAME]
            self.assertEqual(entry["name"], original["metadata"]["name"])
            self.assertEqual(entry["enabled"], NAME in chosen)
            self.assertTrue(entry["switchable"])
        for installed_ids in ({NAME}, set()):
            self.assertNotIn(NAME, {p["id"] for p in inventory(installed_ids, set(), None, set())})

    async def test_wrong_package_and_unreviewed_source_are_refused(self):
        from maple.approved_skills import prepare
        from maple.governance_requirements_evidence import DELEGATED_REVIEW

        with self.assertRaises(ValueError):
            inspect_plugin(self.plugin, "HEAD")
        self.assertEqual(inspect_plugin(self.plugin, self.first.revision)[0]["id"], NAME)
        with self.assertRaisesRegex(ValueError, "approved revision"):
            await self.install(replace(self.first, review_provenance=DELEGATED_REVIEW), self.first.revision)
        with self.assertRaisesRegex(ValueError, "distinct IDs"):
            prepare(self.base, self.approved, self.profiles, independent={"maple-syrup"},
                    modules={"maple-syrup": (self.plugin, self.first)})
        descriptor = self.plugin / "modules" / NAME / ".codex-plugin/plugin.json"
        descriptor.write_text('{"name":"wrong"}')
        mismatch = commit(self.plugin, 2)
        with self.assertRaisesRegex(ValueError, "descriptor"):
            inspect_plugin(self.plugin, mismatch.revision)
        with self.assertRaisesRegex(ValueError, "package manifest"):
            await self.install(mismatch, mismatch.revision)
        self.assertFalse(self.profiles.exists())

    async def test_pinned_helper_runs_only_in_selected_skill_tree(self):
        from maple.approved_skills import prepare

        relative = Path("skills/studio-hours/scripts/hours.py")
        (self.plugin / "modules" / NAME / relative).write_text("raise RuntimeError('unreviewed')")
        selected = await self.install(self.first, self.first.revision)
        disabled = prepare(self.base, self.approved, self.profiles)
        self.assertFalse((disabled.directory / relative.parent.parent).exists())
        helper = [sys.executable, "-I", selected.directory / relative]
        for day, hours in (("2030-01-04", "09:00-18:00"), ("2030-01-05", "10:00-14:00"),
                           ("2030-01-06", "closed")):
            result = subprocess.check_output([*helper, day], text=True)
            self.assertEqual(result.strip(), f"{day} {hours} (Toronto local time)")
        invalid = subprocess.run([*helper, "2030-02-30"], capture_output=True)
        self.assertNotEqual(invalid.returncode, 0)
        self.assertFalse(invalid.stdout)
