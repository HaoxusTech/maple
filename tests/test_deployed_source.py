"""Read the pinned build offline, including through the chat MCP transport."""

import asyncio
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from maple.deployed_source import DeployedSource


class SourceTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.git("init", "-q")
        (self.root / "maple").mkdir()
        self.code = self.root / "maple" / "example.py"
        self.code.write_text("def registered(): return 10")
        (self.root / "other.txt").write_text("registered confidential fixture")
        self.git("add", ".")
        self.git("commit", "-qm", "initial")
        self.git("tag", "v1.0")
        self.rev = self.git("rev-parse", "HEAD")
        self.source = DeployedSource.verify(self.root, self.rev)

    def git(self, *args):
        return subprocess.check_output(["git", "-c", "user.name=Fixture", "-c", "user.email=t@example.org",
                                        *args], cwd=self.root, text=True).strip()

    def test_untagged_builds_with_the_same_timestamp_are_distinct(self):
        versions = []
        with patch.dict(os.environ, GIT_COMMITTER_DATE="2026-12-30T10:00:00Z"):
            for n in (1, 2):
                self.code.write_text(f"def registered(): return {n}")
                self.git("commit", "-qam", f"change {n}")
                revision = self.git("rev-parse", "HEAD")
                info = DeployedSource.verify(self.root, revision).inspect()
                self.assertEqual(info["release_tags"], [])
                self.assertNotIn(revision, json.dumps(info))
                self.assertEqual(info, DeployedSource.verify(self.root, revision).inspect())
                versions.append(info)
        self.assertEqual(versions[0]["source_date"], versions[1]["source_date"])
        self.assertNotEqual(versions[0]["build"], versions[1]["build"])

    def test_manual_edit_visible_without_changing_build_identity(self):
        self.assertNotIn("warning", self.source.inspect())
        self.code.write_text("def registered(): return 17")
        (self.root / "maple" / "private.py").write_text("registered confidential")
        result = self.source.inspect("registered")
        self.assertIn("return 17", result["excerpts"])
        self.assertNotIn("confidential", result["excerpts"])
        self.assertIn("warning", result)
        self.assertEqual(result["release_tags"], ["v1.0"])

    def test_pin_and_scope(self):
        self.code.write_text("def registered(): return 20")
        self.git("commit", "-qam", "next")
        self.assertEqual(self.source.inspect()["release_tags"], ["v1.0"])
        result = self.source.inspect("registered")["excerpts"]
        self.assertIn("return 20", result)
        self.assertNotIn("confidential", result)
        self.assertNotIn(self.rev, result)
        self.assertEqual(self.source.inspect("--help")["excerpts"], "")
        with self.assertRaises(ValueError):
            DeployedSource.verify(self.root, self.rev)
        new = DeployedSource.verify(self.root, self.git("rev-parse", "HEAD"))
        self.assertIn("return 20", new.inspect("registered")["excerpts"])
        self.assertEqual(new.inspect()["release_tags"], [])

    @unittest.skipUnless(sys.platform == "linux", "Unix peer credentials")
    async def test_verified_skill_and_source_excerpts_only_reach_current_turn(self):
        from maple.record_actions import Records
        from maple.turn_socket import serve, run_turn
        from tests.test_maple_actions import Log, call

        home = patch.object(Path, "home", return_value=self.root)
        home.start()
        self.addCleanup(home.stop)
        path = self.root / "turn"
        catalog = self.root / "plugins.json"
        catalog.write_text("[]")
        relative = "skills/personal/SKILL.md"
        guide = self.root / relative
        guide.parent.mkdir(parents=True)
        guide.write_text("Instructions for the enabled skill.")
        records = Records(catalog, self.root, {"example": [relative]})
        self.assertFalse("read_skill" in Records(catalog, self.root, {}))
        phases = []

        async def model(event, inputs, tools):
            phases.append(len(inputs))
            if len(phases) == 1:
                return [call(1, "inspect_maple", query="registered"),
                        call(2, "read_skill", skill="example/personal")]
            self.assertIn("return 10", json.dumps(inputs))
            self.assertIn("Instructions for the enabled skill.", json.dumps(inputs))
            return [call(3, silent=True)]

        async def effect(key, name, args):
            if name == "inspect_maple":
                return self.source.inspect(**args)
            return {"silent": True}

        log = Log()
        server = asyncio.create_task(serve(path, os.getuid(), os.getgid(), model, [], records))
        try:
            async with asyncio.timeout(10):
                while not path.exists():
                    if server.done():
                        await server
                    await asyncio.sleep(.01)
                await run_turn(path, os.getuid(), dict(source="request", history=[], text="",
                                running_build=self.source.version), log, effect)
        finally:
            server.cancel()
            await asyncio.gather(server, return_exceptions=True)
        self.assertEqual(log.results["test-1"]["release_tags"], ["v1.0"])
        self.assertNotIn("excerpts", log.results["test-1"])
        self.assertEqual(log.results["test-2"], {"read": True})
