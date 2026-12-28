"""Exact rules bytes come from the selected Git commit, not a mutable worktree."""

import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from maple.rules_evidence import ReviewedRules
from maple.rules_snapshot import RulesUnavailable, capture_rules


class RulesSnapshotTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.repo = self.root / "rules"
        self.repo.mkdir()
        self.git("init", "-q")

    def git(self, *arguments):
        environment = {"PATH": "/usr/bin:/bin", "HOME": str(self.root), "LANG": "C.UTF-8",
                       "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
        return subprocess.check_output(["/usr/bin/git", "-C", str(self.repo), "-c", "user.name=Fixture",
                                        "-c", "user.email=fixture@example.org", "-c", "commit.gpgsign=false",
                                        *arguments], env=environment, stderr=subprocess.PIPE).decode().strip()

    def commit(self, content):
        path = self.repo / "rules.md"
        if path.is_symlink():
            path.unlink()
        path.write_bytes(content)
        self.git("add", "rules.md")
        self.git("commit", "-q", "-m", "fixture rules")
        return self.git("rev-parse", "HEAD")

    @staticmethod
    def reviewed(revision):
        # This fabricated object is only for checking byte capture; it is not
        # evidence of a human approval or an authenticated rules source.
        return ReviewedRules(revision, 1, "a" * 40, 1, 1)

    def test_exact_commit_bytes_survive_dirty_worktree_and_replace_refs(self):
        original = "first rules Ω\n".encode()
        first = self.commit(original)
        second = self.commit(b"different committed rules\n")
        self.git("replace", first, second)
        (self.repo / "rules.md").write_bytes(b"uncommitted modification")
        snapshot = capture_rules(self.repo, self.reviewed(first))
        self.assertEqual(snapshot.revision, first)
        self.assertEqual(snapshot.content, original)
        self.assertEqual(snapshot.sha256, hashlib.sha256(original).hexdigest())
        self.assertNotIn("first rules", repr(snapshot))

    def test_seed_empty_invalid_utf8_and_missing_file_fail_closed(self):
        for content in (b"This file is an unconfigured seed, not an approved policy.\n", b" \n", b"\xff"):
            revision = self.commit(content)
            with self.subTest(content=content), self.assertRaises(RulesUnavailable):
                capture_rules(self.repo, self.reviewed(revision))
        self.git("rm", "rules.md")
        self.git("commit", "-q", "-m", "remove fixture rules")
        with self.assertRaises(RulesUnavailable):
            capture_rules(self.repo, self.reviewed(self.git("rev-parse", "HEAD")))

    def test_symlink_and_bad_revision_are_refused(self):
        self.commit(b"real rules")
        (self.repo / "rules.md").unlink()
        os.symlink("/outside", self.repo / "rules.md")
        self.git("add", "rules.md")
        self.git("commit", "-q", "-m", "symlink fixture")
        with self.assertRaises(RulesUnavailable):
            capture_rules(self.repo, self.reviewed(self.git("rev-parse", "HEAD")))
        with self.assertRaises(RulesUnavailable):
            capture_rules(self.repo, self.reviewed("not-a-revision"))
        with self.assertRaises(RulesUnavailable):
            capture_rules("relative/path", self.reviewed("a" * 40))

    def test_git_failure_is_not_an_approval(self):
        with mock.patch("maple.rules_snapshot.subprocess.run", side_effect=subprocess.TimeoutExpired("git", 30)):
            with self.assertRaises(RulesUnavailable):
                capture_rules(self.repo, self.reviewed("a" * 40))

    def test_content_that_does_not_match_the_git_blob_id_is_rejected(self):
        good = b"reviewed"
        blob = hashlib.sha1(b"blob " + str(len(good)).encode() + b"\0" + good).hexdigest().encode()
        outputs = (b"commit\n", b"100644 blob " + blob + b"\trules.md\0", b"different")
        results = [subprocess.CompletedProcess([], 0, stdout=output, stderr=b"") for output in outputs]
        with mock.patch("maple.rules_snapshot.subprocess.run", side_effect=results):
            with self.assertRaises(RulesUnavailable):
                capture_rules(self.repo, self.reviewed("a" * 40))


if __name__ == "__main__":
    unittest.main()
