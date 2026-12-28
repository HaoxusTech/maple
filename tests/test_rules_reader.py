"""Local Git and HTTP fixtures for the trusted rules reader."""

import asyncio
import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from aiohttp import web

from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.checkbox_rules import CheckBoxRules
from maple.rules_publish import RulesPublisher
from maple.rules_reader import GiteaRulesReader
from maple.rules_snapshot import RulesUnavailable


class RulesReaderTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(self.temporary)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.git("init", "-q", "--initial-branch=main")
        (self.repo / "rules.md").write_text("initial\n")
        self.git("add", "rules.md")
        self.git("commit", "-q", "-m", "initial")
        self.base = self.git("rev-parse", "HEAD")
        self.git("checkout", "-q", "-b", "proposal")
        self.rule_bytes = "reviewed rules Ω\n".encode()
        (self.repo / "rules.md").write_bytes(self.rule_bytes)
        self.git("add", "rules.md")
        self.git("commit", "-q", "-m", "proposal")
        self.head = self.git("rev-parse", "HEAD")
        self.git("checkout", "-q", "main")
        self.git("merge", "-q", "--no-ff", "-m", "merge proposal", "proposal")
        self.revision = self.git("rev-parse", "HEAD")
        self.audit = AuditJournal(self.root / "audit")
        self.requests, self.branch_count = [], 0
        self.missing_pull = False
        self.changed_branch = False
        self.repeat_reviews = False
        self.duplicate_json = False
        self.redirect_pull = False
        self.app = web.Application()
        self.app.router.add_get("/{path:.*}", self.route)
        self.runner = web.AppRunner(self.app)
        await self.runner.setup()
        self.site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await self.site.start()
        self.port = self.site._server.sockets[0].getsockname()[1]
        self.reader = self.make_reader(self.audit)

    def git(self, *arguments):
        environment = {"PATH": "/usr/bin:/bin", "HOME": str(self.root), "LANG": "C.UTF-8",
                       "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
        return subprocess.check_output(["/usr/bin/git", "-C", str(self.repo), "-c", "user.name=Fixture",
                                        "-c", "user.email=fixture@example.org", "-c", "commit.gpgsign=false",
                                        *arguments], env=environment, stderr=subprocess.PIPE).decode().strip()

    def make_reader(self, audit):
        return GiteaRulesReader(f"http://127.0.0.1:{self.port}", "fixture-token", audit,
                                owner="owner", repository="rules", branch="main", repository_id=10,
                                human_reviewers=frozenset({1}), cache=self.repo, allow_local_http=True)

    async def asyncTearDown(self):
        await self.audit.close()
        await self.runner.cleanup()

    async def route(self, request):
        self.requests.append((request.path, request.query_string))
        if request.headers.get("Authorization") != "token fixture-token":
            return web.Response(status=403)
        if request.path.endswith("/branches/main"):
            self.branch_count += 1
            revision = "d" * 40 if self.changed_branch and self.branch_count > 1 else self.revision
            return web.json_response({"name": "main", "commit": {"id": revision}})
        if request.path.endswith("/pull"):
            if self.missing_pull:
                return web.Response(status=404, body=b"unapproved seed")
            if self.redirect_pull:
                raise web.HTTPFound("http://example.org/credential-target")
            if self.duplicate_json:
                return web.Response(body=b'{"number":5,"number":6}', content_type="application/json")
            pull = {"number": 5, "state": "closed", "merged": True, "merge_commit_sha": self.revision,
                    "base": {"ref": "main", "repo": {"id": 10}}, "head": {"sha": self.head},
                    "user": {"id": 2}, "merged_by": {"id": 1, "type": "User"},
                    "merged_at": "2026-11-02T11:00:01Z"}
            # Split the JSON body to exercise streaming reads.
            raw = json.dumps(pull).encode()
            response = web.StreamResponse(headers={"Content-Type": "application/json"})
            await response.prepare(request)
            await response.write(raw[:8])
            await asyncio.sleep(0)
            await response.write(raw[8:])
            await response.write_eof()
            return response
        if "/git/commits/" in request.path:
            return web.json_response({"sha": self.revision, "parents": [{"sha": self.base}, {"sha": self.head}]})
        if request.path.endswith("/reviews"):
            page = request.query.get("page")
            values = [{"id": 20, "user": {"id": 1, "type": "User"}, "state": "APPROVED",
                       "dismissed": False, "stale": False, "commit_id": self.head,
                       "submitted_at": "2026-11-02T11:00:00Z"}]
            return web.json_response(values if page == "1" or self.repeat_reviews else [])
        return web.Response(status=404)

    async def test_loads_exact_reviewed_bytes_and_records_raw_responses(self):
        snapshot = await self.reader.load_current()
        self.assertEqual(snapshot.revision, self.revision)
        self.assertEqual(snapshot.content, self.rule_bytes)
        rows = self.audit.db.execute("SELECT kind, raw FROM observations ORDER BY sequence").fetchall()
        self.assertEqual(rows[-2], ("rules_snapshot", self.rule_bytes))
        self.assertEqual(json.loads(rows[-1][1])["revision"], self.revision)
        responses = [json.loads(raw) for kind, raw in rows if kind == "rules_http_response"]
        self.assertTrue(any(b'"merged": true' in base64.b64decode(value["body_base64"]) for value in responses))
        self.assertFalse(any(b"fixture-token" in raw for _, raw in rows))
        self.assertEqual([query for path, query in self.requests if path.endswith("/reviews")],
                         ["limit=100&page=1", "limit=100&page=2"])

    async def test_unapproved_seed_and_changed_branch_fail_closed(self):
        self.missing_pull = True
        with self.assertRaises(RulesUnavailable):
            await self.reader.load_current()
        self.assertFalse(any(row[0] == "rules_snapshot" for row in self.audit.db.execute("SELECT kind FROM observations")))
        self.missing_pull = False
        self.branch_count = 0
        self.changed_branch = True
        with self.assertRaises(RulesUnavailable):
            await self.reader.load_current()

    async def test_duplicate_json_and_repeated_review_pages_fail_closed(self):
        self.duplicate_json = True
        with self.assertRaises(RulesUnavailable):
            await self.reader.load_current()
        self.duplicate_json = False
        self.repeat_reviews = True
        with self.assertRaises(RulesUnavailable):
            await self.reader.load_current()

    async def test_audit_failure_prevents_network_access(self):
        class FailedAudit:
            async def record(self, *_):
                raise OSError("audit unavailable")

        with self.assertRaises(OSError):
            await self.make_reader(FailedAudit()).load_current()
        self.assertEqual(self.requests, [])

    async def test_redirect_and_oversized_response_fail_closed(self):
        self.redirect_pull = True
        with self.assertRaises(RulesUnavailable):
            await self.reader.load_current()
        self.assertFalse(any("credential-target" in path for path, _ in self.requests))
        self.redirect_pull = False
        with mock.patch("maple.rules_reader._RESPONSE_LIMIT", 16):
            with self.assertRaises(RulesUnavailable):
                await self.reader.load_current()
        rows = self.audit.db.execute("SELECT raw FROM observations WHERE kind = 'rules_http_response'").fetchall()
        self.assertTrue(any(json.loads(row[0])["truncated"] for row in rows))

    async def test_oversized_review_evidence_is_not_published(self):
        with mock.patch('maple.rules_reader._EVIDENCE_LIMIT',16):
            with self.assertRaises(RulesUnavailable): await self.reader.load_evidence()
        self.assertFalse(any(kind == 'rules_snapshot' for kind, _ in
                             self.audit.db.execute('SELECT kind,raw FROM observations')))

    async def test_snapshot_audit_failure_returns_no_policy(self):
        class FailingBindingAudit:
            def __init__(self, journal):
                self.journal = journal

            async def record(self, kind, raw):
                if kind == "rules_snapshot_binding":
                    raise OSError("binding audit unavailable")
                await self.journal.record(kind, raw)

        with self.assertRaises(OSError):
            await self.make_reader(FailingBindingAudit(self.audit)).load_current()

    async def test_http_is_only_allowed_for_explicit_loopback(self):
        common = dict(owner="owner", repository="rules", branch="main", repository_id=10,
                      human_reviewers=frozenset({1}), cache=self.repo)
        for origin in ("http://example.org", "http://127.0.0.1:1234/path", "https://user:pass@example.org",
                       "http://127.0.0.1:1234\n"):
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                GiteaRulesReader(origin, "fixture", self.audit, allow_local_http=True, **common)
        with self.assertRaises(ValueError):
            GiteaRulesReader("http://127.0.0.1:1234", "fixture", self.audit, **common)

    async def test_published_evidence_is_revalidated_inside_checkbox(self):
        directory = self.root/'published'; directory.mkdir(mode=0o750); directory.chmod(0o2750)
        audit = AuditLatch(self.audit); reader = self.make_reader(audit)
        publisher = RulesPublisher(reader,audit,directory,checkbox_gid=os.getgid())
        try:
            snapshot = await publisher.publish()
            path = directory/'evidence.json'
            self.assertEqual(path.stat().st_mode & 0o777,0o640)
            loader = CheckBoxRules(path,self.repo,audit,owner_uid=os.getuid(),repository_id=10,
                                   branch='main',human_reviewers=frozenset({1}))
            self.assertEqual(await loader.load_current(),snapshot)
            self.assertEqual(snapshot.content,self.rule_bytes)
            # A later missing approval must not replace the last confirmed file.
            before = path.read_bytes(); self.missing_pull = True
            with self.assertRaises(RulesUnavailable): await publisher.publish()
            self.assertEqual(path.read_bytes(),before)
            rows = self.audit.db.execute('SELECT kind FROM observations ORDER BY sequence').fetchall()
            self.assertIn(('rules_publication_intent',),rows)
            self.assertIn(('rules_publication_outcome',),rows)
        finally:
            await publisher.close()

    async def test_publisher_refuses_unsafe_or_foreign_destinations(self):
        directory = self.root/'published'; directory.mkdir(mode=0o750); directory.chmod(0o2750)
        audit = AuditLatch(self.audit); publisher = RulesPublisher(self.make_reader(audit),audit,directory,
                                                                   checkbox_gid=os.getgid())
        try:
            path = directory/'evidence.json'; path.write_text('preserve'); path.chmod(0o666)
            with self.assertRaises(ValueError): await publisher.publish()
            self.assertEqual(path.read_text(),'preserve')
            path.unlink(); path.symlink_to(self.root/'elsewhere')
            with self.assertRaises(OSError): await publisher.publish()
            self.assertTrue(path.is_symlink())
            with self.assertRaises(BlockingIOError):
                RulesPublisher(self.make_reader(audit),audit,directory,checkbox_gid=os.getgid())
        finally:
            await publisher.close()

    async def test_unconfirmed_publication_outcome_latches_audit(self):
        class FailedOutcome:
            def __init__(self,journal): self.journal = journal
            async def record(self,kind,raw):
                if kind == 'rules_publication_outcome': raise OSError('fixture audit failure')
                await self.journal.record(kind,raw)
        directory = self.root/'published'; directory.mkdir(mode=0o750); directory.chmod(0o2750)
        audit = AuditLatch(FailedOutcome(self.audit))
        publisher = RulesPublisher(self.make_reader(audit),audit,directory,checkbox_gid=os.getgid())
        try:
            with self.assertRaises(OSError): await publisher.publish()
            self.assertTrue(audit.failed)
            self.assertTrue((directory/'evidence.json').is_file())
            with self.assertRaises(OSError): await publisher.publish()
        finally:
            await publisher.close()

    async def test_fifo_destination_is_promptly_rejected_and_audited(self):
        directory = self.root/'published'; directory.mkdir(mode=0o750); directory.chmod(0o2750)
        path = directory/'evidence.json'; os.mkfifo(path,0o640)
        code = '''
import asyncio, os, sys
from maple.audit_latch import AuditLatch
from maple.rules_publish import RulesPublisher
from maple.rules_reader import GiteaRulesReader
class Audit:
    async def record(self,kind,raw): pass
async def main():
    audit=AuditLatch(Audit())
    reader=GiteaRulesReader('http://127.0.0.1:1','fixture',audit,owner='owner',repository='rules',
                            branch='main',repository_id=10,human_reviewers=frozenset({1}),
                            cache=sys.argv[2],allow_local_http=True)
    publisher=RulesPublisher(reader,audit,sys.argv[1],checkbox_gid=os.getgid())
    try:
        try: publisher._existing()
        except ValueError: print('rejected'); return
        raise AssertionError('FIFO was accepted')
    finally: await publisher.close()
asyncio.run(main())
'''
        result = subprocess.run([sys.executable,'-c',code,str(directory),str(self.repo)],
                                capture_output=True,text=True,timeout=3,check=True)
        self.assertEqual(result.stdout.strip(),'rejected')
        audit = AuditLatch(self.audit); publisher = RulesPublisher(self.make_reader(audit),audit,directory,
                                                                   checkbox_gid=os.getgid())
        try:
            with self.assertRaises(ValueError): await publisher.publish()
            rows = self.audit.db.execute("SELECT raw FROM observations WHERE kind='rules_publication_failure'").fetchall()
            self.assertEqual(json.loads(rows[-1][0])['outcome'],'not_published')
        finally:
            await publisher.close()

    @unittest.skipUnless(os.getuid() == 0 and hasattr(os,'setuid'), 'root Linux fixture required')
    async def test_published_file_is_readable_by_separate_checkbox_uid(self):
        self.root.chmod(0o755)
        directory = self.root/'published'; directory.mkdir(mode=0o750)
        os.chown(directory,0,10010); directory.chmod(0o2750)
        audit = AuditLatch(self.audit)
        publisher = RulesPublisher(self.make_reader(audit),audit,directory,checkbox_gid=10010)
        try:
            snapshot = await publisher.publish(); path = directory/'evidence.json'
            self.assertEqual((path.stat().st_uid,path.stat().st_gid,path.stat().st_mode & 0o777),(0,10010,0o640))
            code = '''
import asyncio, os, sys
from maple.audit_latch import AuditLatch
from maple.checkbox_rules import CheckBoxRules
class Audit:
    async def record(self,kind,raw): pass
async def main():
    assert os.getuid()==10002
    loader=CheckBoxRules(sys.argv[1],sys.argv[2],AuditLatch(Audit()),owner_uid=0,repository_id=10,
                         branch='main',human_reviewers=frozenset({1}))
    snapshot=await loader.load_current()
    assert snapshot.revision==sys.argv[3] and snapshot.content=='reviewed rules Ω\\n'.encode()
    print('verified')
asyncio.run(main())
'''
            def identity():
                os.setgroups([]); os.setgid(10010); os.setuid(10002)
            result = subprocess.run([sys.executable,'-c',code,str(path),str(self.repo),snapshot.revision],
                                    preexec_fn=identity,capture_output=True,text=True,timeout=15,check=True)
            self.assertEqual(result.stdout.strip(),'verified')
        finally:
            await publisher.close()


if __name__ == "__main__":
    unittest.main()
