"""Qualify the shared qualification evidence and reader boundaries."""

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from urllib.parse import urlsplit
import uuid

from maple.governance_requirements_reference import RequirementsReference
from maple.local_requirements_identity import TrustedRulesBootstrap, VerifiedLocalRequirements
from scripts import qualification_audit as checker


class QualificationEvidenceTest(unittest.TestCase):
    def test_workspace_capture_allows_internal_skill_link_and_refuses_escape(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "workspace"
            root.mkdir()
            source = root / ".agents/shared-skills/skills/example/SKILL.md"
            source.parent.mkdir(parents=True)
            source.write_text("approved fixture\n")
            links = root / ".agents/skills"
            links.mkdir()
            (links / "shared").symlink_to("../shared-skills", target_is_directory=True)
            path = ".agents/skills/shared/skills/example/SKILL.md"
            self.assertEqual(checker.actual_file(root, path), b"approved fixture\n")
            (links / "outside").symlink_to("/etc/passwd")
            with self.assertRaises(OSError):
                checker.actual_file(root, ".agents/skills/outside")
            source.write_bytes(b"x" * (checker._MAX_SKILL + 1))
            with self.assertRaises(ValueError):
                checker.actual_file(root, path)

    def test_complete_native_commands_are_reassembled_and_invalid_sources_refused(self):
        from dataclasses import replace
        from maple.session_audit_history import SessionEvent, SessionHistoryUnavailable
        from maple.worker_events import _project
        def event(sequence, category, identifier, content, role=None):
            return SessionEvent(sequence, "owner", "session", category, identifier, sequence, content, role)
        item = {"id": "item", "type": "commandExecution", "exitCode": 0,
                "command": "cat fixture", "aggregatedOutput": "fixture" * 6000}
        raw = json.dumps({"id": "worker", "event": _project("item/completed", {
            "threadId": "thread", "turnId": "turn", "item": item})}).encode()
        prefix = [event(1, "chat", "message", b"request", "user")]
        chunks = []
        for index, offset in enumerate(range(0, len(raw), 32768)):
            value = {"version": 1, "worker_event_id": "worker", "turn_id": "turn",
                     "sha256": hashlib.sha256(raw).hexdigest(), "total_bytes": len(raw),
                     "offset": offset, "chunks": (len(raw) + 32767) // 32768,
                     "source_message_ids": ["message"],
                     "data_base64": base64.b64encode(raw[offset:offset + 32768]).decode()}
            chunks.append(event(2 + index, "tool", "worker-tool:" + hashlib.sha256(b"worker").hexdigest()
                                + ":" + str(index), json.dumps(value).encode()))
        records = checker.tool_records(prefix + chunks)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["sequences"], [2, 3])
        self.assertEqual(records[0]["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(checker.successful_commands(records)[0]["aggregatedOutput"], item["aggregatedOutput"])
        replayed = checker.tool_records(prefix + chunks + chunks)
        self.assertEqual(replayed[0]["event"], records[0]["event"])
        self.assertEqual(replayed[0]["sha256"], records[0]["sha256"])
        invalid = json.loads(chunks[-1].content)
        invalid["data_base64"] = base64.b64encode(b"x" * len(base64.b64decode(invalid["data_base64"]))).decode()
        for events in (prefix + chunks[:1], chunks,
                       prefix + chunks[:1] + [replace(chunks[-1], content=json.dumps(invalid).encode())],
                       prefix + [replace(chunks[0], event_id="worker-tool:wrong:0")] + chunks[1:]):
            with self.subTest(events=events), self.assertRaises(SessionHistoryUnavailable):
                checker.tool_records(events)
        records[0]["event"]["params"]["item"]["exitCode"] = 1
        self.assertEqual(checker.successful_commands(records), [])

    def test_duplicate_json_and_invalid_configuration_fail_closed(self):
        with self.assertRaises(ValueError):
            checker.obj(b'{"a":1,"a":2}')
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "config.json"
            path.write_text("{}")
            path.chmod(0o600)
            with self.assertRaises(ValueError):
                checker.Configuration.load(path)

    def test_configuration_refuses_a_writable_workspace_mount(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "config.json"
            path.write_text(
                json.dumps(
                    {
                        "state_dsn_file": str(root / "state.uri"),
                        "audit_dsn_file": str(root / "audit.uri"),
                        "workspace_git": str(root / "workspace.git"),
                        "workspace_root": str(root),
                        "repository_owner_uid": 10001,
                        "inkbox_uid": 10001,
                        "checkbox_uid": 10002,
                        "workspace_name": "workspace",
                        "governance_name": "governance",
                        "skills_name": "skills",
                        "allow_insecure_loopback_fixture": False,
                    }
                )
            )
            path.chmod(0o600)
            with self.assertRaisesRegex(
                ValueError, "workspace must be mounted read-only"
            ):
                checker.Configuration.load(path)

    def test_configuration_rejects_incomplete_or_malformed_local_rules_pin(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "config.json"
            value = {"state_dsn_file": str(root / "state.uri"), "audit_dsn_file": str(root / "audit.uri"),
                     "workspace_git": str(root / "workspace.git"), "workspace_root": str(root),
                     "repository_owner_uid": 10001, "inkbox_uid": 10001, "checkbox_uid": 10002,
                     "workspace_name": "workspace", "governance_name": "governance", "skills_name": "skills",
                     "allow_insecure_loopback_fixture": False}
            for pin in ({"revision": "a" * 40}, {"revision": "A" * 40, "identity": "b" * 64},
                        {"revision": "a" * 40, "identity": "b" * 63},
                        {"revision": "a" * 40, "identity": "b" * 64, "extra": True}):
                path.write_text(json.dumps({**value, "allow_all_rules": pin}))
                path.chmod(0o600)
                with self.subTest(pin=pin), self.assertRaisesRegex(ValueError, "Invalid expected local rules identity"):
                    checker.Configuration.load(path)


class QualificationBoundsTest(unittest.IsolatedAsyncioTestCase):
    async def test_confirmed_action_requires_pinned_local_reference_and_reviewer(self):
        bootstrap = TrustedRulesBootstrap("governance", "a" * 40, "b" * 40, "c" * 64)
        approval = VerifiedLocalRequirements("governance", bootstrap.revision, bootstrap.tree, None, None, bootstrap)
        reference = RequirementsReference(approval, "d" * 64)
        identifier = "00000000-0000-4000-8000-000000000001"
        digest = "e" * 64
        session = "00000000-0000-4000-8000-000000000002"

        def encoded(value):
            return base64.b64encode(json.dumps(value).encode()).decode()

        request = {"request_base64": encoded({"operation": "fixture"})}
        decision = {"decision": True, "mutating": True, "rules_revision": reference.revision,
                    "requirements_identity": reference.digest(), "digest": digest, "native_session_id": session}
        outcome = {"raw_base64": encoded({"result": "fixture"})}
        group = {kind: SimpleNamespace(sequence=sequence, content=json.dumps(value).encode())
                 for kind, sequence, value in (("agent_request", 1, request), ("checkbox_decision", 5, decision),
                                                ("effect_result", 6, outcome))}
        review = {"request_id": identifier, "digest": digest, "rules_revision": reference.revision,
                  "requirements_identity": reference.digest(), "requirements_reference": reference.value(),
                  "native_session_id": session}
        mode = {"request_id": identifier, "digest": digest, "mode": "development_allow_all",
                "decision": True, "mutating": True, "mutation_classification": "conservative_unknown"}

        def row(sequence, uid, kind, value):
            envelope = {"id": f"{sequence:032x}", "uid": uid, "kind": kind, "raw_base64": encoded(value)}
            return {"sequence": sequence, "kind": "checkbox_observation", "raw": json.dumps(envelope).encode()}

        class Audit:
            def __init__(self, rows): self.rows = rows
            async def fetch(self, *_args): return self.rows

        config = SimpleNamespace(inkbox_uid=10001, checkbox_uid=10002, governance_name="governance",
                                 expected_rules=lambda: (reference.revision, reference.digest()))
        rows = [row(2, 10001, "checkbox_request", review), row(3, 10002, "development_allow_all_decision", mode)]
        _, _, evidence = await checker.confirmed(Audit(rows), group, identifier, config)
        self.assertEqual(evidence["requirements_identity"], reference.digest())
        for invalid in (
            [rows[1]],
            [row(2, 999, "checkbox_request", review), rows[1]],
            [row(2, 10001, "checkbox_request", {**review, "digest": "0" * 64}), rows[1]],
            [row(2, 10001, "checkbox_request", {**review, "requirements_reference":
                {**reference.value(), "manifest_sha256": "0" * 64}}), rows[1]],
            [rows[0], row(3, 999, "development_allow_all_decision", mode)],
            [rows[0], row(3, 10002, "development_allow_all_decision", {**mode, "mode": "other"})],
            [rows[0], row(3, 10002, "development_allow_all_decision", {**mode, "digest": "0" * 64}), rows[1]],
            [row(4, 10001, "checkbox_request", review), rows[1]],
            [rows[0], row(4, 10001, "checkbox_request", review), rows[1]],
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                await checker.confirmed(Audit(invalid), group, identifier, config)
        config.expected_rules = lambda: (reference.revision, "0" * 64)
        with self.assertRaises(ValueError):
            await checker.confirmed(Audit(rows), group, identifier, config)

    async def test_confirmed_action_still_accepts_the_synthetic_marker(self):
        identifier = "00000000-0000-4000-8000-000000000001"
        digest = "e" * 64
        def encoded(value): return base64.b64encode(json.dumps(value).encode()).decode()
        group = {
            "agent_request": SimpleNamespace(sequence=1, content=json.dumps({"request_base64": encoded({})}).encode()),
            "checkbox_decision": SimpleNamespace(sequence=3, content=json.dumps({"decision": True, "mutating": True,
                "rules_revision": checker.SNAPSHOT.revision, "requirements_identity": None,
                "digest": digest, "native_session_id": "session"}).encode()),
            "effect_result": SimpleNamespace(sequence=4, content=json.dumps({"raw_base64": encoded({})}).encode()),
        }
        mode = {"request_id": identifier, "digest": digest, "mode": "development_allow_all",
                "decision": True, "mutating": True, "mutation_classification": "conservative_unknown"}
        envelope = {"id": "a" * 32, "uid": 10002, "kind": "development_allow_all_decision",
                    "raw_base64": encoded(mode)}
        class Audit:
            async def fetch(self, *_args):
                return [{"sequence": 2, "kind": "checkbox_observation", "raw": json.dumps(envelope).encode()}]
        config = SimpleNamespace(inkbox_uid=10001, checkbox_uid=10002, governance_name="governance",
                                 expected_rules=lambda: (checker.SNAPSHOT.revision, None))
        _, _, evidence = await checker.confirmed(Audit(), group, identifier, config)
        self.assertIsNone(evidence["requirements_identity"])

    async def test_concrete_fetch_uuid_resolves_without_a_required_phrase(self):
        from unittest.mock import AsyncMock, patch
        identifier = "00000000-0000-4000-8000-000000000010"
        config = SimpleNamespace(skills_name="skills")
        publication = {"request_id": "00000000-0000-4000-8000-000000000011"}
        async def resolve(reference, groups):
            return await checker.resolve_references(None, None,
                {"decisions": [{"evidence": [reference]}]}, {}, "owner", "session", None,
                {"path": "docs/research.md"}, publication, [], groups, None, config)
        evidence = {"request_id": identifier, "decision": True, "outcome": "confirmed"}
        with patch.object(checker, "confirmed", new=AsyncMock(return_value=(
                {"operation": "local_git_fetch"}, {}, evidence))) as confirmed:
            for reference in (identifier, "Fetch receipt " + identifier, "fetch request " + identifier):
                refs, details = await resolve(reference, {identifier: {"fixture": "scoped group"}})
                self.assertEqual(refs, [reference])
                self.assertEqual(details[reference]["request_id"], identifier)
                self.assertEqual(details[reference]["source"], "scoped_mediation")
            confirmed.assert_awaited()
            with self.assertRaisesRegex(ValueError, "referenced action differs"):
                await resolve(identifier, {})
        with patch.object(checker, "confirmed", new=AsyncMock(side_effect=ValueError("conflicting outcome"))):
            with self.assertRaisesRegex(ValueError, "conflicting outcome"):
                await resolve(identifier, {identifier: {}})
        with patch.object(checker, "confirmed", new=AsyncMock(return_value=(
                {"operation": "unrelated"}, {}, evidence))):
            with self.assertRaisesRegex(ValueError, "referenced fetch differs"):
                await resolve(identifier, {identifier: {}})

    async def test_audit_sequence_citations_require_an_observed_same_scope_record(self):
        from dataclasses import replace
        from maple.session_audit_history import SessionEvent
        record = SessionEvent(17, "owner", "session", "note", "prior-note", 10, b"retained incomplete account")
        config = SimpleNamespace(skills_name="skills")
        publication = {"request_id": "00000000-0000-4000-8000-000000000011", "mode_sequence": 20}
        async def resolve(reference, activities=(), groups=None):
            return await checker.resolve_references(None, None,
                {"decisions": [{"evidence": [reference]}]}, {}, "owner", "session", None,
                {"path": "docs/research.md"}, publication, activities, groups or {}, None, config)
        for reference in ("audit sequence 17", "Audit record: 17", "sequence #17"):
            _, details = await resolve(reference, [record])
            self.assertEqual(details[reference]["records"][0]["sha256"], hashlib.sha256(record.content).hexdigest())
        reference = "audit 20"
        _, details = await resolve(reference)
        self.assertEqual(details[reference]["records"][0]["source"], "confirmed_publication_review_mode")
        with self.assertRaisesRegex(ValueError, "unavailable"):
            await resolve("audit sequence 18")
        for foreign in (replace(record, principal="another"), replace(record, session_id="another")):
            with self.assertRaisesRegex(ValueError, "different scope"):
                await resolve("audit 17", [foreign])
            with self.assertRaisesRegex(ValueError, "different scope"):
                await resolve("audit 17", groups={"foreign": {"agent_request": foreign}})

    async def test_ambiguous_receipt_search_fails_before_selecting_a_match(self):
        class State:
            async def fetch(self, *_args):
                return [None] * 33

        with self.assertRaises(ValueError):
            await checker.input_for(
                State(),
                None,
                {"user": "U1"},
                {"ts": "123.45"},
                "owner@example.org",
                "session-1",
                "B1",
                10001,
            )

    async def test_untrusted_scope_candidates_count_toward_the_scan_limit(self):
        class Audit:
            def __init__(self):
                self.calls = 0

            async def fetch(self, _query, cursor, *_args):
                self.calls += 1
                return [
                    {
                        "sequence": cursor + index + 1,
                        "invalid": False,
                        "raw": b"",
                        "kind": "other",
                    }
                    for index in range(128)
                ]

        audit = Audit()
        with self.assertRaises(ValueError):
            await checker.scoped(
                audit,
                "owner@example.org",
                "session-1",
                0,
                10000,
                ["agent_session_note"],
                10001,
            )
        self.assertEqual(audit.calls, 17)


@unittest.skipUnless(
    os.environ.get("MAPLE_TEST_PG_ADMIN"), "A disposable PostgreSQL fixture is required"
)
class QualificationReaderRoleTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import asyncpg

        uri = os.environ["MAPLE_TEST_PG_ADMIN"]
        parsed = urlsplit(uri)
        if (
            parsed.scheme not in ("postgres", "postgresql")
            or parsed.hostname != "127.0.0.1"
            or parsed.username != "postgres"
            or parsed.path != "/maple_audit_fixture"
            or parsed.query != "sslmode=disable"
            or parsed.port is None
        ):
            raise ValueError("A dedicated loopback fixture administrator is required")
        suffix = uuid.uuid4().hex
        self.database = "maple_qualification_" + suffix
        self.role = "maple_qualification_reader_" + suffix
        self.admin = await asyncpg.connect(uri)
        self.owner = self.reader = None
        self.created_database = self.created_role = False
        self.addAsyncCleanup(self.cleanup_database)
        await self.admin.execute(
            f"CREATE ROLE \"{self.role}\" LOGIN PASSWORD 'fixture-password'"
        )
        self.created_role = True
        await self.admin.execute(f'CREATE DATABASE "{self.database}"')
        self.created_database = True
        self.owner = await asyncpg.connect(uri, database=self.database)
        config = Path(__file__).resolve().parents[1] / "config"
        for name in (
            "slack-receipts-postgres.sql",
            "session-ledger-postgres.sql",
            "native-user-sessions-postgres.sql",
            "checkbox-postgres.sql",
        ):
            await self.owner.execute((config / name).read_text())
        await self.owner.execute(f"""
            GRANT USAGE ON SCHEMA maple_slack_receipts,maple_session_ledger,maple_checkbox_audit TO "{self.role}";
            GRANT SELECT ON ALL TABLES IN SCHEMA maple_slack_receipts,maple_session_ledger,maple_checkbox_audit
                TO "{self.role}";
        """)
        self.reader = await asyncpg.connect(
            uri, database=self.database, user=self.role, password="fixture-password"
        )

    async def cleanup_database(self):
        if self.reader is not None:
            await self.reader.close()
        if self.owner is not None:
            await self.owner.close()
        try:
            if self.created_database:
                await self.admin.execute(f'DROP DATABASE "{self.database}"')
            if self.created_role:
                await self.admin.execute(f'DROP ROLE "{self.role}"')
        finally:
            await self.admin.close()

    async def test_read_only_roles_are_required_for_state_and_audit(self):
        await checker.require_read_only(self.reader, self.reader)
        with self.assertRaises(ValueError):
            await checker.require_read_only(self.owner, self.reader)
        with self.assertRaises(ValueError):
            await checker.require_read_only(self.reader, self.owner)
        await self.owner.execute(
            f'GRANT UPDATE(state) ON maple_slack_receipts.requests TO "{self.role}"'
        )
        with self.assertRaises(ValueError):
            await checker.require_read_only(self.reader, self.reader)

    async def test_column_only_audit_insert_is_refused(self):
        await self.owner.execute(
            f'GRANT INSERT(raw) ON maple_checkbox_audit.observations TO "{self.role}"'
        )
        with self.assertRaises(ValueError):
            await checker.require_read_only(self.reader, self.reader)


if __name__ == "__main__":
    unittest.main()
