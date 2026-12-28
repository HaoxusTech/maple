"""First-party checks for Slack input fidelity and verified identity."""

import json
import unittest

from maple.slack_ingress import InvalidIngress, extract, verify_sender


def envelope(text, **event_changes):
    event = {"type": "message", "channel_type": "im", "user": "U1", "channel": "D1",
             "ts": "123.45", "text": text, **event_changes}
    return json.dumps({"envelope_id": "ENV1", "type": "events_api",
                       "payload": {"team_id": "T1", "event_id": "Ev1", "event": event}},
                      ensure_ascii=False, separators=(",", ":")).encode()


class Client:
    def __init__(self, **changes):
        self.user = {"id": "U1", "team_id": "T1", "is_email_confirmed": True,
                     "profile": {"email": "owner@example.com"}, **changes}

    async def users_info(self, *, user):
        return {"user": self.user}


class SlackIngressTest(unittest.IsolatedAsyncioTestCase):
    async def test_dm_preserves_original_raw_and_sensitive_looking_text(self):
        text = "  Example credential: test-secret Ω\nsecond line  "
        raw = envelope(text, subtype="file_share", files=[{"id": "F1"}])
        request = extract(raw, team_id="T1", bot_id="B1")
        self.assertEqual(request.text, text)
        self.assertEqual(request.raw_envelope, raw)
        self.assertNotIn("test-secret", repr(request))
        self.assertEqual((request.event_id, request.thread_ts), ("event:Ev1", "123.45"))
        self.assertEqual(await verify_sender(request, Client(), expected_email="owner@EXAMPLE.COM", bot_id="B1"),
                         "owner@example.com")

    async def test_identity_mismatch_unconfirmed_and_bot_are_refused(self):
        request = extract(envelope("original"), team_id="T1", bot_id="B1")
        for client in (Client(id="U2"), Client(is_email_confirmed=False), Client(is_bot=True),
                       Client(deleted=True), Client(team_id="T2"),
                       Client(profile={"email": "other@example.com"})):
            with self.subTest(user=client.user), self.assertRaises(InvalidIngress):
                await verify_sender(request, client, expected_email="owner@example.com", bot_id="B1")

    async def test_verified_slack_email_matches_case_insensitively(self):
        request = extract(envelope("original"), team_id="T1", bot_id="B1")
        client = Client(profile={"email": "Owner@EXAMPLE.com"})
        self.assertEqual(await verify_sender(request, client, expected_email="owner@example.com", bot_id="B1"),
                         "owner@example.com")

    async def test_lookup_failure_is_not_treated_as_verified(self):
        class Offline:
            async def users_info(self, *, user):
                raise OSError("offline")

        request = extract(envelope("original"), team_id="T1", bot_id="B1")
        with self.assertRaises(OSError):
            await verify_sender(request, Offline(), expected_email="owner@example.com", bot_id="B1")

    async def test_delegated_user_message_requires_verified_human_identity(self):
        raw = envelope("api request", bot_id="BUSERAPP", app_id="A1")
        request = extract(raw, team_id="T1", bot_id="B1")
        self.assertEqual((request.text, request.raw_envelope), ("api request", raw))
        self.assertEqual(await verify_sender(request, Client(), expected_email="owner@example.com", bot_id="B1"),
                         "owner@example.com")
        for client in (Client(is_bot=True), Client(is_app_user=True), Client(is_email_confirmed=False),
                       Client(profile={"email": "other@example.com"})):
            with self.subTest(user=client.user), self.assertRaises(InvalidIngress):
                await verify_sender(request, client, expected_email="owner@example.com", bot_id="B1")

    def test_other_workspace_is_rejected_and_bot_or_edits_are_not_new_requests(self):
        with self.assertRaises(InvalidIngress):
            extract(envelope("original"), team_id="T2", bot_id="B1")
        self.assertIsNone(extract(envelope("bot", bot_id="B1"), team_id="T1", bot_id="B1"))
        self.assertIsNone(extract(envelope("other bot", bot_id="B2", subtype="bot_message"), team_id="T1", bot_id="B1"))
        self.assertIsNone(extract(envelope("no author", bot_id="B2", user=None), team_id="T1", bot_id="B1"))
        self.assertIsNone(extract(envelope("edit", subtype="message_changed"), team_id="T1", bot_id="B1"))

    def test_slash_command_fields_are_preserved_separately(self):
        raw = json.dumps({"envelope_id": "ENV2", "type": "slash_commands", "payload": {
            "team_id": "T1", "trigger_id": "TR1", "user_id": "U1", "channel_id": "D1",
            "command": "/session", "text": "  unmodified Ω  "}}, ensure_ascii=False).encode()
        request = extract(raw, team_id="T1", bot_id="B1")
        self.assertEqual((request.command, request.text, request.raw_envelope),
                         ("/session", "  unmodified Ω  ", raw))

    def test_malformed_envelopes_are_rejected(self):
        for raw in (b"not-json", b"[]", b'{"envelope_id":"E","type":"events_api","payload":{}}'):
            with self.subTest(raw=raw), self.assertRaises(InvalidIngress):
                extract(raw, team_id="T1", bot_id="B1")
        self.assertIsNone(extract(b'{"type":"hello"}', team_id="T1", bot_id="B1"))
