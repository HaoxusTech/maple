"""Engineering checks for verified DM file transport, separate from the Slack demo."""

import base64
from contextlib import asynccontextmanager
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from maple.conversation import converse, Responses
from maple.record_actions import Records
from maple.slack_attachments import originals, MAX_BYTES
from maple.slack_ingress import extract
from maple.slack_service import SlackService
from test_maple_actions import Log, call


def message(text, files, ts="10.1", thread="10.1"):
    frame = dict(type="events_api", envelope_id="E", payload=dict(team_id="T1", event_id="Ev"+ts,
        event=dict(type="message", channel_type="im", user="U1", channel="D1",
                   ts=ts, thread_ts=thread, text=text, files=files)))
    return extract(json.dumps(frame).encode(), team_id="T1", bot_id="B1")


def upload(name, mime, data):
    return dict(id=name, user="U1", mimetype=mime, size=len(data),
                url_private=f"https://files.slack.com/files-pri/T1-{name}/file")


PDF = b"%PDF-1.4\nfixture"
PNG = b"\x89PNG\r\n\x1a\nfixture"


class AttachmentTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.log = SimpleNamespace(scope=("T1","U1","owner","D1","10.1"), audit=AsyncMock())
        self.doc = upload("F1", "application/pdf", PDF)
        self.image = upload("F2", "image/png", PNG)
        self.image["url_private_download"] = "https://files.slack.com/files-pri/T1-F2/download/screen%20shot.png"
        self.reads = []

    @asynccontextmanager
    async def get(self, url, *, headers, allow_redirects):
        self.assertFalse(allow_redirects)
        self.assertEqual(headers, {"Authorization": "Bearer fixture"})
        self.reads.append(url)

        async def chunks(size):
            yield PDF if "T1-F1/" in url else PNG
        yield SimpleNamespace(status=302 if "T1-F3/" in url else 200,
                              content=SimpleNamespace(iter_chunked=chunks))

    async def test_file_size_is_checked_against_uncompressed_bytes(self):
        import aiohttp
        sessions = []
        factory = aiohttp.ClientSession
        def open_session(**options):
            sessions.append(options)
            return factory(**options)
        with patch("aiohttp.ClientSession.get", self.get), patch("aiohttp.ClientSession", open_session):
            await originals(message("", [self.doc]), self.log, "fixture")
        self.assertEqual(sessions[0]["headers"]["Accept-Encoding"], "identity")

    async def test_scoped_followup_checks_access_again(self):
        root = message("", [self.image])
        followup = message("When does it start?", [], ts="10.2")
        db = AsyncMock()
        db.fetchval.return_value = root.event_id

        @asynccontextmanager
        async def connection():
            yield db
        receipts = self.log.receipts = SimpleNamespace(_operation=connection, bot_id="B1",
            retained_requests=AsyncMock(return_value={root.event_id: root.raw_envelope}))
        with patch("aiohttp.ClientSession.get", self.get):
            first = await originals(root, self.log, "fixture")
            self.assertEqual(first, await originals(followup, self.log, "fixture"))
            self.assertEqual(db.fetchval.call_args.args[1:], self.log.scope)
            receipts.retained_requests.return_value[root.event_id] = message("", [self.image], thread="other").raw_envelope
            self.assertEqual((await originals(followup, self.log, "fixture"))[0]["type"], "input_text")
            self.assertEqual(len(self.reads), 2)

    async def test_rejects_wrong_owner_redirect_oversize_foreign_host_and_bad_bytes(self):
        items = [dict(self.doc, user="U2"), upload("F3", "image/png", PNG),
                 dict(self.doc, size=MAX_BYTES+1), dict(self.image, url_private_download="https://example.org/"),
                 dict(self.doc, mimetype="image/png")]
        with patch("aiohttp.ClientSession.get", self.get):
            parts = await originals(message("", items), self.log, "fixture")
        self.assertEqual(len(self.reads), 2)
        self.assertEqual([p["type"] for p in parts], ["input_text"] * 5)

    async def test_encoded_request_budget_includes_history_before_governed_ingress(self):
        from maple.governed_model import GovernedModel
        from test_governed_model import Audit
        from test_mediation import CheckBox, Loader

        # Stop at review so this check cannot call an external model.
        audit, reviewer = Audit(), CheckBox()
        reviewer.raw = b'{"decision":false,"explaination":"end of fixture","mutating":false}'
        ingress = GovernedModel(audit, Loader(audit), reviewer, endpoint="https://example.org/v1/responses")
        for size, history_size, fits in ((1677722, 0, False), (1250000, 0, True),
                                         (1250000, 500000, False)):
            with self.subTest(size=size, history=history_size), tempfile.TemporaryDirectory() as home:
                requests = []

                class Relay:
                    async def stream(self, raw, *, source_event_id):
                        requests.append(raw)
                        result = dict(type="response.completed", response=dict(output=[call(1, content="OK")]))
                        yield {"type": "chunk", "data": b"data: " + json.dumps(result).encode()}

                data = base64.b64encode(PNG.ljust(size, b"x")).decode()
                part = dict(type="input_image", image_url="data:image/png;base64," + data, detail="auto")
                event = dict(source="event:Ev123", text="When does it start?", attachments=[part],
                             history=[{"maple": "x" * history_size}])
                catalog = Path(home) / "catalog.json"
                catalog.write_text("[]")
                await converse(event, Log(), Responses(Relay(), "model", "low"), home=home,
                               plugins=[], records=Records(catalog, home, []))
                raw, = requests
                emit = AsyncMock()
                await ingress.call(principal="owner@example.org", request=raw, emit=emit,
                                   verified_chat_event_id=event["source"])
                self.assertEqual(emit.await_args.args[0]["reason"], "end of fixture")
                context, current = json.loads(raw)["input"]
                if fits:
                    self.assertEqual(current["content"][-1], part)
                else:
                    self.assertEqual(current["content"], event["text"])
                    self.assertIn("delegate", json.loads(context["content"])["attachments"])

    async def test_originals_bound_to_caption_and_event_even_without_text(self):
        for caption in ("What do I owe?", ""):
            request = message(caption, [self.doc, self.image, dict(self.doc, user="U2")])
            with patch("aiohttp.ClientSession.get", self.get):
                parts = await originals(request, self.log, "fixture")
            self.assertEqual(base64.b64decode(parts[0]["file_data"].split(",")[1]), PDF)
            self.assertEqual(base64.b64decode(parts[1]["image_url"].split(",")[1]), PNG)
            self.assertEqual(parts[2]["type"], "input_text")
            self.assertNotIn("files.slack.com", str(parts))
            receipts = SimpleNamespace(retained_request=AsyncMock(return_value={"raw_frame": request.raw_envelope}))
            delivery = SimpleNamespace(receipts=receipts, team_id="T1", bot_id="B1")
            service = SimpleNamespace(coordinator=SimpleNamespace(delivery=delivery),
                                      attachment_inputs={request.event_id: parts})
            class Relay:
                rounds = 0
                async def stream(inner, raw, *, source_event_id):
                    self.assertTrue(await SlackService.chat_source(service, source_event_id, raw))
                    changed = json.loads(raw)
                    if not inner.rounds:
                        content = changed["input"][1]["content"]
                        self.assertEqual(content[-3:], parts)
                        content[-3]["file_data"] = "changed"
                        self.assertFalse(await SlackService.chat_source(service, source_event_id, json.dumps(changed)))
                        inner.rounds += 1
                        yield {"type": "start", "status": 415}
                        return
                    self.assertEqual(changed["input"][1]["content"], caption)
                    self.assertNotIn("file_data", str(changed))
                    action = call(1, content="I could not read the files.")
                    result = dict(type="response.completed", response=dict(output=[action]))
                    yield {"type": "chunk", "data": b"data: " + json.dumps(result).encode()}
            with tempfile.TemporaryDirectory() as home:
                catalog = Path(home) / "catalog.json"
                catalog.write_text("[]")
                event = dict(source=request.event_id, text=caption, history=[], attachments=parts)
                await converse(event, Log(), Responses(Relay(), "model", "low"), home=home,
                               plugins=[], records=Records(catalog, home, []))

    async def test_reply_missing_from_completed_file_snapshot(self):
        reply = dict(call(1, content="The invoice is due January 19."), status="completed")
        done = dict(type="response.output_item.done", item=reply)
        terminal = dict(type="response.completed", response=dict(status="completed", output=[]))

        class Relay:
            async def stream(self, raw, *, source_event_id):
                for frame in frames:
                    yield {"type": "chunk", "data": b"data: " + json.dumps(frame).encode() + b"\n\n"}

        model = Responses(Relay(), "model", "low")
        for frames, expected in (
            ([done, terminal], [reply]),
            ([done], None),
            ([done, done, terminal], []),
            ([dict(done, item=dict(reply, name="delegate")), terminal], []),
            ([dict(done, item=dict(reply, status="in_progress")), terminal], []),
            ([done, dict(terminal, response={"output": [reply]})], [reply]),
        ):
            self.assertEqual(await model._completed("event:invoice", b"{}"), expected)
