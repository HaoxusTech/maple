"""Exercise the private Slack pane through loopback Slack methods and real WebSockets."""

import asyncio
import csv
import json
import os
import tempfile
from pathlib import Path
from unittest import skipUnless
from unittest.mock import AsyncMock, Mock, patch

import test_calendar as cal
from test_maple_actions import call
from maple import board_data, view_history
from maple.record_actions import Records
from maple.turn_socket import serve
from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase
from urllib.parse import urlsplit

from aiohttp import web, WSMsgType
from aiohttp.test_utils import TestClient, TestServer
from maple.audit_latch import AuditLatch
from maple.slack_identity import SlackIdentity
from maple.slack_ingress import SlackRequest
from maple.slack_reply import SlackReply
from maple.slack_views import Preview, SlackViews
from maple.view_report import valid_report, pane_feedback
from maple.thread_turn import ThreadTurn
from test_mediation import CheckBox, Loader
from test_slack_terminal_handoff import Audit

OWNER = cal.OWNER
FIRST = dict(
    title="Portfolio allocation",
    source="Synthetic replay · Dec 11, 2026",
    type="bar",
    unit="CAD",
    rows=[["DEMO", 70], ["CONTROL", 30]],
)
NEXT = dict(FIRST, source="Synthetic replay · Dec 12, 2026", rows=[["DEMO", 72], ["CONTROL", 28]])


class Fixture:
    async def start(self, origin="https://private.example", *, assets=None):
        self.audit = AuditLatch(Audit())
        self.gate = CheckBox()
        self.loader = Loader(self.audit)
        self.sent = []
        self.email = OWNER
        self.present_ok = True
        self.arrived = asyncio.Event()
        self.release = asyncio.Event()
        self.release.set()

        async def api(request):
            method = request.match_info["method"]
            if method == "users.info":
                return web.json_response(
                    dict(
                        ok=True,
                        user=dict(
                            id="U1",
                            team_id="T1",
                            is_email_confirmed=True,
                            profile=dict(email=self.email),
                        ),
                    )
                )
            body = await request.json()
            self.sent.append((method, body))
            if method == "chat.postMessage":
                return web.json_response(
                    dict(
                        ok=True,
                        channel="D1",
                        ts=f"456.{len(self.sent):06d}",
                        message=dict(text=body["text"], thread_ts=body["thread_ts"]),
                    )
                )
            if method == "entity.presentDetails":
                self.arrived.set()
                await self.release.wait()
                return web.json_response(dict(ok=self.present_ok))
            raise web.HTTPNotFound()

        app = web.Application()
        app.router.add_route("*", "/api/{method}", api)
        self.api = TestServer(app)
        await self.api.start_server()
        base = str(self.api.make_url("/api/"))
        token = "xoxb-local-only"
        identity = SlackIdentity(
            self.audit,
            team_id="T1",
            bot_id="B1",
            principal=None,
            token=token,
            endpoint=base + "users.info",
            allow_loopback_fixture=True,
        )
        self.panes = SlackViews(
            self.audit,
            identity,
            self.loader,
            self.gate,
            origin=origin,
            bot_token=token,
            audit_key=b"k" * 32,
            assets=assets or Path(__file__).resolve().parents[1] / "plugins/maple-view/pane",
            fixture_api=base,
        )
        sender = SlackReply(
            self.audit,
            self.loader,
            self.gate,
            team_id="T1",
            token=token,
            endpoint=base + "chat.postMessage",
            allow_loopback_fixture=True,
        )
        self.service = SimpleNamespace(
            sender=sender,
            view_panes=self.panes,
            coordinator=SimpleNamespace(
                audit=self.audit, delivery=SimpleNamespace(receipts=None, principal=OWNER)
            ),
        )
        self.turn = ThreadTurn(self.service, None, None, None)
        self.count = 0

    async def publish(self, report=FIRST, thread="123.45"):
        self.count += 1
        request = SlackRequest(
            "E1",
            "event:" + str(self.count),
            "T1",
            "U1",
            "D1",
            "How are my investments split up?",
            b"frame",
            thread_ts=thread,
        )
        log = SimpleNamespace(
            scope=("T1", "U1", OWNER, "D1", thread),
            calls={"1": {"name": "view_render"}},
            results={"1": {"report": report}},
        )
        view = await self.panes.from_render(log, "1")
        receipt = await self.turn.deliver(request, "say", "Here’s the breakdown.", view=view)
        self.ts = receipt["ts"]
        self.card = self.sent[-1][1]["metadata"]["entities"][0]
        return view.key

    def click(self, **changes):
        self.count += 1
        event = dict(
            type="entity_details_requested",
            user="U1",
            channel="D1",
            thread_ts="123.45",
            message_ts=self.ts,
            trigger_id="123.456.fixture",
            external_ref=self.card["external_ref"],
            entity_url=self.card["url"],
        )
        event.update(changes)
        return dict(
            envelope_id="E1",
            type="events_api",
            payload=dict(event_id="Ev" + str(self.count), team_id="T1", event=event),
        )

    async def grant(self):
        raw = json.dumps(self.click()).encode()
        await self.panes.offer(raw)
        await asyncio.gather(*self.panes.tasks)
        assert self.sent[-1][0] == "entity.presentDetails"
        assert not any(method == "chat.postEphemeral" for method, _ in self.sent)
        preview = self.sent[-1][1]["metadata"]["entity_payload"]["attributes"]["full_size_preview"][
            "preview_url"
        ]
        return preview


class SlackViewTest(IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.f = Fixture()
        await self.f.start()
        self.addAsyncCleanup(self.f.api.close)
        app = web.Application()
        self.f.panes.routes(app)
        self.client = TestClient(TestServer(app))
        await self.client.start_server()
        self.addAsyncCleanup(self.client.close)
        self.key = await self.f.publish()

    async def connect(self, grant, key=None):
        ws = await self.client.ws_connect("/view-stream/" + (key or self.key), origin="null")
        await ws.send_str(grant)
        return ws

    async def token(self):
        return urlsplit(await self.f.grant()).fragment

    async def deliver_long(self, file_result):
        f = self.f
        request = SlackRequest("E2", "event:2", "T1", "U1", "D1",
                               "What made the biggest difference?", b"frame", thread_ts="123.45")
        card = f.panes.prepare(("T1", "U1", OWNER, "D1", "123.45"), NEXT)
        f.service.file_sender = SimpleNamespace(post=AsyncMock(return_value=file_result))
        body = "Daily price breakdown. " * 75
        before = len(f.sent)
        result = await f.turn.deliver(request, "say", body, view=card)
        f.service.file_sender.post.assert_awaited_once()
        self.assertEqual(f.service.file_sender.post.await_args.kwargs["text"], body)
        if not result.get("delivery_failed"):
            self.assertEqual(len(f.sent), before + 1)
            method, message = f.sent[-1]
            self.assertEqual(method, "chat.postMessage")
            self.assertEqual(message["metadata"]["entities"], [card.entity])
            self.assertLessEqual(len(message["text"]), 1024)
            self.assertEqual(f.panes.live[self.key].snapshot.report, NEXT)
            self.assertEqual(next(reversed(f.panes.live[self.key].messages)), result.get("chart_ts", result["ts"]))
        return result

    async def test_file_preview_is_not_repeated_by_the_chart_card(self):
        result = await self.deliver_long(dict(delivered=True, ts="455.123", thread="confirmed",
                                              fidelity="exact"))
        self.assertTrue(result["file"])
        self.assertEqual(result["ts"], "455.123")
        self.assertNotEqual(result["ts"], result["chart_ts"])
        self.assertNotIn("Daily price", self.f.sent[-1][1]["text"])

    async def test_unavailable_file_attaches_chart_to_one_fallback(self):
        result = await self.deliver_long({})
        self.assertEqual(result["fidelity"], "preview")
        self.assertIn("couldn't be attached", self.f.sent[-1][1]["text"])

    async def test_uncertain_file_attaches_chart_without_another_preview(self):
        result = await self.deliver_long({"share_uncertain": True})
        self.assertEqual(result["fidelity"], "unconfirmed")
        self.assertIn("couldn't confirm", self.f.sent[-1][1]["text"])

    async def test_confirmed_file_cannot_publish_a_denied_chart(self):
        self.f.gate.raw = b'{"decision":false,"explaination":"private","mutating":true}'
        result = await self.deliver_long(dict(delivered=True, ts="455.123", thread="confirmed",
                                              fidelity="exact"))
        self.assertTrue(result["delivery_failed"])
        self.assertEqual(len(self.f.sent), 1)
        self.assertEqual(self.f.panes.live[self.key].snapshot.report, FIRST)

    async def test_board_title_on_message_and_private_preview(self):
        await self.f.grant()
        preview = self.f.sent[-1][1]["metadata"]
        for entity in (self.f.card, preview):
            title = entity["entity_payload"]["attributes"]["title"]
            self.assertEqual(title["text"], "Open interactive board")

    async def test_optional_terrain_asset_is_static(self):
        self.f.panes.assets["terrain.js"] = b"// geometry"
        response = await self.client.get("/view-assets/terrain.js")
        self.assertEqual(response.content_type, "text/javascript")
        self.assertEqual(await response.read(), b"// geometry")
        self.assertEqual((await self.client.get("/view-assets/index.html")).status, 404)

    async def test_drawing_bootstrap_isolated_from_board(self):
        frame = await self.client.get("/view-assets/stage.html")
        self.assertEqual(frame.status, 200)
        policy = frame.headers["Content-Security-Policy"]
        self.assertIn("sandbox allow-scripts;", policy)
        self.assertIn("connect-src 'none'", policy)
        self.assertIn("script-src 'sha256-", policy)
        self.assertNotIn("allow-same-origin", policy)
        self.assertNotIn("unsafe-eval", policy)
        self.assertNotIn(self.key, await frame.text())
        self.assertEqual((await self.client.get("/view-assets/index.html")).status, 404)

    async def test_prepared_visual_keeps_data_separate_and_reports_invalid_field(self):
        root = Path(__file__).resolve().parents[1]
        records = Records(root / "config/plugin-manifest.json",
                          root / "plugins/maple-view/modules/maple-view",
                          {"maple-view": ("skills/maple-view/SKILL.md",)})
        visual = dict(subject="canvas", title="A" * 71, summary="A short summary",
                      source="Supplied figures", program="ctx.fillText(data.label, 0, 12)",
                      data={"label": "arbitrary text", "points": [1, 3, 2]})
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, HOME=folder):
            exposed = dict(records.actions())["view_render"].parameters["properties"]
            self.assertNotIn("program", exposed)
            self.assertIn("error", await records.invoke("view_render", visual))
            receipt = board_data.prepare(visual)
            result = await records.invoke("view_render", receipt)
            self.assertEqual(result["report"]["data"], visual["data"])
            self.assertEqual(result["report"]["program"], visual["program"])
            self.assertEqual(pane_feedback(result)["text"], visual["summary"])
            wrong = await records.invoke("view_render", dict(receipt, subject="custom"))
            self.assertIn("error", wrong)
            long = dict(visual, title="A"*240, summary="B"*320, source="C"*210,
                        program="/*" + "x"*13000 + "*/" + visual["program"])
            updated = await records.invoke("view_render", board_data.prepare(long))
            for field in ("title", "summary", "source", "program"):
                self.assertEqual(updated["report"][field], long[field])
            invalid = board_data.prepare(dict(visual, summary=123))
            self.assertIn("error", await records.invoke("view_render", invalid))

    async def test_aligned_history_through_plugin_and_open_board(self):
        root = Path(__file__).resolve().parents[1]
        records = Records(root / "config/plugin-manifest.json",
                          root / "plugins/maple-view/modules/maple-view",
                          {"maple-view": ("skills/maple-view/SKILL.md",)})
        args = dict(subject="custom", title="A" * 240, source="Sample closes " * 20, unit="%",
                    rows=[dict(label="A", value=4), dict(label="B", value=2)],
                    history=[dict(date="2026-01-01", first=0, second=0),
                             dict(date="2026-01-02", first=-2, second=1),
                             dict(date="2026-01-03", first=4, second=2)])
        result = await records.invoke("view_render", args)
        report = result["report"]
        self.assertTrue(valid_report(report))
        self.assertEqual(report["type"], "comparison")
        self.assertEqual(report["title"], args["title"])
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, HOME=folder):
            receipt = board_data.prepare(args)
            self.assertEqual(await records.invoke("view_render", receipt), result)
            path = next(Path(folder).glob(".maple-view-*.json"))
            path.write_text("{}")
            self.assertIn("error", await records.invoke("view_render", receipt))
            path.unlink()
            path.symlink_to(Path(folder))
            self.assertIn("error", await records.invoke("view_render", receipt))
            with self.assertRaises(ValueError):
                board_data.prepare({"subject": "allocation"})
        self.assertNotIn("report", pane_feedback(result))
        self.assertIn("Sample closes", pane_feedback(result)["text"])
        ws = await self.connect(await self.token())
        await ws.receive_json()
        await self.f.publish(report)
        self.assertEqual((await ws.receive_json())["report"], report)
        await ws.close()
        report["history"][-1][1] = 5
        self.assertFalse(valid_report(report))
        args["history"][1]["date"] = "2026-01-01"
        self.assertIn("error", await records.invoke("view_render", args))

    async def test_dated_trend_contract(self):
        from datetime import date, timedelta
        root = Path(__file__).resolve().parents[1]
        records = Records(root / "config/plugin-manifest.json",
                          root / "plugins/maple-view/modules/maple-view",
                          {"maple-view": ("skills/maple-view/SKILL.md",)})
        args = dict(subject="custom", chart_type="trend", title="Change", unit="%",
                    source="Daily observations", reference=dict(label="Level", value=-10),
                    rows=[dict(label=str(date(2025, 1, 1) + timedelta(days=i)), value=-i/10)
                          for i in range(300)])
        result = await records.invoke("view_render", args)
        report = result["report"]
        self.assertTrue(valid_report(report))
        self.assertEqual(report["reference"], ["Level", -10])
        self.assertEqual(len(report["rows"]), 300)
        self.assertNotIn("report", pane_feedback(result))
        self.assertFalse(valid_report(dict(report, reference=["Level", True])))
        self.assertFalse(valid_report(dict(report, rows=report["rows"][::-1])))
        self.assertIn("error", await records.invoke("view_render", dict(args, chart_type="bar")))
        self.assertIn("error", await records.invoke("view_render", dict(args, source="")))

    async def test_history_bounds_and_old_renderer(self):
        from datetime import date, timedelta
        from maple.view_report import presentation

        days = [[(date(2025, 1, 1) + timedelta(days=i)).isoformat(), i, -i] for i in range(300)]
        report = dict(title="Change", source="Sample", type="comparison", unit="%",
                      rows=[["A", 299], ["B", -299]], history=days)
        self.assertTrue(valid_report(report))
        for invalid in (None, [], days + [days[-1]], days[::-1],
                        [days[0], ["2025-01-02", True, 1], days[-1]]):
            self.assertFalse(valid_report(dict(report, history=invalid)))
        self.assertIn("error", presentation({"report": FIRST}, {"history": days}))

    async def test_update_progress_keeps_confirmed_snapshot_until_delivery(self):
        panes = self.f.panes
        row = panes.live[self.key]
        change = panes.prepare(row.snapshot.scope, NEXT)
        ws = await self.connect(await self.token())
        self.assertEqual((await ws.receive_json())["report"], FIRST)
        with self.assertRaises(TimeoutError):
            async with panes.updating(change):
                self.assertEqual(await ws.receive_json(), {"updating": True})
                async with panes.updating(change):
                    self.assertTrue(row.payload()["updating"])
                self.assertEqual(row.payload()["report"], FIRST)
                raise TimeoutError
        self.assertEqual(await ws.receive_json(), {"updating": False})
        self.assertEqual(row.payload(), {"report": FIRST, "revision": 1})
        async with panes.updating(change):
            self.assertEqual(await ws.receive_json(), {"updating": True})
            await panes.publish(change, "12345678.100")
            self.assertEqual(await ws.receive_json(), {"report": NEXT, "revision": 2, "updating": True})
        self.assertEqual(await ws.receive_json(), {"updating": False})

    async def test_board_event_reaches_both_devices_and_rejects_late_or_denied_changes(self):
        panes = self.f.panes
        row = panes.live[self.key]
        phones = [await self.connect(await self.token()) for _ in range(2)]
        for ws in phones:
            await ws.receive_json()
        card = panes.prepare(row.snapshot.scope, NEXT)
        current = SimpleNamespace(scope=card.scope, request_order=20)
        before = len(self.f.sent)
        self.assertTrue(await panes.update(card, current))
        for ws in phones:
            self.assertEqual(await ws.receive_json(), {"revision": 2, "report": NEXT})
        stale = panes.prepare(card.scope, FIRST)
        self.assertFalse(await panes.update(stale, SimpleNamespace(scope=card.scope, request_order=10)))
        self.f.gate.raw = b'{"decision":false,"explaination":"Denied","mutating":true}'
        self.assertFalse(await panes.update(stale, SimpleNamespace(scope=card.scope, request_order=30)))
        self.assertEqual(len(self.f.sent), before)
        self.assertEqual(row.payload(), {"revision": 2, "report": NEXT})
        for ws in phones:
            await ws.close()

    async def test_descriptive_label_survives_transport(self):
        from maple.turn_socket import view_label
        label = "Switching the book club turnout chart to a line chart with prominent dots and value labels."
        with patch("maple.turn_socket._query", AsyncMock(return_value=label)):
            self.assertEqual(await view_label(None, 0, "", "", "", ""), label)

    async def test_progress_survives_reopen_and_ignores_late_labels(self):
        panes = self.f.panes
        row = panes.live[self.key]
        ws = await self.connect(await self.token())
        await ws.receive_json()
        slow = asyncio.Future()
        finish = panes.drawing(row.snapshot.scope, lambda: slow)
        self.assertEqual(await ws.receive_json(), {"updating": True})
        latest = panes.drawing(row.snapshot.scope, AsyncMock(return_value="Comparing returns"))
        self.assertEqual(await ws.receive_json(), {"updating": True})
        self.assertEqual((await ws.receive_json())["label"], "Comparing returns")
        slow.set_result("Previous request")
        again = await self.connect(await self.token())
        state = await again.receive_json()
        self.assertEqual(state["label"], "Comparing returns")
        self.assertEqual(state["report"], FIRST)
        finish()
        self.assertEqual((await ws.receive_json())["label"], "Comparing returns")
        latest()
        self.assertEqual(await ws.receive_json(), {"updating": False})
        self.assertFalse(row.labels)

    async def test_status_model_failure_does_not_lose_chart(self):
        panes = self.f.panes
        row = panes.live[self.key]
        ws = await self.connect(await self.token())
        await ws.receive_json()
        finish = panes.drawing(row.snapshot.scope, AsyncMock(side_effect=TimeoutError))
        self.assertEqual(await ws.receive_json(), {"updating": True})
        await panes.publish(panes.prepare(row.snapshot.scope, NEXT), "12345678.101")
        self.assertEqual((await ws.receive_json())["report"], NEXT)
        finish()
        self.assertEqual(await ws.receive_json(), {"updating": False})

    async def test_isolation_and_replay(self):
        f = self.f
        self.assertNotIn("DEMO", json.dumps(f.card))
        self.assertNotIn("preview_url", json.dumps(f.card))
        self.assertEqual(json.loads(f.gate.material[0].bound.request)["view_report"], FIRST)
        page = await self.client.get("/view/" + self.key)
        self.assertNotIn("DEMO", await page.text())
        self.assertEqual(page.headers["Cache-Control"], "no-store")
        token = await self.token()
        for value in (token, token[:-8], token[-8:]):
            self.assertNotIn(value, repr(f.audit.writer.rows))
        for bad in (token[:-8], token[:-8] + "00000000"):
            ws = await self.connect(bad)
            self.assertEqual((await ws.receive()).type, WSMsgType.CLOSE)
        ws = await self.connect(token)
        self.assertEqual((await ws.receive_json())["report"], FIRST)
        copied = await self.connect(token)
        self.assertEqual((await copied.receive()).type, WSMsgType.CLOSE)
        self.assertEqual(await f.publish(FIRST, "999.12"), self.key)
        self.assertEqual(await ws.receive_json(), dict(revision=2, report=FIRST))
        self.assertFalse(await f.panes.present(f.click()))
        await f.publish(NEXT)
        self.assertEqual(await ws.receive_json(), dict(revision=3, report=NEXT))
        await f.panes.revoke_owner(OWNER)
        self.assertEqual((await ws.receive()).type, WSMsgType.CLOSE)
        self.assertFalse(await f.panes.present(f.click()))

    async def test_board_identity_and_original_message_binding(self):
        panes = self.f.panes
        scope = ("T1", "U1", OWNER, "D1", "456.01")
        self.assertEqual(panes.prepare(scope, NEXT).key, self.key)
        for user, owner in (("U2", OWNER), ("U1", "other@example.org")):
            self.assertNotEqual(panes.prepare(("T1", user, owner, "D1", "123.45"), FIRST).key, self.key)
        original = self.f.click()
        await self.f.publish(NEXT, "456.01")
        self.assertFalse(await panes.present(self.f.click(thread_ts="123.45")))
        self.assertTrue(await panes.present(original))
        preview = self.f.sent[-1][1]["metadata"]["entity_payload"]["attributes"]["full_size_preview"]
        ws = await self.connect(urlsplit(preview["preview_url"]).fragment)
        self.assertEqual((await ws.receive_json())["report"], NEXT)
        await ws.close()

    async def test_verified_click_only(self):
        f = self.f
        for changes in (
            dict(channel="D2"),
            dict(user="U2"),
            dict(thread_ts="456.78"),
            dict(message_ts="1.2"),
            dict(entity_url="https://elsewhere.example"),
        ):
            self.assertFalse(await f.panes.present(f.click(**changes)))
        frame = f.click()
        frame["payload"]["team_id"] = "T2"
        self.assertFalse(await f.panes.present(frame))
        f.email = "other@example.org"
        self.assertFalse(await f.panes.present(f.click()))
        self.assertEqual(len(f.sent), 1)

    async def test_same_card_after_verified_tunnel_rotation(self):
        import time
        panes = self.f.panes
        with tempfile.TemporaryDirectory() as folder:
            path = panes.preview_file = Path(folder) / "route"
            path.touch(mode=0o600)
            def publish(host, age=0):
                path.write_text(json.dumps(dict(origin=host, checked=time.time()-age)))
            first = "https://first.trycloudflare.com"
            second = "https://next.trycloudflare.com"
            publish(first)
            self.assertTrue((await self.f.grant()).startswith(first + "/view/"))
            publish(second)
            self.assertFalse(await panes.present(self.f.click(entity_url=second + "/view/" + self.key)))
            url = await self.f.grant()
            self.assertTrue(url.startswith(second + "/view/"))
            self.assertIn("wss://next.trycloudflare.com", panes._page_headers()["Content-Security-Policy"])
            ws = await self.connect(urlsplit(url).fragment)
            self.assertEqual((await ws.receive_json())["report"], FIRST)
            await ws.close()
            for host, age in [(first, 91), (first + ".example.com", 0)]:
                publish(host, age)
                with self.assertRaises(ValueError):
                    await panes.present(self.f.click())

    async def test_unused_preview_expires_before_first_connection(self):
        import time
        token = await self.token()
        pane, = self.f.panes.live[self.key].previews.values()
        self.assertLessEqual(pane.until - time.monotonic(), 15)
        pane.until = 0
        self.assertEqual((await (await self.connect(token)).receive()).type, WSMsgType.CLOSE)

    async def test_wrong_board_and_duplicate_click(self):
        frame = self.f.click()
        self.assertTrue(await self.f.panes.present(frame))
        self.assertFalse(await self.f.panes.present(frame))
        token = await self.token()
        self.assertIsNone(self.f.panes.grants.lifetime)
        ws = await self.connect(token)
        self.assertEqual((await ws.receive_json())["report"], FIRST)
        await ws.close()
        token = await self.token()
        card = self.f.panes.prepare(("T1", "U1", OWNER, "D2", "222.22"), NEXT)
        await self.f.panes.publish(card, "456.123")
        other = card.key
        self.assertNotEqual(other, self.key)
        self.assertEqual((await (await self.connect(token, other)).receive()).type, WSMsgType.CLOSE)

    async def test_automatic_open_waits_for_confirmed_slack_delivery(self):
        f = self.f
        f.release.clear()
        task = asyncio.create_task(f.panes.present(f.click()))
        try:
            await asyncio.wait_for(f.arrived.wait(), 5)
            preview = f.sent[-1][1]["metadata"]["entity_payload"]["attributes"]["full_size_preview"]
            ws = await self.connect(urlsplit(preview["preview_url"]).fragment)
            await asyncio.sleep(.03)
            self.assertFalse(f.panes.grants.grants)
        finally:
            f.release.set()
        self.assertTrue(await task)
        self.assertEqual((await ws.receive_json())["report"], FIRST)
        await ws.close()

    async def test_overlapping_opens_are_bounded_and_revocable(self):
        for _ in range(6):
            await self.token()
        self.assertEqual(len(self.f.panes.grants.grants), 4)
        await self.f.panes.revoke_owner(OWNER)
        self.assertFalse(self.f.panes.grants.grants)

    async def test_failed_send_and_review_create_no_grant(self):
        f = self.f
        f.present_ok = False
        self.assertFalse(await f.panes._handle(f.click()))
        self.assertFalse(f.panes.grants.grants)
        f.gate.raw = b'{"decision":false,"explaination":"private","mutating":true}'
        n = len(f.sent)
        self.assertFalse(await f.panes.present(f.click()))
        self.assertEqual(len(f.sent), n)
        self.assertFalse(f.panes.grants.grants)

    async def test_duplicate_simultaneous_redemption_and_read_only(self):
        token = await self.token()
        sockets = await asyncio.gather(self.connect(token), self.connect(token))
        responses = await asyncio.gather(*(ws.receive() for ws in sockets))
        self.assertCountEqual([r.type for r in responses], [WSMsgType.TEXT, WSMsgType.CLOSE])
        ws = sockets[next(i for i, r in enumerate(responses) if r.type == WSMsgType.TEXT)]
        await ws.send_json(NEXT)
        self.assertEqual((await ws.receive()).type, WSMsgType.CLOSE)
        self.assertEqual(self.f.panes.live[self.key].snapshot.report, FIRST)

    def test_donut_shows_only_complete_compositions(self):
        from maple.view_report import presentation
        data = dict(FIRST, unit="USD", rows=[["Stocks",600],["Bonds",300],["Cash",100]])
        custom = dict(subject="custom",chart_type="donut")
        result = presentation(dict(report=data), custom)
        self.assertEqual(result["report"]["type"], "donut")
        self.assertTrue(valid_report(result["report"]))
        self.assertEqual(data["type"],"bar")
        for bad in (dict(data,rows=[["a",0],["b",0]]), dict(data,unit="%"),
                    dict(data,rows=[["a",-1],["b",4]])):
            self.assertEqual(presentation(dict(report=bad),custom)["report"]["type"],"bar")
        many = dict(data, rows=[[str(x), x] for x in range(14)])
        self.assertEqual(presentation(dict(report=many), custom)["report"]["type"], "donut")
        partial = dict(data,title="Known amounts only")
        self.assertEqual(presentation(dict(report=partial),dict(subject="allocation"))["report"],partial)
        full = dict(data,title="Allocation · total 1000")
        self.assertEqual(presentation(dict(report=full),dict(subject="allocation"))["report"]["type"],"donut")

    def test_feedback_preserves_caveats_and_unknown_formats(self):
        plain = {"text": "No known values."}
        self.assertIs(pane_feedback(plain), plain)
        text = "A warning before the first row."
        self.assertEqual(pane_feedback(dict(text=text, report=FIRST))["text"], text)
        self.assertFalse(valid_report(dict(FIRST, rows=[["missing", float("nan")]])))
        self.assertFalse(valid_report(dict(FIRST, url="https://external.example")))

    async def test_reconnect_rotates_access_and_catches_up_after_network_loss(self):
        token = await self.token()
        first = await self.connect(token)
        resume = (await first.receive_json())["resume"]
        self.assertNotEqual(token, resume)
        await first.close(code=1001)
        await self.f.publish(NEXT)
        second = await self.connect(resume)
        update = await second.receive_json()
        self.assertEqual(update["report"], NEXT)
        self.assertNotEqual(update["resume"], resume)
        self.assertEqual((await (await self.connect(resume)).receive()).type, WSMsgType.CLOSE)
        await self.f.panes.revoke_owner(OWNER)
        self.assertEqual((await second.receive()).type, WSMsgType.CLOSE)
        self.assertEqual((await (await self.connect(update["resume"])).receive()).type, WSMsgType.CLOSE)

    async def test_two_simultaneous_opens_at_preview_capacity(self):
        sockets = []
        for _ in range(4):
            ws = await self.connect(await self.token())
            self.assertEqual((await ws.receive_json())["report"], FIRST)
            sockets.append(ws)
        f = self.f
        f.release.clear()
        tasks = [asyncio.create_task(f.panes.present(f.click())) for _ in range(2)]
        try:
            async with asyncio.timeout(5):
                while sum(m == "entity.presentDetails" for m, _ in f.sent) < 6:
                    await asyncio.sleep(.01)
        finally:
            f.release.set()
        self.assertEqual(await asyncio.gather(*tasks), [True, True])
        self.assertEqual(len(f.panes.live[self.key].previews), 4)
        for ws in sockets[:2]:
            self.assertEqual((await asyncio.wait_for(ws.receive(), 5)).type, WSMsgType.CLOSE)
        for _, item in f.sent[-2:]:
            url = item["metadata"]["entity_payload"]["attributes"]["full_size_preview"]["preview_url"]
            ws = await self.connect(urlsplit(url).fragment)
            self.assertEqual((await ws.receive_json())["report"], FIRST)
            sockets.append(ws)
        await f.publish(NEXT)
        for ws in sockets[2:]:
            self.assertEqual((await ws.receive_json())["report"], NEXT)
            await ws.close()

    async def test_resume_window_and_clean_exit(self):
        for code in (1000, 1001):
            socket = await self.connect(await self.token())
            resume = (await socket.receive_json())["resume"]
            await socket.close(code=code)
            await asyncio.sleep(.03)
            if code == 1001:
                pane, = self.f.panes.live[self.key].previews.values()
                self.assertIsNone(pane.socket)
                pane.until = 0
            self.assertEqual((await (await self.connect(resume)).receive()).type, WSMsgType.CLOSE)

    async def test_slack_can_display_either_overlapping_preview_and_both_stay_live(self):
        f = self.f
        f.release.clear()
        tasks = [asyncio.create_task(f.panes.present(f.click())) for _ in range(2)]
        try:
            async with asyncio.timeout(5):
                while len([v for m, v in f.sent if m == "entity.presentDetails"]) < 2:
                    await asyncio.sleep(.01)
        finally:
            f.release.set()
        self.assertEqual(await asyncio.gather(*tasks), [True, True])
        previous, current = [urlsplit(v["metadata"]["entity_payload"]["attributes"]
                            ["full_size_preview"]["preview_url"]).fragment
                            for m, v in f.sent if m == "entity.presentDetails"]
        other = await self.connect(previous)
        self.assertEqual((await other.receive_json())["revision"], 1)
        ws = await self.connect(current)
        self.assertEqual((await ws.receive_json())["revision"], 1)
        await self.f.publish(NEXT)
        self.assertEqual((await ws.receive_json())["revision"], 2)
        self.assertEqual((await other.receive_json())["report"], NEXT)
        await other.close()
        stale = self.f.panes.prepare(self.f.panes.live[self.key].snapshot.scope, FIRST)
        await self.f.panes.publish(stale, "123.000000")
        self.assertEqual(self.f.panes.live[self.key].snapshot.report, NEXT)
        self.assertEqual(self.f.panes.live[self.key].revision, 2)
        await ws.close()

    async def test_no_standalone_data_and_top_level_socket_refused(self):
        for path in ("/events", "/market", "/scene"):
            self.assertEqual((await self.client.get(path)).status, 404)
        for origin in ("https://private.example", "https://foreign.example"):
            self.assertEqual(
                (await self.client.get("/view-stream/" + self.key, headers={"Origin": origin})).status,
                403,
            )


@skipUnless(os.environ.get("MAPLE_TEST_PG_ADMIN"), "Requires disposable PostgreSQL")
class ViewTurnTest(IsolatedAsyncioTestCase):
    _open = cal.CalendarPostgres._open
    _cleanup_postgres = cal.CalendarPostgres._cleanup_postgres
    asyncSetUp = cal.CalendarPostgres.asyncSetUp
    message = cal.CalendarPostgres.message

    async def test_only_drawing_after_research_uses_view_model(self):
        # Transport contract only. Slack acceptance still needs the real board.
        await self.message("Can you show me how my savings have changed this year?")
        worker = SimpleNamespace(path=__file__, session_identity=AsyncMock(return_value="same"),
                                 send=AsyncMock(side_effect=[{"turnId":"data"}, {"turnId":"art"}]))
        delivery = SimpleNamespace(receipts=self.scope, principal=OWNER, worker=worker,
                                   native_sessions=AsyncMock(), session_ledger=AsyncMock())
        service = SimpleNamespace(coordinator=SimpleNamespace(delivery=delivery, audit=self.audit),
                                  composer=Path(__file__), sandbox_uid=0, view_panes=Mock(),
                                  active_plugins={"maple-view"})
        turn = ThreadTurn(service, None, None, None)
        turn.start_worker = AsyncMock()

        async def exercise(path, uid, event, log, effect):
            async def invoke(index, name, **args):
                item = call(index, name, **args)
                await log.reserve(item)
                result = await effect(item["call_id"], name, args)
                await log.finish(item["call_id"], result)
                return result

            if not event["worker"]:
                await invoke(1, "delegate", task="Read balances")
                await invoke(2, "wait")
            else:
                self.assertTrue(event["live_view"])
                self.assertIn("error", await invoke(3, "delegate", task="Duplicate"))
                args = dict(brief="Balance over time", evidence="January 20, February 30")
                self.assertTrue((await invoke(4, "prepare_view", **args))["waiting_for_worker"])
                self.assertIn("error", await invoke(5, "prepare_view", **args))

        with patch("maple.thread_turn.run_turn", exercise):
            await turn.process(self.request)
            await turn.process(self.request, observation="data-done",
                               outcome={"turn":{"turn_id":"data","status":"completed"}})
        service.view_panes.drawing.assert_called_once()
        research, drawing = worker.send.await_args_list
        self.assertNotIn("worker_model", research.kwargs)
        self.assertTrue(turn.view_model)
        self.assertEqual(drawing.kwargs["worker_model"], turn.view_model)

    async def test_interrupted_drawing_keeps_research_without_dispatching_again(self):
        await self.message("How have my savings been doing this year? Can you show me?")
        await self.log.reserve(call(1, "delegate", task="Read balances"))
        await self.log.finish("test-1", {"accepted":True, "turn":"research"})
        outcome = {"turn":{"turn_id":"research","status":"completed"}, "answer":{"text":"Up 5%"}}
        await self.log.append("worker", "ready", outcome)
        await self.log.reserve(call(2, "prepare_view", brief="Show change", evidence="Up 5%"))
        delivery = SimpleNamespace(receipts=self.scope, principal=OWNER)
        service = SimpleNamespace(coordinator=SimpleNamespace(delivery=delivery, audit=self.audit),
                                  composer=Path(__file__), sandbox_uid=0, view_panes=True,
                                  active_plugins={"maple-view"})
        turn = ThreadTurn(service, None, None, None)
        turn.forward = AsyncMock()

        async def replay(path, uid, event, log, effect):
            self.assertEqual(log.results["test-1"]["turn"], "research")
            self.assertEqual(event["worker"], outcome)
            self.assertTrue(log.results["test-2"]["interrupted_handoff"])
            self.assertEqual(log.remaining, 1)
            self.assertNotIn("live_view", event)
            self.assertIn("error", await log.reserve(call(3, "prepare_view", brief="Retry", evidence="5%")))

        with patch("maple.thread_turn.run_turn", replay):
            await turn.process(self.request, outcome=outcome, observation="ready")
        turn.forward.assert_not_awaited()

    async def test_restore_latest_confirmed_chart_after_restart(self):
        async def start():
            f = Fixture()
            await f.start()
            f.panes.receipts = self.store
            self.addAsyncCleanup(f.api.close)
            self.addAsyncCleanup(f.panes.close, None)
            return f

        await self.message("How did my investments do this week?", thread="123.45")
        f = await start()
        for i, report in enumerate((FIRST, NEXT, FIRST), 1):
            key = str(i)
            await self.log.append("result", key, {"report": report})
            card = f.panes.prepare(self.log.scope, report, render_key=key)
            if i < 3:
                await f.panes.publish(card, f"456.00000{i}", self.log)
        f.ts, f.card = "456.000001", card.entity
        self.assertTrue(await f.panes.present(f.click()))
        await f.panes.close(None)

        new = await start()
        self.assertFalse(await new.panes.present(f.click(thread_ts="999.99")))
        self.assertFalse(await new.panes.present(f.click(message_ts="456.000003")))
        self.assertTrue(await new.panes.present(f.click()))
        row = new.panes.live[card.key]
        self.assertEqual(row.snapshot.report, NEXT)
        self.assertEqual(row.revision, 2)
        self.assertEqual(len(new.panes.grants.grants), 1)
        await new.panes.close(None)
        await new.panes.revoke_owner(OWNER)
        self.assertFalse(await new.panes.present(f.click()))

    async def test_overlapping_first_cards_open_latest_before_and_after_restart(self):
        f, restarted = Fixture(), Fixture()
        for app in (f, restarted):
            await app.start()
            app.panes.receipts = self.store
            self.addAsyncCleanup(app.api.close)
            self.addAsyncCleanup(app.panes.close, None)
        pending = []
        for thread, ts, report in (
            ("123.45", "456.000001", FIRST), ("124.45", "456.000002", NEXT),
        ):
            await self.message("Can I see my savings on a chart?", thread=thread)
            await self.log.append("user", "", {"text": self.request.text})
            await self.log.history()
            self.assertGreater(self.log.request_order, 0)
            await self.log.append("result", "1", {"report": report})
            card = f.panes.prepare(self.log.scope, report, render_key="1")
            pending.append((card, ts, self.log))
        for publication in reversed(pending):
            self.assertTrue(await f.panes.publish(*publication))
        for app in (f, restarted):
            for card, ts, log in pending:
                app.ts, app.card = ts, card.entity
                self.assertTrue(await app.panes.present(app.click(thread_ts=log.scope[-1])))
                row = app.panes.live[card.key]
                self.assertEqual(row.snapshot.report, NEXT)
                self.assertEqual(row.revision, 1)
            await app.panes.close(None)

    async def test_original_card_recovers_newer_dm_thread_after_restart(self):
        f, new = Fixture(), Fixture()
        for app in (f, new):
            await app.start()
            app.panes.receipts = self.store
            self.addAsyncCleanup(app.api.close)
            self.addAsyncCleanup(app.panes.close, None)
        for thread, ts, report in (
            ("123.45", "456.000001", FIRST), ("124.45", "456.000002", NEXT),
        ):
            await self.message("Can you show me how my savings are doing?", thread=thread)
            await self.log.append("result", "1", {"report": report})
            card = f.panes.prepare(self.log.scope, report, render_key="1")
            await f.panes.publish(card, ts, self.log)
            if report == FIRST:
                f.ts, f.card = ts, card.entity
        self.assertEqual(f.card["external_ref"], card.entity["external_ref"])
        scope = (*self.log.scope[:-1], "123.45")
        async def description(scope):
            return await view_history.latest(self.store, scope, description_only=True)
        self.assertEqual(await description(scope), {"title": NEXT["title"], "summary": None})
        self.assertIsNone(await description((scope[0], "U2", *scope[2:])))
        self.assertIsNone(await description((*scope[:3], "D2", scope[4])))
        await f.panes.close(None)
        self.assertFalse(await new.panes.present(f.click(thread_ts="124.45")))
        self.assertTrue(await new.panes.present(f.click()))
        self.assertEqual(new.panes.live[card.key].snapshot.report, NEXT)
        await new.panes.revoke_owner(OWNER)
        self.assertIsNone(await description(scope))
        self.assertFalse(await new.panes.present(f.click()))

    async def test_revoke_evicted_board_by_key_before_restart(self):
        f = Fixture()
        await f.start()
        self.addAsyncCleanup(f.api.close)
        self.addAsyncCleanup(f.panes.close, None)
        f.panes.receipts = self.store
        await self.message("Show me how my investments are doing.", thread="123.45")
        await self.log.append("result", "1", {"report": FIRST})
        card = f.panes.prepare(self.log.scope, FIRST, render_key="1")
        f.ts, f.card = "456.000001", card.entity
        await f.panes.publish(card, f.ts, self.log)
        await f.panes._drop(card.key)
        self.assertFalse(f.panes.live)
        await f.panes.revoke(card.key)
        self.assertFalse(await f.panes.present(f.click()))

        new = Fixture()
        await new.start()
        self.addAsyncCleanup(new.api.close)
        self.addAsyncCleanup(new.panes.close, None)
        new.panes.receipts = self.store
        self.assertFalse(await new.panes.present(f.click()))
        self.assertFalse(new.panes.grants.grants)

    async def test_chart_from_turn_to_reviewed_card(self):
        root = Path(__file__).resolve().parents[1]
        cases = root / "docs/agent/UJ-A-F_VIEW.csv"
        if not cases.exists():
            cases = Path(__file__).with_name("view_chart_prompts.csv")
        with cases.open(encoding="utf-8-sig", newline="") as plan:
            prompts = {row["Case"]: row["User message"] for row in csv.DictReader(plan)}
        await self.message(prompts["V.A.chart"], principal=OWNER)
        tuesday = 22
        f = Fixture()
        await f.start()
        self.addAsyncCleanup(f.api.close)
        self.addAsyncCleanup(f.panes.close, None)
        f.panes.receipts = self.store
        f.service.coordinator.delivery.receipts = self.scope
        f.service.reactions = AsyncMock()
        f.service.sandbox_uid = os.getuid()
        records = Records(
            root / "config/plugin-manifest.json",
            root / "plugins/maple-view/modules/maple-view",
            {"maple-view": ("skills/maple-view/SKILL.md",)},
        )

        async def model(source, inputs, tools):
            self.assertNotIn("holdings_list", [tool["name"] for tool in tools])
            self.assertEqual(json.loads(inputs[0]["content"])["approved_skills"], {"maple-view": ["maple-view"]})
            if inputs[-1].get("type") != "function_call_output":
                return [
                    call(
                        1,
                        "view_render",
                        subject="custom",
                        title="Choir attendance",
                        unit="people",
                        rows=[dict(label="Monday", value=18), dict(label="Tuesday", value=tuesday)],
                    )
                ]
            feedback = json.loads(inputs[-1]["output"])
            if tuesday == 20:
                self.assertTrue(feedback["board_updated"])
                self.assertEqual(row.snapshot.report["rows"][-1], ["Tuesday", 20])
                return [call(2, "say", silent=True)]
            self.assertEqual(feedback["chart_delivery"], "slack_pane")
            self.assertNotIn("\u25b0", feedback["text"])
            self.assertEqual(feedback["report"]["rows"], [["Monday", 18], ["Tuesday", tuesday]])
            return [call(2, "say", content=f"{tuesday} people came on Tuesday.")]

        with tempfile.TemporaryDirectory() as tmp, patch(
            "maple.turn_socket.Path.home", return_value=Path(tmp)
        ):
            f.service.composer = Path(tmp) / "turn"
            turn = ThreadTurn(f.service, None, None, None)
            server = asyncio.create_task(
                serve(f.service.composer, os.getuid(), os.getgid(), model, [], records)
            )
            try:
                await asyncio.wait_for(turn.process(self.request), 20)
                self.assertEqual(len(f.sent), 1)
                method, body = f.sent[0]
                self.assertEqual(method, "chat.postMessage")
                self.assertEqual(body["thread_ts"], self.request.thread_ts)
                key = body["metadata"]["entities"][0]["external_ref"]["id"]
                row = f.panes.live[key]
                self.assertEqual(row.snapshot.scope, self.log.scope)
                self.assertEqual(row.snapshot.report["rows"], [["Monday", 18], ["Tuesday", 22]])

                await self.message(prompts["V.D.correct"], principal=OWNER, thread=self.request.thread_ts)
                peer = AsyncMock()
                row.previews["open"] = Preview(socket=peer)
                tuesday = 20
                await asyncio.wait_for(turn.process(self.request), 20)
                self.assertEqual(len(f.sent), 1)
                row.previews.pop("open")
                peer.send_json.assert_awaited_once_with(row.payload())
                self.assertEqual(row.revision, 2)
                self.assertEqual(row.snapshot.report["rows"], [["Monday", 18], ["Tuesday", 20]])
                await f.panes.close(None)
                self.assertTrue((await f.panes._restore(self.log.scope)))
                restored = f.panes.live[key]
                self.assertEqual(restored.snapshot.report, row.snapshot.report)
                self.assertEqual(restored.revision, 2)
                self.assertEqual(restored.messages, row.messages)
                self.assertEqual(restored.request_order, row.request_order)
                self.assertGreater(restored.request_order, 0)
            finally:
                server.cancel()
                await asyncio.gather(server, return_exceptions=True)
