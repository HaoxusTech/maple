"""Private calendar integration. Run with the disposable Slack PostgreSQL fixture."""
import asyncio
from datetime import date, datetime, timedelta, timezone
import json
import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

from jsonschema import Draft202012Validator

from maple.action_log import ActionLog
from maple.action_session import conversation_actions
from maple.calendar_events import edit_event, event_window
from maple.calendar_store import calendar_action, publish_reference
from maple.record_actions import Records
from maple.scheduled_actions import cancel_pending, claim, continue_job, due_actions, jobs, register, steer_job
from maple.thread_turn import ThreadTurn
from maple.turn_socket import serve
import test_slack_receipts_postgres as pg
from test_maple_actions import call

ZONE = "America/Toronto"
OWNER = "player@example.org"


def utc(value):
    return datetime.fromisoformat(value).replace(tzinfo=timezone.utc)


class CalendarRules(unittest.TestCase):
    def test_schedule_choices(self):
        actions = conversation_actions()
        for name, field in (("say", "content"), ("delegate", "task")):
            validate = Draft202012Validator(actions[name].parameters).is_valid
            base = {field: "Basketball", "event": "game", "offset_minutes": -60}
            self.assertTrue(validate(base))
            self.assertTrue(validate(dict(base, repeat=True)))
            for extra in ({"cron": "* * * * *"}, {"delay_seconds": 1}, {"repeat": False},
                          {"timezone": "UTC"}, {"silent": True}):
                self.assertFalse(validate({**base, **extra}))
            self.assertFalse(validate({field: "Game", "offset_minutes": 10}))

    def test_dst_and_end_date(self):
        event = edit_event(None, dict(title="Game", start="2030-03-08T18:00", frequency="weekly",
                                      until="2030-03-15"), ZONE, False)
        rows = list(event_window(dict(event, revision=1, id="game"), utc("2030-03-01"), utc("2030-04-01")))
        self.assertEqual([e["start"] for e in rows],
                         ["2030-03-08T18:00:00-05:00", "2030-03-15T18:00:00-04:00"])
        with self.assertRaises(ValueError):
            edit_event(None, dict(title="Gap", start="2030-03-10T02:15"), ZONE, False)


@unittest.skipUnless(os.environ.get("MAPLE_TEST_PG_ADMIN"), "Requires disposable PostgreSQL")
class CalendarPostgres(unittest.IsolatedAsyncioTestCase):
    _open = pg.PostgresSlackReceiptsTest._open
    _cleanup_postgres = pg.PostgresSlackReceiptsTest._cleanup_postgres

    async def asyncSetUp(self):
        await pg.PostgresSlackReceiptsTest.asyncSetUp(self)
        self.counter = 0
        self.audit = pg.Audit()
        self.now = utc("2030-03-01")
        await self.message("What do I have coming up?")

    async def message(self, text, user="U1", principal=OWNER, thread=None):
        self.counter += 1
        data = json.loads(pg.frame(text, f"E{self.counter}", f"Ev{self.counter}"))
        event = data["payload"]["event"]
        event.update(user=user, ts=f"125.{self.counter:06d}")
        if thread:
            event["thread_ts"] = thread
        raw = json.dumps(data).encode()
        await self.store.ingest(raw, team_id="T1", bot_id="B1")
        self.request = pg.extract(raw, team_id="T1", bot_id="B1")
        self.scope = self.store.scope(principal=principal, user_id=user)
        self.log = ActionLog(self.scope, self.request, principal, self.audit)

    async def action(self, name, **args):
        self.counter += 1
        return await calendar_action(self.log, str(self.counter), "calendar_" + name, args, ZONE, now=self.now)

    async def game(self):
        saved = await self.action("save", title="Basketball", start="2030-03-08T18:00", frequency="weekly")
        return {k: saved[k] for k in ("event", "revision")}

    async def test_retry_is_single_use_and_preserves_budget_across_edits(self):
        await self.message("Could you save my new address?")
        args = dict(task="Verify the address before saving", retry=True, delay_seconds=60)
        self.assertIn("error", await register(self.log, "premature", "delegate", args, ZONE))
        await self.log.append("worker", "initial", {"status": "uncertain"})
        await self.log.history()
        first = await register(self.log, "first", "delegate", args, ZONE)
        self.assertEqual(first["attempt"], 2)
        self.assertIn("error", await register(self.log, "again", "delegate", dict(args, delay_seconds=1), ZONE))
        original = self.log
        await self.message("Can you check again in five minutes?")
        pending, = (await jobs(self.log))["jobs"]
        self.assertTrue((await steer_job(self.log, dict(job=pending["job"], delay_seconds=300)))["applied"])
        for attempt in (2, 3, 4):
            pending, = (await jobs(self.log))["jobs"]
            self.assertEqual(pending["attempt"], attempt)
            now = datetime.fromisoformat(pending["due"])
            row, = await due_actions(self.store, now)
            self.assertEqual(row["source"], original.source)
            self.assertTrue(await claim(original, row, now))
            self.assertFalse(await claim(original, row, now))
            occurrence = "occurrence:" + str(row["sequence"])
            self.assertIn("error", await continue_job(original, occurrence,
                          dict(task="Try again", delay_seconds=1), ZONE))
            results = await asyncio.gather(*(continue_job(original, occurrence, args, ZONE) for _ in range(2)))
            self.assertEqual(sum(bool(r.get("scheduled")) for r in results), int(attempt < 4))
        self.assertFalse((await jobs(original))["jobs"])

    async def test_stop_all_serializes_with_repeat_claim_and_pending_edit(self):
        await self.log.append("user", self.log.source, {"text": self.request.text})
        await register(self.log, "repeat", "say", dict(content="Bring a pen", cron="0 9 * * *", repeat=True), ZONE)
        await register(self.log, "timer", "say", dict(content="Take a break", delay_seconds=300), ZONE)
        recurring, timer = (await jobs(self.log))["jobs"]
        due = datetime.fromisoformat(recurring["due"])
        row = next(r for r in await due_actions(self.store, due) if r["sequence"] == recurring["job"])
        # Concurrent threads share the single deployed receipt owner.
        origin = self.log
        await self.message("Please stop all the things I have pending.")
        await asyncio.gather(claim(origin, row, due),
                             steer_job(self.log, dict(job=timer["job"], content="Time to stretch")),
                             cancel_pending(self.log, "all"))
        self.assertFalse((await jobs(self.log))["jobs"])
        self.assertFalse(await due_actions(self.store, due + timedelta(days=2)))
        self.assertFalse(await claim(origin, row, due))

    async def test_expiry_and_private_stop_all(self):
        args = dict(task="Check whether the booking went through", retry=True, delay_seconds=30)
        origin = self.log
        await origin.append("user", origin.source, {"text": self.request.text})
        await origin.append("worker", "initial", {"status": "uncertain"})
        await origin.history()
        deadline = datetime.now(timezone.utc) + timedelta(minutes=10)
        self.assertIn("error", await register(origin, "late", "delegate",
                      dict(args, expires_at=deadline.isoformat(), delay_seconds=700), ZONE))
        notice = "Sorry, the booking window closed before I could confirm your spot."
        await register(origin, "retry", "delegate", dict(args, expires_at=deadline.isoformat(),
                                                        expiry_notice=notice), ZONE)
        row, = await due_actions(self.store, deadline)
        self.assertFalse(await claim(origin, row, deadline))
        self.assertFalse(await claim(origin, row, deadline))
        notification, = await due_actions(self.store, deadline)
        self.assertEqual(notification["payload"]["action"], "say")
        self.assertEqual(notification["payload"]["args"], {"content": notice})
        self.assertTrue(await claim(origin, notification, deadline))
        self.assertFalse(await claim(origin, notification, deadline))
        game = await self.game()
        self.assertFalse((await jobs(origin))["jobs"])
        await self.message("Remind me tomorrow.")
        await register(self.log, "one", "say", dict(content="Bring a pen", delay_seconds=100), ZONE)
        await self.message("Could you check tomorrow?", user="U2", principal="second@example.org")
        other = self.log
        await register(other, "two", "delegate", dict(task="Check booking", delay_seconds=60), ZONE)
        await self.message("Please stop everything I have pending.")
        result = await cancel_pending(self.log, "stop")
        self.assertEqual(result["cancelled_jobs"], 1)
        delayed = await register(origin, "late-event", "say",
                                 dict(event=game["event"], content="Bring your shoes"), ZONE)
        self.assertIn("stopped", delayed["error"])
        self.assertFalse((await jobs(self.log))["jobs"])
        self.assertEqual(len((await jobs(other))["jobs"]), 1)
        self.assertIn("error", await register(origin, "late", "delegate", dict(task="Try", delay_seconds=5), ZONE))

    async def test_only_one_next_check_on_the_original_thread(self):
        args = dict(task="Look for an opening", delay_seconds=30)
        first = await register(self.log, "check", "delegate", args, ZONE)
        now = datetime.fromisoformat(first["due"])
        row, = await due_actions(self.store, now)
        occurrence = f"occurrence:{row['sequence']}"
        self.assertIn("error", await continue_job(self.log, occurrence, args, ZONE))
        self.assertTrue(await claim(self.log, row, now))
        origin = self.log
        await self.message("Any news?")
        self.assertIn("error", await continue_job(self.log, occurrence, args, ZONE))
        answers = await asyncio.gather(*(continue_job(origin, occurrence, dict(args, delay_seconds=n), ZONE)
                                         for n in (90, 120)))
        self.assertEqual(sum(bool(a.get("scheduled")) for a in answers), 1)
        pending, = (await jobs(origin))["jobs"]
        due = datetime.fromisoformat(pending["due"])
        successor, = await due_actions(self.store, due)
        self.assertEqual(successor["source"], row["source"])
        self.assertEqual(successor["thread"], row["thread"])
        await steer_job(origin, dict(job=pending["job"], cancel=True))
        self.assertIn("error", await continue_job(origin, occurrence, args, ZONE))
        self.assertFalse(await due_actions(self.store, due))

    async def test_replace_action_and_skip_one_delivery_from_another_thread(self):
        game = await self.game()
        await register(self.log, "game", "say", dict(content="Game in an hour", event=game["event"],
                                                    offset_minutes=-60), ZONE)
        original = self.request
        first, = (await jobs(self.log))["jobs"]
        await self.message("Could you check the roads before I leave?")
        edit = dict(job=first["job"], task="Check the roads before the game.")
        self.assertTrue((await steer_job(self.log, edit))["applied"])
        self.assertFalse((await steer_job(self.log, edit))["applied"])
        changed, = (await jobs(self.log))["jobs"]
        self.assertEqual(changed["action"], "delegate")
        self.assertNotIn("content", changed["args"])
        self.assertEqual(changed["due"], first["due"])
        self.assertEqual(changed["link"], first["link"])
        self.assertTrue((await steer_job(self.log, dict(job=changed["job"], skip_next=True)))["applied"])
        later, = (await jobs(self.log))["jobs"]
        self.assertEqual(later["occurrence"], "2030-03-15")
        self.assertEqual(later["args"]["task"], edit["task"])
        await steer_job(self.log, dict(job=later["job"], content="Game in an hour"))
        row, = await due_actions(self.store, utc("2030-03-15T21:00"))
        self.assertEqual(row["thread"], original.thread_ts)
        self.assertEqual(row["payload"]["action"], "say")
        self.assertNotIn("task", row["payload"]["args"])

    async def test_skip_next_cron_and_read_confirmed_activity_across_threads(self):
        now = datetime.now(timezone.utc)
        day = now.date().isoformat()
        await register(self.log, "pickup", "say", dict(content="Time to go", cron="0 15 * * 1-5", repeat=True), ZONE)
        first, = (await jobs(self.log))["jobs"]
        await self.log.append("maple", "ok", dict(text="Time to go", fidelity="exact"))
        await self.log.append("undelivered", "fail", dict(uncertain=True))
        await self.message("Skip the next one.")
        self.assertTrue((await steer_job(self.log, dict(job=first["job"], skip_next=True)))["applied"])
        self.assertFalse(await due_actions(self.store, datetime.fromisoformat(first["due"])))
        following, = (await jobs(self.log))["jobs"]
        self.assertGreater(following["due"], first["due"])
        self.assertEqual(following["args"], first["args"])
        rows = (await self.log.activity("UTC", day, day))["activity"]
        self.assertEqual([r["kind"] for r in rows], ["advance","undelivered","delivered","schedule"])
        self.assertEqual(rows[2]["text"], "Time to go")
        await self.message("What did I miss?", user="U2", principal="other@example.org")
        self.assertEqual((await self.log.activity("UTC", day, day))["activity"], [])

    async def test_activity_includes_applied_board_changes_without_requiring_chat(self):
        await self.message("Could you make the lettering larger?", thread="123.45")
        day = datetime.now(timezone.utc).date().isoformat()
        for key in ("original", "larger", "unpublished"):
            report = {"title": key, "program": "private", "data": "private"}
            if key != "original":
                report["summary"] = f"Applied {key}"
            await self.log.append("result", key, {"report": report})
        await self.log.append("view_published", "1", {"render": "original"})
        await self.log.append("view_revision", "2", {"render": "larger"})
        await self.log.append("view_card", "3", {"board": "private"})
        await self.log.append("silent", "4", {})
        await self.message("What is still outstanding?", thread="234.56")
        rows = (await self.log.activity("UTC", day, day))["activity"]
        self.assertEqual([(r["kind"], r["title"]) for r in rows],
                         [("board_updated", "larger"), ("board_updated", "original")])
        self.assertEqual(rows[0]["summary"], "Applied larger")
        self.assertIsNone(rows[1]["summary"])
        self.assertNotIn("private", str(rows))
        self.assertNotIn("unpublished", str(rows))
        await self.message("What have we done?", user="U2", principal="other@example.org")
        self.assertEqual((await self.log.activity("UTC", day, day))["activity"], [])

    async def test_audit_reaches_past_recent_history_and_excludes_other_people(self):
        original = "I booked the train to Montreal for Friday."
        await self.message(original)
        await self.log.append("user", "booking", dict(text=original))
        await self.log.append("maple", "answer", dict(text="The train leaves at 9:15.", fidelity="exact"))
        await self.owner.execute("UPDATE maple_slack_receipts.actions SET recorded_at=now()-interval '35 days'")
        for index in range(65):
            await self.log.append("maple", str(index), dict(text="Archived reply.", fidelity="exact"))
        correction = "I changed the tickets. We’re leaving on Saturday instead."
        await self.message(correction)
        await self.log.append("user", "change", dict(text=correction))
        await self.log.append("undelivered", "notice", dict(uncertain=True))
        await self.message("What time is my train?", user="U2", principal="other@example.org")
        await self.log.append("user", "private", dict(text=self.request.text))

        await self.message("What did we decide about the trip last month?")
        self.assertEqual(await self.log.history(), [])
        today = datetime.now(timezone.utc).date()
        rows, before = [], None
        for size in (32, 32, 5):
            page = await self.log.activity("UTC", (today - timedelta(days=36)).isoformat(),
                                           today.isoformat(), before)
            self.assertEqual(len(page["activity"]), size)
            rows.extend(page["activity"])
            before = page["next"]
        self.assertIsNone(before)
        self.assertEqual(rows[-1]["text"], original)
        self.assertEqual(rows[-2]["text"], "The train leaves at 9:15.")
        self.assertEqual(rows[1]["text"], correction)
        self.assertEqual(rows[0]["kind"], "undelivered")
        self.assertTrue(rows[0]["uncertain"])
        self.assertNotIn("What time is my train?", str(rows))

    async def test_move_skip_cancel_and_claim(self):
        game = await self.game()
        origin = self.log
        await register(origin, "timer", "say", dict(content="Tea", delay_seconds=120), ZONE)
        await register(origin, "game", "say", dict(content="Game in an hour", event=game["event"],
                                                   offset_minutes=-60), ZONE)
        old = (await jobs(origin))["jobs"][1]
        self.assertEqual(old["local"], "2030-03-08T17:00:00-05:00")
        await self.message("Just this Friday, the game starts at seven instead.")
        moved = await self.action("save", **game, occurrence="2030-03-08", start="2030-03-08T19:00")
        self.assertIn("error", await self.action("delete", **game))
        self.assertFalse((await steer_job(self.log, dict(job=old["job"], cancel=True)))["applied"])
        game["revision"] = moved["revision"]
        skip = await self.action("delete", **game, occurrence="2030-03-15")
        game["revision"] = skip["revision"]
        current = (await jobs(self.log))["jobs"][1]
        self.assertEqual(current["local"], "2030-03-08T18:00:00-05:00")
        self.assertEqual(current["link"], old["link"])
        self.assertEqual(current["args"], old["args"])
        await self.store.close()
        self.store = await self._open()
        await self.message("What time is basketball?")
        self.assertEqual(len(await due_actions(self.store, utc("2030-03-08T22:00"))), 1)  # tea only
        now = utc("2030-03-08T23:00")
        row = (await due_actions(self.store, now))[1]
        origin.receipts = self.scope
        self.assertEqual(row["thread"], origin.scope[-1])
        self.assertEqual(sum(await asyncio.gather(claim(origin, row, now), claim(origin, row, now))), 1)
        self.assertEqual((await jobs(self.log))["jobs"][1]["local"], "2030-03-22T17:00:00-04:00")
        await self.action("delete", **game)
        self.assertEqual([j["args"]["content"] for j in (await jobs(self.log))["jobs"]], ["Tea"])

    async def test_isolation_and_conflicts(self):
        game = await self.game()
        await self.action("save", title="Dinner", start="2030-03-08T17:30", duration_minutes=60)
        period = dict(start="2030-03-08T18:00", end="2030-03-08T18:30")
        self.assertEqual(len((await self.action("query", **period))["events"]), 2)
        await self.message("What have I got on Friday?", "U2", "other@example.org")
        self.assertFalse((await self.action("query", **period))["events"])
        self.assertIn("error", await self.action("delete", **game))
        self.assertIn("error", await register(self.log, "x", "say", dict(content="Game", event=game["event"]), ZONE))

    async def test_reference_corrections_holidays_and_coverage(self):
        async def publish(sessions, through=11):
            return await publish_reference(self.log, calendar="market", title="Exchange close",
                zone="America/New_York", source="dated fixture", start=date(2030,3,4),
                through=date(2030,3,through), sessions=sessions, now=self.now)

        await self.game()
        dates = {"2030-03-08": "2030-03-08T16:00:00-05:00", "2030-03-11": "2030-03-11T16:00:00-04:00"}
        published = await publish(dates)
        entry = (await self.action("list"))["calendars"][1]
        self.assertFalse(entry["busy"])
        self.assertIn("error", await self.action("delete", event=published["event"], revision=published["revision"]))
        args = dict(event=published["event"], offset_minutes=-15, content="Closing in 15 minutes.")
        result = await register(self.log, "alert", "say", args, ZONE)
        self.assertEqual(result["local"], "2030-03-08T15:45:00-05:00")
        old, = await due_actions(self.store, utc("2030-03-08T20:45"))
        dates["2030-03-08"] = "2030-03-08T13:00:00-05:00"
        await publish(dates)
        self.now = utc("2030-03-08T17:45")
        new, = await due_actions(self.store, self.now)
        self.assertTrue(await claim(self.log, new, self.now))
        self.assertFalse(await claim(self.log, old, utc("2030-03-08T20:45")))
        self.assertFalse(await due_actions(self.store, utc("2030-03-11T19:44")))
        self.now = utc("2030-03-11T19:45")
        final, = await due_actions(self.store, self.now)
        self.assertTrue(await claim(self.log, final, self.now))
        self.assertTrue((await jobs(self.log))["jobs"][0]["waiting_for_coverage"])
        query = await self.action("query", start="2030-03-08", end="2030-03-15")
        self.assertEqual(query["incomplete_coverage"], ["market"])
        self.assertEqual([e["title"] for e in query["events"] if e["busy"]], ["Basketball"])
        await publish({**dates, "2030-03-12": "2030-03-12T16:00:00-04:00"}, 12)
        self.assertEqual((await jobs(self.log))["jobs"][0]["local"], "2030-03-12T15:45:00-04:00")

    async def test_extend_season_after_a_skip_and_a_move(self):
        game = await self.game()
        key = game["event"]
        await register(self.log, "game", "say", dict(content="Game in an hour", event=key, offset_minutes=-60), ZONE)
        original, = (await jobs(self.log))["jobs"]
        updates = [("save", dict(until="2030-03-22")), ("delete", dict(occurrence="2030-03-08")),
                   ("save", dict(occurrence="2030-03-15", start="2030-03-15T19:00")),
                   ("save", dict(until="2030-03-29"))]
        for name, args in updates:
            change = await self.action(name, **game, **args)
            self.assertEqual(change["event"], key)
            game["revision"] = change["revision"]
        following, = (await jobs(self.log))["jobs"]
        self.assertEqual(following["link"], original["link"])
        self.assertEqual(following["local"], "2030-03-15T18:00:00-04:00")
        games = await self.action("query", start="2030-03-01", end="2030-04-01")
        self.assertEqual([g["occurrence"] for g in games["events"]], ["2030-03-15", "2030-03-22", "2030-03-29"])
        await self.action("save", **game, interval=2)
        games = await self.action("query", start="2030-03-01", end="2030-04-01")
        self.assertEqual([g["occurrence"] for g in games["events"]], ["2030-03-22"])
        self.assertEqual((await jobs(self.log))["jobs"][0]["local"], "2030-03-22T17:00:00-04:00")

    async def chat(self, model, deliver, plugins=(), **event):
        delivery = SimpleNamespace(receipts=self.scope, principal=self.log.scope[2])
        with tempfile.TemporaryDirectory() as tmp, patch("maple.turn_socket.Path.home", return_value=Path(tmp)):
            path = Path(tmp) / "turn"
            service = SimpleNamespace(coordinator=SimpleNamespace(delivery=delivery, audit=self.audit),
                                      calendar_plugins=plugins, composer=path, sandbox_uid=os.getuid(), reactions=AsyncMock(),
                                      sender=SimpleNamespace(post=deliver))
            turn = ThreadTurn(service, None, None, None, zone=ZONE)
            catalog = Path(__file__).resolve().parents[1] / "config" / "plugin-manifest.json"
            server = asyncio.create_task(serve(path, os.getuid(), os.getgid(), model, [], Records(catalog, tmp, set())))
            try:
                await turn.process(self.request, **event)
            finally:
                server.cancel()
                await asyncio.gather(server, return_exceptions=True)
            return turn

    async def test_retry_survives_restart_and_final_reply_is_not_replayed(self):
        await self.message("Please remember that my flight leaves at six.")
        sender = AsyncMock(return_value=dict(delivered=True, thread="confirmed", ts="126.0", fidelity="exact"))

        async def retry(source, inputs, tools):
            return [call(1, "delegate", retry=True, delay_seconds=60,
                         task="Check the saved departure time before changing it.",
                         confirmation="I’ll try saving it again shortly.")]

        event = dict(outcome={"answer": {"text": "The save was not confirmed."}}, observation="first")
        await self.chat(retry, sender, **event)
        await self.chat(retry, sender, **event)
        sender.assert_awaited_once()
        await self.store.close()
        self.store = await self._open()
        self.scope = self.store.scope(principal=OWNER, user_id="U1")
        self.log = ActionLog(self.scope, self.request, OWNER, self.audit)
        job, = (await jobs(self.log))["jobs"]
        self.assertEqual(job["attempt"], 2)
        now = datetime.fromisoformat(job["due"])
        row, = await due_actions(self.store, now)
        self.assertTrue(await claim(self.log, row, now))
        occurrence = f"occurrence:{row['sequence']}"
        log = ActionLog(self.scope, self.request, OWNER, self.audit)
        log.source = occurrence
        await log.append("occurrence", occurrence, dict(origin=self.request.event_id, attempt=2,
                         task=job["args"]["task"], due=job["due"]))
        async def success(source, inputs, tools):
            self.assertEqual(json.loads(inputs[1]["content"])["scheduled_work"]["attempt"], 2)
            return [call(2, "say", content="Your departure time is saved.")]

        completed = dict(outcome={"answer": {"text": "Read back the departure at six."}},
                         observation="verified", occurrence=occurrence)
        await self.chat(success, sender, **completed)
        await self.chat(success, sender, **completed)
        self.assertEqual(sender.await_count, 2)
        self.assertFalse((await jobs(self.log))["jobs"])

    async def test_stop_all_mcp_cancels_personal_jobs(self):
        await register(self.log, "one", "say", dict(content="Bring a pen", delay_seconds=120), ZONE)
        await self.message("Please stop everything I have going.")
        sender = AsyncMock(return_value=dict(delivered=True, thread="confirmed", ts="126.0", fidelity="exact"))
        calls = iter([call(1, "stop_all"), call(2, "say", content="I cancelled your reminder.")])

        async def model(source, inputs, tools):
            return [next(calls)]

        await self.chat(model, sender)
        sender.assert_awaited_once()
        self.assertFalse((await jobs(self.log))["jobs"])
        validate = Draft202012Validator(conversation_actions()["stop_all"].parameters)
        self.assertFalse(validate.is_valid({"person": "U2"}))

    async def claimed_retry_fixture(self):
        await self.message("Can you check if my booking went through?")
        request, origin = self.request, self.log
        await origin.append("user", origin.source, {"text": request.text})
        await origin.append("worker", "initial", {"status": "uncertain"})
        await origin.history()
        await register(origin, "retry", "delegate", dict(task=request.text, retry=True, delay_seconds=30), ZONE)
        row, = await due_actions(self.store, datetime.now(timezone.utc) + timedelta(minutes=1))
        row["payload"]["due"] = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
        worker = AsyncMock(path=__file__)
        worker.send.return_value = {"turnId": "too-late"}
        delivery = SimpleNamespace(receipts=origin.receipts, principal=OWNER, worker=worker,
                                   native_sessions=AsyncMock(), session_ledger=AsyncMock())
        turn = ThreadTurn(SimpleNamespace(coordinator=SimpleNamespace(delivery=delivery, audit=self.audit)),
                          None, None, None)
        turn.started = True
        return turn, request, row, worker, origin

    async def test_stop_all_during_worker_start_prevents_claimed_retry(self):
        turn, request, row, worker, origin = await self.claimed_retry_fixture()

        async def stop_while_starting(_):
            await self.message("Please stop everything.")
            await cancel_pending(self.log, "stop")
            return "session"

        worker.session_identity.side_effect = stop_while_starting
        await turn.scheduled(request, row)
        worker.session_identity.assert_awaited_once()
        worker.send.assert_not_awaited()
        self.assertFalse((await jobs(origin))["jobs"])

    async def test_stop_all_during_submission_interrupts_returned_turn(self):
        from maple.native_user_sessions import SlackConversation
        turn, request, row, worker, origin = await self.claimed_retry_fixture()
        worker.session_identity.return_value = "session"
        conversation = SlackConversation(request.channel_id, request.thread_ts)
        controller = SimpleNamespace(live_threads={("U1", conversation): dict(turn=turn, job=row)})

        async def send(*args, **kwargs):
            async with origin.receipts._operation() as db:
                dispatch = await db.fetchval(
                    "SELECT key FROM maple_slack_receipts.actions WHERE kind='dispatch' AND source=$1",
                    f"occurrence:{row['sequence']}")
            self.assertEqual(dispatch, args[1])
            self.assertIn(dispatch, turn.submitting)
            await self.message("Actually, stop everything please.")
            stop = await ThreadTurn.stop_pending(controller, self.log, "stop")
            self.assertEqual(stop["unconfirmed"], 1)
            worker.direct_turn.assert_not_awaited()
            return {"turnId": "late"}

        worker.send.side_effect = send
        await turn.scheduled(request, row)
        self.assertFalse(turn.submitting)
        worker.direct_turn.assert_awaited_once()
        self.assertEqual(worker.direct_turn.await_args.kwargs, dict(thread="session", turn="late"))
        self.assertFalse((await jobs(origin))["jobs"])

    async def test_stop_all_targets_only_matching_live_threads(self):
        from maple.native_user_sessions import SlackConversation
        worker = AsyncMock()
        live = SimpleNamespace(principal=OWNER, delivery=SimpleNamespace(worker=worker),
                               turns={"active": {}}, session="session", submitting=set())
        target = SimpleNamespace(live_threads={
            ("U1", SlackConversation(self.request.channel_id, "125.000002")): dict(turn=live),
            ("U2", SlackConversation(self.request.channel_id, "125.000003")): dict(turn=live),
            ("U1", SlackConversation("D2", "125.000004")): dict(turn=live),
            ("U1", SlackConversation(self.request.channel_id, "125.000005")):
                dict(turn=live, job={"payload": {"plugin": "maple-syrup"}})})
        result = await ThreadTurn.stop_pending(target, self.log, "stop")
        self.assertEqual(result["stop_requested"], 1)
        worker.direct_turn.assert_awaited_once()
        self.assertEqual(worker.direct_turn.await_args.kwargs, dict(thread="session", turn="active"))

    async def test_follow_up_confirmation_once_on_callback_replay(self):
        await self.message("Keep looking for a spot and let me know when you'll check again.")
        result = await register(self.log, "check", "delegate", dict(task="Check openings", delay_seconds=60), ZONE)
        now = datetime.fromisoformat(result["due"])
        row, = await due_actions(self.store, now)
        self.assertTrue(await claim(self.log, row, now))
        notice = "I'll check again in ten minutes."

        async def model(source, inputs, tools):
            return [call(1, "delegate", task="Check openings", delay_seconds=600, confirmation=notice)]

        sender = AsyncMock(return_value=dict(delivered=True, thread="confirmed", ts="126.0", fidelity="exact"))
        event = dict(outcome={"answer": {"text": "Still full. Check in ten minutes."}},
                     observation="result-1", occurrence=f"occurrence:{row['sequence']}")
        await self.chat(model, sender, **event)
        await self.chat(model, sender, **event)
        sender.assert_awaited_once()
        self.assertEqual(sender.await_args.kwargs["text"], notice)
        pending, = (await jobs(self.log))["jobs"]
        self.assertEqual(pending["args"]["delay_seconds"], 600)

    async def test_conversation_and_dispatch(self):
        await self.message("Basketball’s at six on Fridays. Can you add it and remind me an hour before?")
        calls = []

        async def model(source, inputs, tools):
            calls.append(source)
            if len(calls) == 1:
                self.assertIn("calendar_save", [t["name"] for t in tools])
                return [call(1, "calendar_save", title="Game", frequency="weekly", start="2030-03-08T18:00")]
            saved = json.loads(inputs[-1]["output"])
            return [call(2, event=saved["event"], offset_minutes=-60, content="Basketball in an hour.",
                         confirmation="I’ll remind you an hour before each game.")]

        sender = AsyncMock(return_value=dict(delivered=True, thread="confirmed", ts="126.0", fidelity="exact"))
        turn = await self.chat(model, sender)
        self.assertEqual(sender.await_count, 1)
        row, = await due_actions(self.store, utc("2030-03-08T22:00"))
        with patch("maple.thread_turn.datetime", wraps=datetime) as clock:
            clock.now.return_value = utc("2030-03-08T22:00")
            await turn.scheduled(self.request, row)
            await turn.scheduled(self.request, row)
        self.assertEqual(sender.await_count, 2)
        self.assertEqual(sender.await_args.kwargs["text"], "Basketball in an hour.")
        self.assertEqual(sender.await_args.kwargs["request"].thread_ts, self.request.thread_ts)

    async def test_trusted_plugin_revises_pending_job_without_another_message(self):
        from maple.calendar_feeds import publish, refresh_subscribers, snapshots

        from scripts.prepare_exchange_calendar import convert
        document = dict(schema="exchange-sessions/v1", exchange="XNYS", market_zone="America/New_York",
                        covered_through="2030-03-11",
                        sessions=[dict(session="2030-03-08", close_at="2030-03-08T16:00-05:00")])
        feeds = convert(document, date(2030, 3, 8), "published fixture")
        snapshot = feeds["maple-syrup"][0]
        factory = SimpleNamespace(initial_modules_for=AsyncMock(return_value=["maple-syrup"]),
                                  optional_plugin_for=None)
        service = SimpleNamespace(receipts=self.store, team_id="T1", bot_id="B1", factory=factory,
                                  installed_modules={"maple-syrup"}, audit=self.audit)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "published.json"
            path.write_text(json.dumps(feeds))
            with patch.dict(os.environ, MAPLE_CALENDAR_FEEDS=str(path)):
                await publish(self.log, snapshots(), [])
                self.assertEqual(len((await self.action("list"))["calendars"]), 1)
                async def model(source, inputs, tools):
                    self.assertEqual(json.loads(inputs[0]["content"])["reference_calendars"], ["XNYS close"])
                    if inputs[-1].get("type") == "function_call_output":
                        self.assertFalse(json.loads(inputs[-1]["output"])["calendars"][1]["busy"])
                        return [call(2, content="I can check the published closing times.")]
                    return [call(1, "calendar_list")]

                sender = AsyncMock(return_value=dict(delivered=True, thread="confirmed", ts="126.0", fidelity="exact"))
                await self.chat(model, sender, service.installed_modules)
                sender.assert_awaited_once()
        ref = (await self.action("list"))["calendars"][1]
        await register(self.log, "close", "say",
                       dict(event=ref["event"], offset_minutes=-15, content="15 minutes until close."), ZONE)
        await refresh_subscribers(service, feeds)
        self.assertEqual((await self.action("list"))["calendars"][1]["revision"], ref["revision"])
        snapshot["sessions"]["2030-03-08"] = "2030-03-08T13:00-05:00"
        await refresh_subscribers(service, feeds)
        self.assertEqual((await jobs(self.log))["jobs"][0]["local"], "2030-03-08T12:45:00-05:00")

    async def test_linked_work_follows_one_rescheduled_game(self):
        game = await self.game()
        result = await register(self.log, "forecast", "delegate", dict(
            task="Check the weather for the game", event=game["event"], offset_minutes=-30), ZONE)
        self.assertTrue(result["scheduled"])
        await self.action("save", **game, occurrence="2030-03-08", title="Basketball",
                          timezone=ZONE, start="2030-03-08T19:00")
        self.assertFalse(await due_actions(self.store, utc("2030-03-08T22:30")))
        row, = await due_actions(self.store, utc("2030-03-08T23:30"))
        self.assertEqual(row["payload"]["action"], "delegate")
        self.assertEqual(row["payload"]["event_start"], "2030-03-08T19:00:00-05:00")
