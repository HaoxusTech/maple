"""Real SQL and worker-dispatch boundaries with isolated delivery."""
import asyncio
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from maple.plugin_choices import Profiles, manage
import tempfile
from unittest.mock import AsyncMock, patch

import test_calendar as cal
from test_mediation import CheckBox, Loader
from maple import plugin_jobs
from maple.record_actions import Records
from maple.turn_socket import serve
from maple.releases import Releases
from maple.scheduled_actions import due_actions, jobs, steer_job
from maple.thread_turn import ThreadTurn


async def release_fixture(t, root, sender):
    sql = (Path("config") / "install-upgrades.sql").read_text().split("ON_ERROR_STOP on", 1)[1]
    await t.owner.execute(sql.replace(':"inkbox_role"', '"' + t.role + '"'))
    policy = Loader(t.audit)
    policy.review = CheckBox().review
    shared = SimpleNamespace(team_id="T1", bot_id="B1", receipts=t.store, users={}, inflight=set(),
                             scheduled_active=set(), saved=[], failed=False, closed=False,
                             pause_status=t.store.delivery_paused,
                             identity=SimpleNamespace(resolve=AsyncMock(return_value=(cal.OWNER, None))))
    socket = SimpleNamespace(running=True, connected=asyncio.Event(), failed=asyncio.Event())
    socket.connected.set()
    selected = root / "release.json"
    selected.write_text(json.dumps(dict(owner="U1", revision="b"*40)))
    return Releases(SimpleNamespace(supervisor=socket, delivery=shared), policy, sender, "a"*40, selected)


@unittest.skipUnless(os.environ.get("MAPLE_TEST_PG_ADMIN"), "Requires disposable PostgreSQL")
class DeploymentTests(unittest.IsolatedAsyncioTestCase):
    _open = cal.CalendarPostgres._open
    _cleanup_postgres = cal.CalendarPostgres._cleanup_postgres
    asyncSetUp = cal.CalendarPostgres.asyncSetUp
    message = cal.CalendarPostgres.message

    async def test_account_selection_replay_and_sparse_profiles(self):
        syrup, view = "maple-syrup", "maple-view"
        both = frozenset([syrup,view])
        profiles = Profiles(frozenset(), {frozenset():"base", both:"both", frozenset([view]):"charts"})
        await self.message("Could you turn on View and Syrup?")
        args = (self.log, profiles, frozenset(), both)
        result = await manage(*args, "enable", both)
        self.assertEqual(set(result["changed"]), both)
        self.assertEqual((await manage(*args, "enable", both))["changed"], [])
        self.assertFalse((await manage(*args, "disable", both))["applied"])
        self.assertEqual(await profiles.current(self.scope), both)
        await self.message("Can I turn off the charts?")
        result = await manage(self.log, profiles, both, both, "disable", [view])
        self.assertFalse(result["applied"])
        self.assertEqual(await profiles.current(self.scope), both)
        await self.message("Please turn off Syrup but keep my charts.")
        result = await manage(self.log, profiles, both, both, "disable", [syrup])
        self.assertEqual(result["changed"], [syrup])
        await self.message("Which add-ons do I have on?")
        selected = await profiles.current(self.scope)
        self.assertEqual(selected, {view})
        result = await manage(self.log, profiles, selected, both, "list")
        self.assertEqual({p["id"] for p in result["plugins"] if p["enabled"]}, {view})
        await self.message("What add-ons can I use?",user="U2",principal="other@example.org")
        self.assertEqual(await profiles.current(self.scope), set())
        result = await manage(self.log, None, frozenset(), both, "list")
        self.assertFalse(any(p["switchable"] for p in result["plugins"]))

    async def test_concurrent_plugin_requests_in_different_threads(self):
        syrup, view = "maple-syrup", "maple-view"
        both = frozenset([syrup,view])
        profiles = Profiles(frozenset(), {frozenset():"base", both:"both",
                            frozenset([view]):"charts", frozenset([syrup]):"finance"})
        await self.message("Turn on View.")
        first = self.log
        await self.message("Turn on Syrup too.")
        await asyncio.gather(manage(first, profiles, frozenset(), both, "enable", [view]),
                             manage(self.log, profiles, frozenset(), both, "enable", [syrup]))
        self.assertEqual(await profiles.current(self.scope), both)

    async def test_pinned_profile_installs_local_worker_jobs_once(self):
        module = "maple-syrup"
        service = SimpleNamespace(receipts=self.store, audit=self.audit,
            plugin_manifest=plugin_jobs.schedules(),
            factory=SimpleNamespace(initial_modules_for=AsyncMock(return_value=[module]),
                                    optional_plugin_for=AsyncMock(return_value=Profiles(frozenset(), {frozenset():"base", frozenset([module]):"plus"}))))
        await self.log.append("plugin_choice", module, dict(enabled=True))
        for _ in range(2):
            await plugin_jobs.sync(service, self.request, cal.OWNER, cal.ZONE)
        pending = sorted((await jobs(self.log))["jobs"], key=lambda job: job["local"][11:16])
        self.assertEqual([(job["local"][11:16], job["definition"]["silent"]) for job in pending],
                         [("06:00", True), ("08:00", False)])
        for job in pending:
            self.assertEqual(job["action"], "delegate")
            spec = service.plugin_manifest[module, job["job_id"]]
            self.assertEqual(job["args"]["task"], spec["task"])
            self.assertTrue(job["args"]["repeat"])

    async def test_scheduled_readback_is_scoped_quiet_and_replay_safe(self):
        # Exercise Maple's callback boundary. No worker or inference service is under test.
        module = "example"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script = root / "skills/report/scripts/check.py"
            script.parent.mkdir(parents=True)
            script.write_text("""import json, sys
job, due, zone = sys.argv[1:]
print(json.dumps(dict(status="partial", count=2, job=job, due=due, zone=zone)))
""")
            catalog = root / "catalog.json"
            jobspec = dict(id="daily", task="Check signups", cron="0 6 * * *", silent=True,
                           verify="skills/report/scripts/check.py")
            catalog.write_text(json.dumps([dict(id=module, schedules=[jobspec])]))
            disabled = Records(catalog, root, {})
            self.assertFalse(disabled.verifiers)
            with self.assertRaises(ValueError):
                Records(catalog, root, {module: ["skills/other/SKILL.md"]})
            records = Records(catalog, root, {module: ["skills/report/SKILL.md"]})
            messages = []
            async def model(source, inputs, tools):
                context = json.loads(inputs[0]["content"])
                self.assertEqual(context["approved_skills"], {module:["report"]})
                messages.append(json.loads(inputs[1]["content"]))
                return [cal.call(1, content="Two people have signed up so far.")]

            path = root / "turn"
            sender = AsyncMock(return_value=dict(delivered=True, thread="confirmed", ts="126.0", fidelity="exact"))
            delivery = SimpleNamespace(receipts=self.scope, principal=cal.OWNER)
            service = SimpleNamespace(coordinator=SimpleNamespace(delivery=delivery, audit=self.audit),
                                      composer=path, sandbox_uid=os.getuid(), sender=SimpleNamespace(post=sender))
            turn = ThreadTurn(service, None, None, None, zone=cal.ZONE)
            server = asyncio.create_task(serve(path, os.getuid(), os.getgid(), model, [], records))
            try:
                async with asyncio.timeout(5):
                    while not path.exists():
                        await asyncio.sleep(.01)
                for i, silent in enumerate((True, False)):
                    self.log.source = occurrence = f"occurrence:{i}"
                    due = f"2030-03-0{i+1}T11:00:00+00:00"
                    await self.log.append("occurrence", occurrence, dict(plugin=module, origin=self.request.event_id,
                        check="daily", task=jobspec["task"], zone=cal.ZONE, due=due, silent=silent))
                    if not silent:
                        # Interrupt after the SQL receipt, before the first chat turn.
                        with patch("maple.thread_turn.run_turn", side_effect=ConnectionError):
                            with self.assertRaises(ConnectionError):
                                await turn.process(self.request, occurrence=occurrence, observation=f"result-{i}",
                                                   outcome={"answer":{"text":"Complete."}})
                        script.unlink()  # A new check could no longer produce the recorded evidence.
                    for _ in range(2):
                        await turn.process(self.request, occurrence=occurrence, observation=f"result-{i}",
                                           outcome={"answer":{"text":"Complete."}})
                    self.assertEqual(len(messages), i)
                    self.assertEqual(sender.await_count, i)
                expected = dict(status="partial", count=2, job="daily", due=due, zone=cal.ZONE)
                self.assertEqual(messages[0]["worker"]["saved_result"], expected)
                activity = await self.log.activity(cal.ZONE, "2020-01-01", "2100-01-01")
                checks = [x for x in activity["activity"] if x["kind"] == "saved_result"]
                self.assertEqual(len(checks), 2)
                self.assertEqual(checks[0]["check"], expected)
                self.assertNotIn("answer", checks[0])
                self.assertEqual(await records.verify(module, "daily", due, cal.ZONE), {"status":"unverified"})
            finally:
                server.cancel()
                await asyncio.gather(server, return_exceptions=True)

    async def test_enable_restore_silent_and_disable(self):
        await self.log.append("user", self.request.event_id, {"text": self.request.text})
        attempt = await self.scope.begin(self.request.event_id)
        await self.scope.confirm(self.request.event_id, attempt)
        module = "example"
        task = dict(id="daily", task="Review new records.", cron="0 6 * * *", silent=True)
        service = SimpleNamespace(receipts=self.store, team_id="T1", bot_id="B1", audit=self.audit,
            plugin_manifest={(module,task["id"]): task},
            identity=SimpleNamespace(resolve_chat=AsyncMock(return_value=(cal.OWNER,cal.ZONE))),
            factory=SimpleNamespace(initial_modules_for=AsyncMock(return_value=[module]),
                                    optional_plugin_for=AsyncMock(return_value=Profiles(frozenset(), {frozenset():"base", frozenset([module]):"plus"}))))
        await plugin_jobs.restore(service)
        service.identity.resolve_chat.assert_not_awaited()
        self.assertFalse((await jobs(self.log))["jobs"])
        await self.log.append("plugin_choice", module, dict(enabled=True))
        await asyncio.gather(plugin_jobs.restore(service), plugin_jobs.restore(service))
        pending, = (await jobs(self.log))["jobs"]
        self.assertEqual(pending["local"][11:16], "06:00")
        now = datetime.fromisoformat(pending["due"])
        row, = await due_actions(self.store, now)
        delivery = SimpleNamespace(receipts=self.scope, principal=cal.OWNER)
        host = SimpleNamespace(coordinator=SimpleNamespace(delivery=delivery, audit=self.audit))
        turn = ThreadTurn(host, None, None, None, zone=cal.ZONE)
        turn.forward = AsyncMock(return_value={"accepted": True, "turn":"test"})
        with patch("maple.thread_turn.datetime", wraps=datetime) as clock:
            clock.now.return_value = now
            await turn.scheduled(self.request,row)
            await turn.scheduled(self.request,row)
        turn.forward.assert_awaited_once()
        self.assertEqual(turn.forward.await_args.args[2]["task"], task["task"])
        await turn.process(self.request, observation="end", occurrence=turn.occurrences["test"],
                           outcome={"answer":{"text":"Done."}})
        service.identity.resolve_chat.reset_mock()
        await plugin_jobs.restore(service)
        service.identity.resolve_chat.assert_not_awaited()
        later, = (await jobs(self.log))["jobs"]
        self.assertGreater(later["due"], pending["due"])
        await steer_job(self.log, dict(job=later["job"], cancel=True))
        await plugin_jobs.restore(service)
        self.assertFalse((await jobs(self.log))["jobs"])
        await self.message("Turn it off for now.")
        await self.log.append("plugin_choice",module,dict(enabled=False))
        await plugin_jobs.sync(service,self.request,cal.OWNER,cal.ZONE)
        self.assertFalse((await jobs(self.log))["jobs"])
        await self.message("Could you turn it back on?")
        await self.log.append("plugin_choice", module, dict(enabled=True))
        await plugin_jobs.sync(service,self.request,cal.OWNER,cal.ZONE)
        self.assertEqual(len((await jobs(self.log))["jobs"]), 1)

    async def test_restart_releases_abandoned_claim_without_reposting(self):
        sender = SimpleNamespace(post=AsyncMock())
        service = await release_fixture(self, self.secret.parent, sender)
        messages = dict(success="Updated.", failure="The previous version is still running.")
        await self.message("Can you update Maple?")
        await service.invoke(cal.OWNER, self.request, "request", **messages)
        event = self.request.event_id
        await self.owner.execute("UPDATE maple_upgrades.requests SET state='sending' WHERE event_id=$1", event)

        restarted = await release_fixture(self, self.secret.parent, sender)
        await restarted.recover()
        self.assertEqual(await self.owner.fetchval(
            "SELECT state FROM maple_upgrades.requests WHERE event_id=$1", event), "uncertain")
        self.assertEqual((await restarted.control("upgrade-finish", event))["status"], "none")
        sender.post.assert_not_awaited()
        await self.message("Please update Maple.")
        result = await restarted.invoke(cal.OWNER, self.request, "request", **messages)
        self.assertEqual(result["status"], "requested")
        await restarted.recover()
        self.assertEqual((await restarted.control("upgrade-check", "-"))["event"], self.request.event_id)

    async def test_upgrade_waits_only_while_delivery_can_still_retry(self):
        service = await release_fixture(self, self.secret.parent, SimpleNamespace())
        event = self.request.event_id
        for _ in range(4):
            self.assertFalse(await service.idle())
            await self.store.uncertain(event, await self.store.begin(event))
        self.assertTrue(await service.idle())
        self.assertIn(event, [key for key, _ in await self.store.pending()])
        await self.message("What about tomorrow?")
        self.assertFalse(await service.idle())

    async def test_owner_only_cancel_busy_verify_and_notify_once(self):
        sender = SimpleNamespace(post=AsyncMock(return_value=dict(delivered=True, thread="confirmed", fidelity="exact")))
        service = await release_fixture(self, self.secret.parent, sender)
        messages = dict(success="You’re up to date.", failure="The previous version is still running.")
        async def apply():
            return await service.invoke(cal.OWNER,self.request,"request",**messages)
        self.assertTrue((await service.invoke(cal.OWNER,self.request,"check"))["update_available"])
        await self.message("Can you update Maple?", user="U2",principal="other@example.org")
        self.assertEqual((await apply())["status"], "owner_required")
        await self.message("Can you update Maple?")
        self.assertEqual((await apply())["status"], "requested")
        self.assertEqual((await apply())["status"], "already_requested")
        self.assertEqual((await service.invoke(cal.OWNER,self.request,"cancel"))["status"], "cancelled")
        self.assertEqual((await service.control("upgrade-check","-"))["status"], "none")
        await self.message("Go ahead with the update.")
        event = self.request.event_id
        self.assertEqual((await apply())["status"], "requested")
        self.assertFalse((await service.control("upgrade-check","-"))["idle"])
        for key, _ in await self.store.pending():
            await self.store.confirm(key, await self.store.begin(key))
        self.assertTrue((await service.control("upgrade-check","-"))["idle"])
        service.revision = "b"*40
        self.assertEqual((await service.control("upgrade-verify",event))["running"], service.revision)
        for _ in range(2):
            await service.control("upgrade-finish",event)
        sender.post.assert_awaited_once()
        self.assertEqual(sender.post.await_args.kwargs["text"],messages["success"])
        self.assertEqual((await apply())["status"],"current")
