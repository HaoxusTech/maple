"""Exercise the real MCP SDK, private Git and request limits without chat fixtures."""

import asyncio
import json
from pathlib import Path
import tempfile
import unittest

from maple.action_log import ActionLog
from maple.action_session import Action, batch, conversation_actions, schema, session
from maple.conversation import Responses, converse
from maple.private_notes import PrivateNotes
from maple.record_actions import Records


class Log(ActionLog):
    def __init__(self):
        self.remaining = 10
        self.calls, self.results, self.active = {}, {}, {}
        self.effects = []

    async def append(self, *args):
        return True

    async def effect(self, key, name, args):
        self.effects.append((name, args))
        return {"delivered": True}


def call(index, name="say", **args):
    return dict(type="function_call", call_id=f"test-{index}", name=name, arguments=json.dumps(args))


class ActionTests(unittest.IsolatedAsyncioTestCase):
    async def test_last_recovery_callback_only_reports_the_outcome(self):
        with tempfile.TemporaryDirectory() as home:
            log = Log()
            async def model(event, inputs, tools):
                self.assertEqual([tool["name"] for tool in tools], ["say"])
                self.assertEqual(set(tools[0]["parameters"]["properties"]), {"content", "silent"})
                return [call(1, content="Sorry, I couldn't save the date. Please check your calendar for now.")]

            await converse(dict(source="occurrence:4", history=[], text="Remember my book club.",
                                scheduled_occurrence=True, scheduled_work={"final_attempt": True},
                                worker={"turn": {"status": "failed"}, "answer": None}),
                           log, model, home=home, plugins=[],
                           records=Records(Path(__file__).parents[1] / "config/plugin-manifest.json", home, []))
            self.assertEqual([name for name, _ in log.effects], ["say"])

    async def test_interrupted_note_commit_reports_uncertainty_to_chat(self):
        with tempfile.TemporaryDirectory() as home:
            notes = PrivateNotes(home)
            notes.save("USER.md", "I play guitar.", "")
            (notes.repo / ".git/index.lock").touch()
            log = Log()
            content = "I play guitar and take drum lessons on Tuesdays."

            async def model(event, inputs, tools):
                if log.results:
                    self.assertTrue(json.loads(inputs[-1]["output"])["uncertain"])
                    return [call(2, content="I’ll check whether that was saved.")]
                return [call(1, "note", information={"file": "USER.md", "content": content})]

            await converse(dict(source="event:drums", history=[], text="Please remember my Tuesday drum lessons."),
                           log, model, home=home, plugins=[],
                           records=Records(Path(__file__).parents[1] / "config/plugin-manifest.json", home, []))
            self.assertTrue(log.results["test-1"]["uncertain"])
            self.assertEqual(notes.read("USER.md"), "I play guitar.")
            self.assertEqual((notes.repo / "USER.md").read_text(), content)

    async def test_drawing_precedes_publication(self):
        class Board(dict):
            def actions(self):
                return {"view_render": Action("Publish a drawing", schema())}

        with tempfile.TemporaryDirectory() as home:
            for drawing in (True, False):
                async def model(source, inputs, tools):
                    offered = {tool["name"] for tool in tools}
                    self.assertEqual("prepare_view" in offered, drawing)
                    self.assertEqual("view_render" in offered, not drawing)
                    return [call(1, content="Here is the comparison.")]

                await converse(dict(source="event:view", history=[], text="Can you show me how they compare?",
                                    live_view=drawing, view_pane=True),
                               Log(), model, home=home, plugins=[], records=Board())

    async def test_forgetting_the_last_preference_clears_only_the_selected_note(self):
        with tempfile.TemporaryDirectory() as home:
            catalog = Path(home) / "catalog.json"
            catalog.write_text("[]")
            notes = PrivateNotes(home)
            notes.save("USER.md", "Lives in Toronto", "")
            notes.save("MEMORY.md", "Use CAD for reports", "")
            before = notes.snapshot()
            results = []

            async def model(source, inputs, tools):
                if inputs[-1].get("type") == "function_call_output":
                    results.append(json.loads(inputs[-1]["output"]))
                    return [call(2, content="Done.")]
                return [call(1, "note", information={"file": "MEMORY.md", "content": ""})]

            await converse(dict(source="event:clear", history=[], text="Forget my currency preference."),
                           Log(), model, home=home, plugins=[], records=Records(catalog, home, []))
            self.assertEqual(results, [{"saved": True, "changed": True}])
            reopened = PrivateNotes(home)
            self.assertEqual(reopened.snapshot(), {**before, "MEMORY.md": ""})
            self.assertFalse(reopened.save("MEMORY.md", "", "")["changed"])
            reopened.save("MEMORY.md", "Use USD for reports", "")
            self.assertTrue(notes.save("MEMORY.md", "", before["MEMORY.md"])["conflict"])
            self.assertEqual(notes.read("MEMORY.md"), "Use USD for reports")
            with self.assertRaises(ValueError):
                reopened.save("USER.md", "   ", before["USER.md"])

    async def test_web_actions_are_read_only_and_require_the_host_reader(self):
        for name in ("web_search", "web_read"):
            self.assertNotIn(name, conversation_actions())
            self.assertTrue(conversation_actions(web=True)[name].read_only)
        log = Log()
        async with session(conversation_actions(web=True), log.effect) as client:
            response = await client.call_tool("web_read", {"url":"https://example.org", "method":"POST"},
                                              meta={"callId":"invalid"})
            self.assertTrue(response.is_error)
            self.assertFalse(log.effects)

    async def test_plugin_selection_requires_the_host_offer(self):
        log = Log()
        async with session(conversation_actions(),log.effect) as client:
            self.assertNotIn("plugins",[t.name for t in (await client.list_tools()).tools])
        self.assertEqual(conversation_actions([])["plugins"].parameters["properties"]["action"]["enum"], ["list"])
        actions = conversation_actions(["maple-syrup", "maple-view"])
        async with session(actions, log.effect) as client:
            for args in (dict(action="enable",plugins=["unknown"]),
                         dict(action="enable",plugins=[]), dict(action="disable"),
                         dict(action="list",plugins=["maple-view"]),
                         dict(action="enable",plugins=["maple-view"]*2),
                         dict(action="enable",plugins=["maple-syrup"],principal="someone else")):
                result = await client.call_tool("plugins",args,meta={"callId":"bad"})
                self.assertTrue(result.is_error)
        self.assertEqual(log.effects,[])

    async def test_slack_binds_each_model_round_to_the_retained_request(self):
        from types import SimpleNamespace
        from unittest.mock import AsyncMock
        from maple.slack_service import SlackService

        original = '{"original_request":"different","worker":"Ω"}'
        frame = dict(envelope_id="ENV1", type="events_api", payload=dict(
            team_id="T1", event_id="Ev1", event=dict(type="message", channel_type="im",
            user="U1", channel="D1", ts="123.45", text=original)))
        receipts = SimpleNamespace(retained_request=AsyncMock(return_value={"raw_frame": json.dumps(frame).encode()}))
        delivery = SimpleNamespace(receipts=receipts, team_id="T1", bot_id="B1")
        service = SimpleNamespace(coordinator=SimpleNamespace(delivery=delivery))

        class Relay:
            rounds = 0

            async def stream(inner, raw, *, source_event_id):
                self.assertTrue(await SlackService.chat_source(service, source_event_id, raw))
                self.assertFalse(await SlackService.chat_source(service, "event:other", raw))
                changed = json.loads(raw)
                changed["input"][1]["content"] = "changed"
                self.assertFalse(await SlackService.chat_source(service, source_event_id, json.dumps(changed)))
                inner.rounds += 1
                action = call(1, "jobs") if inner.rounds == 1 else call(2, content="Done")
                result = dict(type="response.completed", response=dict(output=[action]))
                yield {"type": "chunk", "data": b"data: " + json.dumps(result).encode()}

        with tempfile.TemporaryDirectory() as home:
            catalog = Path(home) / "catalog.json"
            catalog.write_text("[]")
            for worker in (None, {"answer": {"text": "40"}}):
                relay = Relay()
                event = dict(source="event:Ev1", text=original, history=[], worker=worker,
                             scheduled_occurrence=worker is not None)
                log = Log()
                async def effect(key, name, args):
                    return {"jobs": []} if name == "jobs" else {"delivered": True}
                log.effect = effect
                await converse(event, log, Responses(relay, "model", "low"), home=home,
                               plugins=[], records=Records(catalog, home, []))
                self.assertEqual(relay.rounds, 2)

    async def test_excess_setup_cannot_suppress_reserved_reply(self):
        actions, log = conversation_actions(), Log()
        log.remaining = 2
        calls = [call(1,"jobs"),call(2,content="Here are your plans."),
                 call(3,content="Bring the music.",delay_seconds=60,confirmation="In a minute.")]
        async with session(actions,log.effect) as client:
            for _ in range(2):
                pairs = await batch(client,calls,actions,log)
                self.assertTrue(pairs[1][1].get("delivered"))
                self.assertFalse(pairs[2][1]["applied"])
        self.assertEqual(log.remaining,0)
        self.assertEqual(log.effects,[("jobs",{}),("say",{"content":"Here are your plans."})])

    async def test_plugin_worker_selection(self):
        from jsonschema import Draft202012Validator
        from maple.plugin_manifest import worker_models, load_plugin_manifest
        with tempfile.TemporaryDirectory() as home:
            path = Path(home) / "manifest.json"
            path.write_text(json.dumps([dict(id="illustrator", name="Draw", add_on="Draw",
                                             description="Draw", worker_model="visual-v2")]))
            self.assertNotIn("worker_model", load_plugin_manifest(path)[0])
            self.assertEqual(worker_models(set(), path), {})
            routes = worker_models({"illustrator"}, path)
            self.assertEqual(routes, {"illustrator": "visual-v2"})
        for name, payload in [("delegate", {"task":"diagram"}), ("steer", {"change":"resize"})]:
            args = dict(payload, worker_plugin="illustrator")
            validator = Draft202012Validator(conversation_actions(live_view=True)[name].parameters)
            self.assertFalse(validator.is_valid(args))
            validator.validate(payload)
            self.assertFalse(validator.is_valid(dict(payload, worker_plugin="visual-v2")))
            self.assertFalse(validator.is_valid(dict(payload, worker_model="untrusted")))
            self.assertFalse(Draft202012Validator(conversation_actions()[name].parameters).is_valid(args))

        self.assertNotIn("prepare_view", conversation_actions())
        validator = Draft202012Validator(conversation_actions(live_view=True)["prepare_view"].parameters)
        drawing = dict(brief="Compare paths", evidence="Weekly figures")
        validator.validate(drawing)
        for key in ("cron", "worker_model", "task", "delay_seconds"):
            self.assertFalse(validator.is_valid(dict(drawing, **{key:"extra"})))

    def test_completed_research_can_handoff_to_drawing_once(self):
        from types import SimpleNamespace
        from maple.thread_turn import _drawing_available
        log = SimpleNamespace(calls={}, results={})
        self.assertTrue(_drawing_available(log, None, {}))
        self.assertFalse(_drawing_available(log, None, {"running"}))
        log.calls["a"] = dict(name="delegate")
        log.results["a"] = dict(accepted=True, turn="research")
        log.calls["wait"] = dict(name="wait")
        log.results["wait"] = dict(log.results["a"], waiting_for_worker=True)
        done = dict(turn=dict(turn_id="research", status="completed"))
        self.assertFalse(_drawing_available(log, None, {}))
        self.assertTrue(_drawing_available(log, done, {"research"}))
        self.assertFalse(_drawing_available(log, done, {"other"}))
        self.assertFalse(_drawing_available(log, dict(turn=dict(turn_id="other", status="completed")), {}))
        log.calls["a"] = dict(name="steer")
        self.assertFalse(_drawing_available(log, done, {"research"}, {"research"}))
        log.calls["b"] = dict(name="prepare_view")
        log.results["b"] = dict(accepted=True, turn="drawing")
        self.assertFalse(_drawing_available(log, done, {}))
        self.assertFalse(_drawing_available(log, dict(turn=dict(turn_id="drawing", status="completed")), {}))

    async def test_optional_delegate_effort(self):
        actions = conversation_actions()
        log = Log()
        async with session(actions, log.effect) as client:
            await batch(client, [call(1, "delegate", task="Inspect observations", effort="high")], actions, log)
        self.assertEqual(log.effects[0][1]["effort"], "high")

    async def test_single_setup_reply_cannot_hide_an_extra_dispatch(self):
        actions = conversation_actions()
        fixed = call(1,content="Bring the music.",cron="0 17 * * 5",confirmation="Friday at five.")
        immediate = call(2,"delegate",task="Check the roster.")
        for calls in ([fixed,immediate],[immediate,fixed]):
            log = Log()
            async with session(actions,log.effect) as client:
                pairs = await batch(client,calls,actions,log)
                self.assertEqual(log.effects,[])
                self.assertTrue(all(result.get("error") for _,result in pairs))
                await batch(client,[call(3,"delegate",task="Check the roster.",cron="0 17 * * 5",
                                         repeat=True,confirmation="Every Friday.")],actions,log)
                self.assertEqual(len(log.effects),1)
                self.assertEqual(log.effects[0][0],"delegate")
        log = Log()
        async with session(actions,log.effect) as client:
            await batch(client,[call(1,content="Music",delay_seconds=10),
                                call(2,"delegate",task="Check the roster.",delay_seconds=20)],actions,log)
        self.assertEqual(len(log.effects),2)

    async def test_change_and_move_pending_work_together_but_cancel_separately(self):
        actions, log = conversation_actions(), Log()
        edit = dict(job=7,task="Check the new signup sheet.")
        async with session(actions,log.effect) as client:
            await batch(client,[call(1,"steer",**edit),call(2,"steer",**edit,cancel=True),
                                call(3,"steer",**edit,delay_seconds=60),
                                call(4,"steer",**edit,cron="0 13 * * *"),
                                call(5,"steer",**edit,cron="0 13 * * *",delay_seconds=60)],actions,log)
        self.assertEqual(log.effects,[("steer",edit),("steer",dict(edit,delay_seconds=60)),
                                      ("steer",dict(edit,cron="0 13 * * *"))])

    def test_interrupted_plugin_handoff_is_uncertain_without_replay(self):
        from maple.thread_turn import _unconfirmed_delegation
        task = dict(task="Draw the comparison", worker_plugin="maple-view", effort="low")
        def interrupted(**extra):
            return dict(name="delegate", arguments=json.dumps({**task, **extra}))

        self.assertTrue(_unconfirmed_delegation(interrupted()))
        self.assertFalse(_unconfirmed_delegation(interrupted(cron="0 17 * * 5")))
        self.assertFalse(_unconfirmed_delegation(interrupted(confirmation="Scheduled")))

    async def test_steering_an_idle_thread_does_not_start_a_worker(self):
        from types import SimpleNamespace
        from unittest.mock import AsyncMock
        from maple.thread_turn import ThreadTurn

        delivery = SimpleNamespace(receipts=None,principal="owner@example.org")
        service = SimpleNamespace(coordinator=SimpleNamespace(delivery=delivery,audit=None))
        runtime = SimpleNamespace(start_worker=AsyncMock(),worker_started=asyncio.Event())
        turn = ThreadTurn(service,runtime,asyncio.Semaphore(1),asyncio.Semaphore(1))
        result = await turn.forward(None,"steer",{"change":"Two more people joined"},None,"change")
        self.assertFalse(result["applied"])
        runtime.start_worker.assert_not_awaited()
        self.assertFalse(turn.started)

    async def test_renderer_requires_installed_script_and_enabled_provider(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            catalog = Path(__file__).resolve().parents[1] / "config/plugin-manifest.json"
            enabled = {"maple-view"}
            self.assertNotIn("view_render", Records(catalog, root, enabled))
            script = root / "skills/maple-view/render.py"
            script.parent.mkdir(parents=True)
            script.write_text("print('malformed response')")
            records = Records(catalog, root, enabled)
            name, action = next(records.actions())
            self.assertEqual(name, "view_render")
            self.assertTrue(action.read_only)
            self.assertEqual(action.parameters["properties"]["subject"]["enum"], ["custom", "canvas"])
            self.assertIn("disabled", (await records.invoke(name, {"subject":"allocation"}))["error"])
            self.assertIn("unavailable", (await records.invoke(name, {"subject":"custom"}))["error"])

    def test_plugin_cannot_replace_the_job_listing(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "skills").mkdir()
            (root / "skills/read.py").touch()
            catalog = root / "plugins.json"
            catalog.write_text(json.dumps([{"id":"sample","tools":{
                "script":"skills/read.py","list":"jobs","update":"edit"}}]))
            with self.assertRaisesRegex(ValueError, "collision"):
                Records(catalog, root, {"sample"})

    async def test_limit_replay_and_parallel_reads(self):
        actions = conversation_actions()
        actions["read"] = Action("Independent read", schema(), True)
        log = Log()
        barrier = asyncio.Barrier(2)

        async def invoke(key, name, args):
            if name == "read":
                async with asyncio.timeout(3):
                    await barrier.wait()
            return await log.effect(key, name, args)

        async with session(actions, invoke) as client:
            calls = [call(i, "read") for i in range(8)]
            pairs = await batch(client, calls, actions, log)
            self.assertEqual([item for item, _ in pairs], calls)
            await batch(client, calls, actions, log)
            self.assertEqual(len(log.effects), 8)
            self.assertEqual(log.remaining, 2)
            result = await batch(client, [call(8, "wait"), call(9, "note"), call(10, content="OK"),
                                          call(11, content="extra")], actions, log)
            self.assertEqual([bool(value.get("error")) for _, value in result], [False, True, False, True])
            self.assertEqual(log.remaining, 0)
            self.assertEqual(log.effects[-1], ("say", {"content": "OK"}))

    async def test_invalid_arguments_cannot_reach_handlers(self):
        actions, log = conversation_actions(), Log()
        async with session(actions, log.effect) as client:
            calls = [call(1), call(2, silent=True, content="hi"),
                     call(3, "note", information={"file": "SOUL.md", "content": "other"}),
                     call(4, "say", content="hi", target="another thread"), call(5, "unknown")]
            results = await batch(client, calls, actions, log)
            self.assertTrue(all("error" in value for _, value in results))
            self.assertFalse(log.effects)

    async def test_only_an_immediate_reply_can_take_the_last_slot(self):
        actions = conversation_actions()
        log = Log()
        log.remaining = 1
        async with session(actions, log.effect) as client:
            calls = [call(1, content="later", delay_seconds=60),
                     call(2, content="later", cron="0 12 * * *"),
                     call(3, silent=True, content="invalid"),
                     call(4, content="Your reminder is set.")]
            pairs = await batch(client,calls,actions,log)
            self.assertTrue(all("error" in result for _,result in pairs[:-1]))
            self.assertEqual(log.effects,[("say",{"content":"Your reminder is set."})])
            self.assertEqual(log.remaining,0)

    async def test_last_slot_offers_no_schedule_fields(self):
        with tempfile.TemporaryDirectory() as home:
            log = Log()
            log.remaining = 1
            catalog = Path(home) / "catalog.json"
            catalog.write_text("[]")

            async def model(event, inputs, tools):
                tool, = tools
                self.assertEqual(tool["name"], "say")
                self.assertEqual(set(tool["parameters"]["properties"]), {"content","silent"})
                return [call(1, silent=True)]

            await converse({"source":"event:last", "history":[], "text":"Thanks"},
                           log, model, home=home, plugins=[], records=Records(catalog, home, []))
            self.assertEqual(log.effects, [("say", {"silent":True})])

    async def test_interrupted_followup_repeats_only_model_input(self):
        calls = []
        class Relay:
            async def stream(self, raw, *, source_event_id):
                calls.append((raw, source_event_id))
                yield {"type":"start","status":200}
                if len(calls) == 2:
                    yield {"type":"chunk","data":b'data: {"type":"response.output_item.done"}\n\n'}
                    yield {"type":"chunk","data":b'data: {"type":"response.completed","response":{"out'}
                    return
                item = call(1, "jobs") if len(calls)==1 else call(2,content="Done")
                frame = {"type":"response.completed","response":{"output":[item]}}
                yield {"type":"chunk","data":b'data: '+json.dumps(frame).encode()+b'\n'}

        with tempfile.TemporaryDirectory() as home:
            log = Log()
            async def effect(key,name,args):
                log.effects.append(name)
                return {"jobs":[]} if name=="jobs" else {"delivered":True}
            log.effect = effect
            catalog = Path(home)/"catalog.json"
            catalog.write_text("[]")
            await converse({"source":"event:one","history":[],"text":"Any reminders?"},
                           log,Responses(Relay(),"chat","low"),home=home,plugins=[],
                           records=Records(catalog,home,[]))
            self.assertEqual(len(calls),3)
            self.assertEqual(calls[1],calls[2])
            self.assertEqual(log.effects,["jobs","say"])
            self.assertEqual(log.remaining,8)

    async def test_model_message_limit_after_registration_only_offers_reply(self):
        requests = []
        class Relay:
            async def stream(self, raw, *, source_event_id):
                requests.append(json.loads(raw))
                if len(requests) == 2:
                    frame = {"type":"response.incomplete","response":{
                        "incomplete_details":{"reason":"max_messages"},
                        "output":[call(99,content="duplicate",delay_seconds=60)]}}
                else:
                    item = (call(1,content="Stretch",delay_seconds=60)
                            if len(requests)==1 else call(2,content="Scheduled."))
                    frame = {"type":"response.completed","response":{"output":[item]}}
                yield {"type":"chunk","data":b'data: '+json.dumps(frame).encode()+b'\n'}

        with tempfile.TemporaryDirectory() as home:
            log = Log()
            async def effect(key,name,args):
                log.effects.append(args)
                return {"scheduled":True} if "delay_seconds" in args else {"delivered":True}
            log.effect = effect
            catalog = Path(home)/"catalog.json"
            catalog.write_text("[]")
            await converse({"source":"event:one","history":[],"text":"Remind me to stretch in a minute"},
                           log,Responses(Relay(),"chat","low"),home=home,plugins=[],
                           records=Records(catalog,home,[]))
            self.assertEqual(len(requests),3)
            self.assertEqual(requests[1]["input"],requests[2]["input"])
            tool, = requests[2]["tools"]
            self.assertEqual(set(tool["parameters"]["properties"]),{"content","silent"})
            self.assertEqual(log.effects,[{"content":"Stretch","delay_seconds":60},{"content":"Scheduled."}])

    async def test_provider_message_text_cannot_block_retry(self):
        from maple.conversation import SubscriptionLimit
        class Relay:
            async def stream(self, raw, *, source_event_id):
                error = dict(code="server_error",message="subscription_sharing_usage_limit_exceeded")
                failure = {"type":"response.failed","response":{"error":error}}
                yield {"type":"chunk","data":b"data: "+json.dumps(failure).encode()}
        with self.assertRaises(RuntimeError) as caught:
            await Responses(Relay(),"chat","low")("source",[],[])
        self.assertNotIsInstance(caught.exception,SubscriptionLimit)

    async def test_unconfirmed_stream_has_a_bound_and_explicit_failures_stop(self):
        for kind, expected in (("response.output_item.done",2), ("response.failed",1),
                               ("error",1), ("response.incomplete",1)):
            with self.subTest(kind=kind):
                attempts = []
                class Relay:
                    async def stream(self, raw, *, source_event_id):
                        attempts.append(source_event_id)
                        yield {"type":"chunk","data":b'data: '+json.dumps({"type":kind}).encode()}
                with self.assertRaises(RuntimeError):
                    await Responses(Relay(),"chat","low")("source",[],[])
                self.assertEqual(attempts,["source"]*expected)

    async def test_model_uses_committed_context_and_verified_timezone(self):
        with tempfile.TemporaryDirectory() as home:
            notes = PrivateNotes(home)
            first = notes.snapshot()
            notes.save("USER.md", "Toronto", first["USER.md"])
            self.assertTrue(notes.save("USER.md", "Montreal", "")["conflict"])
            log = Log()
            source = "event:original"
            original = "¿Dónde vivo?"
            catalog = Path(home) / "catalog.json"
            catalog.write_text("[]")

            async def model(event, inputs, tools):
                self.assertEqual(event, source)
                context = json.loads(inputs[0]["content"])
                self.assertEqual(context["time_zone"], "America/Toronto")
                self.assertEqual(context["private_files"]["USER.md"], "Toronto")
                self.assertNotIn("request",context)
                self.assertEqual(inputs[-1],{"role":"user","content":original})
                return [call(1, content="Toronto")]

            await converse({"source": source, "history": [], "text": original, "zone": "America/Toronto"},
                           log, model, home=home, plugins=[], records=Records(catalog, home, []))
            self.assertEqual(log.effects, [("say", {"content": "Toronto"})])
            self.assertEqual(notes.read("USER.md"), "Toronto")

    async def test_scheduled_callback_presents_the_outcome_as_the_current_event(self):
        with tempfile.TemporaryDirectory() as home:
            catalog = Path(home) / "catalog.json"
            catalog.write_text("[]")
            event = dict(source="event:original",text="Tell me each week.",
                         current_board={"title": "Attendance", "summary": "May had 12 attendees."}, history=[
                {"user":{"text":"Tell me each week."}},
                {"action":{"name":"delegate"}},
                {"maple":{"text":"I’ll check every week."}},
                {"result":{"delivered":True}},
                {"user":{"text":"The total changed."}}],
                         worker={"answer":{"text":"The total is 40."}},scheduled_occurrence=True)
            async def model(source, inputs, tools):
                self.assertEqual(len(inputs),2)
                context = json.loads(inputs[0]["content"])
                self.assertNotIn("worker",context)
                self.assertEqual(context["current_private_board"], event["current_board"])
                self.assertEqual(context["visible_thread"], [dict(event["history"][i], order=i) for i in (0,2,4)])
                self.assertEqual(context["activity"], [dict(event["history"][i], order=i) for i in (1,3)])
                self.assertEqual(json.loads(inputs[-1]["content"]),dict(
                    original_request=event["text"],scheduled_occurrence=True,worker=event["worker"]))
                return [call(1,content="The total is 40.")]
            await converse(event,Log(),model,home=home,plugins=[],records=Records(catalog,home,[]))
