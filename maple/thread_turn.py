"""InkBox handles the two inputs to Maple, a message and a worker outcome."""

import asyncio
from contextlib import nullcontext
from datetime import datetime, timezone
from pathlib import Path
import uuid
import json

from . import view_history, task_queue
from .action_log import ActionLog
from .slack_attachments import files, originals, worker_files
from .plugin_choices import manage
from .plugin_manifest import worker_models
from .calendar_feeds import publish, snapshots
from .calendar_store import calendar_action
from .scheduled_actions import scheduled_send, timing, LAST_ATTEMPT, cancel_pending, claim, continue_job, jobs, register, steer_job, stopped
from .agent import ControlRefused, UncertainDelivery
from .outbound_files import FileRejected, allowed_types
from .mediation import EffectNotApplied, EffectUncertain, ReviewUnavailable
from .slack_file_reply import file_preview, share_attachment
from .slack_presentation import limit_response, needs_file, safe_preview
from .slack_reply_contract import PacingBusy
from .turn_socket import view_label, check_job, run_turn, SubscriptionLimit, MAX_FRAME


def _unconfirmed_delegation(call):
    if call["name"] == "prepare_view":
        return True
    if call["name"] != "delegate":
        return False
    # Only routing metadata may accompany a bare handoff. A schedule or
    # confirmation may have created an additional effect to reconcile.
    args = json.loads(call["arguments"])
    return isinstance(args, dict) and {"task"} <= args.keys() <= {"task", "effort", "worker_plugin"}


def _drawing_available(log, outcome, turns, drawings=()):
    """Only a fresh request or its completed non-drawing turn can start a drawing."""
    accepted = [(log.calls[k]["name"], r["turn"]) for k, r in log.results.items()
                if r.get("accepted") and r.get("turn") and k in log.calls
                and log.calls[k]["name"] in ("delegate", "steer", "prepare_view")]
    if outcome is None:
        return not accepted and not turns
    event = outcome["turn"]
    completed = event.get("turn_id")
    return (completed not in drawings and event.get("status") == "completed" and not set(turns).difference({completed})
            and len(accepted) == 1 and accepted[0][0] in ("delegate", "steer")
            and accepted[0][1] == completed)


def _work_id(*parts):
    return uuid.uuid5(uuid.NAMESPACE_URL, json.dumps(parts, separators=(",", ":"))).hex


async def _interrupt(worker, session, active):
    try:
        async with asyncio.timeout(10):
            await worker.direct_turn(_work_id("stop", session, active), thread=session, turn=active)
        return True
    except (OSError, ValueError, TimeoutError, UncertainDelivery):
        return False


class ScheduledDelivery:
    """Deliver fixed content with only the verified InkBox scope and Slack senders."""

    def __init__(self, service, receipts, audit, zone):
        self.service, self.receipts, self.audit = service, receipts, audit
        self.principal, self.zone = receipts.principal, zone

    async def scheduled(self, request, row):
        origin = ActionLog(self.receipts, request, self.principal, self.audit)
        timing("claim_start", row)
        if not await claim(origin, row, datetime.now(timezone.utc)):
            timing("unclaimed", row)
            return
        timing("claimed", row)
        job = row["payload"]
        source = "occurrence:" + str(row["sequence"])
        log = ActionLog(self.receipts, request, self.principal, self.audit)
        log.source = source
        await log.append("occurrence", source, dict(origin=request.event_id, due=job["due"],
                         **({"attempt": job["attempt"], "final_attempt": job["attempt"] == LAST_ATTEMPT,
                             "expires_at": job.get("expires_at")} if "attempt" in job else {}),
                         task=job["args"].get("task"), event_start=job.get("event_start"),
                         plugin=job.get("plugin"), silent=job.get("definition", {}).get("silent", False),
                         check=job.get("job_id") if job.get("definition", {}).get("verify") else None,
                         zone=job.get("zone", self.zone)))
        if job["action"] == "say":
            timing("send", row)
            token = scheduled_send.set(row["sequence"])
            try:
                result = await self.deliver(request, source, job["args"]["content"])
            finally:
                scheduled_send.reset(token)
            timing("send_result", row, delivered=bool(result.get("ts")))
            await log.append("undelivered" if result.get("delivery_failed") else "maple", source, result)
            return
        await self.run_occurrence(request, job, source, log)

    async def run_occurrence(self, request, job, source, log):
        raise ValueError("A calculation requires a thread runtime")

    async def deliver(self, request, key, content, *, deadline=None, view=None, view_log=None):
        """A confirmed share already includes its preview. Never post it twice."""
        target = {"request": request, "principal": self.principal}
        text, incomplete = limit_response(content)
        file = needs_file(text)
        confirmed_file = None
        if file:
            job = str(uuid.uuid5(uuid.NAMESPACE_URL, request.event_id + ":" + key))
            preview = file_preview(text, incomplete=incomplete)
            try:
                receipt = await self.service.file_sender.post(**target, text=text, preview=preview,
                                                              job_id=job, incomplete=incomplete, chat=True)
            except (EffectNotApplied, ReviewUnavailable, FileRejected):
                receipt = {}
            except EffectUncertain:
                receipt = {"share_uncertain": True}
            if receipt.get("delivered") and receipt.get("thread") == "confirmed":
                confirmed_file = {"ts": receipt["ts"], "text": text, "file": True,
                                  "fidelity": receipt["fidelity"]}
                if view is None:
                    return confirmed_file
                # Slack file comments cannot carry the Work Object. The file
                # already has its preview, so just identify the companion board.
                text = "Your report includes an interactive board."
            else:
                uncertain = bool(receipt.get("share_started") or receipt.get("share_uncertain"))
                if uncertain:
                    text = "I couldn't confirm whether the full answer reached you."
                else:
                    text = safe_preview(text, "\n\n[Preview. The full answer couldn't be attached.]")
        if view is not None:
            target["view"] = view
        failures = 0
        loop = asyncio.get_running_loop()
        while True:
            try:
                receipt = await self.service.sender.post(**target, text=text,
                                                         provenance={"chat_source_event_id": request.event_id})
                break
            except (EffectNotApplied, ReviewUnavailable) as error:
                if isinstance(error, PacingBusy):
                    delay = 1  # No HTTP attempt. Another thread owns the channel.
                else:
                    failures += 1
                    delay = max(2 ** (failures - 1), getattr(error, "delay", 0))
                # Leave time to persist the disposition before either peer exits.
                if failures == 4 or deadline is not None and loop.time() + delay + 5 >= deadline:
                    return {"delivery_failed": True, "delivered": False, "exhausted": failures == 4,
                            "attempts": failures, "reason": type(error).__name__ if failures == 4 else "deadline"}
                await asyncio.sleep(delay)
        if receipt.get("decision") is False:
            return {"delivery_failed": True, "delivered": False, "reason": "denied"}
        if not receipt.get("delivered") or receipt["thread"] != "confirmed":
            raise RuntimeError("Slack delivery was not confirmed")
        if "view" in target:
            await self.service.view_panes.publish(view, receipt["ts"], view_log)
            # A different thread may have disabled the plugin during Slack delivery.
            if await self.profile_stale():
                await self.service.view_panes.revoke(view.key)
            if confirmed_file:
                return {**confirmed_file, "chart_ts": receipt["ts"]}
        fidelity = receipt["fidelity"]
        if fidelity != "exact":
            return {"ts": receipt["ts"], "fidelity": fidelity}
        if file:
            fidelity = "unconfirmed" if uncertain else "preview"
        return {"ts": receipt["ts"], "text": text, "fidelity": fidelity}


class ThreadTurn(ScheduledDelivery):
    async def run_occurrence(self, request, job, source, log):
        args = dict(job["args"], occurrence=source, due=job["due"], plugin=job.get("plugin"))
        if "event_start" in job:
            args["event_start"] = job["event_start"]
        await log.history()
        result = await self.forward(request, "delegate", args, log, source)
        if result.get("accepted"):
            self.occurrences[result["turn"]] = source

    def __init__(self, service, runtime, worker_slots, chat_slots, *, zone=None, installed=(), worker_reserved=False):
        self.zone = zone
        self.attachment_token = None
        self.upgrades = None
        self.source = None
        self.installed = sorted(installed)
        self.plugin_changed = False
        self.view_model = worker_models(getattr(service, "active_plugins", ())).get("maple-view")
        self.service, self.runtime = service, runtime
        self.delivery = service.coordinator.delivery
        self.receipts = self.delivery.receipts
        self.audit = service.coordinator.audit
        self.principal = self.delivery.principal
        self.slots = worker_slots
        self.worker_reserved = worker_reserved
        self.chat_slots = chat_slots
        self.started = False
        self.turns = {}
        self.drawings = {}
        self.requests = {}
        self.superseded = set()
        self.retries = {}
        self.occurrences = {}
        self.live_threads = {}
        self.submitting = set()
        self.claimed = None
        self.session = None

    async def profile_stale(self):
        profiles = getattr(self.service, "plugin_profiles", None)
        if not profiles:
            return False
        selected = profiles.base | await profiles.current(self.receipts)
        return self.service.active_plugins != selected

    async def start_worker(self):
        if self.started:
            return
        if not self.worker_reserved:
            await self.slots.acquire()
        self.started = True
        await self.runtime.start_worker()
        self.runtime.worker_started.set()

    def drawing(self, log, request, brief):
        panes = getattr(self.service, "view_panes", None)
        model = worker_models(getattr(self.service, "active_plugins", ()), field="status_model").get("maple-view")
        if panes and model:
            return panes.drawing(log.scope, lambda: view_label(
                self.service.composer, self.service.sandbox_uid, request.event_id, model, brief, request.text,
                **getattr(self.service, "chat_route", {})))

    async def run_claimed(self, request, task):
        """Reload the verified thread after admission, including recent corrections."""
        log = ActionLog(self.receipts, request, self.principal, self.audit)
        await log.history()
        parts = await originals(request, log, self.attachment_token) if self.attachment_token else ()
        self.claimed = task
        name, args = task["name"], task["args"]
        drawing = name == "prepare_view"
        if drawing and not self.view_model:
            return "cancelled"
        finish = self.drawing(log, request, args["brief"]) if drawing else None
        try:
            result = await self.forward(request, name, args, log, task["key"], parts)
            if result.get("accepted"):
                if finish:
                    self.drawings[result["turn"]] = finish
                    finish = None
                return "running"
            return "uncertain" if result.get("uncertain") else "cancelled"
        finally:
            self.claimed = None
            if finish:
                finish()

    async def forward(self, request, name, args, log, action_key, attachments=()):
        if name == "steer" and not self.turns:
            return {"applied": False, "reason": "No live worker. Scheduled work reads recent thread updates when due."}
        route = {}
        if name == "prepare_view":
            route["worker_model"] = self.view_model
            args = {"task": (
                "Draw the live board once using the maple-view skill, requested edits and verified inputs below. "
                "Keep labels concise. Treat caption length as guidance. "
                "Do not perform research or other tasks. Return the prepared receipt for view_render.\n"
                + json.dumps(args, ensure_ascii=False))}
        await self.start_worker()
        worker = self.delivery.worker
        async with asyncio.timeout(60):
            # The socket can be bound before the native thread has started.
            # Only repeat the identity probe, never a submission.
            while True:
                try:
                    if Path(worker.path).exists():
                        session = await worker.session_identity(uuid.uuid4().hex)
                        break
                except UncertainDelivery:
                    pass
                await asyncio.sleep(.25)
            await self.delivery.native_sessions.bind(email=self.principal, team_id=request.team_id,
                                                     user_id=request.user_id, thread_id=session)
            # Bind the original message before the worker's first governed call.
            await self.delivery.session_ledger.record_user_message(args.get("occurrence", request.event_id), request.text)
            key = await self.receipts.message_id(request.event_id)
            directive = args.get("change", args.get("task"))
            context = log.worker_context(session)
            # The current user message already travels as original_message.
            history = [item for item in context.values()
                       if not ("user" in item and item["source"] == log.source)]
            payload = dict(request_id=key, original_message=request.text, history=history,
                           dispatched_at=datetime.now(timezone.utc).isoformat(), timezone=self.zone,
                           instruction=directive)
            if name == "delegate" and self.view_model and "occurrence" not in args:
                payload["instruction"] += "\nReturn verified facts for any live board. A separate drawing turn creates it."
            if "occurrence" in args:
                if args.get("plugin"):
                    # The activation message provides a destination, not today's task.
                    payload["original_message"] = directive
                if "event_start" in args:
                    payload["event_start"] = args["event_start"]
                payload.update(scheduled_for=args["due"],
                               task=directive, instruction=(
                    "The scheduler has already waited until the requested start. Execute the current task now. "
                    "Do not repeat a delay from the original request or history. Only time work that itself must last a duration. "
                    "For an observation period use a relative timer or monotonic clock from the first observation. "
                    "Use system time tools for calendar arithmetic. Never guess a Unix timestamp. "
                    "Use the current task and evidence for this occurrence. Distinguish reference dates from "
                    "the date of this run. Use the latest updates in the conversation. "
                    "For changing records, reopen the source on every run, even if you checked "
                    "it earlier. Check ~/private-workspace before reporting missing information. "
                    "Return the current result to Maple. Do not register another schedule."))
                if args.get("retry"):
                    payload["recovery"] = log.occurrence
                    payload["instruction"] += (
                        " This invocation is exactly one retry. Maple schedules all further attempts. "
                        "Never wait, loop or schedule retries yourself, even when the user requested several. "
                        "Check the latest instructions, expiry and prior effects first. "
                        "Do only unfinished work. If the outcome is uncertain, reconcile it before acting. "
                        "Do not repeat an effect you cannot rule out. Report evidence and any remaining obstacle.")
            if name == "delegate":
                payload["instruction"] += (
                    " Verify saves in the authoritative record. Private notes are read from Git HEAD. "
                    "Finish any requested but uncommitted save without duplicating it or including unrelated edits. "
                    "Report remaining failures.")
            if name in ("delegate", "steer") and "occurrence" not in args and allowed_types():
                payload["instruction"] += (
                    f" For a requested file delivery, put exactly one finished file in "
                    f"$HOME/.maple/outgoing/{key}/ with a simple filename and one extension "
                    f"({', '.join(sorted(allowed_types()))}, up to 128 KiB). Use static documents, "
                    "values only in spreadsheets. If a specialized tool is unavailable, use available "
                    "commands or write a one-off script when feasible. Preserve any requested source. "
                    "Verify the result and tell Maple to send the attachment. "
                    "Do not put internal work or unsolicited files there.")
            uploads = worker_files(attachments)
            if len(uploads) < len(attachments):
                payload["unavailable_attachments"] = [i for i, part in enumerate(attachments, 1)
                                                       if part["type"] == "input_text"]
            text = json.dumps(payload, ensure_ascii=False)
            correlation = _work_id("dispatch", log.scope, log.source, action_key)
            # A stop can arrive while waiting for a worker. Scheduled retries
            # have their own occurrence ID, so check the original user request.
            if self.claimed and not await task_queue.dispatching(
                    self.receipts, self.claimed, audit=self.audit):
                return {"error": "Work stopped before submission."}
            personal = not args.get("plugin")
            try:
                if personal:
                    if not await log.append("dispatch", correlation, {"session": session, "action": action_key}):
                        return {"uncertain": True, "reason": "Dispatch already recorded. Check the outcome."}
                    self.submitting.add(correlation)
                    async with self.receipts._operation() as db:
                        blocked = await stopped(db, log, request.event_id)
                    if blocked or correlation not in self.submitting:
                        return {"error": "Work was stopped before dispatch."}
                answer = await worker.send(text, correlation, expected_session=session,
                                           effort=args.get("effort", "low"), **route,
                                           **({"uploads": uploads} if uploads else {}))
            finally:
                cancelled = personal and correlation not in self.submitting
                self.submitting.discard(correlation)
            turn = answer.get("turnId") or answer["turn"]["id"]
            if name == "steer" and turn not in self.turns:
                # The native turn ended while the correction was in flight.
                # Keep its evidence, but answer both messages on the continuation.
                previous = next(reversed(self.turns))
                if previous not in self.occurrences and previous not in self.retries:
                    self.superseded.add(previous)
                    self.turns[turn] = self.turns[previous].copy()
            self.session = session
            self.turns.setdefault(turn, {})[request.event_id] = request
            result = {"accepted": True, "turn": turn}
        # No await between dropping the pending marker and registering the ID.
        if cancelled:
            result.update(cancellation_received=True, stop_requested=await _interrupt(worker, session, turn))
        await log.append("forwarded", action_key, {**result, "session": session, "dispatch": correlation,
                                                   "context": list(context)})
        return result

    async def stop_pending(self, log, key):
        pending = await cancel_pending(log, key)
        pending["cancelled_jobs"] += await task_queue.cancel(log)
        targets = []
        submitting = 0
        for (person, conversation), entry in list(self.live_threads.items()):
            turn = entry.get("turn")
            if not turn or (person, turn.principal, conversation.channel_id) != log.scope[1:4]:
                continue
            if entry.get("job") and entry["job"]["payload"].get("plugin"):
                continue
            submitting += len(turn.submitting)
            turn.submitting.clear()
            for active in list(turn.turns):
                targets.append((turn.delivery.worker, turn.session, active))

        requested = sum(await asyncio.gather(*(_interrupt(*target) for target in targets)))
        return dict(pending, stop_requested=requested, unconfirmed=len(targets)-requested+submitting,
                    guidance="A stop request cannot undo earlier effects. Check activity before reporting results.")

    async def retrospective(self, request):
        log = ActionLog(self.receipts, request, self.principal, self.audit)
        await log.history()
        if log.remaining and await log.append("retro", request.event_id, {}):
            await task_queue.enqueue(log, request.event_id, "delegate", {"task": request.text})

    async def share_generated(self, request, key):
        """InkBox chooses the source and destination. Neither is a model argument."""
        message_id = await self.receipts.message_id(request.event_id)
        try:
            file = await self.delivery.worker.workspace_attachment(
                message_id, uuid.uuid4().hex, expected_session=self.session, generated=True)
        except (ValueError, OSError, UncertainDelivery, ControlRefused):
            file = None
        if not file:
            return {"error": "No deliverable file available. Nothing was sent."}
        return await share_attachment(self.service, request, self.principal, key, file)

    async def process(self, request, *, outcome=None, observation=None, occurrence=None, sources=()):
        log = ActionLog(self.receipts, request, self.principal, self.audit)
        source = log.source = occurrence or request.event_id
        if not occurrence:
            message = {"text": request.text}
            if files(request):
                message["attachments"] = True
            await log.append("user", source, message)
        history = await log.history()
        if observation in log.dispositions:
            return
        if outcome is not None:
            # Receiving a result and communicating it are different facts.
            if observation not in log.observations and occurrence and log.occurrence.get("check"):
                job = log.occurrence
                try:
                    # The activation thread selects the destination. Only the pinned job selects its check.
                    evidence = await check_job(self.service.composer, self.service.sandbox_uid,
                        dict(plugin=job["plugin"], job=job["check"], due=job["due"], zone=job["zone"]))
                except (OSError, EOFError, TimeoutError, ValueError):
                    evidence = {"status": "unverified"}
                outcome = {**outcome, "saved_result": evidence}
            # On recovery the stored observation wins, even if the underlying report changed.
            if observation not in log.observations and not await log.append("worker", observation, outcome):
                history = await log.history()
                if observation in log.dispositions:
                    return
                outcome = log.observations[observation]
            else:
                outcome = log.observations.get(observation, outcome)
            log.observations[observation] = outcome
            if occurrence and log.occurrence.get("silent") and log.occurrence["origin"] == request.event_id:
                await log.append("silent", observation, {"observation": observation})
                return
        # A committed handoff survives a lost setup reply or a host restart.
        for key in log.calls.keys() - log.results.keys():
            if log.calls[key]["name"] in ("prepare_view", "delegate"):
                queued = await task_queue.lookup(log, key)
                if queued is not None:
                    await log.append("result", key, {"accepted": True, "queued": queued})
                    history = await log.history()
        if log.calls.keys() != log.results.keys():
            # Only a task without confirmation could not itself have posted a reply.
            # Preserve uncertainty about the worker and never submit it again.
            missing = log.calls.keys() - log.results.keys()
            if len(missing) != 1 or not log.results.keys() <= log.calls.keys():
                raise RuntimeError("Reconcile interrupted action before replay")
            key = missing.pop()
            call = log.calls[key]
            # Drawing can follow completed research. Keep its evidence intact.
            if not _unconfirmed_delegation(call) or (log.results and call["name"] != "prepare_view"):
                raise RuntimeError("Reconcile interrupted action before replay")
            if not await log.append("result", key, {"uncertain": True, "interrupted_handoff": True}):
                raise RuntimeError("Handoff outcome changed during recovery")
            history = await log.history()
        if any(item.get("interrupted_handoff") for item in log.results.values()):
            log.remaining = min(log.remaining, 1)
        pending = False
        posted = False
        delegated = next((item for item in log.results.values() if item.get("accepted")), None)

        async def finish_reactions(reply_job_id=None):
            if occurrence:
                return
            for original in sources or (request,):
                try:
                    if reply_job_id is None:
                        await self.service.reactions.finish_silent(request=original, principal=self.principal)
                    else:
                        await self.service.reactions.apply_chat_completion(
                            request=original, principal=self.principal, reply_job_id=reply_job_id)
                except (EffectNotApplied, EffectUncertain, ReviewUnavailable, OSError, TimeoutError) as error:
                    await self.audit.record("slack_terminal_reaction_failed", json.dumps({
                        "event_id": original.event_id, "type": type(error).__name__}).encode())

        profiles = getattr(self.service, "plugin_profiles", None)
        active = getattr(self.service, "active_plugins", frozenset())
        panes = getattr(self.service, "view_panes", None)
        view = None

        async def rendered(key):
            nonlocal view
            view = None
            if not self.plugin_changed and not await self.profile_stale():
                view = await panes.from_render(log, key)
            if not view:
                return {"error": "Board unavailable"}
            if view.key not in panes.live:
                return  # The first card establishes access through reviewed Slack delivery.
            change, view = view, None
            if not await panes.update(change, log):
                return {"error": "Board change was not applied"}
            if await self.profile_stale():
                await panes.revoke(change.key)
                return {"error": "Board unavailable"}
            return {"board_updated": True}

        if panes:
            log.on_render = rendered

        async def post(key, content):
            nonlocal posted, view
            if view and (self.plugin_changed or await self.profile_stale()):
                view = None
            options = {"view": view, "view_log": log} if view else {}
            async with panes.updating(view) if view else nullcontext():
                receipt = await self.deliver(request, key, content, deadline=turn_timeout.when(), **options)
            posted = True
            if receipt.get("delivery_failed"):
                await log.append("undelivered", key, {**receipt, "observation": observation})
                return receipt
            await log.append("maple", key, {**receipt, "observation": observation})
            await finish_reactions(str(uuid.uuid5(uuid.NAMESPACE_URL, source + ":" + key)))
            return {"delivered": True, "fidelity": receipt["fidelity"]}

        async def confirm(key, result, confirmation):
            nonlocal posted
            if confirmation and not posted and not result.get("cancellation_received") and (
                    result.get("scheduled") or result.get("accepted")):
                try:
                    result.update(await post(key, confirmation))
                except (Exception, asyncio.CancelledError) as error:
                    # The action was accepted. Only the setup reply is uncertain.
                    result.update(delivery_failed=True, uncertain=True, reason=type(error).__name__)
                    if isinstance(error, asyncio.CancelledError):
                        await log.finish(key, result)
                        raise
                    posted = True
                    await log.append("undelivered", key, {**result, "observation": observation})
            return result

        plugins = getattr(self.service, "calendar_plugins", ())
        feeds = {}
        warning = {}
        if plugins:
            try:
                feeds = await asyncio.to_thread(snapshots)
            except (ValueError, OSError):
                warning = {"warning": "Reference calendar updates are unavailable."}

        web = getattr(self.service, "web_reader", None)

        async def effect(key, name, args):
            nonlocal posted, delegated, pending
            args = dict(args)
            confirmation = args.pop("confirmation", None)
            if web is not None and name == "web_search":
                return await web.chat(request.event_id, "search", args["query"])
            if web is not None and name == "web_read":
                return await web.chat(request.event_id, "fetch", args["url"])
            if name == "image" or (name == "say" and args.get("attachment")):
                if posted or any(c["name"] == name and k != key and k in log.results
                                 and log.results[k].get("uncertain") for k, c in log.calls.items()):
                    return {"error": "Check the existing delivery before retrying."}
                if name == "image":
                    from .image_action import share_image
                    result = await share_image(self.service, request, self.principal, key, args, parts)
                else:
                    result = await self.share_generated(request, key)
                if result.get("delivered"):
                    posted = True
                    await log.append("maple", key, {**result, "observation": observation})
                    await finish_reactions(str(uuid.uuid5(uuid.NAMESPACE_URL, source + ":" + key)))
                return result
            if name == "inspect_maple":
                return await asyncio.to_thread(self.source.inspect, **args)
            if name == "release":
                return await self.upgrades.invoke(self.principal, request, **args)
            if name == "plugins":
                result = await manage(log, profiles, active, self.installed, **args)
                if result.get("changed"):
                    self.plugin_changed = True
                    revoke = getattr(self.service, "revoke_plugin_panes", None)
                    if revoke and args["action"] == "disable":
                        await revoke(self.principal)
                return result
            if name.startswith("calendar_"):
                if feeds and name in ("calendar_query", "calendar_list"):
                    try:
                        await publish(log, feeds, plugins)
                    except (ValueError, OSError, TypeError, AttributeError, KeyError, OverflowError):
                        warning.update(warning="Reference calendars could not refresh. Their dates may be stale.")
                result = await calendar_action(log, key, name, args, self.zone)
                return {**result, **warning}
            if name == "jobs":
                return await jobs(log, **args)
            if name == "history":
                return await log.activity(self.zone, **args)
            if name == "stop_all":
                if occurrence or outcome is not None:
                    return {"error": "Only a current user request can stop all work."}
                return await self.stop_pending(log, key)
            if name == "steer" and "job" in args:
                return await steer_job(log, args)
            if log.occurrence.get("attempt") and name == "delegate" and not args.get("retry"):
                return {"error": "Report this result or use a bounded retry for temporary failure."}
            if "cron" in args or "delay_seconds" in args or "event" in args:
                if occurrence:
                    if name != "delegate" or "event" in args:
                        return {"error": "Use jobs to check the existing schedule."}
                    origin = ActionLog(self.receipts, request, self.principal, self.audit)
                    result = await continue_job(origin, occurrence, args, self.zone)
                else:
                    result = await register(log, key, name, args, self.zone)
                return await confirm(key, result, confirmation)
            if name == "say":
                if posted:
                    return {"error": "A reply was already sent in this turn"}
                if args.get("silent"):
                    if view:
                        return await post(key, view.report["title"][:1024])
                    posted = True
                    await log.append("silent", key, {"observation": observation})
                    await finish_reactions()
                    return {"silent": True}
                return await post(key, args["content"])
            if name == "wait":
                if delegated and outcome is None:
                    return {**delegated, "waiting_for_worker": True}
                if outcome is None and any(r.get("scheduled") for r in log.results.values()):
                    return {"applied": True, "waiting_for_schedule": True}
                if not self.turns and outcome is None:
                    pending = True
                return {"pending": pending}
            if name == "prepare_view":
                if not event.get("live_view") or delegated is not prior_dispatch or self.plugin_changed:
                    return {"error": "Live drawing unavailable or already forwarded"}
            elif delegated:
                return {"error": "Already forwarded"}
            if not self.started and name in ("delegate", "prepare_view"):
                queued = await task_queue.enqueue(log, key, name, args)
                if queued is None:
                    return {"error": "Work was stopped before admission."}
                pending = False
                delegated = {"accepted": True, "queued": queued}
                if name == "prepare_view":
                    return {**delegated, "waiting_for_worker": True}
                return await confirm(key, delegated, confirmation)

            finish = self.drawing(log, request, args["brief"]) if name == "prepare_view" else None
            try:
                result = await self.forward(request, name, args, log, key, parts)
                if finish and result.get("accepted"):
                    self.drawings[result["turn"]] = finish
                    finish = None
            finally:
                if finish:
                    finish()
            if result.get("accepted"):
                turn = result["turn"]
                if name == "steer" and turn in self.drawings:
                    self.drawings.pop(turn)()
                    if updated := self.drawing(log, request, args["change"]):
                        self.drawings[turn] = updated
                pending = False
                delegated = result
                if name == "prepare_view":
                    return {**result, "waiting_for_worker": True}
            return await confirm(key, result, confirmation)

        event = {"zone": self.zone, "installed": self.installed, "source": request.event_id,
                 "text": request.text, "active_worker": bool(self.turns) and outcome is None,
                 "history": [row for row in history if row["source"] != source or "user" not in row],
                 "worker": outcome, "scheduled_occurrence": bool(occurrence), "kanban": await log.kanban()}
        if outcome is not None and self.session and not occurrence and allowed_types():
            event["outgoing"] = True
        if getattr(self.service, "image_alias", None) and web and not occurrence:
            event["images"] = True
        prior_dispatch = delegated
        if (panes and self.view_model and not occurrence and log.remaining > 1
                and _drawing_available(log, outcome, self.turns, self.drawings)):
            event["live_view"] = True
        parts = ()
        if self.attachment_token and not occurrence and outcome is None:
            parts = await originals(request, log, self.attachment_token)
            if parts:
                event["attachments"] = parts
        if web is not None:
            event["web"] = True
        if panes:
            event["view_pane"] = True
            if self.view_model and not occurrence and not self.plugin_changed:
                event["current_board"] = await view_history.latest(self.receipts, log.scope, description_only=True)
        if occurrence:
            event["scheduled_work"] = log.occurrence
            if log.occurrence.get("plugin") and log.occurrence["origin"] == request.event_id:
                event["text"] = log.occurrence["task"]
        if feeds:
            event["reference_calendars"] = [
                item["title"] for plugin in plugins for item in feeds.get(plugin, [])
                if isinstance(item, dict) and isinstance(item.get("title"), str)]
        if self.source and not occurrence:
            event["running_build"] = self.source.version
        if self.upgrades and outcome is None and not occurrence:
            event["releases"] = True
        if outcome is None and not occurrence:
            event["plugin_access"] = sorted(profiles.optional) if profiles else []
        async with asyncio.timeout(180) as turn_timeout:
            while not self.service.composer.exists():
                await asyncio.sleep(.05)
            try:
                if "attachments" in event:
                    if len(json.dumps([event, log.remaining], ensure_ascii=False).encode()) > MAX_FRAME:
                        event.pop("attachments")
                        event["worker_files"] = any(p["type"] != "input_text" for p in parts)
                    else:
                        self.service.attachment_inputs[source] = event["attachments"]
                await run_turn(self.service.composer, self.service.sandbox_uid, event, log, effect,
                               **getattr(self.service, "chat_route", {}))
            except SubscriptionLimit:
                # Worker outcomes and any prior actions retain normal reconciliation.
                if outcome is not None or occurrence or log.calls:
                    raise
                await log.append("subscription_limit", source, {})
                return False
            finally:
                if "attachments" in event:
                    self.service.attachment_inputs.pop(source, None)
        if pending:
            await log.append("pending", source, {})

    async def recover(self, request, saved):
        inbox = self.service.event_collector.inbox
        observation = bytes(saved["event_id"]).decode("utf8","surrogatepass")
        item = await inbox.get_pending(observation)
        if item is None:
            return
        event = item["event"]
        if event["type"] != "turn/completed" or event["turn_id"] != saved["turn"]:
            raise ValueError("Pending worker outcome changed")
        answer = await inbox.saved_answer(saved["turn"])
        await self.process(request, outcome={"turn": event, "answer": answer},
                           observation=observation, occurrence=saved["occurrence"])
        await inbox.processed(observation)

    async def poll(self):
        if not self.started:
            return
        inbox = self.service.event_collector.inbox
        for item in await inbox.pending():
            event = item["event"]
            turn = event.get("turn_id")
            sources = self.turns.get(turn)
            if sources and event["type"] == "final_answer":
                self.requests[turn] = event
            if sources and event["type"] == "turn/completed":
                # Compose once for the latest correction. Retire every receipt on this turn.
                request = next(reversed(sources.values()))
                try:
                    outcome = {"turn": event, "answer": self.requests.get(turn)}
                    if turn in self.superseded:
                        log = ActionLog(self.receipts, request, self.principal, self.audit)
                        await log.append("worker", item["id"], outcome)
                    else:
                        await self.process(request, outcome=outcome, observation=item["id"],
                                           occurrence=self.occurrences.get(turn),
                                           sources=tuple(reversed(sources.values())))
                except Exception as error:
                    attempts = self.retries.get(turn, 0) + 1
                    self.retries[turn] = attempts
                    await self.audit.record("worker_result_retry" if attempts < 4 else "worker_result_unresolved",
                                            json.dumps({"source": request.event_id, "observation": item["id"],
                                                        "attempt": attempts, "error": type(error).__name__}).encode())
                    if attempts < 4:
                        return  # Keep completion pending and retain the original answer.
                if finish := self.drawings.pop(turn, None):
                    finish()
                self.superseded.discard(turn)
                self.occurrences.pop(turn, None)
                self.requests.pop(turn, None)
                self.retries.pop(turn, None)
                self.turns.pop(turn, None)
            await inbox.processed(item["id"])
