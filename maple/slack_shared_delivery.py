"""Admit verified Slack threads independently of native worker capacity."""

import asyncio
from datetime import datetime, timezone
import json
import math
import os
import re

from .action_log import quiet_requests
from .calendar_feeds import refresh_subscribers, snapshots
from .scheduled_actions import PAGE_SIZE, due_actions
from .agent import ControlRefused
from .audit_latch import AuditLatch
from .collector_health import WorkerEventSourceLost
from .native_user_sessions import SlackConversation
from .plugin_manifest import valid_plugin_id
from .receipt_storage import SLACK_DELIVERY_ATTEMPTS, ReceiptConflict, receipt_call
from .slack_delivery import DeliveryUnavailable
from .slack_ingress import extract
from .worker_slots import DEFAULT_CW
from .thread_turn import ThreadTurn
from . import plugin_jobs


DEFAULT_MW = 7


class _ChatSlots(asyncio.Semaphore):
    """Wake the receipt pump once when a previously full pool has space."""

    wake_when_available = None

    def release(self):
        super().release()
        if self.wake_when_available is not None and not self.locked():
            wake, self.wake_when_available = self.wake_when_available, None
            wake()


class SharedSlackDelivery:
    """Retain shared pause, profile and idle conversation controls."""

    def __init__(self,receipts,audit,identity,native_sessions,factory,*,team_id,bot_id,retry_delay=1.0,worker_limit=DEFAULT_CW,
                 acknowledgements=None,chat_limit=DEFAULT_MW,remove_conversation_volume=None,
                 installed_modules=(),plugin_manifest=(),):
        if (not isinstance(audit,AuditLatch) or getattr(identity,'audit',None) is not audit
                or getattr(identity,'principal',False) is not None
                or getattr(identity,'team_id',None)!=team_id or getattr(identity,'bot_id',None)!=bot_id
                or getattr(receipts,'team_id',None)!=team_id or getattr(receipts,'bot_id',None)!=bot_id
                or getattr(receipts,'user_id',False) is not None
                or not callable(getattr(receipts,'scope',None)) or not callable(getattr(receipts,'pending',None))
                or not callable(getattr(receipts,'resume_page',None))
                or not callable(getattr(receipts,'delivery_paused',None))
                or not callable(getattr(receipts,'set_delivery_paused',None))
                or not callable(getattr(identity,'resolve',None)) or not callable(getattr(native_sessions,'reserve',None))
                or not callable(getattr(native_sessions,'bind',None)) or not callable(factory)
                or type(retry_delay) not in (int,float) or not math.isfinite(retry_delay) or retry_delay<=0):
            raise ValueError('Shared delivery requires one trusted intake, workspace identity and session mapping')
        if type(chat_limit) is not int or chat_limit<1:
            raise ValueError('MW must be a positive integer')
        if type(worker_limit) is not int or worker_limit < 1:
            raise ValueError('CW must be a positive integer')
        if any(not valid_plugin_id(name) for name in installed_modules):
            raise ValueError('Installed optional modules must have valid module names')
        self.chat_slots = _ChatSlots(chat_limit)
        # Timed calculations reserve one of CW. A single-worker deployment
        # shares its only slot. Fixed deliveries never acquire either semaphore.
        self.worker_slots = asyncio.Semaphore(max(1, worker_limit - 1))
        self.scheduled_worker_slots = self.worker_slots if worker_limit == 1 else asyncio.Semaphore(1)
        self.inflight = set()
        self.saved = []
        self.quiet = []
        self.due = []
        self.scheduled_active = set()
        self.cooldown = {}
        self.installed_modules=frozenset(installed_modules)
        self.plugin_manifest=dict(plugin_manifest)
        self.acknowledgements=acknowledgements
        self.receipts,self.audit,self.identity,self.native_sessions,self.factory=receipts,audit,identity,native_sessions,factory
        self.team_id,self.bot_id,self.retry_delay=team_id,bot_id,retry_delay
        self.thread_scoped=getattr(native_sessions,'thread_scoped',False) is True
        self.remove_conversation_volume=remove_conversation_volume
        self._expiring=set()
        self._switching=set()
        self.users={}; self.blocked=set(); self._wake=None
        self._error=None; self.closed=False; self.restored=False
        self._control_lock=asyncio.Lock()
        self._resume_after=('', '', '') if self.thread_scoped else 0

    @property
    def failed(self):
        return bool(self._error or self.audit.failed or getattr(self.receipts,'failed',False)
                    or getattr(self.native_sessions,'failed',False))

    def set_wake(self,wake):
        if self._wake is not None or not callable(wake): raise ValueError('A single coordinator wake is required')
        self._wake=wake

    async def deliver_next(self):
        """Admit independent roots in receipt order. Busy threads keep their own order."""
        if self.closed or await self.pause_status():
            return False
        pending = await self.receipts.pending(max_attempts=SLACK_DELIVERY_ATTEMPTS)
        regular = {source for source, _ in pending}
        work = [(row["source"], bytes(row["raw_frame"]), None, row) for row in self.saved]
        work.extend((source, raw, None, None) for source, raw in pending + self.quiet)
        work.extend((job["source"], bytes(job["raw_frame"]), job, None) for job in self.due)
        for source, raw, job, saved in work:
            request = extract(raw, team_id=self.team_id, bot_id=self.bot_id)
            if request is None or not request.thread_ts:
                continue
            if self.cooldown.get(source, 0) > asyncio.get_running_loop().time():
                continue
            conversation = SlackConversation(request.channel_id, request.thread_ts)
            key = request.user_id, conversation
            if key in self.users:
                entry = self.users[key]
                entry["wake"].set()
                if (job and job["payload"]["action"] == "say" and entry.get("turn")
                        and "say" not in self.scheduled_active):
                    self.scheduled_active.add("say")
                    entry["fixed"] = asyncio.create_task(self._deliver_fixed(entry["turn"], request, job))
                continue
            if source in self.inflight or key in self._expiring or key in self.blocked or request.user_id in self._switching:
                continue
            borrowed = False
            if job:
                lane = job["payload"]["action"]
                if lane not in self.scheduled_active:
                    self.scheduled_active.add(lane)
                elif (lane == "delegate" and self.worker_slots is not self.scheduled_worker_slots
                      and not self.worker_slots.locked()):
                    # Reserve before starting a runtime so a page of due jobs cannot overbook CW.
                    await self.worker_slots.acquire()
                    borrowed = True
                else:
                    continue
            else:
                if self.chat_slots.locked():
                    self.chat_slots.wake_when_available = self._wake
                    continue
                await self.chat_slots.acquire()
            entry = {"delivery": None, "wake": asyncio.Event(), "retro": source not in regular,
                     "job":job, "borrowed":borrowed, "saved":saved}
            self.users[key] = entry
            self.inflight.add(source)
            entry["task"] = asyncio.create_task(self._serve_thread(key, request, entry))
        return False

    async def _deliver_fixed(self, turn, request, job):
        """Use the live sender without waiting for the conversation or entering its worker."""
        try:
            principal, _ = await self.identity.resolve_chat(request)
            if principal != turn.principal or principal != job["principal"]:
                raise DeliveryUnavailable("The scheduled owner changed")
            if not await turn.receipts.delivery_paused():
                await turn.scheduled(request, job)
        except Exception as error:
            await self._record("scheduled_delivery_failure", user_id=request.user_id, error=error)
        finally:
            self.scheduled_active.discard("say")
            self.due = [row for row in self.due if row["sequence"] != job["sequence"]]
            self._wake()

    async def _handle_message(self, turn, request, *, verified):
        if self.acknowledgements:
            await self.acknowledgements.before_routing(request)
        async with turn.delivery.lock:
            receipts = turn.receipts
            if await receipts.delivery_paused():
                return
            attempt = await receipts.begin(request.event_id, max_attempts=SLACK_DELIVERY_ATTEMPTS)
            try:
                if not verified and (await self.identity.resolve(request))[0] != turn.principal:
                    raise DeliveryUnavailable("The verified principal changed")
                result = await turn.process(request)
            except Exception:
                await receipts.uncertain(request.event_id, attempt)
                raise
            if result is False:
                await receipts.uncertain(request.event_id, attempt)
                await turn.service.reactions.fail_receipt(request=request, principal=turn.principal)
                return
            await receipts.confirm(request.event_id, attempt)
            if self.plugin_manifest:
                try:
                    await plugin_jobs.sync(self, request, turn.principal, turn.zone)
                except Exception as error:
                    await self._record("plugin_sync_failed", user_id=request.user_id, error=error)

    async def _serve_thread(self, key, request, entry):
        user_id, conversation = key
        turn = service_task = None
        if entry["job"]:
            chat_slots = asyncio.Semaphore(0)
            worker_slots = self.worker_slots if entry["borrowed"] else self.scheduled_worker_slots
        else:
            chat_slots, worker_slots = self.chat_slots, self.worker_slots
        admitted = True
        stop = asyncio.Event()
        source = request.event_id
        try:
            saved = entry.get("saved")
            if self.acknowledgements and not entry["job"] and not saved:
                await self.acknowledgements.before_routing(request)
            principal, zone = await self.identity.resolve_chat(request)
            if saved and (saved["principal"] != principal or request.event_id != saved["source"]
                          or user_id != saved["person"]):
                self.saved.remove(saved)
                raise DeliveryUnavailable("Saved reply owner changed")
            if entry["job"] and entry["job"]["principal"] != principal:
                raise DeliveryUnavailable("The scheduled owner changed")
            receipts = self.receipts.scope(principal=principal, user_id=user_id, conversation=conversation)
            native = await self.native_sessions.reserve_conversation(
                email=principal, team_id=self.team_id, user_id=user_id, conversation=conversation,
                origin_event_id=source)
            runtime = await self.factory(scope=receipts, principal=principal, user_id=user_id,
                                         native_thread=native, defer_worker=True)
            ready = asyncio.Event()
            service_task = asyncio.create_task(runtime.run(stop, ready=ready, shared_intake=True))
            async with asyncio.timeout(60):
                while not ready.is_set():
                    if service_task.done():
                        await service_task
                        raise RuntimeError("User runtime stopped at startup")
                    await asyncio.sleep(.05)
            turn = ThreadTurn(runtime.slack, runtime, worker_slots, chat_slots, zone=zone,
                              installed=self.installed_modules, worker_reserved=entry["borrowed"])
            turn.attachment_token = getattr(self.identity, "token", None)
            turn.upgrades = getattr(self, "upgrades", None)
            entry["turn"] = turn
            entry["delivery"] = turn.delivery
            if saved:
                async with turn.delivery.lock:
                    if not await receipts.delivery_paused():
                        # One admission per boot. On failure the inbox retains
                        # the unprocessed completion for reconciliation.
                        self.saved.remove(saved)
                        await turn.recover(request, saved)
                if not turn.turns:
                    return
                chat_slots.release()
                admitted = False
                request = None
            elif entry["job"]:
                async with turn.delivery.lock:
                    if not await receipts.delivery_paused():
                        plugin = entry["job"]["payload"].get("plugin")
                        if plugin:
                            enabled = await plugin_jobs.active(self, receipts)
                            definition = self.plugin_manifest.get((plugin, entry["job"]["payload"]["job_id"]))
                            if plugin not in enabled or definition != entry["job"]["payload"]["definition"]:
                                await plugin_jobs.sync(self, request, principal, zone)
                                return
                        await turn.scheduled(request,entry["job"])
                chat_slots.release()
                admitted = False
                if not turn.turns:
                    return
                request = None
            elif entry["retro"]:
                async with turn.delivery.lock:
                    if not await receipts.delivery_paused() and not await receipts.pending():
                        if source in {key for key, _ in await quiet_requests(receipts)}:
                            await turn.retrospective(request)
                chat_slots.release()
                admitted = False
                request = None
            while True:
                if service_task.done():
                    await service_task
                    raise RuntimeError("User runtime stopped during a request")
                if request is not None:
                    if not admitted:
                        await chat_slots.acquire()
                        admitted = True
                    # Another thread may have changed this account during work or admission.
                    # Leave the receipt pending for a new runtime once the worker is idle.
                    if not turn.turns and await turn.profile_stale():
                        break
                    try:
                        await self._handle_message(turn, request, verified=request.event_id == source)
                    except Exception as error:
                        if not turn.turns:
                            raise
                        # A failure in a follow-up cannot own worker teardown.
                        await self._record("chat_failure", user_id=user_id, error=error)
                        await asyncio.sleep(self.retry_delay)
                    chat_slots.release()
                    admitted = False
                    self._wake()
                if turn.plugin_changed and not turn.turns:
                    break  # Reopen queued messages with the newly selected profile.
                entry["wake"].clear()
                paused = await receipts.delivery_paused()
                pending = [] if paused else await receipts.pending(max_attempts=SLACK_DELIVERY_ATTEMPTS)
                request = extract(pending[0][1], team_id=self.team_id, bot_id=self.bot_id) if pending else None
                if request is not None:
                    continue
                if not turn.turns:
                    break
                async with chat_slots:
                    await turn.poll()
                if turn.turns:
                    try:
                        await asyncio.wait_for(entry["wake"].wait(), .35)
                    except TimeoutError:
                        pass
        except Exception as error:
            await self._record("thread_failure", user_id=user_id, error=error)
            loop = asyncio.get_running_loop()
            self.cooldown[source] = loop.time() + self.retry_delay
            loop.call_later(self.retry_delay, self.cooldown.pop, source, None)
            loop.call_later(self.retry_delay, self._wake)
        finally:
            entry["turn"] = None
            if entry.get("fixed"):
                await asyncio.shield(entry["fixed"])
            stop.set()
            try:
                if service_task is not None:
                    failure, = await asyncio.gather(service_task, return_exceptions=True)
                    await self.factory.release(user_id, conversation=conversation)
                    # Only a lost worker connection is safe to reopen automatically.
                    # Ordinary message errors leave a healthy service and retry normally.
                    if receipts.failed or (isinstance(failure, Exception)
                                           and not isinstance(failure, WorkerEventSourceLost)):
                        self.blocked.add(key)
                        await self.audit.record("thread_runtime_blocked", json.dumps({
                            "user_id": user_id, "source": source, "receipt_failure": receipts.failed,
                            "error": type(failure).__name__ if isinstance(failure, Exception) else None}).encode())
            except Exception as error:
                self._error = error
                self.blocked.add(key)
            else:
                if entry["borrowed"] or (turn is not None and turn.started):
                    worker_slots.release()
            if admitted:
                chat_slots.release()
            self.users.pop(key, None)
            self.inflight.discard(source)
            self.quiet = [pair for pair in self.quiet if pair[0] != source]
            if entry["job"]:
                if not entry["borrowed"]:
                    self.scheduled_active.discard(entry["job"]["payload"]["action"])
                self.due = [job for job in self.due if job["sequence"] != entry["job"]["sequence"]]
            self._wake()

    async def pause(self):
        """Fence new submissions and wait for already-admitted submissions."""
        async with self._control_lock:
            if self.closed or self.failed: raise DeliveryUnavailable('Shared Slack delivery is unavailable')
            try:
                await self.audit.record('shared_slack_pause_requested',json.dumps({'team_id':self.team_id}).encode())
                await receipt_call(self.receipts.set_delivery_paused,True)
                # Any delivery that read the old state is already registered
                # and holds its own lock. Later deliveries observe the pause.
                deliveries=[entry['delivery'] for entry in self.users.values() if entry['delivery'] is not None]
                for active in list(self.users.values()):
                    if active.get("fixed"):
                        await asyncio.shield(active["fixed"])
                for delivery in deliveries:
                    async with delivery.lock: pass
                await self.audit.record('shared_slack_paused',json.dumps({'team_id':self.team_id}).encode())
            except BaseException as error:
                self._error=error
                if self._wake is not None: self._wake()
                raise

    async def resume(self):
        """Reopen global delivery and wake all retained per-user work."""
        async with self._control_lock:
            if self.closed or self.failed: raise DeliveryUnavailable('Shared Slack delivery is unavailable')
            try:
                await self.audit.record('shared_slack_resume_requested',json.dumps({'team_id':self.team_id}).encode())
                await receipt_call(self.receipts.set_delivery_paused,False)
                for entry in self.users.values(): entry['wake'].set()
                if self._wake is not None: self._wake()
            except BaseException as error:
                self._error=error
                if self._wake is not None: self._wake()
                raise

    async def pause_status(self):
        """Report the shared submission stop, not native or terminal idleness."""
        async with self._control_lock:
            if self.closed or self.failed: raise DeliveryUnavailable('Shared Slack delivery is unavailable')
            try:
                return await receipt_call(self.receipts.delivery_paused)
            except BaseException as error:
                self._error=error
                if self._wake is not None: self._wake()
                raise

    async def terminal_admission_status(self,terminal_lock):
        if terminal_lock is not None: raise ValueError('Shared terminal activity is not available')
        return {'paused':await self.pause_status(),'terminal_active':None}

    async def _record(self,kind,*,user_id,error):
        await self.audit.record(kind,json.dumps({'user_id':user_id,'type':type(error).__name__},
                                                 ensure_ascii=True).encode())

    async def replace_user_profile(self, *, user_id, principal, manifest_sha256, stage_profile):
        """Verify a trusted profile for the user's next runtime without reopening sessions."""
        if not isinstance(manifest_sha256,str) or not re.fullmatch(r'[0-9a-f]{64}',manifest_sha256):
            raise ValueError('The expected approved profile digest is required')
        if not await self.native_sessions.has_identity(email=principal,team_id=self.team_id,user_id=user_id):
            raise ControlRefused('Unknown user profile')
        if (self.closed or self.failed or user_id in self._switching or
                any(key[0]==user_id for key in (*self.users,*self.blocked,*self._expiring))):
            raise ControlRefused('Finish active work before changing plugins.')
        self._switching.add(user_id)
        record = json.dumps(dict(user_id=user_id,principal=principal,manifest_sha256=manifest_sha256)).encode()
        try:
            await self.audit.record('shared_slack_profile_switch_requested',record)
            restore = await stage_profile(principal,manifest_sha256)
            try:
                if await self.factory.initial_modules_for(principal) is None:
                    raise ControlRefused('The selected profile could not be verified.')
                panes = getattr(self.factory, "view_panes", None)
                if panes:
                    await panes.revoke_owner(principal)
                await self.audit.record('shared_slack_profile_switch_confirmed',record)
            except BaseException:
                restore()
                await self.audit.record('shared_slack_profile_switch_restored',record)
                raise
            return {'manifest_sha256':manifest_sha256,'applies_to':'next_runtime'}
        finally:
            self._switching.discard(user_id)
            if self._wake:
                self._wake()

    async def terminal_delivery(self,interaction):
        raise DeliveryUnavailable("Slack worker dispatch is unavailable during the action reset")

    async def _expire_conversation(self, *, conversation, email, user_id, thread_id):
        async def remove():
            try:
                await self.remove_conversation_volume(principal=email,user_id=user_id,conversation=conversation)
            except (OSError, RuntimeError, ValueError) as error:
                await self._record('slack_native_session_expiry_deferred',user_id=user_id,error=error)
                return False
            return True

        expired=await self.native_sessions.expire_conversation(email=email,conversation=conversation,
            thread_id=thread_id,remove_volume=remove)
        if expired:
            await self.audit.record('slack_native_session_expired',json.dumps({
                'principal':email,'native_thread':thread_id,'conversation':conversation.storage_key}).encode())
        return expired

    async def maintain_conversation_sessions(self):
        """An expensive expiry sweep must not delay due work."""
        async with asyncio.TaskGroup() as tasks:
            tasks.create_task(self._sweep_sessions())
            tasks.create_task(self._wake_schedules())
            tasks.create_task(plugin_jobs.restore(self))

    async def _wake_schedules(self):
        cursor = ("", 0)
        current = {}
        previous_error = None
        while True:
            if os.environ.get("MAPLE_CALENDAR_FEEDS"):
                try:
                    feeds = await asyncio.to_thread(snapshots)
                    if feeds != current:
                        await refresh_subscribers(self, feeds)
                        current = feeds
                    previous_error = None
                except (ValueError, OSError, TypeError, AttributeError, KeyError, OverflowError) as exc:
                    if previous_error != type(exc):
                        await self.audit.record("calendar_snapshot_invalid", type(exc).__name__.encode())
                    previous_error = type(exc)
            self.due = await due_actions(self.receipts, datetime.now(timezone.utc), cursor)
            cursor = ((self.due[-1]["payload"]["due"], self.due[-1]["sequence"])
                      if len(self.due) == PAGE_SIZE else ("", 0))
            if self.due and self._wake:
                self._wake()
            await asyncio.sleep(1)

    async def _sweep_sessions(self):
        after=None
        while True:
            rows=await self.native_sessions.expired_conversations(team_id=self.team_id,after=after)
            for row in rows:
                conversation=SlackConversation(row['channel_id'],row['thread_ts'])
                key=row['user_id'],conversation
                if key in self.blocked or key[0] in self._switching:
                    continue
                entry=self.users.get(key)
                self._expiring.add(key)
                try:
                    if entry is not None:
                        continue
                    await self._expire_conversation(conversation=conversation,email=row['email'],
                        user_id=row['user_id'],thread_id=row['thread_id'])
                finally:
                    self._expiring.remove(key)
                    if self._wake is not None:
                        self._wake()
            if rows:
                after=tuple(rows[-1][field] for field in ('bound_at','email','channel_id','thread_ts'))
            else:
                after=None
                self.quiet = await quiet_requests(self.receipts)
                if self.quiet and self._wake:
                    self._wake()
                await asyncio.sleep(30)



    async def close(self):
        async with self._control_lock:
            self.closed=True
            tasks=[entry['task'] for entry in self.users.values()]
            for task in tasks: task.cancel()
            await asyncio.gather(*tasks,return_exceptions=True)
