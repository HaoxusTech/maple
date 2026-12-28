"""Slack identity, pause and native terminal control. Chat dispatch is absent."""

import asyncio
import json

from .agent import ControlRefused
from .receipt_storage import receipt_call


class DeliveryUnavailable(RuntimeError):
    """A delivery was not confirmed and must remain eligible for retry."""


class SlackDelivery:
    """Retain identity and pause controls for one principal."""

    def __init__(self, receipts, audit, verify, worker, *, team_id, bot_id, principal, session_ledger=None,
                 native_sessions=None):
        if (not callable(getattr(audit, "record", None)) or not callable(verify)
                or not callable(getattr(receipts,'confirm_control',None))
                or not callable(getattr(receipts,'message_id',None))
                or not callable(getattr(receipts,'delivery_paused',None))
                or not callable(getattr(receipts,'set_delivery_paused',None))):
            raise ValueError("A trusted audit writer, identity verifier and control receipt store are required")
        if not isinstance(principal, str) or not principal:
            raise ValueError("A configured principal is required")
        if hasattr(verify, 'principal') and verify.principal != principal:
            raise ValueError('A worker requires its own configured identity verifier')
        if getattr(receipts,'requires_native_sessions',False) and native_sessions is None:
            raise ValueError('Scoped receipts require the native session mapping')
        if (session_ledger is not None and (getattr(session_ledger,'audit',None) is not audit
                or getattr(session_ledger,'principal',None)!=principal
                or native_sessions is None or getattr(session_ledger,'native_sessions',None) is not native_sessions
                or not callable(getattr(session_ledger,'record_user_message',None)))):
            raise ValueError('Session ledger must share the trusted audit, principal and native-session mapping')
        if native_sessions is not None and (not callable(getattr(native_sessions,'bind',None))
                or not callable(getattr(verify,'resolve',None))
                or not callable(getattr(worker,'session_identity',None))):
            raise ValueError('Native session binding requires verified email and worker identity')
        self.receipts, self.audit, self.verify, self.worker = receipts, audit, verify, worker
        self.session_ledger=session_ledger
        self.native_sessions=native_sessions
        self.team_id, self.bot_id, self.principal = team_id, bot_id, principal
        self.lock = asyncio.Lock()
        self.failed = False
        self.paused = False
        self._resume_wake = None
        self._submission_notify = None
        self.acknowledgements=None
        self._terminal_locks=set(); self._terminal_epoch=0

    def set_submission_notify(self, notify):
        """Notify the independent status indicator after a bound submission."""
        if self._submission_notify is not None or not callable(notify):
            raise ValueError('A single submission notification is required')
        self._submission_notify = notify

    def set_resume_wake(self,wake):
        """Wake the shared sender after its own delivery is resumed."""
        if self._resume_wake is not None or not callable(wake):
            raise ValueError('A single shared-delivery wake is required')
        self._resume_wake=wake

    async def pause(self):
        """Fence this delivery owner after its current submission returns.

        Slack intake remains active. A completed submission can still have an
        active native turn or an uncertain outcome; callers must reconcile both.
        The pause survives receipt-owner replacement and refuses new terminal
        admissions using this owner. It does not fence an existing terminal,
        an already accepted native turn, other effect paths, or legacy owners.
        """
        async with self.lock:
            if self.failed: raise DeliveryUnavailable('Receipt or audit state is uncertain')
            try:
                if self.paused: return
                self.paused = True
                await receipt_call(self.receipts.set_delivery_paused,True)
                await self.audit.record('slack_delivery_paused',json.dumps({'principal':self.principal}).encode())
            except BaseException:
                self.failed = True
                raise

    async def resume(self):
        """Reopen this delivery owner only after the resume request is audited."""
        async with self.lock:
            if self.failed: raise DeliveryUnavailable('Receipt or audit state is uncertain')
            try:
                if not self.paused and not await receipt_call(self.receipts.delivery_paused): return
                await self.audit.record('slack_delivery_resume_requested',json.dumps({'principal':self.principal}).encode())
                await receipt_call(self.receipts.set_delivery_paused,False)
            except BaseException:
                self.failed = True
                raise
            self.paused = False
            if self._resume_wake is not None: self._resume_wake()

    async def pause_status(self):
        """Report only this owner's message-submission pause, not native idleness."""
        async with self.lock:
            if self.failed: raise DeliveryUnavailable('Receipt or audit state is uncertain')
            try:
                stored=await receipt_call(self.receipts.delivery_paused)
            except BaseException:
                self.failed=True
                raise
            return self.paused or stored

    async def reserve_terminal(self,terminal_lock):
        """Admit one terminal before pause or refuse it after this owner pauses."""
        if not isinstance(terminal_lock,asyncio.Lock): raise ValueError('A terminal lock is required')
        async with self.lock:
            if self.failed: raise DeliveryUnavailable('Receipt or audit state is uncertain')
            try:
                if self.paused or await receipt_call(self.receipts.delivery_paused): return 'paused'
                if terminal_lock.locked(): return 'busy'
                await terminal_lock.acquire()
                self._terminal_locks={lock for lock in self._terminal_locks if lock.locked()}
                self._terminal_locks.add(terminal_lock)
                self._terminal_epoch+=1
                return 'admitted'
            except BaseException:
                self.failed=True
                raise

    async def terminal_admission_status(self,terminal_lock):
        """Observe this owner's pause and terminal reservation in one lock."""
        if terminal_lock is not None and not isinstance(terminal_lock,asyncio.Lock):
            raise ValueError('A terminal lock or None is required')
        async with self.lock:
            if self.failed: raise DeliveryUnavailable('Receipt or audit state is uncertain')
            try:
                paused=self.paused or await receipt_call(self.receipts.delivery_paused)
                return {'paused':paused,'terminal_active':None if terminal_lock is None else terminal_lock.locked()}
            except BaseException:
                self.failed=True
                raise

    async def _control(self, request, operation, principal, attempt, correlation):
        """Audit and attempt a verified local native control, retaining uncertainty."""
        await self.audit.record('worker_control_request', json.dumps({
            'event_id':request.event_id, 'attempt':attempt, 'correlation':correlation,
            'principal':principal, 'command':request.command or request.text, 'text':request.text,
            'operation':operation}, ensure_ascii=True, allow_nan=False).encode('utf-8'))
        try:
            if operation == 'clear' and self.native_sessions is not None:
                raise ControlRefused('Clearing a persistent session from Slack is not available yet.')
            result = await self.worker.control(operation, correlation)
            if not isinstance(result, str) or not result:
                raise DeliveryUnavailable('Native control result was not confirmed')
        except ControlRefused as error:
            status, result = 'refused', str(error)
            await self.audit.record('worker_control_refused', json.dumps({
                'event_id':request.event_id, 'attempt':attempt, 'correlation':correlation,
                'reason':result}, ensure_ascii=True, allow_nan=False).encode('utf-8'))
        except Exception as error:
            await self.audit.record('worker_control_failure', json.dumps({
                'event_id':request.event_id, 'attempt':attempt, 'correlation':correlation,
                'type':type(error).__name__, 'message':str(error)}, ensure_ascii=True).encode('utf-8'))
            raise
        else:
            status = 'completed'
            await self.audit.record('worker_control_result', json.dumps({
                'event_id':request.event_id, 'attempt':attempt, 'correlation':correlation,
                'result':result}, ensure_ascii=True, allow_nan=False).encode('utf-8'))
        try:
            await receipt_call(self.receipts.confirm_control,request.event_id,attempt,
                principal=principal,operation=operation,correlation=correlation,status=status,result=result)
        except BaseException:
            self.failed = True
            raise
        return True
