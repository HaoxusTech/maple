"""Acknowledge a verified Slack message before routing it."""

import asyncio
from collections import OrderedDict
import json

from .receipt_storage import payload_digest, receipt_call
from .slack_ingress import InvalidIngress


ROUTING_WAIT_SECONDS = 1
REACTION_ATTEMPT_SECONDS = 10
REACTION_MAX_ATTEMPTS = 4
RECEIPT_REACTION_CONCURRENCY = 4


class SlackReceiptAcknowledgements:
    """Bounded background consumers shared by intake and routing."""

    def __init__(self, receipts, identity, reactions, audit, *, queue_limit=200):
        self.receipts = receipts
        self.identity = identity
        self.reactions = reactions
        self.audit = audit
        self.pending = {}
        self.finished = OrderedDict()
        if type(queue_limit) is not int or queue_limit < 1:
            raise ValueError("The receipt acknowledgement queue must be bounded")
        self.queue = asyncio.Queue(maxsize=queue_limit)
        self.overflow_count = 0

    def offer(self, request, *, received_at=None):
        """Queue an accepted human message without delaying Socket Mode."""
        event_id = request.event_id
        if request.command is not None or event_id in self.pending or event_id in self.finished:
            return True
        if len(self.pending) >= self.queue.maxsize:
            self.overflow_count += 1
            self._remember_finished(event_id)
            return False
        if received_at is None:
            received_at = asyncio.get_running_loop().time()
        deadline = received_at + ROUTING_WAIT_SECONDS
        self.pending[event_id] = (asyncio.Event(), deadline)
        self.queue.put_nowait((request, 0))
        return True

    async def before_routing(self, request):
        # Pending receipts recovered after restart can reach routing first.
        self.offer(request)
        pending = self.pending.get(request.event_id)
        if pending is not None:
            completion, deadline = pending
            try:
                async with asyncio.timeout_at(deadline):
                    await completion.wait()
            except TimeoutError:
                # An optional Slack status can't hold up the stored request.
                pass

    def _remember_finished(self, event_id):
        self.finished[event_id] = None
        if len(self.finished) > 4096:
            self.finished.popitem(last=False)

    async def run(self):
        async with asyncio.TaskGroup() as consumers:
            for _ in range(RECEIPT_REACTION_CONCURRENCY):
                consumers.create_task(self._consume())

    async def _consume(self):
        while True:
            request, attempt = await self.queue.get()
            event_id = request.event_id
            completion, _ = self.pending[event_id]
            budget = REACTION_ATTEMPT_SECONDS
            retry = False
            try:
                async with asyncio.timeout(budget) as attempt_timeout:
                    principal = await self.identity(request)

                    async def still_eligible():
                        retained = await receipt_call(self.receipts.retained_request, event_id)
                        return payload_digest(retained["raw_frame"]) == payload_digest(request.raw_envelope)

                    await self.reactions.apply_receipt(request=request, principal=principal,
                                                       still_eligible=still_eligible)
            except TimeoutError:
                retry = attempt_timeout.expired() and attempt + 1 < REACTION_MAX_ATTEMPTS
                await self.audit.record("slack_receipt_reaction_timeout", json.dumps({
                    "event_id": event_id, "attempt": attempt + 1,
                    "timeout_seconds": budget, "retry": retry}).encode())
            except InvalidIngress:
                await self.audit.record("slack_receipt_reaction_refused",
                                        json.dumps({"event_id": event_id}).encode())
            except Exception as error:
                await self.audit.record("slack_receipt_reaction_error", json.dumps({
                    "event_id": event_id, "type": type(error).__name__}).encode())
            finally:
                completion.set()
            if retry:
                # Pending jobs reserve room for a retry even when intake is full.
                self.queue.put_nowait((request, attempt + 1))
            else:
                self._remember_finished(event_id)
                self.pending.pop(event_id)
            if self.overflow_count:
                skipped, self.overflow_count = self.overflow_count, 0
                await self.audit.record("slack_receipt_reaction_queue_full",
                                        json.dumps({"skipped": skipped}).encode())
