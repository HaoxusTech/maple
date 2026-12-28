"""Coordinate injected Slack intake and retained-message worker delivery.

Callers must supply the actual trusted identity lookup, audit plane, isolated
worker transport and credential handling. This local coordinator does not
establish any of those boundaries or implement outbound Slack communication.
"""

import asyncio
import json
import math

from aiohttp import WSMsgType

from .slack_supervision import SocketSupervisor
from .agent import InputDeferred
from .slack_reply_service import require_chat_runtime


class _WakeIntake:
    def __init__(self, intake, wake, receipt_notify=None):
        self.client, self.intake, self.wake = intake.client, intake, wake
        self.receipt_notify = receipt_notify
        self.event_notify = None

    async def on_message(self, message, *, received_ns):
        request = await self.intake.on_message(message, received_ns=received_ns)
        if request is not None:
            if self.receipt_notify is not None:
                self.receipt_notify(request)
            self.wake.set()
        if self.event_notify is not None and message.type == WSMsgType.TEXT:
            # Intake recorded the frame and the outcome of any ACK attempt.
            await self.event_notify(message.data.encode('utf-8'))


class SlackCoordinator:
    """Supervise intake and deliver retained DMs for one configured session."""

    def __init__(self, intake, delivery, audit, *, retry_delay=1.0, receipt_notify=None):
        if (not callable(getattr(audit, "record", None)) or type(retry_delay) not in {int, float}
                or not math.isfinite(retry_delay) or retry_delay <= 0):
            raise ValueError("A trusted audit writer and positive retry delay are required")
        if receipt_notify is not None and not callable(receipt_notify):
            raise ValueError("Receipt notification must be callable")
        if intake.audit is not audit or delivery.audit is not audit or intake.receipts is not delivery.receipts:
            raise ValueError("Intake and delivery must share the same audit writer and receipts")
        self.delivery, self.audit, self.retry_delay = delivery, audit, retry_delay
        self.wake = asyncio.Event()
        if callable(getattr(delivery,'set_wake',None)):
            delivery.set_wake(self.wake.set)
        self.supervisor = SocketSupervisor(intake.client, _WakeIntake(intake, self.wake, receipt_notify))
        self.started = False

    def set_event_notify(self,notify):
        if self.started or self.supervisor.intake.event_notify is not None or not callable(notify):
            raise ValueError('A single event handler must be configured before startup')
        self.supervisor.intake.event_notify=notify

    async def _deliver(self):
        # Revisit retained and uncertain work on startup, even if Slack does
        # not redeliver a frame after reconnect.
        self.wake.set()
        while True:
            await self.wake.wait()
            self.wake.clear()
            try:
                while await self.delivery.deliver_next():
                    pass
            except Exception as error:
                await self.audit.record("worker_delivery_error", json.dumps({
                    "type": type(error).__name__, "message": str(error),
                }, ensure_ascii=False, allow_nan=False).encode("utf-8"))
                if self.delivery.failed:
                    raise
                await asyncio.sleep(max(self.retry_delay, 5.0) if isinstance(error, InputDeferred) else self.retry_delay)
                self.wake.set()

    async def pause_delivery(self):
        """Stop this owner's new worker submissions while retaining Slack intake."""
        await self.delivery.pause()

    async def resume_delivery(self):
        """Resume this owner and revisit receipts retained while it was paused."""
        await self.delivery.resume()
        self.wake.set()

    async def run(self):
        """Run until cancelled or a non-recoverable component failure occurs."""
        if self.started:
            raise RuntimeError("Slack coordinator cannot be reused")
        if not callable(getattr(self.delivery, "deliver_next", None)):
            require_chat_runtime()
        self.started = True
        socket = asyncio.create_task(self.supervisor.run())
        delivery = asyncio.create_task(self._deliver())
        try:
            done, _ = await asyncio.wait((socket, delivery), return_when=asyncio.FIRST_COMPLETED)
            # Propagate failures; a component ending normally is also fatal.
            for task in (socket, delivery):
                if task in done:
                    await task
            raise RuntimeError("Slack coordinator component stopped unexpectedly")
        finally:
            for task in (socket, delivery):
                task.cancel()
            outcomes = await asyncio.gather(socket, delivery, return_exceptions=True)
            close=getattr(self.delivery,'close',None)
            if callable(close): await close()
            if isinstance(outcomes[0], BaseException) and not isinstance(outcomes[0], asyncio.CancelledError):
                raise outcomes[0]
