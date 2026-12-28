"""Trusted Socket Mode intake with durable receipt before acknowledgement.

The caller creates the Slack SDK client in InkBox, supplies a trusted receipt
store and audit plane, and attaches this listener to its on_message_listeners.
This module does not start a connection, verify a sender, or dispatch a worker.
"""

import asyncio
import json
import time

from aiohttp import WSMsgType

from .receipt_storage import receipt_call


class IntakeFailed(RuntimeError):
    """Intake stopped because receipt or audit could not be confirmed."""


class SocketIntake:
    """Record Slack text frames and acknowledge only after durable receipt."""

    def __init__(self, client, receipts, audit, *, team_id, bot_id, receipt_notify=None):
        if not callable(getattr(audit, "record", None)):
            raise ValueError("A trusted audit plane is required")
        self.client, self.receipts, self.audit = client, receipts, audit
        self.team_id, self.bot_id = team_id, bot_id
        self.lock = asyncio.Lock()
        self.failure = None
        self.receipt_notify=receipt_notify

    async def on_message(self, message, *, received_ns=None):
        """Handle an SDK WebSocket text message; never log its contents."""
        if message.type != WSMsgType.TEXT:
            return
        received_at = asyncio.get_running_loop().time()
        if received_ns is not None:
            received_at -= max(0, time.time_ns() - received_ns) / 1e9
        async with self.lock:
            if self.failure:
                raise IntakeFailed(self.failure)
            try:
                raw = message.data.encode("utf-8")
                await self.audit.record("slack_frame", raw)
                try:
                    request = await receipt_call(self.receipts.ingest,raw,team_id=self.team_id,bot_id=self.bot_id)
                except Exception as error:
                    outcome = {"type": type(error).__name__, "message": str(error)}
                    await self.audit.record("slack_receipt_outcome", json.dumps(outcome, ensure_ascii=False).encode())
                    raise
                if request is not None and self.receipt_notify is not None:
                    self.receipt_notify(request, received_at=received_at)
                outcome = b"null"
                if request is not None and received_ns is not None:
                    outcome = json.dumps({"event_id": request.event_id, "received_ns": received_ns}).encode()
                await self.audit.record("slack_receipt_outcome", outcome)
                frame = json.loads(raw)
                envelope_id = frame.get("envelope_id")
                if envelope_id is None:
                    return request
                if not isinstance(envelope_id, str) or not envelope_id:
                    raise ValueError("Slack envelope ID is invalid")
                # The Slack SDK serializes this one-field dict with json.dumps.
                acknowledgement = json.dumps({"envelope_id": envelope_id}).encode()
                await self.audit.record("slack_ack_request", acknowledgement)
                try:
                    await self.client.send_socket_mode_response({"envelope_id": envelope_id})
                except Exception as error:
                    outcome = {"type": type(error).__name__, "message": str(error)}
                    await self.audit.record("slack_ack_outcome", json.dumps(outcome, ensure_ascii=False).encode())
                    if isinstance(error, ConnectionError):
                        # The SDK reconnects. Wake delivery for the retained event.
                        # Slack can redeliver it with a new envelope ID.
                        return request
                    raise
                await self.audit.record("slack_ack_outcome", b"null")
                return request
            except asyncio.CancelledError:
                self.failure = "Slack intake was cancelled; receipt or ACK outcome may be uncertain."
                raise
            except Exception:
                # An ACK may have reached Slack even if its outcome could not
                # be recorded. The caller must stop and reconcile the audit gap.
                self.failure = "Slack intake or its audit could not be confirmed."
                raise IntakeFailed(self.failure) from None
