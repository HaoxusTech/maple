"""Stop a Socket Mode client when trusted Slack intake becomes uncertain.

The aiohttp Slack SDK catches listener exceptions and normally keeps receiving.
The supervisor owns ordered intake and closes the client on failure. It is not complete Slack startup, audit, identity
verification, or a governed external transport.
"""

import asyncio
import time

from .slack_socket import IntakeFailed


class SocketSupervisor:
    """Own the sole message listener and close the client on intake failure."""

    def __init__(self, client, intake):
        if getattr(intake, "client", None) is not client:
            raise ValueError("Intake must use the supervised client")
        self.client, self.intake = client, intake
        self.failed = asyncio.Event()
        self.connected = asyncio.Event()
        self.running = False
        self.started = False

        # The SDK cancels its receiver on reconnect. Keep receipt storage
        # in the supervisor, outside that replaceable task.
        self.frames = asyncio.Queue(maxsize=64)

    async def _on_message(self, message):
        if self.failed.is_set():
            await asyncio.Event().wait()
        await self.frames.put((message, time.time_ns()))

    async def run(self):
        """Connect until cancelled or intake fails, then close the SDK client.

        Do not add other listeners while this supervisor owns the client.
        Closing failure propagates to the caller, who must terminate the
        containing service rather than resume intake in an uncertain state.
        """
        if self.started:
            raise RuntimeError("Socket supervisor cannot be reused")
        listener_names = ("on_message_listeners", "message_listeners", "socket_mode_request_listeners")
        if any(getattr(self.client, name, None) is None or getattr(self.client, name) for name in listener_names):
            raise ValueError("Socket supervisor requires sole ownership of message listeners")
        self.started = True
        self.running = True
        self.client.on_message_listeners.append(self._on_message)
        try:
            await self.client.connect()
            self.connected.set()
            while True:
                message, received_ns = await self.frames.get()
                try:
                    await self.intake.on_message(message, received_ns=received_ns)
                except Exception as error:
                    self.failed.set()
                    raise IntakeFailed("Slack intake failed; socket was stopped for reconciliation") from error
        finally:
            try:
                await self.client.close()
                self.client.on_message_listeners.remove(self._on_message)
            except BaseException:
                # If closure cannot be confirmed, retain the latch and the
                # listener; the caller must terminate the service.
                self.failed.set()
                raise
            finally:
                self.running = False
