"""Latch a shared trusted audit writer after any unconfirmed append."""

import asyncio
from .cancellation import finish_shared_operation


class AuditLatch:
    """All components in a governed pipeline must share this same wrapper."""

    def __init__(self, writer):
        if not callable(getattr(writer, 'record', None)): raise ValueError('audit writer is required')
        self.writer, self.failed, self.lock = writer, False, asyncio.Lock()

    @finish_shared_operation
    async def record(self, kind, raw, *, receipt=None):
        async with self.lock:
            if self.failed: raise OSError('Trusted audit is unavailable')
            try:
                if receipt is None:
                    return await self.writer.record(kind, raw)
                pair = getattr(self.writer, 'record_pair', None)
                if pair is not None:
                    return await pair(kind, raw, receipt)
                sequence = await self.writer.record(kind, raw)
                await self.writer.record(*receipt(sequence))
                return sequence
            except BaseException:
                self.failed = True
                raise
