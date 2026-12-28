"""Collect worker observations into trusted local receipts."""

import asyncio
import json
import math

from .audit_latch import AuditLatch


class WorkerEventCollector:
    """Poll one principal's event source, retrying unconfirmed transport calls."""

    def __init__(self, inbox, source, audit, *, retry_delay=1.0):
        if (not isinstance(audit, AuditLatch) or getattr(inbox, 'audit', None) is not audit
                or getattr(source, 'audit', None) is not audit
                or getattr(inbox, 'principal', None) != getattr(source, 'principal', None)
                or not isinstance(getattr(inbox, 'principal', None), str) or not inbox.principal
                or not callable(getattr(inbox, 'receive', None))
                or type(retry_delay) not in (int, float) or not math.isfinite(retry_delay) or retry_delay <= 0):
            raise ValueError('A shared audit, principal and positive retry delay are required')
        self.inbox, self.source, self.audit, self.retry_delay = inbox, source, audit, retry_delay

    async def run(self):
        while True:
            try:
                await self.inbox.receive(self.source)
            except asyncio.CancelledError:
                raise
            except (OSError, EOFError, TimeoutError) as error:
                if self.audit.failed or getattr(self.inbox,'failed',False): raise
                await self.audit.record('worker_event_collect_failure', json.dumps({
                    'principal':self.inbox.principal, 'type':type(error).__name__,
                }, ensure_ascii=True).encode())
                await asyncio.sleep(self.retry_delay)
