"""Run retained GitHub requests until stopped or trusted storage fails."""

import asyncio
import math

from .audit_latch import AuditLatch
from .github_outbox_contract import GitHubOutboxBase
from .mediation import EffectUncertain, ReviewUnavailable


class GitHubOutboxSupervisor:
    """Retry due operations, obtaining a fresh decision on each attempt."""

    def __init__(self,outbox,audit,*,idle_delay=.25):
        if (not isinstance(outbox,GitHubOutboxBase) or not isinstance(audit,AuditLatch) or outbox.audit is not audit
                or type(idle_delay) not in (int,float) or not math.isfinite(idle_delay) or not 0<idle_delay<=30):
            raise ValueError('A trusted GitHub outbox and bounded polling delay are required')
        self.outbox,self.audit,self.idle_delay=outbox,audit,idle_delay

    async def run(self):
        while True:
            if self.audit.failed: raise OSError('GitHub outbox audit is unavailable')
            try: result=await self.outbox.attempt_one()
            except asyncio.CancelledError: raise
            except (EffectUncertain,ReviewUnavailable):
                if self.audit.failed: raise OSError('GitHub outbox audit is unavailable')
                await asyncio.sleep(self.idle_delay)
                continue
            if result is None: await asyncio.sleep(self.idle_delay)
