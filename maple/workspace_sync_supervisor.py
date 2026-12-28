"""Refresh shared Git objects without changing a native session's checkout."""

import asyncio
import json
import math
import uuid

from .agent import ControlRefused, UncertainDelivery
from .mediation import EffectUncertain, ReviewUnavailable
from .workspace_git_fetch import WorkspaceFetchUnavailable
from .workspace_sync_coordinator import WorkspaceSyncCoordinator


class WorkspaceSyncSupervisor:
    """Retry a fresh, idempotent remote observation after a failed refresh."""

    def __init__(self,coordinator,*,interval=300.0,retry_delay=30.0):
        if (not isinstance(coordinator,WorkspaceSyncCoordinator)
                or type(interval) not in (int,float) or not math.isfinite(interval) or not 1<=interval<=86400
                or type(retry_delay) not in (int,float) or not math.isfinite(retry_delay) or not 1<=retry_delay<=3600):
            raise ValueError('A bound coordinator and valid refresh intervals are required')
        coordinator._require_binding()
        self.coordinator,self.audit=coordinator,coordinator.audit
        self.interval,self.retry_delay=interval,retry_delay
        self.target=None
        self.lock=asyncio.Lock()
        self.wake=asyncio.Event()

    def notify(self):
        """Request a fresh governed observation without changing the checkout."""
        self.wake.set()

    async def tick(self):
        async with self.lock:
            self.coordinator._require_binding()
            correlation='workspace-refresh:'+uuid.uuid4().hex
            try:
                observed=(await self.coordinator.recheck_objects(self.target,correlation+':cache')
                          if self.target is not None else None)
                if observed is None:
                    base=await self.coordinator.worker.workspace_object_base(correlation+':base')
                    observed=await self.coordinator.import_objects(base,correlation)
                self.target=observed.target
                return True
            except (ControlRefused,UncertainDelivery,EffectUncertain,ReviewUnavailable,
                    WorkspaceFetchUnavailable,OSError,TimeoutError) as error:
                if self.audit.failed: raise
                await self.audit.record('workspace_refresh_failed',json.dumps({
                    'principal':self.coordinator.fetcher.principal,'correlation':correlation,
                    'type':type(error).__name__},ensure_ascii=True,separators=(',',':')).encode())
                return False

    async def run(self):
        while True:
            self.wake.clear()
            succeeded=await self.tick()
            try:
                await asyncio.wait_for(self.wake.wait(),timeout=self.interval if succeeded else self.retry_delay)
            except TimeoutError:
                pass
