"""Bind governed workspace acquisition to one authenticated worker transport.

This is an in-process attempt, not a durable scheduler or an enforcement
boundary. The host must bind both services to the same principal and supervise
recovery of uncertain outcomes.
"""

import asyncio
from dataclasses import dataclass
import hashlib
import json
import re
import uuid

from .agent import ControlRefused, UncertainDelivery
from .worker_transport import WorkerClient
from .workspace_git_fetch import WorkspaceBundle, WorkspaceGitFetch
from .workspace_sync import valid_revision


def _encode(value):
    return json.dumps(value,ensure_ascii=True,allow_nan=False,separators=(',',':'),sort_keys=True).encode()


@dataclass(frozen=True)
class WorkspaceSyncObservation:
    base: str
    target: str
    sha256: str
    observation_id: str
    confirmation_id: str
    fetch_id: str | None
    attempt: str
    worker_result: str


class WorkspaceSyncCoordinator:
    """One principal-bound, auditable fetch-and-deliver attempt at a time."""

    def __init__(self,fetcher,worker):
        if (not isinstance(fetcher,WorkspaceGitFetch) or not isinstance(worker,WorkerClient)
                or fetcher.audit is not worker.audit or type(worker.peer_uid) is not int or worker.peer_uid<0):
            raise ValueError('A shared audit and peer-authenticated workspace worker are required')
        self.fetcher,self.worker,self.audit=fetcher,worker,fetcher.audit
        self.binding=(fetcher,worker,fetcher.audit,fetcher.principal,worker.path,worker.peer_uid)
        self.lock=asyncio.Lock()

    def _require_binding(self):
        fetcher,worker,audit,principal,path,peer=self.binding
        if (self.fetcher is not fetcher or self.worker is not worker or self.audit is not audit
                or fetcher.audit is not audit or worker.audit is not audit or fetcher.principal!=principal
                or worker.path!=path or worker.peer_uid!=peer):
            raise ValueError('Workspace synchronization binding changed')
        fetcher._require_binding()

    async def recheck_objects(self,target,correlation):
        """Avoid refetching an unchanged, still-present previously observed commit."""
        if (not valid_revision(target) or not isinstance(correlation,str)
                or re.fullmatch(r'[A-Za-z0-9._:-]{1,256}',correlation) is None):
            raise ValueError('A full target and bounded correlation are required')
        async with self.lock:
            self._require_binding(); attempt=uuid.uuid4().hex
            session=await self.fetcher._session()
            current,observation=await self.fetcher._head(session)
            self._require_binding()
            if current!=target or not await self.worker.workspace_has_shared_revision(target,attempt): return None
            self._require_binding()
            await self.fetcher._confirm_session(session)
            await self.audit.record('workspace_objects_cache_confirmed',_encode({'principal':self.fetcher.principal,
                'target':target,'correlation':correlation,'attempt':attempt,'observation_id':observation,
                **({'native_session_id':session} if session is not None else {})}))
            return WorkspaceSyncObservation(target,target,hashlib.sha256(b'').hexdigest(),observation,observation,
                                            None,attempt,'Shared workspace revision is retained.')

    async def import_objects(self,base,correlation):
        """Fetch and import verified objects without changing the worker checkout."""
        if (not valid_revision(base) or not isinstance(correlation,str)
                or re.fullmatch(r'[A-Za-z0-9._:-]{1,256}',correlation) is None):
            raise ValueError('A full base commit and bounded correlation are required')
        async with self.lock:
            self._require_binding(); attempt=uuid.uuid4().hex
            identity={'correlation':correlation,'attempt':attempt,'principal':self.fetcher.principal,'base':base,
                      'mode':'objects_only'}
            await self.audit.record('workspace_sync_attempt',_encode(identity))
            try:
                bundle=await self.fetcher.fetch(base)
                self._require_binding()
                if (not isinstance(bundle,WorkspaceBundle) or bundle.base!=base or not valid_revision(bundle.target)
                        or not isinstance(bundle.content,bytes) or hashlib.sha256(bundle.content).hexdigest()!=bundle.sha256
                        or not isinstance(bundle.observation_id,str) or not bundle.observation_id
                        or not isinstance(bundle.confirmation_id,str) or not bundle.confirmation_id
                        or (bundle.target==base and (bundle.content or bundle.fetch_id is not None))
                        or (bundle.target!=base and (not bundle.content or not isinstance(bundle.fetch_id,str)
                                                     or not bundle.fetch_id))):
                    raise ValueError('Workspace bundle provenance did not match its contents')
                await self.fetcher._confirm_session(bundle.native_session_id)
            except asyncio.CancelledError:
                await self.audit.record('workspace_sync_acquisition_interrupted',_encode(identity))
                raise
            except Exception as error:
                await self.audit.record('workspace_sync_acquisition_failed',_encode({**identity,'type':type(error).__name__}))
                raise
            delivery={**identity,'target':bundle.target,'sha256':bundle.sha256,'size':len(bundle.content),
                      'observation_id':bundle.observation_id,'confirmation_id':bundle.confirmation_id,
                      'fetch_id':bundle.fetch_id}
            if bundle.native_session_id is not None: delivery['native_session_id']=bundle.native_session_id
            await self.audit.record('workspace_sync_delivery_intent',_encode(delivery))
            try:
                observed=await self.worker.import_workspace_objects(base,bundle.target,bundle.content,attempt)
                self._require_binding()
                await self.fetcher._confirm_session(bundle.native_session_id)
            except ControlRefused as error:
                try: await self.audit.record('workspace_sync_delivery_refused',_encode({**delivery,'reason':str(error)}))
                except Exception: raise UncertainDelivery('Workspace refusal could not be audited') from None
                raise
            except asyncio.CancelledError:
                try: await self.audit.record('workspace_sync_delivery_uncertain',_encode({**delivery,'type':'CancelledError'}))
                except Exception: raise UncertainDelivery('Interrupted workspace delivery could not be audited') from None
                raise
            except Exception as error:
                try: await self.audit.record('workspace_sync_delivery_uncertain',_encode({**delivery,'type':type(error).__name__}))
                except Exception: raise UncertainDelivery('Workspace delivery and audit could not be confirmed') from None
                if isinstance(error,UncertainDelivery): raise
                raise UncertainDelivery('Workspace delivery was not confirmed') from error
            try:
                await self.audit.record('workspace_sync_delivery_observed',_encode({**delivery,'worker_result':observed}))
            except asyncio.CancelledError:
                try: await self.audit.record('workspace_sync_delivery_uncertain',_encode({**delivery,'type':'CancelledError'}))
                except Exception: pass
                raise
            except Exception:
                raise UncertainDelivery('Workspace delivery outcome could not be audited') from None
            return WorkspaceSyncObservation(base,bundle.target,bundle.sha256,bundle.observation_id,
                                            bundle.confirmation_id,bundle.fetch_id,attempt,observed)
