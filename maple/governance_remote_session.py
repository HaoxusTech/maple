"""CheckBox-side adapter for one isolated governance-agent worker.

The trusted caller must start a fresh agent with the exact read-only snapshot,
set `terminated` whenever it exits unexpectedly, and terminate all of its
processes before the enclosing review context returns. This module does not
create containers or establish network and filesystem isolation.
"""

import asyncio
import base64
from pathlib import Path

from .audit_latch import AuditLatch
from .live import _NativeParameters
from .worker_events import WorkerEventClient, _governance_critical, is_tool_observation
from .worker_transport import WorkerClient


def _native(event):
    """Validate projected worker events before handing them to the reviewer."""
    if not isinstance(event,dict): raise ValueError('Invalid governance event')
    kind=event.get('type'); turn=event.get('turn_id')
    if kind=='governance_failure':
        if (set(event) not in ({'type','method','params'},{'type','method','params','native_wire_base64'})
                or not isinstance(event.get('method'),str)
                or not _governance_critical(event['method'],event.get('params'))):
            raise ValueError('Invalid governance failure event')
        raise ValueError('Native governance review emitted a critical failure')
    if not isinstance(turn,str) or not turn: raise ValueError('Governance event has no turn')
    if kind=='tool_activity':
        if not is_tool_observation(event): raise ValueError('Invalid governance tool observation')
        params=event['params']
        if 'native_wire_base64' in event:
            wire=base64.b64decode(event['native_wire_base64'],validate=True).decode('utf-8')
            params=_NativeParameters(params,wire)
        return event['method'],params
    if kind in ('turn/started','turn/completed'):
        expected={'type','turn_id'}|({'status'} if kind=='turn/completed' else set())
        if set(event)!=expected or (kind=='turn/completed' and not isinstance(event['status'],str)):
            raise ValueError('Invalid governance turn event')
        value={'id':turn}
        if kind=='turn/completed': value['status']=event['status']
        return kind,{'turn':value}
    if kind in ('progress','final_answer'):
        if set(event)!={'type','turn_id','text'} or not isinstance(event['text'],str):
            raise ValueError('Invalid governance message event')
        phase='final_answer' if kind=='final_answer' else 'commentary'
        return 'item/completed',{'turnId':turn,'item':{'type':'agentMessage','phase':phase,'text':event['text']}}
    raise ValueError('Unsupported governance event')


class RemoteGovernanceSession:
    """Provide the native-session interface using authenticated worker sockets."""

    def __init__(self,input_socket,event_socket,audit,*,agent_uid,terminated,
                 review_audit_capture='metadata-v1',review_request_id=None):
        paths=[Path(input_socket),Path(event_socket)]
        if (not isinstance(audit,AuditLatch) or type(agent_uid) is not int or agent_uid<0
                or not isinstance(terminated,asyncio.Event) or any(not p.is_absolute() or '..' in p.parts for p in paths)
                or paths[0]==paths[1] or review_audit_capture not in ('metadata-v1','raw-v1')):
            raise ValueError('Trusted audit, distinct sockets, agent UID and lifecycle signal are required')
        self.audit,self.terminated=audit,terminated
        self.worker=WorkerClient(paths[0],audit,peer_uid=agent_uid,audit_capture=review_audit_capture,
                                 review_request_id=review_request_id)
        self.source=WorkerEventClient(paths[1],audit,principal='maple:governance-agent',peer_uid=agent_uid,
                                      audit_capture=review_audit_capture,review_request_id=review_request_id)
        self.events=asyncio.Queue(maxsize=1000); self.failed=asyncio.Event(); self.failure=None
        self.started=self.closed=self.sent=self.retried=False; self.pump=self.death=None

    def _fail(self,message):
        if self.failure is None: self.failure=message
        self.failed.set()

    async def _watch_death(self):
        await self.terminated.wait()
        if not self.closed: self._fail('Governance agent terminated unexpectedly')

    async def _pump(self):
        try:
            while True:
                envelope=await self.source.next_or_idle()
                if envelope is None: continue
                event=_native(envelope['event'])
                if self.events.full(): raise ValueError('Governance event queue is full')
                # The response or its explicitly marked metadata has been audited.
                await self.source.ack(envelope['id'])
                self.events.put_nowait(event)
        except asyncio.CancelledError: raise
        except Exception:
            self._fail('Governance event stream failed')

    async def start(self):
        if self.started or self.closed or self.terminated.is_set(): raise ValueError('A fresh live agent is required')
        self.started=True
        try:
            await self.source.governance_probe()
            if self.terminated.is_set(): raise ValueError('Governance agent terminated')
            self.death=asyncio.create_task(self._watch_death())
            self.pump=asyncio.create_task(self._pump())
        except Exception:
            self._fail('Governance agent was unavailable'); raise

    async def send(self,text,correlation):
        if not self.started or self.closed or self.sent or self.failed.is_set() or self.terminated.is_set():
            raise ValueError('The governance agent cannot accept input')
        self.sent=True
        try:
            result=await self.worker.send(text,correlation)
            if self.failed.is_set() or self.terminated.is_set(): raise ValueError('Governance agent failed')
            return result
        except Exception:
            self._fail('Governance input was not confirmed'); raise

    async def governance_format_retry(self,correlation):
        if (not self.started or self.closed or not self.sent or self.retried
                or self.failed.is_set() or self.terminated.is_set()):
            raise ValueError('The governance agent cannot retry its decision format')
        self.retried=True
        try:
            result=await self.worker.governance_format_retry(correlation)
            if self.failed.is_set() or self.terminated.is_set(): raise ValueError('Governance agent failed')
            return result
        except Exception:
            self._fail('Governance format retry was not confirmed'); raise

    async def close(self):
        if self.closed: return
        try:
            if not self.started or self.failed.is_set() or self.terminated.is_set():
                raise ValueError('Governance agent did not remain available')
            await self.source.governance_probe()
            if self.failed.is_set() or self.terminated.is_set(): raise ValueError('Governance agent failed')
        except Exception:
            self._fail('Governance agent shutdown was not confirmed'); raise
        finally:
            self.closed=True
            for task in (self.pump,self.death):
                if task is not None: task.cancel()
            await asyncio.gather(*(task for task in (self.pump,self.death) if task is not None),return_exceptions=True)
