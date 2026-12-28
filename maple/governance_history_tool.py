"""Expose one already-scoped audit snapshot to one governance-agent UID.

The host must mount the socket only into its bound review and supervise both
roles. The Docker factory can provide the socket when explicitly bound; the
running service does not yet derive a trustworthy session binding.
"""

import asyncio
import base64
import hashlib
import os
from pathlib import Path
import uuid

from .checkbox_transport import _peer
from .decision_notes import _read_note_frame
from .model_relay import _encode, _parse, _read, _write
from .session_audit_history import SessionAuditSnapshot
from .worker_transport import _close


_TIMEOUT=30


class HistoryDenied(ValueError):
    """The worker's governed history request was denied with a reason."""


class GovernanceHistoryServer:
    """Serve only the host-bound snapshot; scope is never supplied by the agent."""

    def __init__(self,snapshot,*,peer_uid,request_id):
        if (not isinstance(snapshot,SessionAuditSnapshot) or type(peer_uid) is not int or peer_uid<0
                or not isinstance(request_id,str) or not request_id or len(request_id)>128):
            raise ValueError('A scoped snapshot, review request and governance agent UID are required')
        self.snapshot,self.audit,self.peer_uid,self.request_id=snapshot,snapshot.audit,peer_uid,request_id

    async def handle(self,reader,writer):
        observed=bytearray(); complete=False; operation_id=uuid.uuid4().hex
        scope={'request_id':self.request_id,'operation_id':operation_id,'principal':self.snapshot.principal,
               'session_id':self.snapshot.session_id,'watermark':self.snapshot.watermark}
        try:
            if self.audit.failed: raise OSError('Audit unavailable')
            uid=_peer(writer)
            if uid!=self.peer_uid:
                await self.audit.record('governance_history_peer_refused',_encode({**scope,'peer_uid':uid}))
                return
            async with asyncio.timeout(_TIMEOUT): raw=await _read_note_frame(reader,observed)
            complete=True
            await self.audit.record('governance_history_tool_request',_encode({
                **scope,'raw_base64':base64.b64encode(raw).decode()}))
            value=_parse(raw)
            if not isinstance(value,dict): raise ValueError('Invalid history tool request')
            if value.get('operation')=='query' and set(value)=={'operation','categories','before','limit'}:
                result=await self.snapshot.query(categories=value['categories'],before=value['before'],limit=value['limit'])
            elif value.get('operation')=='read' and set(value)=={'operation','sequence','offset','length'}:
                result=await self.snapshot.read_record(sequence=value['sequence'],offset=value['offset'],length=value['length'])
            elif value.get('operation')=='mediation' and set(value)=={'operation','request_id'}:
                result=await self.snapshot.mediation(request_id=value['request_id'])
            else: raise ValueError('Invalid history tool request')
            response=_encode({'type':'result','result':result})
            await self.audit.record('governance_history_tool_send_intent',_encode({
                **scope,'bytes':len(response),'sha256':hashlib.sha256(response).hexdigest(),
                'raw_base64':base64.b64encode(response).decode()}))
            async with asyncio.timeout(_TIMEOUT): await _write(writer,response)
            await self.audit.record('governance_history_tool_sent',_encode(scope))
        except asyncio.CancelledError:
            if observed and not complete and not self.audit.failed:
                await self.audit.record('governance_history_tool_partial',_encode({
                    **scope,
                    'raw_base64':base64.b64encode(bytes(observed)).decode()}))
            raise
        except Exception as error:
            try:
                if not self.audit.failed:
                    if observed and not complete:
                        await self.audit.record('governance_history_tool_partial',_encode({
                            **scope,
                            'raw_base64':base64.b64encode(bytes(observed)).decode()}))
                    await self.audit.record('governance_history_tool_failure',_encode({
                        **scope,
                        'type':type(error).__name__}))
                async with asyncio.timeout(1): await _write(writer,_encode({'type':'error','reason':'Audit history is unavailable'}))
            except Exception: pass
        finally:
            await _close(writer)

    async def listen(self,path):
        path=Path(path)
        if not path.is_absolute() or '..' in path.parts or os.path.lexists(path):
            raise ValueError('A fresh absolute history socket is required')
        server=await asyncio.start_unix_server(self.handle,path=str(path))
        try:
            os.chmod(path,0o600)
            return server
        except BaseException:
            server.close(); await server.wait_closed()
            raise


class GovernanceHistoryClient:
    """Read host-selected history through an authenticated socket."""

    def __init__(self,path,*,peer_uid,timeout=_TIMEOUT):
        path=Path(path)
        if (not path.is_absolute() or '..' in path.parts or type(peer_uid) is not int or peer_uid<0
                or type(timeout) not in (int,float) or not 0<timeout<=1800):
            raise ValueError('A history socket and trusted CheckBox UID are required')
        self.path,self.peer_uid,self.timeout=str(path),peer_uid,timeout

    async def call(self,request):
        writer=None
        try:
            async with asyncio.timeout(self.timeout):
                reader,writer=await asyncio.open_unix_connection(self.path)
                if _peer(writer)!=self.peer_uid: raise ValueError('Untrusted history peer')
                await _write(writer,_encode(request))
                response=_parse(await _read(reader))
            if (isinstance(response,dict) and set(response)=={'type','reason'} and response['type']=='denied'
                    and isinstance(response['reason'],str) and response['reason'].strip()):
                raise HistoryDenied(response['reason'])
            if (not isinstance(response,dict) or set(response)!={'type','result'}
                    or response['type']!='result' or not isinstance(response['result'],dict)):
                raise ValueError('History result unavailable')
            return response['result']
        except asyncio.CancelledError:
            raise
        except HistoryDenied:
            raise
        except Exception:
            raise OSError('Scoped audit history is unavailable') from None
        finally:
            if writer is not None: await _close(writer)
