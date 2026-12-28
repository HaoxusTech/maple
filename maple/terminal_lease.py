"""Trusted, audited terminal attachment over one worker connection.

The caller must authenticate the principal and protect the worker socket. This
transport does not itself expose a user-facing terminal or prove model receipt.
"""

import asyncio
import base64
import json
import re

from .agent import ControlRefused, UncertainDelivery
from .worker_transport import _close, _json, _peer_uid, _read, _read_observed, _write


def _encode(value):
    return json.dumps(value,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()


async def _record(audit,kind,correlation,raw):
    await audit.record(kind,_encode({'correlation':correlation,'raw_base64':base64.b64encode(raw).decode('ascii')}))


async def serve_terminal_lease(server,reader,writer,generation,expected_session=None):
    """Reserve terminal input until disconnect, serializing effects under the worker lock."""
    worker,lock,admission=server.worker,server.lock,server.admission
    async with server.terminal_lease_lock:
        async with lock:
            if server.profile_switch_held:
                reason='Plugin change in progress; reconnect shortly.'
                await _write(writer,_encode({'ok':False,'refused':True,'reason':reason}))
                return
            if admission is not None and not admission.is_set(): raise ValueError('Worker audit collection is unavailable')
            status=await worker.terminal_status()
            if not isinstance(status,dict) or status.get('generation')!=generation:
                await _write(writer,_encode({'ok':False,'refused':True,
                                             'reason':'Terminal generation changed; reconnect explicitly.'}))
                return
            if expected_session is not None and await worker.session_identity()!=expected_session:
                await _write(writer,_encode({'ok':False,'refused':True,
                                             'reason':'Native session changed; reconnect explicitly.'}))
                return
            server.terminal_attached=True
        try:
            await _write(writer,_encode({'ok':True,'generation':generation}))
            sequence=await _serve_frames(worker,lock,admission,reader,writer,generation)
        finally:
            async with lock:
                server.terminal_attached=False
        await _write(writer,_encode({'ok':True,'sequence':sequence}))


async def _serve_frames(worker,lock,admission,reader,writer,generation):
    """Apply each sequenced frame while excluding other worker effects."""
    sequence=0
    while True:
        frame=_json(await _read(reader))
        if (not isinstance(frame,dict) or type(frame.get('sequence')) is not int
                or frame['sequence']!=sequence+1): raise ValueError('Invalid terminal frame sequence')
        sequence+=1
        if admission is not None and not admission.is_set(): raise ValueError('Worker audit collection is unavailable')
        operation=frame.get('operation')
        if operation=='detach' and set(frame)=={'operation','sequence'}:
            return sequence
        if operation=='write' and set(frame)=={'operation','sequence','data_base64'}:
            if not isinstance(frame['data_base64'],str) or len(frame['data_base64'])>87384:
                raise ValueError('Invalid terminal input')
            content=base64.b64decode(frame['data_base64'],validate=True)
            if not 1<=len(content)<=65536: raise ValueError('Invalid terminal input')
            async with lock:
                if admission is not None and not admission.is_set(): raise ValueError('Worker audit collection is unavailable')
                result=await worker.terminal_write(generation,content)
        elif operation=='resize' and set(frame)=={'operation','sequence','columns','rows'}:
            columns,rows=frame['columns'],frame['rows']
            if type(columns) is not int or not 20<=columns<=500 or type(rows) is not int or not 5<=rows<=200:
                raise ValueError('Invalid terminal size')
            async with lock:
                if admission is not None and not admission.is_set(): raise ValueError('Worker audit collection is unavailable')
                result=await worker.terminal_resize(generation,columns,rows)
        else:
            raise ValueError('Invalid terminal operation')
        await _write(writer,_encode({'ok':True,'sequence':sequence,'result':result}))


class TerminalLease:
    """One exclusive terminal input connection; uncertainty fences further input."""

    def __init__(self,reader,writer,audit,*,generation,correlation):
        self.reader,self.writer,self.audit=reader,writer,audit
        self.generation,self.correlation=generation,correlation
        self.sequence=0; self.lock=asyncio.Lock(); self.failed=False; self.closed=False

    @classmethod
    async def open(cls,worker,generation,correlation,*,expected_session=None):
        if (not isinstance(generation,str) or not re.fullmatch(r'[A-Za-z0-9-]{1,128}',generation)
                or not isinstance(correlation,str) or not correlation):
            raise ValueError('A terminal generation and correlation are required')
        request={'operation':'terminal_attach','generation':generation,'correlation':correlation}
        if expected_session is not None: request['session_id']=expected_session
        raw=_encode(request)
        await _record(worker.audit,'terminal_attach_request',correlation,raw)
        writer=None
        try:
            async with asyncio.timeout(60):
                reader,writer=await asyncio.open_unix_connection(worker.path)
                if worker.peer_uid is not None and _peer_uid(writer)!=worker.peer_uid:
                    raise ValueError('Untrusted worker peer')
                await _write(writer,raw)
                response=await _read_observed(reader,lambda data:_record(worker.audit,'terminal_attach_partial',correlation,data))
                await _record(worker.audit,'terminal_attach_response',correlation,response)
                value=_json(response)
                if value=={'ok':False,'refused':True,'reason':'Terminal generation changed; reconnect explicitly.'}:
                    raise ControlRefused(value['reason'])
                if value=={'ok':False,'refused':True,'reason':'Native session changed; reconnect explicitly.'}:
                    raise ControlRefused(value['reason'])
                if value=={'ok':False,'refused':True,'reason':'Plugin change in progress; reconnect shortly.'}:
                    raise ControlRefused(value['reason'])
                if value!={'ok':True,'generation':generation}: raise ValueError('Invalid terminal attachment')
                return cls(reader,writer,worker.audit,generation=generation,correlation=correlation)
        except ControlRefused:
            if writer is not None: await _close(writer)
            raise
        except BaseException as error:
            if writer is not None: await _close(writer)
            if isinstance(error,asyncio.CancelledError): raise
            raise UncertainDelivery('Terminal attachment was not confirmed') from None

    async def _exchange(self,operation,*,expected_result=None,**values):
        async with self.lock:
            if self.closed or self.failed: raise UncertainDelivery('Terminal attachment is closed or uncertain')
            self.sequence+=1; sequence=self.sequence
            raw=_encode({'operation':operation,'sequence':sequence,**values})
            try:
                await _record(self.audit,'terminal_frame_request',self.correlation,raw)
                async with asyncio.timeout(60):
                    await _write(self.writer,raw)
                    response=await _read_observed(self.reader,lambda data:_record(
                        self.audit,'terminal_frame_partial',self.correlation,data))
                    await _record(self.audit,'terminal_frame_response',self.correlation,response)
                result=_json(response)
                if (not isinstance(result,dict) or type(result.get('sequence')) is not int
                        or result['sequence']!=sequence or result.get('ok') is not True):
                    raise ValueError('Terminal operation was not confirmed')
                if expected_result is None:
                    if set(result)!={'ok','sequence'}: raise ValueError('Invalid terminal detach')
                elif (set(result)!={'ok','sequence','result'} or result['result']!=expected_result
                      or operation=='write' and type(result['result'].get('bytes')) is not int):
                    raise ValueError('Invalid terminal operation result')
                return result
            except BaseException as error:
                self.failed=True
                await self._close()
                if isinstance(error,asyncio.CancelledError): raise
                raise UncertainDelivery('Terminal operation was not confirmed; do not replay it') from None

    async def write(self,data):
        if not isinstance(data,bytes) or not 1<=len(data)<=65536: raise ValueError('Invalid terminal input')
        expected={'state':'written','generation':self.generation,'bytes':len(data)}
        result=await self._exchange('write',expected_result=expected,data_base64=base64.b64encode(data).decode('ascii'))
        return result['result']

    async def resize(self,columns,rows):
        if type(columns) is not int or not 20<=columns<=500 or type(rows) is not int or not 5<=rows<=200:
            raise ValueError('Invalid terminal size')
        expected={'state':'resized','generation':self.generation,'columns':columns,'rows':rows}
        result=await self._exchange('resize',expected_result=expected,columns=columns,rows=rows)
        return result['result']

    async def _close(self):
        if not self.closed:
            self.closed=True
            await _close(self.writer)

    async def close(self):
        if self.closed: return
        try:
            await self._exchange('detach')
        finally:
            await self._close()
