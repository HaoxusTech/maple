"""Principal-bound Unix transport for governed GitHub repository calls.

The host selects and isolates the principal's socket. This transport does
not supply credentials or justifications to the Sandbox, implement native
Git/gh protocols or establish deployment isolation. With a configured outbox
and supervisor it retains and retries unconfirmed requests.
"""

import asyncio
import base64
import json
import hashlib
import os
import re
from pathlib import Path
import uuid

from .audit_latch import AuditLatch
from .checkbox_transport import _peer
from .deadlines import (GITHUB_ACK_SECONDS, GITHUB_CLIENT_SECONDS, GITHUB_INPUT_SECONDS,
                        GITHUB_RESULT_SECONDS, TRANSPORT_DELIVERY_SECONDS)
from .github_repository import GitHubRepository
from .github_outbox_contract import GitHubOutboxBase, GitHubOutboxConflict, _ID, _provenance
from .mediation import EffectUncertain
from .model_relay import _FRAME_LIMIT, _encode, _parse, _read, _write
from .worker_transport import _close
from .workspace_git_fetch import PinnedGitBundle, WorkspaceFetchDenied, WorkspaceGitFetch
from .workspace_sync import MAX_BUNDLE_BYTES, valid_revision
from .workspace_sync_supervisor import WorkspaceSyncSupervisor

_INPUT_TIMEOUT = GITHUB_INPUT_SECONDS
_RESULT_TIMEOUT = GITHUB_RESULT_SECONDS
_CLIENT_TIMEOUT = GITHUB_CLIENT_SECONDS
_ACK_TIMEOUT = GITHUB_ACK_SECONDS
_DELIVERY_TIMEOUT = TRANSPORT_DELIVERY_SECONDS
_JUSTIFICATION_LIMIT = 8192
_BODY_LIMIT = 1024 * 1024


def _b64(value): return base64.b64encode(value).decode('ascii')


class GitHubRelayUncertain(EffectUncertain):
    """A request was not confirmed; its stable ID supports later reconciliation."""
    def __init__(self,request_id):
        super().__init__('GitHub request was not confirmed')
        self.request_id=request_id


class PinnedBundleDenied(ValueError):
    """Governance denied a pinned Git fetch with a human-readable reason."""


class GitHubRelay:
    """InkBox endpoint bound to one authenticated host-selected principal."""

    def __init__(self,repository,audit,*,principal,outbox=None,allow_unretained_fixture=False,pinned_fetcher=None,
                 workspace_refresh=None):
        if (not isinstance(repository,GitHubRepository) or not isinstance(audit,AuditLatch)
                or repository.audit is not audit or not isinstance(principal,str) or not principal
                or type(allow_unretained_fixture) is not bool
                or (outbox is None and not allow_unretained_fixture)
                or (outbox is not None and allow_unretained_fixture)
                or (outbox is not None and (not isinstance(outbox,GitHubOutboxBase) or outbox.repository is not repository
                    or outbox.audit is not audit or outbox.principal != principal))
                or (pinned_fetcher is not None and (not isinstance(pinned_fetcher,WorkspaceGitFetch)
                    or pinned_fetcher.repository is not repository or pinned_fetcher.audit is not audit
                    or pinned_fetcher.principal != principal))
                or (workspace_refresh is not None and (not isinstance(workspace_refresh,WorkspaceSyncSupervisor)
                    or workspace_refresh.audit is not audit
                    or workspace_refresh.coordinator.fetcher.repository is not repository
                    or workspace_refresh.coordinator.fetcher.principal != principal))):
            raise ValueError('A shared trusted repository, audit and principal are required')
        self.repository,self.audit,self.principal=repository,audit,principal
        self.outbox=outbox
        self.pinned_fetcher=pinned_fetcher
        self.workspace_refresh=workspace_refresh

    def _wake_workspace_refresh(self,value,result,binding):
        if (self.workspace_refresh is not None and binding is None and value['method']=='GET'
                and value['path']=='git/ref/heads/main' and isinstance(result,dict)
                and result.get('decision') is True and isinstance(result.get('response'),dict)
                and result['response'].get('status')==200):
            self.workspace_refresh.notify()

    async def _record(self,kind,relay_id,**values):
        await self.audit.record(kind,_encode({'relay_id':relay_id,**values}))

    async def _wait_result(self,reader,request_id):
        async def wait():
            while True:
                if self.audit.failed: raise OSError('GitHub relay audit is unavailable')
                retained=await self.outbox.result(request_id)
                if retained is not None: return retained
                await asyncio.sleep(.05)
        pending=asyncio.create_task(wait()); peer=asyncio.create_task(reader.read(1))
        try:
            await asyncio.wait((pending,peer),return_when=asyncio.FIRST_COMPLETED)
            if peer.done(): raise ValueError('GitHub peer disconnected or sent extra data')
            return await pending
        finally:
            for task in (pending,peer):
                if not task.done(): task.cancel()
            await asyncio.gather(pending,peer,return_exceptions=True)

    async def handle(self,reader,writer):
        relay_id=str(uuid.uuid4()); observed=bytearray(); complete=False
        async def reply(value):
            raw=_encode(value)
            async with asyncio.timeout(_DELIVERY_TIMEOUT):
                await self._record('github_relay_send_intent',relay_id,raw_base64=_b64(raw))
                await _write(writer,raw)
        try:
            if self.audit.failed: raise OSError('GitHub relay audit is unavailable')
            async with asyncio.timeout(_INPUT_TIMEOUT): raw=await _read(reader,observed)
            complete=True
            await self._record('github_relay_request',relay_id,raw_base64=_b64(bytes(observed)))
            try:
                value=_parse(raw)
                if isinstance(value,dict) and value.get('operation')=='fetch_pinned_bundle':
                    if (set(value)!={'operation','revision'} or not valid_revision(value['revision'])
                            or self.pinned_fetcher is None):
                        raise ValueError('Pinned Git fetch is unavailable')
                    await self._send_pinned(value['revision'],relay_id,writer)
                    return
                required={'request_id','method','path','body_base64'}
                if (not isinstance(value,dict) or not required<=set(value)
                        or not set(value)<=required|{'justification_base64','provenance','command_binding'}
                        or not isinstance(value['request_id'],str) or not _ID.fullmatch(value['request_id'])
                        or not isinstance(value['method'],str) or not value['method'] or len(value['method'])>32
                        or not isinstance(value['path'],str) or not value['path'] or len(value['path'])>4096
                        or not isinstance(value['body_base64'],str) or not isinstance(value.get('justification_base64',''),str)):
                    raise ValueError('Invalid GitHub relay request')
                body=base64.b64decode(value['body_base64'],validate=True)
                justification=base64.b64decode(value.get('justification_base64',''),validate=True)
                provenance=_provenance(value.get('provenance'))
                if 'provenance' in value and provenance is None: raise ValueError('Invalid GitHub review provenance')
                binding=value.get('command_binding')
                if 'command_binding' in value and (not isinstance(binding,str)
                        or re.fullmatch(r'[0-9a-f]{64}',binding) is None):
                    raise ValueError('Invalid GitHub command binding')
                if len(justification)>_JUSTIFICATION_LIMIT or len(body)>_BODY_LIMIT:
                    raise ValueError('GitHub request exceeds limit')
            except (ValueError,TypeError,UnicodeError,RecursionError):
                await self._record('github_relay_refused',relay_id,reason='Invalid request')
                await reply({'type':'denied','decision':False,'reason':'Invalid GitHub relay request'})
                return
            if self.outbox is None:
                if provenance is not None or binding is not None:
                    await reply({'type':'denied','decision':False,'reason':'Retained GitHub provenance is unavailable'})
                    return
                async with asyncio.timeout(_RESULT_TIMEOUT):
                    result=await self.repository.request(principal=self.principal,method=value['method'],path=value['path'],
                                                         body=body,justification=justification)
                self._wake_workspace_refresh(value,result,binding)
                await reply({'type':'result','result':result})
                return
            request_id=value['request_id']
            try:
                options={'command_binding':binding} if binding is not None else {}
                await self.outbox.enqueue(request_id=request_id,method=value['method'],path=value['path'],
                                          body=body,justification=justification,provenance=provenance,**options)
            except GitHubOutboxConflict:
                await reply({'type':'denied','decision':False,'reason':'GitHub request ID conflicts with retained work'})
                return
            async with asyncio.timeout(_RESULT_TIMEOUT):
                retained=await self._wait_result(reader,request_id)
                attempt=retained['attempt']
                self._wake_workspace_refresh(value,retained['result'],binding)
                await reply({'type':'result','result':retained['result'],'request_id':request_id,'attempt':attempt})
            async with asyncio.timeout(_ACK_TIMEOUT):
                acknowledgement=bytearray()
                try:
                    ack_raw=await _read(reader,acknowledgement)
                except BaseException:
                    if acknowledgement:
                        await self._record('github_relay_ack_partial',relay_id,raw_base64=_b64(bytes(acknowledgement)))
                    raise
                await self._record('github_relay_ack',relay_id,raw_base64=_b64(bytes(acknowledgement)))
                ack=_parse(ack_raw)
                if (not isinstance(ack,dict) or set(ack)!={'request_id','attempt'}
                        or ack['request_id']!=request_id or type(ack['attempt']) is not int or ack['attempt']!=attempt):
                    raise ValueError('Invalid GitHub acknowledgement')
                await self.outbox.acknowledge(request_id,attempt)
                await reply({'type':'acknowledged','request_id':request_id,'attempt':attempt})
        except asyncio.CancelledError:
            if not complete and observed:
                await self._record('github_relay_request_partial',relay_id,raw_base64=_b64(bytes(observed)))
            raise
        except Exception as error:
            try:
                if not complete and observed:
                    await self._record('github_relay_request_partial',relay_id,raw_base64=_b64(bytes(observed)))
                await self._record('github_relay_failure',relay_id,type=type(error).__name__)
                await reply({'type':'error','reason':'GitHub request was not confirmed'})
            except Exception: pass
        finally:
            await _close(writer)

    async def _send_pinned(self,revision,relay_id,writer):
        """Deliver a reviewed read from the repository bound to this socket."""
        resolver=getattr(self.outbox,'session_resolver',None)
        session=await resolver() if resolver is not None else None
        if resolver is not None and session is None:
            raise ValueError('A saved native session is required for pinned fetch')
        await self._record('github_pinned_fetch_binding',relay_id,target=revision,native_session=session)
        try:
            async with asyncio.timeout(_RESULT_TIMEOUT):
                bundle=await self.pinned_fetcher.fetch_pinned(revision,native_session_id=session)
        except WorkspaceFetchDenied as error:
            await self._record('github_pinned_fetch_denied',relay_id,target=revision,reason=error.reason)
            await _write(writer,_encode({'type':'pinned_denied','reason':error.reason}))
            return
        if (not isinstance(bundle,PinnedGitBundle) or bundle.target!=revision
                or hashlib.sha256(bundle.content).hexdigest()!=bundle.sha256
                or resolver is not None and await resolver()!=session):
            raise ValueError('Pinned bundle or session changed')
        await self._record('github_pinned_delivery_intent',relay_id,target=revision,sha256=bundle.sha256,
                           size=len(bundle.content),fetch_id=bundle.fetch_id,native_session=session)
        async with asyncio.timeout(_RESULT_TIMEOUT):
            await _write(writer,_encode({'type':'pinned_start','target':revision,'size':len(bundle.content),
                                         'sha256':bundle.sha256,'owner':self.repository.owner,
                                         'repository':self.repository.repository}))
            for offset in range(0,len(bundle.content),128*1024):
                await _write(writer,_encode({'type':'pinned_chunk','offset':offset,
                    'data_base64':_b64(bundle.content[offset:offset+128*1024])}))
            if resolver is not None and await resolver()!=session:
                raise ValueError('Native session changed during pinned bundle delivery')
            await self._record('github_pinned_delivery_ready',relay_id,target=revision,sha256=bundle.sha256,
                               size=len(bundle.content),fetch_id=bundle.fetch_id,native_session=session)
            await _write(writer,_encode({'type':'pinned_done','size':len(bundle.content),'sha256':bundle.sha256}))

    async def listen(self,path):
        path=Path(path)
        if not path.is_absolute() or '..' in path.parts: raise ValueError('Absolute GitHub socket path required')
        if os.path.lexists(path): raise FileExistsError('GitHub relay socket already exists')
        server=await asyncio.start_unix_server(self.handle,path=str(path)); os.chmod(path,0o600)
        return server


class PinnedBundleClient:
    """Receive a bounded pinned bundle from one authenticated InkBox socket."""

    def __init__(self,path,*,peer_uid):
        path=Path(path)
        if not path.is_absolute() or '..' in path.parts or type(peer_uid) is not int or peer_uid<0:
            raise ValueError('An absolute socket and trusted InkBox UID are required')
        self.path,self.peer_uid=str(path),peer_uid

    async def fetch(self,revision):
        if not valid_revision(revision): raise ValueError('A full lowercase commit ID is required')
        writer=None
        try:
            async with asyncio.timeout(_CLIENT_TIMEOUT):
                reader,writer=await asyncio.open_unix_connection(self.path)
                if _peer(writer)!=self.peer_uid: raise ValueError('Untrusted GitHub relay peer')
                await _write(writer,_encode({'operation':'fetch_pinned_bundle','revision':revision}))
                start=_parse(await _read(reader))
                if (isinstance(start,dict) and set(start)=={'type','reason'} and start['type']=='pinned_denied'
                        and isinstance(start['reason'],str) and start['reason']):
                    raise PinnedBundleDenied(start['reason'])
                if (not isinstance(start,dict) or set(start)!={'type','target','size','sha256','owner','repository'}
                        or start['type']!='pinned_start' or start['target']!=revision
                        or type(start['size']) is not int or not 0<start['size']<=MAX_BUNDLE_BYTES
                        or not isinstance(start['sha256'],str)
                        or re.fullmatch(r'[0-9a-f]{64}',start['sha256']) is None
                        or any(not isinstance(start[k],str) or not start[k] for k in ('owner','repository'))):
                    raise ValueError('Invalid pinned bundle header')
                content=bytearray(); digest=hashlib.sha256()
                while len(content)<start['size']:
                    chunk=_parse(await _read(reader))
                    if (not isinstance(chunk,dict) or set(chunk)!={'type','offset','data_base64'}
                            or chunk['type']!='pinned_chunk' or type(chunk['offset']) is not int
                            or chunk['offset']!=len(content) or not isinstance(chunk['data_base64'],str)):
                        raise ValueError('Invalid pinned bundle chunk')
                    data=base64.b64decode(chunk['data_base64'],validate=True)
                    if not data or len(data)>128*1024 or len(content)+len(data)>start['size']:
                        raise ValueError('Invalid pinned bundle size')
                    content.extend(data); digest.update(data)
                done=_parse(await _read(reader))
                if (done!={'type':'pinned_done','size':len(content),'sha256':start['sha256']}
                        or digest.hexdigest()!=start['sha256']):
                    raise ValueError('Pinned bundle delivery did not complete')
                return start['owner'],start['repository'],bytes(content)
        except asyncio.CancelledError:
            raise
        except PinnedBundleDenied:
            raise
        except (OSError,EOFError,TimeoutError,ValueError,TypeError,UnicodeError,RecursionError):
            raise GitHubRelayUncertain('pinned:'+revision) from None
        finally:
            if writer is not None: await _close(writer)


class GitHubRelayClient:
    """Sandbox-side client for governed repository requests."""

    def __init__(self,path,*,peer_uid=None):
        path=Path(path)
        if (not path.is_absolute() or '..' in path.parts
                or (peer_uid is not None and (type(peer_uid) is not int or peer_uid<0))):
            raise ValueError('Absolute GitHub socket path and valid peer required')
        self.path,self.peer_uid=str(path),peer_uid

    async def request(self,*,method,path,body,justification=b'',request_id=None,provenance=None,command_binding=None):
        if request_id is None: request_id=str(uuid.uuid4())
        if (not isinstance(method,str) or not isinstance(path,str) or not isinstance(body,bytes)
                or not isinstance(justification,bytes) or len(justification)>_JUSTIFICATION_LIMIT
                or not isinstance(request_id,str) or not _ID.fullmatch(request_id)
                or command_binding is not None and (not isinstance(command_binding,str)
                    or re.fullmatch(r'[0-9a-f]{64}',command_binding) is None)):
            raise ValueError('Invalid GitHub relay input')
        provenance=_provenance(provenance)
        value={'request_id':request_id,'method':method,'path':path,'body_base64':_b64(body),
               'justification_base64':_b64(justification)}
        if provenance is not None: value['provenance']=provenance
        if command_binding is not None: value['command_binding']=command_binding
        raw=_encode(value)
        if len(raw)>_FRAME_LIMIT: raise ValueError('GitHub relay request exceeds frame limit')
        writer=None
        try:
            async with asyncio.timeout(_CLIENT_TIMEOUT):
                reader,writer=await asyncio.open_unix_connection(self.path)
                if self.peer_uid is not None and _peer(writer)!=self.peer_uid:
                    raise ValueError('Untrusted GitHub relay peer')
                await _write(writer,raw)
                response=_parse(await _read(reader))
            if (isinstance(response,dict) and set(response)=={'type','decision','reason'}
                    and response['type']=='denied' and response['decision'] is False
                    and isinstance(response['reason'],str) and response['reason']):
                return {'decision':False,'reason':response['reason']}
            if (not isinstance(response,dict) or set(response) not in ({'type','result'},
                    {'type','result','request_id','attempt'}) or response['type']!='result'
                    or not isinstance(response['result'],dict) or type(response['result'].get('decision')) is not bool):
                raise ValueError('Invalid GitHub relay response')
            result=response['result']
            if result['decision'] is False:
                if (set(result)!={'decision','reason'} or not isinstance(result['reason'],str)
                        or not result['reason']): raise ValueError('Invalid GitHub denial')
            else:
                if (set(result)!={'decision','request_id','response'} or not isinstance(result['request_id'],str)
                        or not result['request_id'] or not isinstance(result['response'],dict)
                        or set(result['response'])!={'status','headers','body_base64'}
                        or type(result['response']['status']) is not int or not 100<=result['response']['status']<=599
                        or not isinstance(result['response']['headers'],list)
                        or any(not isinstance(pair,list) or len(pair)!=2 or any(not isinstance(item,str) for item in pair)
                               for pair in result['response']['headers'])
                        or not isinstance(result['response']['body_base64'],str)):
                    raise ValueError('Invalid GitHub result')
                base64.b64decode(result['response']['body_base64'],validate=True)
            if 'attempt' in response:
                if (response['request_id']!=request_id or type(response['attempt']) is not int
                        or response['attempt']<1): raise ValueError('Invalid retained attempt')
                ack={'request_id':request_id,'attempt':response['attempt']}
                async with asyncio.timeout(_ACK_TIMEOUT):
                    await _write(writer,_encode(ack))
                    confirmed=_parse(await _read(reader))
                if (not isinstance(confirmed,dict) or set(confirmed)!={'type','request_id','attempt'}
                        or confirmed['type']!='acknowledged' or confirmed['request_id']!=request_id
                        or type(confirmed['attempt']) is not int or confirmed['attempt']!=ack['attempt']):
                    raise ValueError('GitHub acknowledgement was not confirmed')
            return result
        except asyncio.CancelledError:
            raise
        except Exception:
            raise GitHubRelayUncertain(request_id) from None
        finally:
            if writer is not None: await _close(writer)
