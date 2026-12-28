"""Audited command transport to a separately isolated native gh executor.

The host must isolate mounts, provision role UIDs and bind each endpoint to one
principal and repository. This module does not launch those roles or prove a
deployed boundary. Actual GitHub effects still go through the governed relay.
"""

import asyncio
import base64
import json
import os
from pathlib import Path
import uuid

from .audit_latch import AuditLatch
from .checkbox_transport import _peer
from .deadlines import (GH_COMMAND_CLIENT_SECONDS, GH_EXECUTION_SECONDS, GH_EXECUTOR_CLIENT_SECONDS,
                        GH_GATEWAY_SECONDS, GH_INPUT_SECONDS, TRANSPORT_DELIVERY_SECONDS)
from .gh_api import GhApiRunner, GhApiSpec, GhPrReviewSpec, GhPrCreateSpec, GhExecutionUncertain, _MAX_BODY, _MAX_OUTPUT
from .github_account import GitHubAccount, parse_account_command
from .github_outbox_contract import _ID
from .github_repository import _NAME
from .mediation import EffectUncertain
from .model_relay import _encode, _parse, _read, _write
from .worker_transport import _close


_CHUNK=64*1024
_AUDIT_CHUNK=128*1024
_INPUT_TIMEOUT=GH_INPUT_SECONDS
_EXECUTION_TIMEOUT=GH_EXECUTION_SECONDS
_EXECUTOR_CLIENT_TIMEOUT=GH_EXECUTOR_CLIENT_SECONDS
_GATEWAY_TIMEOUT=GH_GATEWAY_SECONDS
_COMMAND_CLIENT_TIMEOUT=GH_COMMAND_CLIENT_SECONDS
_DELIVERY_TIMEOUT=TRANSPORT_DELIVERY_SECONDS


def _path(value):
    path=Path(value)
    if not path.is_absolute() or '..' in path.parts: raise ValueError('Absolute socket path required')
    return path


def _identity(owner,repository):
    if (not isinstance(owner,str) or not _NAME.fullmatch(owner) or not isinstance(repository,str)
            or not _NAME.fullmatch(repository)):
        raise ValueError('Configured GitHub repository required')
    return owner,repository


def _request(raw,owner,repository):
    value=_parse(raw)
    if (not isinstance(value,dict) or not {'request_id','argv','stdin_base64'}<=set(value)
            or set(value)-{'request_id','argv','stdin_base64','publication_id'}
            or not isinstance(value['stdin_base64'],str)):
        raise ValueError('Invalid gh command request')
    body=base64.b64decode(value['stdin_base64'],validate=True)
    prefix=value['argv'][:2] if isinstance(value['argv'],list) else None
    if prefix==['issue','create']:
        if 'publication_id' in value: raise ValueError('Publication ID is only valid for PR creation')
        return GhApiSpec.parse_issue_create(value['argv'],body,owner=owner,repository=repository,
                                            request_id=value['request_id'])
    parser=({('pr','review'):GhPrReviewSpec,('pr','create'):GhPrCreateSpec}.get(tuple(prefix),GhApiSpec)
            if prefix is not None else GhApiSpec)
    if parser is GhPrCreateSpec:
        return parser.parse(value['argv'],body,owner=owner,repository=repository,request_id=value['request_id'],
                            publication_id=value.get('publication_id'))
    if 'publication_id' in value: raise ValueError('Publication ID is only valid for PR creation')
    return parser.parse(value['argv'],body,owner=owner,repository=repository,request_id=value['request_id'])


def _chunked(raw,size):
    for offset in range(0,len(raw),size): yield offset,raw[offset:offset+size]


class GhCommandUncertain(EffectUncertain):
    """A command result was not confirmed; retain its stable request ID."""

    def __init__(self,request_id):
        super().__init__('The gh command result was not confirmed')
        self.request_id=request_id


class GhExecutorServer:
    """Accept a validated command only from the trusted InkBox UID."""

    def __init__(self,runner,*,owner,repository,inkbox_uid):
        if (not isinstance(runner,GhApiRunner) or type(inkbox_uid) is not int or inkbox_uid<0
                or inkbox_uid==os.getuid()):
            raise ValueError('A native gh runner and distinct trusted InkBox UID are required')
        self.owner,self.repository=_identity(owner,repository)
        self.runner,self.inkbox_uid=runner,inkbox_uid
        self.lock=asyncio.Lock()

    async def handle(self,reader,writer):
        request_id=None
        try:
            if _peer(writer)!=self.inkbox_uid: return
            async with asyncio.timeout(_INPUT_TIMEOUT):
                raw=await _read(reader)
            spec=_request(raw,self.owner,self.repository); request_id=spec.request_id
            async with asyncio.timeout(_EXECUTION_TIMEOUT):
                async with self.lock:
                    result=await self.runner.run(spec)
                stdout=base64.b64decode(result['stdout_base64'],validate=True)
                stderr=base64.b64decode(result['stderr_base64'],validate=True)
                if len(stdout)>_MAX_OUTPUT or len(stderr)>_MAX_OUTPUT: raise ValueError('Invalid gh output')
                await _write(writer,_encode({'type':'start','request_id':request_id,'exit_code':result['exit_code'],
                    'request_submitted':result['request_submitted'],'outcome_observed':result['outcome_observed'],
                    'unconfirmed':result['unconfirmed'],'stdout_size':len(stdout),'stderr_size':len(stderr)}))
                for name,data in (('stdout',stdout),('stderr',stderr)):
                    for offset,part in _chunked(data,_CHUNK):
                        await _write(writer,_encode({'type':'chunk','stream':name,'offset':offset,
                                                     'data_base64':base64.b64encode(part).decode('ascii')}))
                await _write(writer,_encode({'type':'done','request_id':request_id}))
        except asyncio.CancelledError:
            raise
        except GhExecutionUncertain as error:
            if request_id is not None:
                try:
                    async with asyncio.timeout(_DELIVERY_TIMEOUT):
                        await _write(writer,_encode({'type':'error','request_id':request_id,
                            'request_submitted':error.request_submitted,'outcome_observed':error.outcome_observed}))
                except Exception: pass
        except Exception:
            if request_id is not None:
                try:
                    async with asyncio.timeout(_DELIVERY_TIMEOUT):
                        await _write(writer,_encode({'type':'error','request_id':request_id}))
                except Exception: pass
        finally:
            await _close(writer)

    async def listen(self,path):
        path=_path(path)
        if os.path.lexists(path): raise FileExistsError('gh executor socket already exists')
        server=await asyncio.start_unix_server(self.handle,path=str(path)); os.chmod(path,0o660)
        return server


class _GhResultSocket:
    """Authenticate a peer and validate its bounded ordered result stream."""

    def __init__(self,path,*,peer_uid,timeout):
        if type(peer_uid) is not int or peer_uid<0: raise ValueError('Trusted peer UID required')
        self.path=str(_path(path)); self.peer_uid,self.timeout=peer_uid,timeout

    async def stream(self,raw,request_id):
        writer=None; started=False; sizes={}; offsets={'stdout':0,'stderr':0}; current='stdout'
        try:
            async with asyncio.timeout(self.timeout):
                reader,writer=await asyncio.open_unix_connection(self.path)
                if _peer(writer)!=self.peer_uid: raise ValueError('Untrusted gh executor peer')
                await _write(writer,raw)
                while True:
                    event=_parse(await _read(reader))
                    if not isinstance(event,dict): raise ValueError('Invalid gh executor event')
                    kind=event.get('type')
                    if kind=='error' and not started and set(event) in (
                            {'type','request_id'},{'type','request_id','request_submitted','outcome_observed'}):
                        if (event['request_id']!=request_id or any(type(event[key]) is not bool
                                for key in ('request_submitted','outcome_observed') if key in event)
                                or event.get('outcome_observed',False) and not event.get('request_submitted',False)):
                            raise ValueError('Invalid gh error identity')
                        yield event
                        return
                    if kind=='refused' and not started:
                        if (set(event)!={'type','request_id','reason'} or event['request_id']!=request_id
                                or not isinstance(event['reason'],str) or not 0<len(event['reason'])<=4096):
                            raise ValueError('Invalid gh refusal')
                        yield event
                        return
                    if kind=='start' and not started:
                        if (set(event)!={'type','request_id','exit_code','request_submitted','outcome_observed',
                                       'unconfirmed','stdout_size','stderr_size'}
                                or event['request_id']!=request_id or type(event['exit_code']) is not int
                                or any(type(event[key]) is not bool for key in
                                       ('request_submitted','outcome_observed','unconfirmed'))
                                or any(type(event[key]) is not int or not 0<=event[key]<=_MAX_OUTPUT
                                       for key in ('stdout_size','stderr_size'))
                                or event['outcome_observed'] and not event['request_submitted']
                                or event['unconfirmed'] and (not event['request_submitted'] or event['outcome_observed'])):
                            raise ValueError('Invalid gh result metadata')
                        sizes={'stdout':event['stdout_size'],'stderr':event['stderr_size']}; started=True
                    elif kind=='chunk' and started:
                        if set(event)!={'type','stream','offset','data_base64'}:
                            raise ValueError('Invalid gh output chunk')
                        name=event['stream']
                        if name=='stderr' and current=='stdout':
                            if offsets['stdout']!=sizes['stdout']: raise ValueError('Incomplete gh stdout')
                            current='stderr'
                        if (name!=current or type(event['offset']) is not int or event['offset']!=offsets[name]
                                or not isinstance(event['data_base64'],str)):
                            raise ValueError('Invalid gh output order')
                        part=base64.b64decode(event['data_base64'],validate=True)
                        if not part or len(part)>_CHUNK or offsets[name]+len(part)>sizes[name]:
                            raise ValueError('Invalid gh output size')
                        offsets[name]+=len(part)
                    elif kind=='done' and started:
                        if (set(event)!={'type','request_id'} or event['request_id']!=request_id
                                or offsets!=sizes): raise ValueError('Incomplete gh output')
                        yield event
                        return
                    else: raise ValueError('Unexpected gh executor event')
                    yield event
        except asyncio.CancelledError:
            raise
        except Exception:
            raise GhCommandUncertain(request_id) from None
        finally:
            if writer is not None: await _close(writer)


class GhExecutorClient(_GhResultSocket):
    """InkBox client bound to the executor's configured repository."""

    def __init__(self,path,*,owner,repository,peer_uid):
        super().__init__(path,peer_uid=peer_uid,timeout=_EXECUTOR_CLIENT_TIMEOUT)
        self.owner,self.repository=_identity(owner,repository)


class GhCommandGateway:
    """Route audited Sandbox commands to configured repository executors."""

    def __init__(self,executor,audit,*,principal,owner,repository,sandbox_uid,additional_executors=(),
                 account_runner=None,start_executor=None):
        if (not isinstance(executor,GhExecutorClient) or not isinstance(audit,AuditLatch)
                or not isinstance(principal,str) or not principal or type(sandbox_uid) is not int or sandbox_uid<0
                or start_executor is not None and not callable(start_executor)
                or not isinstance(additional_executors,(tuple,list))
                or any(not isinstance(item,GhExecutorClient) for item in additional_executors)
                or account_runner is not None and (not isinstance(account_runner,GitHubAccount)
                    or account_runner.audit is not audit or account_runner.principal!=principal)):
            raise ValueError('Trusted executor, audit, principal and Sandbox UID are required')
        self.owner,self.repository=_identity(owner,repository)
        if (executor.owner,executor.repository)!=(self.owner,self.repository):
            raise ValueError('Executor and gateway repositories differ')
        executors=(executor,*additional_executors)
        identities=[(item.owner.casefold(),item.repository.casefold()) for item in executors]
        if len(set(identities))!=len(identities) or len({item.path for item in executors})!=len(executors):
            raise ValueError('Each gh repository needs a distinct executor')
        self.executor,self.audit,self.principal,self.sandbox_uid=executor,audit,principal,sandbox_uid
        self.additional_executors=tuple(additional_executors)
        self.account_runner=account_runner
        self.start_executor=start_executor

    async def _record(self,kind,**fields):
        await self.audit.record(kind,_encode({'principal':self.principal,**fields}))

    async def handle(self,reader,writer):
        call_id=uuid.uuid4().hex; observed=bytearray(); complete=False; request_id=None
        try:
            uid=_peer(writer)
            if uid!=self.sandbox_uid:
                await self._record('gh_command_peer_refused',call_id=call_id,uid=uid)
                return
            try:
                async with asyncio.timeout(_INPUT_TIMEOUT):
                    raw=await _read(reader,observed); complete=True
            finally:
                for offset,part in _chunked(bytes(observed),_AUDIT_CHUNK):
                    await self._record('gh_command_ingress',call_id=call_id,offset=offset,
                                       total=len(observed),complete=complete,
                                       raw_base64=base64.b64encode(part).decode('ascii'))
            try:
                # The workspace is the default when a PR command omits --repo.
                # Each parser rejects an explicitly different repository.
                account_spec=None
                for executor in (self.executor,*self.additional_executors):
                    try:
                        spec=_request(raw,executor.owner,executor.repository)
                        break
                    except (ValueError,TypeError,UnicodeError,RecursionError):
                        continue
                else:
                    account_spec=parse_account_command(raw)
                    if self.account_runner is None:
                        raise PermissionError('Account commands are not authorized for this user.')
                if account_spec is None:
                    request_id=spec.request_id; owner,repository=executor.owner,executor.repository
                else:
                    request_id,_,owner,repository=account_spec
            except PermissionError as error:
                request_id=account_spec[0]
                reason=str(error)
                await self._record('gh_command_refused',call_id=call_id,request_id=request_id,reason=reason)
                async with asyncio.timeout(_DELIVERY_TIMEOUT):
                    await _write(writer,_encode({'type':'refused','request_id':request_id,'reason':reason}))
                return
            except (ValueError,TypeError,UnicodeError,RecursionError):
                try:
                    candidate=_parse(raw).get('request_id')
                    if isinstance(candidate,str) and _ID.fullmatch(candidate): request_id=candidate
                except (AttributeError,ValueError,TypeError,UnicodeError,RecursionError): pass
                reason='Unsupported gh command or repository.'
                await self._record('gh_command_refused',call_id=call_id,request_id=request_id,reason=reason)
                async with asyncio.timeout(_DELIVERY_TIMEOUT):
                    await _write(writer,_encode({'type':'refused','request_id':request_id,'reason':reason}))
                return
            await self._record('gh_command_route',call_id=call_id,request_id=request_id,
                               owner=owner,repository=repository,
                               **({'execution_scope':'account_process'} if account_spec is not None else {}))
            async with asyncio.timeout(_GATEWAY_TIMEOUT):
                if account_spec is None and self.start_executor is not None:
                    await self.start_executor(executor_path=executor.path)
                events=(executor.stream(raw,request_id) if account_spec is None
                        else self.account_runner.stream(account_spec))
                async for event in events:
                    encoded=_encode(event)
                    await self._record('gh_command_executor_event',call_id=call_id,request_id=request_id,
                                       event_base64=base64.b64encode(encoded).decode('ascii'))
                    await _write(writer,encoded)
        except asyncio.CancelledError:
            raise
        except Exception as error:
            try:
                await self._record('gh_command_failure',call_id=call_id,request_id=request_id,
                                   type=type(error).__name__)
                async with asyncio.timeout(_DELIVERY_TIMEOUT):
                    await _write(writer,_encode({'type':'error','request_id':request_id}))
            except Exception: pass
        finally:
            await _close(writer)

    async def listen(self,path):
        path=_path(path)
        if os.path.lexists(path): raise FileExistsError('gh command socket already exists')
        server=await asyncio.start_unix_server(self.handle,path=str(path)); os.chmod(path,0o660)
        return server


class GhCommandClient:
    """Sandbox client, bound to a configured InkBox UID and request ID."""

    def __init__(self,path,*,peer_uid):
        if type(peer_uid) is not int or peer_uid<0: raise ValueError('Trusted InkBox UID required')
        self.path=str(_path(path)); self.peer_uid=peer_uid

    async def stream(self,argv,body,request_id,publication_id=None):
        if (not isinstance(argv,(list,tuple)) or any(not isinstance(value,str) for value in argv)
                or len(argv)>140 or not isinstance(body,bytes) or len(body)>_MAX_BODY
                or not isinstance(request_id,str) or not _ID.fullmatch(request_id)):
            raise ValueError('Bounded gh command input and request ID required')
        value={'request_id':request_id,'argv':argv,'stdin_base64':base64.b64encode(body).decode('ascii')}
        if publication_id is not None: value['publication_id']=publication_id
        raw=_encode(value)
        client=_GhResultSocket(self.path,peer_uid=self.peer_uid,timeout=_COMMAND_CLIENT_TIMEOUT)
        async for event in client.stream(raw,request_id): yield event
