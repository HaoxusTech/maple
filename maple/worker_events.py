"""Audited, acknowledged observations from one untrusted Sandbox worker.

This transport can retain one selected event locally, but is not durable audit.
It exposes turn lifecycle, classified agent messages and selected native tool
and user-input observations; it excludes native reasoning and does not claim token streaming.
"""

import asyncio
import base64
from copy import deepcopy
import hashlib
import json
import math
import os
from pathlib import Path
import re
import uuid

from .audit_latch import AuditLatch
from .model_limits import REQUEST_TOO_LARGE_MESSAGE
from .worker_transport import _close, _json, _peer_uid, _read, _read_observed, _write, _LIMIT

_IDLE_WAIT=25.0
def _encode(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(',', ':')).encode()


def is_incomplete_response(event):
    """Recognize a bounded report of a response omitted from transport."""
    return (isinstance(event,dict) and set(event)=={'type','turn_id','response_type','bytes','sha256'}
            and event['type']=='response_incomplete' and event['response_type'] in ('progress','final_answer')
            and isinstance(event['turn_id'],str) and 0<len(event['turn_id'])<=256
            and type(event['bytes']) is int and event['bytes']>_LIMIT
            and isinstance(event['sha256'],str) and re.fullmatch(r'[0-9a-f]{64}',event['sha256']) is not None)


_TOOL_ITEMS = frozenset(('commandExecution','fileChange','mcpToolCall','dynamicToolCall','webSearch'))
_TOOL_DELTAS = frozenset(('item/commandExecution/outputDelta','item/fileChange/outputDelta'))
_TOOL_UPDATES = {'item/commandExecution/terminalInteraction':'stdin',
                 'item/fileChange/patchUpdated':'changes','item/mcpToolCall/progress':'message'}


def _governance_critical(method,params):
    """Identify failures and observations that must not disappear in review."""
    if not isinstance(method,str): return True
    if method in ('maple/error','maple/prompt','turn/started','turn/completed','turn/diff/updated'):
        return True
    if method in _TOOL_DELTAS or method in _TOOL_UPDATES: return True
    if method in ('item/started','item/completed'):
        if not isinstance(params,dict) or not isinstance(params.get('item'),dict): return True
        item=params['item']; kind=item.get('type')
        return (not isinstance(kind,str) or kind in _TOOL_ITEMS or
                (method=='item/completed' and kind=='agentMessage' and item.get('phase')=='final_answer'))
    return False


def _tool_observation(method, params):
    """Recognize tool activity without forwarding native reasoning events."""
    if (not isinstance(method,str) or not isinstance(params,dict)
            or not isinstance(params.get('threadId'),str) or not params['threadId']
            or not isinstance(params.get('turnId'),str) or not params['turnId']):
        return False
    if method in ('item/started','item/completed'):
        item=params.get('item')
        return (isinstance(item,dict) and isinstance(item.get('type'),str) and item['type'] in _TOOL_ITEMS
                and isinstance(item.get('id'),str) and bool(item['id']))
    if method in _TOOL_DELTAS:
        return (isinstance(params.get('itemId'),str) and bool(params['itemId'])
                and isinstance(params.get('delta'),str))
    if method in _TOOL_UPDATES:
        value=params.get(_TOOL_UPDATES[method])
        return (isinstance(params.get('itemId'),str) and bool(params['itemId'])
                and (isinstance(value,list) if method=='item/fileChange/patchUpdated' else isinstance(value,str))
                and (method!='item/commandExecution/terminalInteraction'
                     or isinstance(params.get('processId'),str) and bool(params['processId'])))
    if method=='turn/diff/updated': return isinstance(params.get('diff'),str)
    return False


def _observation_id(value):
    if (not isinstance(value,str) or not 0<len(value)<=256
            or any(ord(char)<33 or ord(char)==127 for char in value)):
        return False
    try: return len(value.encode('utf-8'))<=256
    except UnicodeError: return False


def is_incomplete_tool_observation(event):
    """Validate a bounded marker without claiming the original tool bytes."""
    return (isinstance(event,dict)
            and set(event)=={'type','turn_id','thread_id','method','item_id','item_type','bytes','sha256'}
            and event['type']=='tool_activity_incomplete'
            and _observation_id(event['turn_id']) and _observation_id(event['thread_id'])
            and isinstance(event['method'],str)
            and event['method'] in {'item/started','item/completed','turn/diff/updated',*_TOOL_DELTAS,*_TOOL_UPDATES}
            and (event['item_id'] is None if event['method']=='turn/diff/updated' else _observation_id(event['item_id']))
            and (isinstance(event['item_type'],str) and event['item_type'] in _TOOL_ITEMS
                 if event['method'] in ('item/started','item/completed')
                 else event['item_type'] is None)
            and type(event['bytes']) is int and event['bytes']>_LIMIT
            and isinstance(event['sha256'],str) and re.fullmatch(r'[0-9a-f]{64}',event['sha256']) is not None)


def _native_user_candidate(method,params):
    return (method=='item/completed' and isinstance(params,dict) and isinstance(params.get('item'),dict)
            and params['item'].get('type')=='userMessage')


def _native_user_observation(method,params):
    """Recognize a completed native user message without asserting its origin."""
    if (not _native_user_candidate(method,params)
            or not isinstance(params.get('threadId'),str) or not params['threadId']
            or not isinstance(params.get('turnId'),str) or not params['turnId']):
        return False
    item=params.get('item')
    return (isinstance(item,dict) and item.get('type')=='userMessage'
            and isinstance(item.get('id'),str) and bool(item['id']) and isinstance(item.get('content'),list))


def is_native_user_observation(event):
    """Validate a retained user-input observation and any captured native wire."""
    if (not isinstance(event,dict) or set(event) not in ({'type','turn_id','params'},
            {'type','turn_id','params','native_wire_base64'})
            or event['type']!='native_user_input' or not _native_user_observation('item/completed',event['params'])
            or event['turn_id']!=event['params']['turnId']): return False
    if 'native_wire_base64' not in event: return True
    try:
        original=_json(base64.b64decode(event['native_wire_base64'],validate=True))
        return (isinstance(original,dict) and {'method','params'}<=set(original)
                and set(original)<={'method','params','jsonrpc','emittedAtMs'}
                and original.get('method')=='item/completed' and original.get('params')==event['params']
                and ('jsonrpc' not in original or original['jsonrpc']=='2.0')
                and ('emittedAtMs' not in original or type(original['emittedAtMs']) is int))
    except (ValueError,TypeError,UnicodeError,RecursionError): return False


def is_incomplete_native_user_observation(event):
    """Validate metadata for an omitted native input, not its content or origin."""
    return (isinstance(event,dict)
            and set(event)=={'type','thread_id','turn_id','item_id','bytes','sha256'}
            and event['type']=='native_user_input_incomplete'
            and all(_observation_id(event[key]) for key in ('thread_id','turn_id','item_id'))
            and type(event['bytes']) is int and event['bytes']>_LIMIT
            and isinstance(event['sha256'],str) and re.fullmatch(r'[0-9a-f]{64}',event['sha256']) is not None)


def _native_prompt_id(value):
    if (not isinstance(value,str) or not 0<len(value)<=256
            or any(ord(char)<33 or ord(char)==127 for char in value)):
        return False
    try: value.encode('utf-8')
    except UnicodeError: return False
    return True


def is_incomplete_native_prompt(event):
    """Validate a bounded marker without claiming the omitted prompt content."""
    return (isinstance(event,dict)
            and (set(event)=={'type','thread_id','turn_id','bytes','sha256'}
                 or set(event)=={'type','thread_id','turn_id','bytes','sha256','kind'}
                    and event['kind']=='other')
            and event['type']=='native_prompt_incomplete'
            and _native_prompt_id(event['thread_id']) and _native_prompt_id(event['turn_id'])
            and type(event['bytes']) is int and event['bytes']>_LIMIT
            and isinstance(event['sha256'],str) and re.fullmatch(r'[0-9a-f]{64}',event['sha256']) is not None)


def is_native_prompt(event):
    """Validate prompt provenance and any native wire without authorizing it."""
    if (not isinstance(event,dict) or set(event) not in ({'type','turn_id','prompt'},
            {'type','turn_id','prompt','native_wire_base64'}) or event['type']!='native_prompt'
            or not isinstance(event['prompt'],dict) or set(event['prompt'])!={'token','method','params'}):
        return False
    prompt=event['prompt']; params=prompt['params']
    if (not isinstance(prompt['token'],str) or re.fullmatch(r'[0-9a-f]{32}',prompt['token']) is None
            or not isinstance(prompt['method'],str) or not prompt['method']
            or not isinstance(params,dict) or not _native_prompt_id(params.get('threadId'))
            or not _native_prompt_id(params.get('turnId'))
            or event['turn_id']!=params['turnId']):
        return False
    if 'native_wire_base64' not in event: return True
    try:
        original=_json(base64.b64decode(event['native_wire_base64'],validate=True))
        request_id=original.get('id') if isinstance(original,dict) else None
        return (isinstance(original,dict) and {'id','method','params'}<=set(original)
                and set(original)<={'id','method','params','jsonrpc','emittedAtMs'}
                and (type(request_id) is int or isinstance(request_id,str) and bool(request_id))
                and original['method']==prompt['method'] and original['params']==params
                and ('jsonrpc' not in original or original['jsonrpc']=='2.0')
                and ('emittedAtMs' not in original or type(original['emittedAtMs']) is int))
    except (ValueError,TypeError,UnicodeError,RecursionError): return False


def is_tool_observation(event):
    """Validate an audit-only observation received over the worker socket."""
    if (not isinstance(event,dict) or set(event) not in ({'type','turn_id','method','params'},
            {'type','turn_id','method','params','native_wire_base64'})
            or event['type']!='tool_activity' or not _tool_observation(event['method'],event['params'])
            or event['turn_id']!=event['params']['turnId']):
        return False
    if 'native_wire_base64' not in event: return True
    try:
        wire=base64.b64decode(event['native_wire_base64'],validate=True)
        original=_json(wire)
        return (isinstance(original,dict) and {'method','params'}<=set(original)
                and set(original)<={'method','params','jsonrpc','emittedAtMs'}
                and original.get('method')==event['method'] and original.get('params')==event['params']
                and ('jsonrpc' not in original or original['jsonrpc']=='2.0')
                and ('emittedAtMs' not in original or type(original['emittedAtMs']) is int))
    except (ValueError,TypeError,UnicodeError,RecursionError):
        return False


def command_output_progress(event, *, prior_text=''):
    """Project validated command output, reconciling retained deltas.

    The original observation remains the source of truth; this projection
    supplies text and turn identity without trusting detached native bytes.
    """
    if not isinstance(prior_text,str): raise ValueError('Command output prefix must be text')
    if not is_tool_observation(event): return None
    if event['method']=='item/commandExecution/outputDelta':
        if prior_text: raise ValueError('A delta cannot have a prior output prefix')
        text=event['params']['delta']
    elif event['method']=='item/completed' and event['params']['item']['type']=='commandExecution':
        text=event['params']['item'].get('aggregatedOutput')
        if not isinstance(text,str): return None
        if text.startswith(prior_text):
            text=text[len(prior_text):]
        elif not text.endswith(prior_text):
            raise ValueError('Command output does not match retained deltas')
        # A retained suffix means early output was missed. Return the complete
        # snapshot so the live view can recover it from the completion.
    else: return None
    return {'type':'progress','turn_id':event['turn_id'],'text':text} if text else None


def is_lifecycle_observation(event):
    """Validate a bounded lifecycle observation, including known failures."""
    if not isinstance(event,dict) or not isinstance(event.get('turn_id'),str) or not event['turn_id']:
        return False
    if event.get('type')=='turn/started':
        return set(event)=={'type','turn_id'}
    if event.get('type')!='turn/completed' or not isinstance(event.get('status'),str):
        return False
    fields={'type','turn_id','status'}
    if set(event)==fields: return True
    return (set(event)==fields|{'failure_reason'} and event['status']=='failed'
            and event['failure_reason'] in ('usage_limit','request_too_large','model_overloaded'))


def _project(method, params, *, classify_failure=True):
    """Select user-facing messages and audit-only activity, never native reasoning."""
    if not isinstance(params, dict):
        return None
    if method=='maple/prompt':
        # Retain the complete prompt for later validation and routing. The
        # Sandbox remains untrusted; this observation is not authorization to
        # expose the question or answer it.
        nested=params.get('params')
        result={'type':'native_prompt','turn_id':nested.get('turnId') if isinstance(nested,dict) else None,
                'prompt':deepcopy(dict(params))}
        wire=getattr(params,'native_wire',None)
        if wire is not None: result['native_wire_base64']=base64.b64encode(wire.encode('utf-8')).decode('ascii')
        return result
    if _native_user_candidate(method,params):
        result={'type':'native_user_input','turn_id':params.get('turnId'),'params':deepcopy(dict(params))}
        wire=getattr(params,'native_wire',None)
        if wire is not None: result['native_wire_base64']=base64.b64encode(wire.encode('utf-8')).decode('ascii')
        return result
    if _tool_observation(method,params):
        result={'type':'tool_activity','turn_id':params['turnId'],'method':method,'params':deepcopy(dict(params))}
        wire=getattr(params,'native_wire',None)
        if wire is not None:
            result['native_wire_base64']=base64.b64encode(wire.encode('utf-8')).decode('ascii')
        return result
    if method in ('turn/started', 'turn/completed'):
        turn = params.get('turn')
        if not isinstance(turn, dict) or not isinstance(turn.get('id'), str) or not turn['id']:
            return None
        result = {'type': method, 'turn_id': turn['id']}
        if method == 'turn/completed':
            if not isinstance(turn.get('status'), str): return None
            result['status'] = turn['status']
            error=turn.get('error')
            if classify_failure and turn['status']=='failed' and isinstance(error,dict):
                info=error.get('codexErrorInfo')
                if info=='usageLimitExceeded':
                    result['failure_reason']='usage_limit'
                elif info=='serverOverloaded':
                    result['failure_reason']='model_overloaded'
                elif (isinstance(info,dict) and set(info)=={'httpConnectionFailed'}
                      and isinstance(info['httpConnectionFailed'],dict)
                      and set(info['httpConnectionFailed'])=={'httpStatusCode'}
                      and type(info['httpConnectionFailed']['httpStatusCode']) is int
                      and info['httpConnectionFailed']['httpStatusCode']==413):
                    result['failure_reason']='request_too_large'
        return result
    if method == 'item/completed':
        item = params.get('item')
        if (isinstance(item, dict) and item.get('type') == 'agentMessage'
                and item.get('phase') in ('commentary', 'partial_answer', 'final_answer') and isinstance(item.get('text'), str)
                and isinstance(params.get('turnId'), str) and params['turnId']):
            kind = 'final_answer' if item['phase'] == 'final_answer' else 'progress'
            result = {'type':kind, 'turn_id':params['turnId'], 'text':item['text']}
            if kind == 'final_answer' and params.get('private_workspace_save') in ('saved', 'unconfirmed'):
                result['private_workspace_save'] = params['private_workspace_save']
            return result
    return None


def _governance_project(method,params):
    """Preserve prompt, error and malformed critical events as review failures."""
    if _native_user_candidate(method,params): return None
    result=None if method=='maple/prompt' else _project(method,params,classify_failure=False)
    if result is not None or not _governance_critical(method,params): return result
    failure={'type':'governance_failure','method':method,'params':deepcopy(params)}
    wire=getattr(params,'native_wire',None)
    if wire is not None: failure['native_wire_base64']=base64.b64encode(wire.encode('utf-8')).decode('ascii')
    return failure


class WorkerEventServer:
    """One consumer queue, with one unacknowledged event held across reconnects."""

    def __init__(self, worker, *, spool=None, governance_mode=False):
        if not isinstance(getattr(worker, 'events', None), asyncio.Queue) or type(governance_mode) is not bool:
            raise ValueError('Native event queue is required')
        if spool is not None:
            from .worker_event_spool import WorkerEventSpool
            if not isinstance(spool, WorkerEventSpool): raise ValueError('Invalid event spool')
            if governance_mode and (spool.pending is not None or spool.last_ack is not None):
                raise ValueError('Governance reviews require a fresh event spool')
        self.worker, self.spool, self.lock, self.failed = worker, spool, asyncio.Lock(), asyncio.Event()
        self.governance_mode=governance_mode
        self.project=_governance_project if governance_mode else _project
        self.pending, self.last_ack = (spool.pending, spool.last_ack) if spool else (None, None)

    def _save(self, pending, last_ack):
        try:
            if pending is not None:
                encoded=_encode(pending)
                if len(encoded)>_LIMIT:
                    event=pending['event']
                    if (not self.governance_mode and event.get('type') in ('progress','final_answer')
                            and isinstance(event.get('turn_id'),str) and 0<len(event['turn_id'])<=256):
                        pending={**pending,'event':{'type':'response_incomplete','turn_id':event['turn_id'],
                            'response_type':event['type'],'bytes':len(encoded),
                            'sha256':hashlib.sha256(encoded).hexdigest()}}
                        encoded=_encode(pending)
                    elif not self.governance_mode and is_tool_observation(event):
                        params=event['params']; method=event['method']
                        item=params['item'] if method in ('item/started','item/completed') else None
                        marker={'type':'tool_activity_incomplete','turn_id':event['turn_id'],
                            'thread_id':params['threadId'],'method':method,
                            'item_id':item['id'] if item is not None else
                                (None if method=='turn/diff/updated' else params['itemId']),
                            'item_type':item['type'] if item is not None else None,
                            'bytes':len(encoded),'sha256':hashlib.sha256(encoded).hexdigest()}
                        if is_incomplete_tool_observation(marker):
                            pending={**pending,'event':marker}
                            encoded=_encode(pending)
                    elif not self.governance_mode and is_native_user_observation(event):
                        params=event['params']
                        marker={'type':'native_user_input_incomplete','thread_id':params['threadId'],
                                'turn_id':params['turnId'],'item_id':params['item']['id'],
                                'bytes':len(encoded),'sha256':hashlib.sha256(encoded).hexdigest()}
                        if is_incomplete_native_user_observation(marker):
                            pending={**pending,'event':marker}
                            encoded=_encode(pending)
                    elif not self.governance_mode and is_native_prompt(event):
                        marker={'type':'native_prompt_incomplete','thread_id':event['prompt']['params']['threadId'],
                                'turn_id':event['turn_id'],'bytes':len(encoded),
                                'sha256':hashlib.sha256(encoded).hexdigest()}
                        if event['prompt']['method']!='item/tool/requestUserInput': marker['kind']='other'
                        if is_incomplete_native_prompt(marker):
                            pending={**pending,'event':marker}
                            encoded=_encode(pending)
                    if len(encoded)>_LIMIT: raise ValueError('Event exceeds transport limit')
            if self.spool is not None: self.spool.save(pending,last_ack)
            self.pending, self.last_ack = pending,last_ack
        except BaseException:
            self.failed.set()
            raise

    async def _wait_event(self, reader):
        """Stop waiting promptly on disconnect without losing a claimed event."""
        event_task = asyncio.create_task(self.worker.events.get())
        peer_task = asyncio.create_task(reader.read(1))
        captured = False
        def capture():
            nonlocal captured
            method, params = event_task.result()
            captured = True
            event = self.project(method, params)
            if event is not None:
                self._save({'id':str(uuid.uuid4()), 'event':event}, self.last_ack)
        try:
            await asyncio.wait((event_task, peer_task), return_when=asyncio.FIRST_COMPLETED)
            if event_task.done(): capture()
            if peer_task.done():
                if peer_task.result(): raise ValueError('Unexpected event request data')
                return False
            return True
        except BaseException:
            if not captured and event_task.done() and not event_task.cancelled():
                capture()
            raise
        finally:
            for task in (event_task, peer_task): task.cancel()
            await asyncio.gather(event_task, peer_task, return_exceptions=True)

    async def handle(self, reader, writer):
        try:
            async with asyncio.timeout(35):
                request = _json(await _read(reader))
                if request == {'operation':'probe'}:
                    await _write(writer,b'{"ready":true}')
                    return
                if request == {'operation':'governance_probe'} and self.governance_mode:
                    await _write(writer,b'{"ready":true,"governance":true,"version":1}')
                    return
                async with self.lock:
                    if request in ({'operation':'next'},{'operation':'next_or_idle'}):
                        if request['operation']=='next_or_idle':
                            try:
                                async with asyncio.timeout(_IDLE_WAIT):
                                    while self.pending is None:
                                        if not await self._wait_event(reader): return
                            except TimeoutError:
                                if self.pending is None:
                                    await _write(writer,b'{"idle":true}')
                                    return
                        else:
                            while self.pending is None:
                                if not await self._wait_event(reader): return
                        raw = _encode(self.pending)
                        if len(raw) > _LIMIT:
                            raise ValueError('Event exceeds transport limit')
                        await _write(writer, raw)
                    elif (isinstance(request, dict) and set(request) == {'operation','id'}
                          and request['operation'] == 'ack' and isinstance(request['id'], str)):
                        if self.pending is not None and self.pending['id'] == request['id']:
                            self._save(None, request['id'])
                        elif self.last_ack != request['id']:
                            raise ValueError('Event acknowledgement does not match')
                        await _write(writer, b'{"acknowledged":true}')
                    else:
                        raise ValueError('Invalid event request')
        except asyncio.CancelledError:
            raise
        except Exception:
            pass
        finally:
            await _close(writer)

    async def listen(self, path):
        path = Path(path)
        if not path.is_absolute() or '..' in path.parts: raise ValueError('Absolute event socket path required')
        if os.path.lexists(path): raise FileExistsError('Event socket already exists')
        server = await asyncio.start_unix_server(self.handle, path=str(path))
        os.chmod(path, 0o600)
        return server


class WorkerEventClient:
    """InkBox observer; callers must durably process an event before acking it."""

    def __init__(self, path, audit, *, principal, peer_uid=None, audit_capture=None, review_request_id=None,
                 conversation=None):
        path = Path(path)
        if (not path.is_absolute() or '..' in path.parts or not isinstance(audit, AuditLatch)
                or not isinstance(principal, str) or not principal
                or (peer_uid is not None and (type(peer_uid) is not int or peer_uid<0))
                or audit_capture not in (None,'metadata-v1','raw-v1')
                or review_request_id is not None and (not isinstance(review_request_id,str)
                    or not review_request_id or len(review_request_id)>128)):
            raise ValueError('An absolute socket, latched audit and principal are required')
        self.path, self.audit, self.principal, self.peer_uid = str(path), audit, principal, peer_uid
        self.audit_capture,self.review_request_id=audit_capture,review_request_id
        self.conversation = conversation
        self.probe_phase = None
        self._probe_task = None

    async def _record(self, kind, raw, *, probe_request=None):
        from .audit_capture import capture
        await self.audit.record(kind, _encode({'principal':self.principal,
            **({'conversation':{'channel_id':self.conversation.channel_id,
                                 'thread_ts':self.conversation.thread_ts}}
               if self.conversation is not None else {}),
            **({'review_request_id':self.review_request_id} if self.review_request_id is not None else {}),
            **({'probe_request':capture(probe_request,self.audit_capture,'raw_base64')}
               if probe_request is not None else {}),
            **capture(raw,self.audit_capture,'raw_base64')}))

    async def _exchange(self, request, *, probe=False, timeout=40):
        def phase(value):
            if probe: self.probe_phase=value
        raw = _encode(request)
        if probe:
            if self.audit.failed: raise OSError('Trusted audit is unavailable')
        else:
            await self._record('worker_event_request', raw)
        writer = None; partial_response = None
        async def capture_partial(raw):
            nonlocal partial_response
            partial_response=raw
        try:
            try:
                async with asyncio.timeout(timeout):
                    phase('connect')
                    reader, writer = await asyncio.open_unix_connection(self.path)
                    phase('peer_check')
                    if self.peer_uid is not None and _peer_uid(writer)!=self.peer_uid:
                        raise ValueError('Untrusted worker-event peer')
                    phase('send')
                    await _write(writer, raw)
                    phase('receive')
                    response = await _read_observed(reader, capture_partial)
            except BaseException:
                if partial_response is not None:
                    await self._record('worker_event_response_partial',partial_response,
                                       probe_request=raw if probe else None)
                raise
            phase('audit_response')
            await self._record('worker_event_response', response,probe_request=raw if probe else None)
            phase('decode')
            result=_json(response)
            phase('close')
            return result
        finally:
            if writer is not None: await _close(writer)

    async def next(self):
        """Wait for an event, renewing the existing idle-aware poll as needed."""
        while True:
            event = await self.next_or_idle()
            if event is not None:
                return event

    @staticmethod
    def _validate_event(result):
        if (not isinstance(result, dict) or set(result) != {'id','event'}
                or not isinstance(result['id'], str) or not result['id']
                or not isinstance(result['event'], dict)):
            raise ValueError('Invalid worker event')
        return result

    async def next_or_idle(self):
        result=await self._exchange({'operation':'next_or_idle'})
        if isinstance(result,dict) and set(result)=={'idle'} and result['idle'] is True: return None
        return self._validate_event(result)

    async def probe(self, *, timeout=40, wait_for_audit=False):
        if type(timeout) not in (int,float) or not math.isfinite(timeout) or timeout<=0:
            raise ValueError('A positive finite probe timeout is required')
        if self._probe_task is not None and not self._probe_task.done():
            raise TimeoutError('A prior worker-event probe is still settling')
        task=asyncio.create_task(self._exchange({'operation':'probe'},probe=True,timeout=timeout))
        self._probe_task=task
        def consume(completed):
            if not completed.cancelled(): completed.exception()
        task.add_done_callback(consume)
        try:
            done,_=await asyncio.wait((task,),timeout=timeout)
            if not done and not (wait_for_audit and self.probe_phase=='audit_response'):
                raise TimeoutError('Worker-event probe timed out')
            # Only the supervisor has a separate watchdog. A complete frame
            # still has to pass audit, decoding and validation before a pulse.
            result=await asyncio.shield(task)
        finally:
            if not task.done(): task.cancel()
        self.probe_phase='validate'
        if result!={'ready':True}: raise ValueError('Worker event source is unavailable')
        self.probe_phase=None

    async def governance_probe(self):
        result=await self._exchange({'operation':'governance_probe'})
        if (not isinstance(result,dict) or set(result)!={'ready','governance','version'}
                or result['ready'] is not True or result['governance'] is not True
                or type(result['version']) is not int or result['version']!=1):
            raise ValueError('Strict governance event source is unavailable')

    async def ack(self, event_id):
        if not isinstance(event_id, str) or not event_id: raise ValueError('Event id required')
        result = await self._exchange({'operation':'ack', 'id':event_id})
        if result != {'acknowledged':True}: raise ValueError('Event acknowledgement not confirmed')
