"""Govern one agent model request and audit its streamed response in InkBox.

Trusted ingress must authenticate the principal. This component is not an IPC listener, Codex proxy,
deployed audit plane or proof that other egress paths are blocked.
"""

import asyncio
import base64
import hashlib
import io
import json
import re
import uuid
from urllib.parse import urlsplit

import aiohttp

from .deadlines import MODEL_PROVIDER_SECONDS
from .mediation import EffectUncertain, Mediator
from .model_limits import MAX_JUSTIFICATION_BYTES, MAX_REQUEST_BYTES
from .model_response_capture import ModelResponseCapture
from .native_user_sessions import _thread
from .slack_ingress import valid_chat_source

_TIMEOUT = MODEL_PROVIDER_SECONDS
_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
_REJECT_HEADERS = {'authorization','proxy-authorization','cookie','set-cookie'}
_TRANSPORT_HEADERS = {'host','connection','proxy-connection','content-length','transfer-encoding','te','trailer',
                      'upgrade','expect','keep-alive','proxy-authenticate','accept-encoding','content-type',
                      'x-maple-justification','forwarded'}


def _headers(values):
    if not isinstance(values, tuple) or len(values) > 128: raise ValueError('Invalid model headers')
    result, size = [], 0
    for pair in values:
        if not isinstance(pair, tuple) or len(pair) != 2: raise ValueError('Invalid model headers')
        name, value = pair
        if (not isinstance(name, str) or not _HEADER_NAME.fullmatch(name) or not isinstance(value, str)
                or any(ord(c) > 126 or ord(c) < 32 and c != '\t' for c in value)):
            raise ValueError('Invalid model headers')
        if name.lower() in _REJECT_HEADERS: raise ValueError('Client authorization headers are unsupported')
        if name.lower() == 'content-encoding' and value.strip().lower() != 'identity':
            raise ValueError('Unsupported model content encoding')
        if name.lower() == 'content-type' and value.split(';',1)[0].strip().lower() != 'application/json':
            raise ValueError('Unsupported model content type')
        size += len(name) + len(value)
        if size > 65536: raise ValueError('Model headers exceed limit')
        result.append((name,value))
    return tuple(result)


def _forward_headers(values):
    connection_tokens = {item.strip().lower() for name,value in values if name.lower() == 'connection'
                         for item in value.split(',')}
    return [(name,value) for name,value in values
            if name.lower() not in _TRANSPORT_HEADERS and name.lower() not in connection_tokens
            and not name.lower().startswith('x-forwarded-')]


def _b64(raw):
    return base64.b64encode(raw).decode('ascii')


def _client_tools_only(body, *, image=False):
    """Prevent a model provider from performing unobserved hosted actions."""
    def unique(pairs):
        result={}
        for key,value in pairs:
            if key in result: raise ValueError('Duplicate model request field')
            result[key]=value
        return result
    def invalid(_): raise ValueError('Invalid model request constant')
    value=json.loads(body,object_pairs_hook=unique,parse_constant=invalid)
    if not isinstance(value,dict): raise ValueError('Model request must be an object')
    if image:
        from .image_action import IMAGE_TOOL
        if value.get("tools") != [IMAGE_TOOL]:
            raise ValueError("Expected only image generation")
        value.pop("tools")
    def client_tool(item, *, namespace=True):
        if not isinstance(item,dict): return False
        if item.get('type') in ('function','custom'): return True
        if namespace and item.get('type')=='namespace':
            members=item.get('tools')
            return (isinstance(members,list) and 0<len(members)<=128
                    and all(client_tool(member,namespace=False) for member in members))
        return False
    def client_tools(items):
        return isinstance(items,list) and len(items)<=128 and all(client_tool(item) for item in items)
    tools=value.get('tools',[]); choice=value.get('tool_choice','auto')
    inputs=value.get('input',[])
    if (not client_tools(tools)
            or not isinstance(inputs,(str,list))
            or isinstance(inputs,list) and any(
                not client_tools(item.get('tools')) for item in inputs
                if isinstance(item,dict) and item.get('type') in ('additional_tools','tool_search_output'))
            or not (isinstance(choice,str) and choice in ('auto','none','required')
                    or isinstance(choice,dict) and choice.get('type')=='function')):
        raise ValueError('Provider-hosted tools are unsupported')


async def _record(audit, kind, **values):
    await audit.record(kind, json.dumps(values, ensure_ascii=True, allow_nan=False).encode())


class _ModelExecutor:
    def __init__(self, audit, endpoint, token, emit, ingress_id, *, body_record, session_resolver, native_thread,
                 chat_event_id):
        self.audit, self.endpoint, self.token, self.emit, self.ingress_id = audit, endpoint, token, emit, ingress_id
        self.body_record=body_record
        self.session_resolver,self.native_thread=session_resolver,native_thread
        self.chat_event_id=chat_event_id

    async def execute(self, material):
        operation = json.loads(material.bound.request.decode('utf-8'))
        chat_event_id = operation.pop('chat_source_event_id',None)
        if (set(operation) != {'method', 'destination', 'content_type', 'body', 'ingress_id', 'headers'}
                or chat_event_id != self.chat_event_id
                or operation['method'] != 'POST' or operation['destination'] != self.endpoint
                or operation['content_type'] != 'application/json' or operation['ingress_id'] != self.ingress_id
                or not isinstance(operation['body'], str)):
            raise ValueError('Reviewed model operation is invalid')
        body = operation['body'].encode('utf-8')
        observed_headers = _headers(tuple(tuple(pair) for pair in operation['headers']))
        request_id = material.request_id
        if self.session_resolver is not None and await self.session_resolver()!=self.native_thread:
            raise ValueError('Native session changed before the model request')
        headers = [('Content-Type','application/json'), ('Accept-Encoding','identity'), *_forward_headers(observed_headers)]
        await _record(self.audit, 'model_http_request', request_id=request_id, ingress_id=self.ingress_id,
                      destination=self.endpoint,
                      method='POST', headers=headers, body_bytes=len(body),
                      body_sha256=hashlib.sha256(body).hexdigest(), body_record=self.body_record,
                      native_thread=self.native_thread)
        if self.token is not None: headers.append(('Authorization','Bearer ' + self.token))
        async with asyncio.timeout(_TIMEOUT):
            async with aiohttp.ClientSession(trust_env=False, auto_decompress=False,
                                             timeout=aiohttp.ClientTimeout(total=_TIMEOUT)) as session:
                async with session.post(self.endpoint, data=io.BytesIO(body), headers=headers, allow_redirects=False) as response:
                    raw_headers = [[_b64(name), _b64(value)] for name, value in response.raw_headers]
                    await _record(self.audit, 'model_http_response_start', request_id=request_id,
                                  status=response.status, raw_headers_base64=raw_headers)
                    # Redirects must be reviewed as a separate request.
                    if 300 <= response.status < 400:
                        raise ValueError('Model gateway redirected')
                    await self.emit({'type':'start', 'status':response.status,
                                     'content_type':response.headers.get('Content-Type', '')})
                    capture = ModelResponseCapture(self.audit, request_id,
                        content_type=response.headers.get('Content-Type', ''),request=body)
                    sequence, total = 0, 0
                    async for chunk in response.content.iter_chunked(65536):
                        await capture.feed(chunk)
                        await self.emit({'type':'chunk', 'data':chunk})
                        sequence += 1; total += len(chunk)
                    await capture.finish()
                    await _record(self.audit, 'model_http_response_end', request_id=request_id,
                                  chunks=sequence, bytes=total)
        return json.dumps({'status':response.status, 'chunks':sequence, 'bytes':total}).encode()


class GovernedModel:
    """Stream only after a fixed-destination request receives a valid approval."""

    def __init__(self, audit, rules_loader, checkbox, *, endpoint, token=None, allow_loopback_fixture=False,
                 model_audit_capture="metadata-v1", session_resolver=None):
        url = urlsplit(endpoint)
        fixture = url.scheme == 'http' and url.hostname in ('127.0.0.1', '::1')
        if (not callable(getattr(audit, 'record', None)) or getattr(rules_loader, 'audit', None) is not audit
                or not callable(getattr(rules_loader, 'load_current', None))
                or not callable(getattr(checkbox, 'review', None))
                or getattr(checkbox, 'audit', audit) is not audit or url.username is not None
                or url.password is not None or not url.hostname or url.query or url.fragment
                or url.path != '/v1/responses' or not (url.scheme == 'https' or (allow_loopback_fixture and fixture))
                or (token is not None and (not isinstance(token, str) or not token or '\r' in token or '\n' in token))
                or model_audit_capture not in ('metadata-v1','raw-v1')
                or session_resolver is not None and not callable(session_resolver)):
            raise ValueError('Invalid trusted model gateway configuration')
        self.audit, self.rules_loader, self.checkbox = audit, rules_loader, checkbox
        self.endpoint, self.token = endpoint, token
        self.model_audit_capture = model_audit_capture
        self.session_resolver = session_resolver

    async def call(self, *, principal, request, justification=b'', emit, correlation=None, headers=(),
                   verified_chat_event_id=None, image=False):
        """Review the exact UTF-8 request and stream observed chunks through emit.

        No retry is performed. A lost stream or audit failure is uncertain and
        the trusted caller must retain and govern a later retry.
        """
        if (not isinstance(principal, str) or not principal or not isinstance(request, bytes)
                or not isinstance(justification, bytes) or not callable(emit) or not isinstance(headers, tuple)
                or (verified_chat_event_id is not None and not valid_chat_source(verified_chat_event_id))
                or (correlation is not None and (not isinstance(correlation, str) or not correlation
                    or len(correlation) > 128))):
            raise ValueError('Invalid trusted model input')
        ingress_id = str(uuid.uuid4())
        try:
            if len(justification) > MAX_JUSTIFICATION_BYTES:
                raise ValueError(f'Model justification exceeds {MAX_JUSTIFICATION_BYTES} bytes')
            headers = _headers(headers)
        except ValueError as error:
            # A direct relay caller can bypass the HTTP bridge's limits. Do
            # not let rejected metadata overflow the audit transport itself.
            await _record(self.audit, 'model_ingress', ingress_id=ingress_id, correlation=correlation,
                          principal=principal, request_bytes=len(request),
                          request_sha256=hashlib.sha256(request).hexdigest(), content='omitted',
                          capture_policy=self.model_audit_capture, justification_bytes=len(justification),
                          justification_sha256=hashlib.sha256(justification).hexdigest(),
                          justification_content='omitted', headers='omitted', headers_count=len(headers))
            reason = str(error)
            await _record(self.audit, 'model_ingress_denial', ingress_id=ingress_id, reason=reason)
            await emit({'type':'denied', 'decision':False, 'reason':reason})
            return False
        await _record(self.audit, 'model_ingress', ingress_id=ingress_id, correlation=correlation, principal=principal,
                      destination=self.endpoint, method='POST',
                      request_bytes=len(request), request_sha256=hashlib.sha256(request).hexdigest(),
                      content='omitted', capture_policy=self.model_audit_capture, justification_base64=_b64(justification),
                      headers=headers, session_binding=('chat_receipt' if verified_chat_event_id is not None else
                          'pending' if self.session_resolver is not None else 'not_configured'))
        try:
            if not request or len(request) > MAX_REQUEST_BYTES:
                raise ValueError('A valid model request is required')
            body = request.decode('utf-8')
            if image and verified_chat_event_id is None:
                raise ValueError("An image requires a verified chat source")
            _client_tools_only(body, image=image)
        except (ValueError, UnicodeError, RecursionError):
            reason = 'Invalid model request'
            await _record(self.audit, 'model_ingress_denial', ingress_id=ingress_id, reason=reason)
            await emit({'type':'denied', 'decision':False, 'reason':reason})
            return False
        native_thread=None
        resolve_session=None
        # Verified Slack routing is bound to its own receipt even while another request runs in Codex.
        if self.session_resolver is not None and verified_chat_event_id is None:
            async def resolve_session():
                return _thread(await self.session_resolver())
            try:
                if getattr(self.session_resolver,'principal',None)!=principal:
                    raise ValueError('Session principal does not match')
                native_thread=await resolve_session()
                await _record(self.audit,'model_session_binding',ingress_id=ingress_id,
                              principal=principal,native_thread=native_thread)
            except asyncio.CancelledError:
                raise
            except Exception as error:
                await _record(self.audit,'model_session_binding_failure',ingress_id=ingress_id,
                              principal=principal,type=type(error).__name__)
                await emit({'type':'denied','decision':False,'reason':'Native session is unavailable'})
                return False
        operation = {'method':'POST', 'destination':self.endpoint, 'content_type':'application/json',
                     'body':body, 'ingress_id':ingress_id, 'headers':headers}
        if verified_chat_event_id is not None:
            operation['chat_source_event_id']=verified_chat_event_id
        raw_operation = json.dumps(operation, ensure_ascii=True,
                               allow_nan=False, separators=(',', ':')).encode()
        mediator = Mediator(self.audit, self.rules_loader, self.checkbox,
                            _ModelExecutor(self.audit, self.endpoint, self.token, emit, ingress_id,
                                           body_record=('model_disclosure_complete' if self.model_audit_capture=='raw-v1'
                                                        else 'omitted_from_agent_request'),
                                           session_resolver=resolve_session,native_thread=native_thread,
                                           chat_event_id=verified_chat_event_id),
                            model_context=True, model_ingress_id=ingress_id, model_audit_capture=self.model_audit_capture,
                            review_native_session_id=native_thread)
        result = await mediator.handle(principal=principal,request=raw_operation,justification=justification)
        if not result.decision:
            await emit({'type':'denied', 'decision':False, 'reason':result.reason, 'request_id':result.request_id})
            return False
        try:
            await emit({'type':'done', 'request_id':result.request_id})
        except asyncio.CancelledError:
            try:
                await _record(self.audit, 'model_delivery_uncertain', request_id=result.request_id, type='CancelledError')
            except BaseException:
                raise EffectUncertain('Model delivery and its uncertainty could not be confirmed') from None
            raise
        except Exception as error:
            try:
                await _record(self.audit, 'model_delivery_uncertain', request_id=result.request_id, type=type(error).__name__)
            except BaseException:
                raise EffectUncertain('Model delivery and its uncertainty could not be confirmed') from None
            raise EffectUncertain('Model result was not confirmed to the caller') from None
        return True
