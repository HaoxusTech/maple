"""Restricted, audited Responses gateway for the isolated governance agent.

This is only the internal model-call exception. It does not authorize the
operation under review, start a governance agent, or establish isolation.
"""

import base64
import hashlib
import json
import os
from types import SimpleNamespace
from urllib.parse import urlsplit
import uuid

from .audit_latch import AuditLatch
from .checkbox_transport import _peer
from .governed_model import _ModelExecutor, _headers
from .model_http import ModelHTTP
from .model_relay import ModelRelay, _parse
from .worker_transport import _close


_PURPOSE = 'Internal governance-agent model call; no action approval is implied.'
_PRINCIPAL = 'maple:governance-agent'
_MAX_REQUEST = 1024 * 1024


def _client_tools_only(value):
    """Reject hosted tools that could cause external effects at the provider."""
    tools=value.get('tools',[])
    choice=value.get('tool_choice','auto')
    if (not isinstance(tools,list) or len(tools)>128
            or any(not isinstance(tool,dict) or tool.get('type')!='function' for tool in tools)
            or not (isinstance(choice,str) and choice in ('auto','none','required')
                    or isinstance(choice,dict) and choice.get('type')=='function')
            or value.get('background',False) is not False or value.get('store') is not False
            or value.get('previous_response_id') is not None or value.get('conversation') is not None
            or value.get('prompt') is not None or value.get('truncation','disabled')!='disabled'
            or any(key in value for key in ('extra_body','truncate','shift'))):
        raise ValueError('Unsupported provider capability or context policy')
    inputs=value.get('input')
    if isinstance(inputs,list):
        for item in inputs:
            if isinstance(item,dict) and item.get('type')=='function_call':
                arguments=item.get('arguments')
                if not isinstance(arguments,str): raise ValueError('Invalid prior function arguments')
                _parse(arguments.encode('utf-8'))
    def inspect_input(node, depth=0):
        if depth>64: raise ValueError('Model input is too deeply nested')
        if isinstance(node,list):
            for item in node: inspect_input(item,depth+1)
        elif isinstance(node,dict):
            kind=node.get('type')
            if kind=='item_reference':
                raise ValueError('Provider-stored item references are unsupported')
            if kind=='input_image':
                image=node.get('image_url')
                if (node.get('file_id') is not None or not isinstance(image,str)
                        or not image.startswith('data:image/')):
                    raise ValueError('External image references are unsupported')
            if kind=='input_file' and (node.get('file_id') is not None or node.get('file_url') is not None):
                raise ValueError('External file references are unsupported')
            for item in node.values(): inspect_input(item,depth+1)
    inspect_input(value.get('input'))


class GovernanceAgentModel:
    """Forward only a fixed-model Responses request, with no self-approval."""

    def __init__(self, audit, *, model, endpoint, token=None, allow_loopback_fixture=False,
                 model_audit_capture='metadata-v1'):
        url=urlsplit(endpoint)
        loopback=url.scheme=='http' and url.hostname in ('127.0.0.1','::1')
        if (not isinstance(audit,AuditLatch) or not isinstance(model,str) or not model or len(model)>256
                or any(ord(char)<33 or ord(char)==127 for char in model)
                or url.username is not None or url.password is not None or not url.hostname
                or url.query or url.fragment or url.path!='/v1/responses'
                or not (url.scheme=='https' or (allow_loopback_fixture and loopback))
                or model_audit_capture not in ('metadata-v1','raw-v1')
                or (token is not None and (not isinstance(token,str) or not token
                                           or '\r' in token or '\n' in token))):
            raise ValueError('Invalid governance agent model configuration')
        self.audit,self.model,self.endpoint,self.token=audit,model,endpoint,token
        self.model_audit_capture=model_audit_capture

    async def call(self, *, principal, request, justification, emit, correlation=None, headers=()):
        call_id=str(uuid.uuid4())
        if not isinstance(request,bytes): raise ValueError('A model request must be bytes')
        retain_raw=self.model_audit_capture=='raw-v1' and len(request)<=_MAX_REQUEST
        await self.audit.record('governance_agent_model_request',json.dumps({
            'call_id':call_id,'correlation':correlation,'principal':principal,
            'request_bytes':len(request),'request_sha256':hashlib.sha256(request).hexdigest(),
            'capture_policy':self.model_audit_capture,'content':'raw' if retain_raw else 'omitted',
            **({'request_base64':base64.b64encode(request).decode('ascii')} if retain_raw else {}),
            'purpose':'internal governance-agent model call',
        },ensure_ascii=True,separators=(',',':')).encode())
        try:
            if (principal!=_PRINCIPAL or justification!=_PURPOSE.encode() or not request
                    or len(request)>_MAX_REQUEST or not callable(emit) or not isinstance(headers,tuple)):
                raise ValueError('Invalid internal request')
            body=request.decode('utf-8')
            value=_parse(request)
            if not isinstance(value,dict) or value.get('model')!=self.model:
                raise ValueError('Unexpected governance model')
            _client_tools_only(value)
            checked_headers=_headers(headers)
        except (ValueError,TypeError,UnicodeError,RecursionError):
            await self.audit.record('governance_agent_model_refused',json.dumps(
                {'call_id':call_id,'reason':'Invalid internal model request'}).encode())
            await emit({'type':'denied','decision':False,'reason':'Invalid internal model request'})
            return False
        operation=json.dumps({'method':'POST','destination':self.endpoint,'content_type':'application/json',
                              'body':body,'ingress_id':call_id,'headers':checked_headers},
                             ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()
        material=SimpleNamespace(bound=SimpleNamespace(request=operation),request_id=call_id)
        await self.audit.record('governance_agent_model_intent',json.dumps(
            {'call_id':call_id,'destination':self.endpoint,'approval_exception':'governance_agent_model'},
            ensure_ascii=True).encode())
        try:
            await _ModelExecutor(self.audit,self.endpoint,self.token,emit,call_id,
                                 body_record=('governance_agent_model_request' if retain_raw
                                              else 'omitted_from_governance_agent_model_request'),
                                 session_resolver=None,native_thread=None,chat_event_id=None).execute(material)
        except BaseException as error:
            await self.audit.record('governance_agent_model_failure',json.dumps(
                {'call_id':call_id,'type':type(error).__name__}).encode())
            raise
        await self.audit.record('governance_agent_model_complete',json.dumps({'call_id':call_id}).encode())
        await emit({'type':'done','request_id':call_id})
        return True


class GovernanceAgentRelay(ModelRelay):
    """Authenticate a dedicated agent UID before accepting the exception."""

    def __init__(self, model, audit, *, agent_uid, sandbox_uid, allow_same_uid_fixture=False):
        if (not isinstance(model,GovernanceAgentModel) or type(agent_uid) is not int or agent_uid<0
                or type(sandbox_uid) is not int or sandbox_uid<0 or agent_uid==sandbox_uid
                or (agent_uid==os.getuid() and not allow_same_uid_fixture)):
            raise ValueError('A distinct governance agent UID is required')
        super().__init__(model,audit,principal=_PRINCIPAL)
        self.agent_uid=agent_uid

    async def handle(self, reader, writer):
        try:
            uid=_peer(writer)
            if uid!=self.agent_uid:
                await self.audit.record('governance_agent_model_peer_refused',json.dumps(
                    {'peer_uid':uid},ensure_ascii=True).encode())
                await _close(writer)
                return
        except Exception:
            await _close(writer)
            return
        await super().handle(reader,writer)


class GovernanceAgentModelHTTP(ModelHTTP):
    """Loopback bridge for an isolated governance agent, not a user UI."""

    def _justification(self, request):
        # This is a harness-attributed purpose, not a claim about model reasoning.
        return _PURPOSE
