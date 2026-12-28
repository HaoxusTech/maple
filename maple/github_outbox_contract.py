"""Shared GitHub outbox binding, validation and interface."""

from abc import ABC, abstractmethod
import base64
import json
import re
import uuid


_ID=re.compile(r'[A-Za-z0-9._:-]{1,256}\Z')
_BODY_LIMIT=1024*1024
_REASON_LIMIT=8192
_ATTEMPT_NAMESPACE=uuid.UUID('b68e227d-48c4-4cee-ab43-2abc54f7c143')


def _encode(value):
    return json.dumps(value,ensure_ascii=True,allow_nan=False,sort_keys=True,separators=(',',':')).encode()


def _b64(value): return base64.b64encode(value).decode('ascii')


def _attempt_mediation_id(principal,queue,native_session_id,request_id,attempt):
    """Recover a unique review ID for a durably numbered, session-bound attempt."""
    try:
        if (not isinstance(principal,str) or not principal or not isinstance(queue,str) or not _ID.fullmatch(queue)
                or not isinstance(request_id,str) or not _ID.fullmatch(request_id)
                or not isinstance(native_session_id,str) or str(uuid.UUID(native_session_id))!=native_session_id
                or type(attempt) is not int or attempt<1):
            raise ValueError
    except (ValueError,TypeError,AttributeError):
        raise ValueError('Invalid trusted GitHub attempt') from None
    value=_encode([principal,queue,native_session_id,request_id,attempt]).decode('ascii')
    return str(uuid.uuid5(_ATTEMPT_NAMESPACE,value))


def _provenance(value):
    if value is None: return None
    if (not isinstance(value,dict) or not 1<=len(value)<=7
            or set(value)-{'base','tree','commit','ref','base_ref','pr_lookup','repo_lookup','branch_lookup'}
            or 'pr_lookup' in value and set(value)!={'pr_lookup'}
            or ('repo_lookup' in value or 'branch_lookup' in value)
               and set(value)!={'repo_lookup','branch_lookup','base','tree','commit','ref','base_ref'}
            or any(not isinstance(item,str) or not _ID.fullmatch(item) for item in value.values())
            or len(set(value.values()))!=len(value)):
        raise ValueError('Invalid GitHub review provenance')
    return dict(value)


def _binding(principal,repository,*,session_scoped=False):
    binding={'principal':principal,'origin':repository.origin,
             'owner':repository.owner,'repository':repository.repository}
    if session_scoped: binding['session_scoped']=True
    return _encode(binding)


def _payload(request_id,method,path,body,justification,provenance,command_binding=None,*,native_session_id=None):
    if (not isinstance(request_id,str) or not _ID.fullmatch(request_id)
            or not isinstance(method,str) or not method or len(method)>32
            or not isinstance(path,str) or not path or len(path)>4096
            or not isinstance(body,bytes) or len(body)>_BODY_LIMIT
            or not isinstance(justification,bytes) or len(justification)>_REASON_LIMIT
            or command_binding is not None and (not isinstance(command_binding,str)
                or re.fullmatch(r'[0-9a-f]{64}',command_binding) is None)):
        raise ValueError('Invalid retained GitHub request')
    provenance=_provenance(provenance)
    value={'method':method,'path':path,'body_base64':_b64(body),'justification_base64':_b64(justification)}
    if provenance is not None: value['provenance']=provenance
    if command_binding is not None: value['command_binding']=command_binding
    if native_session_id is not None:
        try:
            if str(uuid.UUID(native_session_id))!=native_session_id: raise ValueError
        except (ValueError,TypeError,AttributeError):
            raise ValueError('A canonical native session ID is required') from None
        value['native_session_id']=native_session_id
    return _encode(value)


class GitHubOutboxConflict(ValueError):
    """A request ID was reused with different content."""


class StaleGitHubAttempt(ValueError):
    """A result acknowledgement does not match the latest attempt."""


class GitHubOutboxBase(ABC):
    """Retained requests and acknowledgements for one trusted repository binding."""

    @abstractmethod
    async def enqueue(self, *, request_id, method, path, body, justification=b'', provenance=None, command_binding=None): ...

    @abstractmethod
    async def attempt_one(self): ...

    @abstractmethod
    async def result(self, request_id): ...

    @abstractmethod
    async def acknowledge(self, request_id, attempt): ...
