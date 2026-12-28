"""Bounded, session-scoped reads from a CheckBox PostgreSQL audit snapshot.

The trusted host selects the principal and session; callers cannot change that
scope. A review uses this full snapshot reader. Worker history can instead read
bounded pages through the same event and evidence validators.
"""

import asyncio
import base64
from dataclasses import dataclass, field
import hashlib
import json
import re
import uuid

from .audit_latch import AuditLatch
from .decision_notes import _ID, _SESSION, validate_note
from .governor_schema import parse_decision
from .postgres_config import postgres_dsn
from .trusted_secret import read_secret
from .worker_transport import _json


_TYPES = {'session_context_started', 'agent_session_note', 'session_chat_message', 'session_activity'}
_CONTEXT_BOUND = 'checkbox_session_context_bound'
_PAGE = 128
# Amortize indexed PostgreSQL round trips while keeping each fetch bounded.
_MEDIATION_PAGE = 32
_MAX_ROWS = 100_000
_MAX_SCAN_BYTES = 64 * 1024 * 1024
_MAX_RECORD = 1024 * 1024
_MAX_QUERY = 100
MAX_HISTORY_READ_BYTES = 32 * 1024
MAX_GIT_APPROVAL_READ_BYTES = 128 * 1024
_MAX_CONTEXT = 2 * 1024 * 1024
_TOOL_CHUNK = 32 * 1024
_MAX_TOOL_EVENT = 1024 * 1024
_MEDIATION_TYPES = {'agent_request','checkbox_decision','effect_result','effect_uncertain',
                    'effect_not_applied','mediation_denial'}
_MAX_MEDIATION_RECORD = 2 * 1024 * 1024

# Reject a malformed scope rather than using it to exclude an observation.
# PostgreSQL selects candidates only; Python still validates the original bytes.
_SCOPE_FILTER = '''
CASE
  WHEN body.value IS NULL OR NOT (body.value IS JSON OBJECT WITH UNIQUE KEYS) THEN true
  WHEN source.event_kind <> 'checkbox_session_context_bound' AND (
       json_typeof((body.value::json)->'version') IS DISTINCT FROM 'number'
       OR (body.value::json)->>'version' NOT IN ('1','2')
       OR ((body.value::json)->>'version'='2' AND source.event_kind<>'session_chat_message')) THEN true
  WHEN json_typeof((body.value::json)->'principal') IS DISTINCT FROM 'string'
       OR json_typeof((body.value::json)->'session_id') IS DISTINCT FROM 'string' THEN true
  ELSE (body.value::json)->>'principal'=$5 AND (body.value::json)->>'session_id'=$6
END
'''

_SCOPE_GROUP = '''
CASE
  WHEN body.value IS NULL OR NOT (body.value IS JSON OBJECT WITH UNIQUE KEYS) THEN NULL
  WHEN source.event_kind <> 'checkbox_session_context_bound' AND (
       json_typeof((body.value::json)->'version') IS DISTINCT FROM 'number'
       OR (body.value::json)->>'version' NOT IN ('1','2')
       OR ((body.value::json)->>'version'='2' AND source.event_kind<>'session_chat_message')) THEN NULL
  WHEN json_typeof((body.value::json)->'principal') IS DISTINCT FROM 'string'
       OR json_typeof((body.value::json)->'session_id') IS DISTINCT FROM 'string' THEN NULL
  WHEN source.event_kind='session_context_started' THEN 'start'
  WHEN source.event_kind='session_chat_message' THEN 'chat:' || ((body.value::json)->>'message_id')
  WHEN source.event_kind='agent_session_note' THEN 'note:' || ((body.value::json)->>'note_id')
  WHEN source.event_kind='checkbox_session_context_bound' THEN 'binding:' || ((body.value::json)->>'request_id')
  WHEN source.event_kind='session_activity' THEN 'activity:' || CASE
       WHEN (body.value::json)->>'event_id' ~ '^worker-tool:[0-9a-f]{64}:[0-9]+$'
       THEN substring((body.value::json)->>'event_id' FROM '^(worker-tool:[0-9a-f]{64}):')
       ELSE (body.value::json)->>'event_id' END
END
'''

_SCOPE_RESPONSE_FILTER = '''
CASE
  WHEN body.value IS NULL OR NOT (body.value IS JSON OBJECT WITH UNIQUE KEYS) THEN true
  WHEN json_typeof((body.value::json)->'event_id') IS DISTINCT FROM 'string' THEN true
  WHEN (body.value::json)->>'event_id' NOT LIKE 'checkbox-review:%' THEN false
  WHEN (body.value::json)->>'category' IS DISTINCT FROM 'governance' THEN true
  WHEN json_typeof((body.value::json)->'raw_base64') IS DISTINCT FROM 'string' THEN true
  WHEN (body.value::json)->>'raw_base64' !~ '^[A-Za-z0-9+/]*={0,2}$'
       OR length((body.value::json)->>'raw_base64')%4<>0 THEN true
  WHEN octet_length(decode((body.value::json)->>'raw_base64','base64'))>1048576 THEN true
  WHEN convert_from(decode((body.value::json)->>'raw_base64','base64'),'UTF8')
       IS NOT JSON OBJECT WITH UNIQUE KEYS THEN true
  WHEN (convert_from(decode((body.value::json)->>'raw_base64','base64'),'UTF8')::json)->>'type'
       IS DISTINCT FROM 'checkbox_prepared_decision' THEN true
  WHEN (convert_from(decode((body.value::json)->>'raw_base64','base64'),'UTF8')::json)->>'response_omitted'
       IS NULL THEN false
  WHEN (convert_from(decode((body.value::json)->>'raw_base64','base64'),'UTF8')::json)->>'response_omitted'
       IS DISTINCT FROM 'size_limit' THEN true
  WHEN json_typeof((convert_from(decode((body.value::json)->>'raw_base64','base64'),'UTF8')::json)->'response_sequence')
       IS DISTINCT FROM 'number' THEN true
  ELSE (convert_from(decode((body.value::json)->>'raw_base64','base64'),'UTF8')::json)->>'response_sequence'=$7::bigint::text
END
'''


def _scoped_query(*, descending=False, grouped=False, response=False):
    """Select scoped candidates in either sequence direction."""
    comparison = '<' if descending else '>'
    order = ' DESC' if descending else ''
    group_filter = (f' AND COALESCE(({_SCOPE_GROUP})=ANY($7::text[]),true)' if grouped else
                    f' AND ({_SCOPE_RESPONSE_FILTER})' if response else '')
    return f'''
SELECT sequence,kind,raw,invalid FROM (
    (SELECT o.sequence,o.kind,o.raw,false AS invalid
    FROM maple_checkbox_audit.observations AS o
    CROSS JOIN LATERAL (SELECT o.kind AS event_kind OFFSET 0) AS source
    CROSS JOIN LATERAL (SELECT convert_from(o.raw,'UTF8') AS value OFFSET 0) AS body
    WHERE o.sequence{comparison}$1 AND o.sequence<=$2
      AND o.kind IN ('session_context_started','agent_session_note','session_chat_message',
                     'session_activity','checkbox_session_context_bound')
      AND o.kind=ANY($3::text[]) AND ({_SCOPE_FILTER}) {group_filter}
    ORDER BY o.sequence{order} LIMIT $4)
    UNION ALL
    (SELECT o.sequence,o.kind,o.raw,false AS invalid
    FROM maple_checkbox_audit.observations AS o
    CROSS JOIN LATERAL (SELECT convert_from(o.raw,'UTF8')::json AS value OFFSET 0) AS envelope
    CROSS JOIN LATERAL (SELECT envelope.value->>'kind' AS event_kind,
                               envelope.value->>'raw_base64' AS encoded OFFSET 0) AS source
    CROSS JOIN LATERAL (SELECT CASE WHEN source.encoded ~ '^[A-Za-z0-9+/]*={{0,2}}$'
                    AND length(source.encoded)%4=0 THEN decode(source.encoded,'base64') END AS value OFFSET 0) AS decoded
    CROSS JOIN LATERAL (SELECT CASE WHEN octet_length(decoded.value)<=1048576
                                    THEN convert_from(decoded.value,'UTF8') END AS value OFFSET 0) AS body
    WHERE o.sequence{comparison}$1 AND o.sequence<=$2 AND o.kind='checkbox_observation'
      AND maple_checkbox_audit.history_key_v1(o.raw) IS NOT NULL
      AND maple_checkbox_audit.history_key_v1(o.raw)='scope'
      AND source.event_kind=ANY($3::text[]) AND ({_SCOPE_FILTER}) {group_filter}
    ORDER BY o.sequence{order} LIMIT $4)
    UNION ALL
    (SELECT sequence,kind,raw,true AS invalid
    FROM maple_checkbox_audit.observations
    WHERE sequence{comparison}$1 AND sequence<=$2 AND kind='checkbox_observation'
      AND maple_checkbox_audit.history_key_v1(raw) IS NOT NULL
      AND maple_checkbox_audit.history_key_v1(raw)='invalid'
    ORDER BY sequence{order} LIMIT $4)
) AS candidates
ORDER BY sequence{order} LIMIT $4
'''


# The database selects candidates only; original bytes are validated in Python.
_SCOPED_SCAN = _scoped_query()
_SCOPED_PAGE = _scoped_query(descending=True)
_SCOPED_GROUP_SCAN = _scoped_query(grouped=True)
_SCOPED_RESPONSE_SCAN = _scoped_query(response=True)
# The audited envelope's producer UID is supplied by the trusted host. Filter
# by native thread before returning rows so unrelated large model requests do
# not consume this session's scan budget. Malformed candidates fail the query.
_MEDIATION_FILTER = '''CASE WHEN maple_checkbox_audit.history_not_applied_key_v1(o.raw)='mediation-error:' || md5($4::text)
      THEN true
      WHEN json_typeof(e.envelope)='object' AND e.envelope->>'kind'=ANY($3::text[])
                 AND e.envelope->>'uid'=$4
      THEN (convert_from(decode(e.envelope->>'raw_base64','base64'),'UTF8')::json)->>'native_session_id'=$5
      ELSE false END'''

# Each branch returns its first page in sequence order before the merge. The
# earliest N rows of their union cannot include any branch's (N+1)th row. This
# lets PostgreSQL use the existing ordered indexes instead of sorting every
# matching row again for every page. Key expressions here are fixed SQL, not
# values supplied by an agent; the producer and session remain parameters.
def _mediation_query(*, descending=False, grouped=False):
    comparison = '<' if descending else '>'
    order = ' DESC' if descending else ''
    group_filter = '''AND CASE
        WHEN e.envelope->>'raw_base64' !~ '^[A-Za-z0-9+/]*={0,2}$'
             OR length(e.envelope->>'raw_base64')%4<>0 THEN true
        WHEN convert_from(decode(e.envelope->>'raw_base64','base64'),'UTF8')
             IS NOT JSON OBJECT WITH UNIQUE KEYS THEN true
        WHEN json_typeof((convert_from(decode(e.envelope->>'raw_base64','base64'),'UTF8')::json)->'request_id')
             IS DISTINCT FROM 'string' THEN true
        ELSE (convert_from(decode(e.envelope->>'raw_base64','base64'),'UTF8')::json)->>'request_id'=ANY($7::text[])
        END''' if grouped else ''
    return 'SELECT sequence,observed_ns,raw FROM (\n' + '\nUNION ALL\n'.join(
    f'''(SELECT o.sequence,o.observed_ns,o.raw FROM (
        SELECT sequence,observed_ns,raw FROM maple_checkbox_audit.observations
        WHERE sequence{comparison}$1 AND sequence<=$2 AND kind='checkbox_observation'
          AND maple_checkbox_audit.{key}(raw) IS NOT NULL
          AND maple_checkbox_audit.{key}(raw)={value}
    ) AS o
    CROSS JOIN LATERAL (SELECT convert_from(o.raw,'UTF8')::json AS envelope) AS e
    WHERE {_MEDIATION_FILTER} {group_filter}
    ORDER BY o.sequence{order} LIMIT $6)'''
    for key,value in (
        ('history_key_v1', "'mediation:' || md5($4::text) || ':' || md5($5::text)"),
        ('history_key_v1', "'mediation-error:' || md5($4::text)"),
        ('history_not_applied_key_v1', "'mediation:' || md5($4::text) || ':' || md5($5::text)"),
        ('history_not_applied_key_v1', "'mediation-error:' || md5($4::text)"),
    )
) + f'\n) AS candidates ORDER BY sequence{order} LIMIT $6'


_MEDIATION_SCAN = _mediation_query()
_MEDIATION_PAGE_SCAN = _mediation_query(descending=True)
_MEDIATION_GROUP_SCAN = _mediation_query(grouped=True)
_READER_CHECK = '''
SELECT has_schema_privilege(current_user, n.oid, 'USAGE') AS schema_usage,
       has_schema_privilege(current_user, n.oid, 'CREATE') AS schema_create,
       has_table_privilege(current_user, c.oid, 'SELECT') AS can_select,
       has_table_privilege(current_user, c.oid, 'INSERT') AS can_insert,
       has_table_privilege(current_user, c.oid, 'UPDATE') AS can_update,
       has_any_column_privilege(current_user, c.oid, 'UPDATE') AS can_update_column,
       has_table_privilege(current_user, c.oid, 'DELETE') AS can_delete,
       has_table_privilege(current_user, c.oid, 'TRUNCATE') AS can_truncate,
       has_table_privilege(current_user, c.oid, 'TRIGGER') AS can_trigger,
       pg_has_role(current_user, c.relowner, 'MEMBER') AS owns_table,
       r.rolsuper AS superuser, r.rolbypassrls AS bypass_rls
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
JOIN pg_catalog.pg_roles r ON r.rolname=current_user
WHERE n.nspname='maple_checkbox_audit' AND c.relname='observations' AND c.relkind='r'
'''


class SessionHistoryUnavailable(OSError):
    """Scoped history cannot be established; an empty result must not be inferred."""


def _encode(value):
    return json.dumps(value,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()


def _b64(raw): return base64.b64encode(raw).decode('ascii')


def _scope(principal, session_id):
    if (not isinstance(principal,str) or not principal or len(principal.encode('utf-8'))>512
            or any(char.isspace() or ord(char)<33 or ord(char)==127 for char in principal)
            or not isinstance(session_id,str) or not _SESSION.fullmatch(session_id)):
        raise ValueError('A host-bound principal and session are required')


def _identifier(value):
    if (not isinstance(value,str) or not value or len(value.encode('utf-8'))>512
            or any(ord(char)<33 or ord(char)==127 for char in value)):
        raise ValueError('Invalid event identifier')
    return value


def _raw(value):
    if not isinstance(value,str): raise ValueError('Invalid encoded event')
    result=base64.b64decode(value,validate=True)
    if len(result)>_MAX_RECORD: raise ValueError('Session event exceeds limit')
    return result


def _mediation_event(sequence, observed_ns, raw, *, principal, session_id, native_session_id, inkbox_uid, owners):
    """Decode an InkBox observation selected for a host-resolved native thread."""
    if _trusted_uid('checkbox_observation',raw)!=inkbox_uid:
        raise ValueError('Untrusted mediation source')
    envelope=_json(raw); kind=envelope['kind']
    if kind not in _MEDIATION_TYPES: raise ValueError('Invalid mediation observation')
    content=base64.b64decode(envelope['raw_base64'],validate=True)
    if len(content)>_MAX_MEDIATION_RECORD: raise ValueError('Mediation observation exceeds limit')
    value=_json(content)
    if (not isinstance(value,dict) or value.get('native_session_id')!=native_session_id
            or not isinstance(value.get('request_id'),str)
            or type(observed_ns) is not int or observed_ns<=0):
        raise ValueError('Invalid mediation scope')
    request_id=value['request_id']
    if str(uuid.UUID(request_id))!=request_id: raise ValueError('Invalid mediation request ID')
    owner=owners.get(request_id,principal)
    if kind=='agent_request':
        if (set(value)!={'request_id','principal','request_base64','justification_base64','files','native_session_id'}
                or not isinstance(value['files'],list)):
            raise ValueError('Invalid scoped mediation request')
        owner=value['principal']
        _scope(owner,session_id)
        if owners.setdefault(request_id,owner)!=owner:
            raise ValueError('Conflicting mediation request principals')
        base64.b64decode(value['request_base64'],validate=True)
        base64.b64decode(value['justification_base64'],validate=True)
        category='tool'
    elif kind=='checkbox_decision':
        if (set(value)!={'request_id','digest','principal','rules_revision','requirements_identity',
                         'decision','explaination','mutating','native_session_id'}
                or value['principal']!=owner or not isinstance(value['digest'],str)
                or re.fullmatch(r'[0-9a-f]{64}',value['digest']) is None
                or not isinstance(value['rules_revision'],str)):
            raise ValueError('Invalid scoped mediation decision')
        parse_decision(_encode({key:value[key] for key in ('decision','explaination','mutating')}))
        category='governance'
    elif kind=='effect_result':
        if set(value)!={'request_id','raw_base64','native_session_id'}:
            raise ValueError('Invalid scoped effect result')
        base64.b64decode(value['raw_base64'],validate=True)
        category='outcome'
    elif kind in ('effect_uncertain','effect_not_applied'):
        if (set(value) not in ({'request_id','type','native_session_id'},
                               {'request_id','type','message','native_session_id'})
                or kind=='effect_not_applied' and 'message' not in value
                or not isinstance(value['type'],str) or 'message' in value and not isinstance(value['message'],str)):
            raise ValueError('Invalid unapplied or uncertain effect')
        category='outcome'
    else:
        if (set(value)!={'request_id','reason','retryable','native_session_id'}
                or not isinstance(value['reason'],str) or type(value['retryable']) is not bool):
            raise ValueError('Invalid mediation denial')
        category='outcome'
    return SessionEvent(sequence,owner,session_id,category,'mediation:'+kind+':'+request_id,observed_ns,content)


def _validated_mediation_events(events, *, principal):
    """Link scoped results to their original request without inventing outcomes."""
    unique={}
    for event in events:
        previous=unique.setdefault(event.event_id,event)
        if previous.content!=event.content:
            raise ValueError('Conflicting mediation observations')
    groups={}
    for event in unique.values():
        _,kind,request_id=event.event_id.split(':',2)
        groups.setdefault(request_id,{})[kind]=event
    selected=[]
    for group in groups.values():
        request=group.get('agent_request'); decision=group.get('checkbox_decision')
        if request is None: raise ValueError('Mediation request is unavailable')
        if any(event.principal!=request.principal for event in group.values()):
            raise ValueError('Mediation request principal is inconsistent')
        if any(event.sequence<=request.sequence for kind,event in group.items() if kind!='agent_request'):
            raise ValueError('Mediation observation precedes its request')
        from .request_binding import BoundRequest, FileIdentity
        request_value=_json(request.content)
        files=[]
        for item in request_value['files']:
            if not isinstance(item,dict) or set(item)!={'path','content_base64'}:
                raise ValueError('Invalid mediated file evidence')
            content=base64.b64decode(item['content_base64'],validate=True)
            files.append(FileIdentity(item['path'],hashlib.sha256(content).hexdigest(),len(content)))
        if decision is not None:
            decision_value=_json(decision.content)
            bound=BoundRequest(base64.b64decode(request_value['request_base64'],validate=True),
                base64.b64decode(request_value['justification_base64'],validate=True),request_value['principal'],
                decision_value['rules_revision'],tuple(files),decision_value['requirements_identity'])
            if bound.digest()!=decision_value['digest']:
                raise ValueError('Mediation decision does not match its request')
            allowed=decision_value['decision']
            if 'mediation_denial' in group and allowed:
                raise ValueError('Mediation denial conflicts with the decision')
            if 'mediation_denial' in group and group['mediation_denial'].sequence<=decision.sequence:
                raise ValueError('Mediation denial precedes the decision')
        for kind in ('effect_result','effect_uncertain','effect_not_applied'):
            outcome=group.get(kind)
            if outcome is not None and (decision is None or not _json(decision.content)['decision']
                                        or outcome.sequence<=decision.sequence):
                raise ValueError('Mediation outcome has no preceding approval')
        if 'effect_not_applied' in group and ('effect_result' in group or 'effect_uncertain' in group):
            raise ValueError('Unapplied effect conflicts with another outcome')
        if request.principal!=principal:
            # A rejected cross-principal request is retained in the authoritative
            # audit but does not belong in this session's readable history.
            # Pending or approved foreign requests remain an integrity failure.
            if ('mediation_denial' not in group or decision is not None and _json(decision.content)['decision']
                    or any(kind in group for kind in ('effect_result','effect_uncertain','effect_not_applied'))):
                raise ValueError('Foreign mediation outcome is not a confirmed denial')
            continue
        selected.extend(group.values())
    return tuple(sorted(selected,key=lambda item:item.sequence))


@dataclass(frozen=True)
class SessionEvent:
    sequence: int
    principal: str = field(repr=False)
    session_id: str = field(repr=False)
    category: str
    event_id: str
    recorded_ns: int
    content: bytes = field(repr=False)
    role: str | None = None

    @property
    def sha256(self): return hashlib.sha256(self.content).hexdigest()


@dataclass(frozen=True)
class ScopedDecisionResponse:
    """Verified raw response linked to one session-scoped prepared decision."""
    sequence: int
    activity_sequence: int
    content: bytes = field(repr=False)


def _unwrap(kind, raw):
    if kind != 'checkbox_observation': return kind,raw
    value=_json(raw)
    if (not isinstance(value,dict) or set(value)!={'id','uid','kind','raw_base64'}
            or not isinstance(value['id'],str) or not _ID.fullmatch(value['id'])
            or type(value['uid']) is not int or value['uid']<0
            or not isinstance(value['kind'],str) or not isinstance(value['raw_base64'],str)):
        raise ValueError('Invalid trusted audit envelope')
    if value['kind'] not in _TYPES|{_CONTEXT_BOUND}: return value['kind'],b''
    return value['kind'],_raw(value['raw_base64'])


def _trusted_uid(kind,raw):
    if kind!='checkbox_observation': return None
    value=_json(raw)
    if (not isinstance(value,dict) or set(value)!={'id','uid','kind','raw_base64'}
            or not isinstance(value['id'],str) or not _ID.fullmatch(value['id'])
            or type(value['uid']) is not int or value['uid']<0
            or not isinstance(value['kind'],str) or not isinstance(value['raw_base64'],str)):
        raise ValueError('Invalid trusted audit envelope')
    return value['uid']


def _prepared_reference(event):
    if event.category!='governance' or not event.event_id.startswith('checkbox-review:'): return None
    value=_json(event.content)
    if not isinstance(value,dict) or value.get('type')!='checkbox_prepared_decision':
        raise ValueError('Invalid prepared decision')
    if 'response_omitted' not in value: return None
    if value['response_omitted']!='size_limit': raise ValueError('Unknown decision response omission')
    if (not isinstance(value.get('request_id'),str) or not value['request_id'] or len(value['request_id'])>128
            or type(value.get('response_sequence')) is not int or value['response_sequence']<=0
            or value['response_sequence']>=event.sequence
            or type(value.get('context_watermark')) is not int or value['context_watermark']<0
            or value['context_watermark']>=value['response_sequence']
            or type(value.get('response_bytes')) is not int or not 32768<value['response_bytes']<=_MAX_RECORD
            or any(not isinstance(value.get(key),str) or re.fullmatch(r'[0-9a-f]{64}',value[key]) is None
                   for key in ('response_sha256','context_sha256','review_digest'))
            or type(value.get('decision')) is not bool or type(value.get('mutating')) is not bool
            or value.get('delivery')!='unconfirmed'):
        raise ValueError('Invalid prepared decision response reference')
    return value


def _bound_context(sequence,raw,*,principal,session_id):
    value=_json(raw)
    if (not isinstance(value,dict) or not isinstance(value.get('principal'),str)
            or not isinstance(value.get('session_id'),str)):
        raise ValueError('Invalid context binding scope')
    if (value['principal'],value['session_id'])!=(principal,session_id): return None
    required={'request_id','capture_id','principal','session_id','watermark','original_digest',
              'review_digest','context_sha256','context_bytes'}
    if (set(value)!=required or not isinstance(value['request_id'],str) or not value['request_id']
            or len(value['request_id'])>128 or not isinstance(value['capture_id'],str)
            or not _ID.fullmatch(value['capture_id']) or type(value['watermark']) is not int
            or not 0<=value['watermark']<sequence or type(value['context_bytes']) is not int
            or not 0<value['context_bytes']<=_MAX_CONTEXT
            or any(not isinstance(value[key],str) or re.fullmatch(r'[0-9a-f]{64}',value[key]) is None
                   for key in ('original_digest','review_digest','context_sha256'))):
        raise ValueError('Invalid session context binding')
    return value


def _response_observation(kind,raw,*,checkbox_uid):
    if _trusted_uid(kind,raw)!=checkbox_uid: raise ValueError('Untrusted decision response source')
    envelope=_json(raw)
    if envelope['kind']!='checkbox_server_response': raise ValueError('Referenced observation is not a response')
    wrapper=_json(_raw(envelope['raw_base64']))
    if not isinstance(wrapper,dict) or set(wrapper)!={'raw_base64'}: raise ValueError('Invalid response observation')
    return _raw(wrapper['raw_base64'])


def _event(sequence, kind, raw, *, principal, session_id):
    """Decode a trusted producer's event; never infer scope from its content."""
    if kind not in _TYPES: return None
    value=_json(raw)
    if (not isinstance(value,dict) or type(value.get('version')) is not int
            or value['version'] not in (1,2) or (value['version']==2 and kind!='session_chat_message')):
        raise ValueError('Invalid scoped event')
    if not isinstance(value.get('principal'),str) or not isinstance(value.get('session_id'),str):
        raise ValueError('Scoped event has no identity')
    if (value['principal'],value['session_id']) != (principal,session_id): return None
    if type(sequence) is not int or sequence<=0: raise ValueError('Invalid audit sequence')
    if kind=='session_context_started':
        if (set(value)!={'version','source','principal','session_id','recorded_ns'}
                or value['source']!='session_coordinator' or type(value['recorded_ns']) is not int
                or value['recorded_ns']<=0): raise ValueError('Invalid session coverage marker')
        return SessionEvent(sequence,principal,session_id,'start','start',value['recorded_ns'],raw)
    if kind=='agent_session_note':
        fields={'version','source','principal','session_id','note_id','kind','recorded_ns',
                'sha256','note_base64','review_request_id'}
        if (set(value) not in (fields,fields|{'source_event_id'})
                or value['source']!='sandbox_process' or not isinstance(value['note_id'],str)
                or not _ID.fullmatch(value['note_id']) or type(value['recorded_ns']) is not int
                or value['recorded_ns']<=0 or not isinstance(value['sha256'],str)
                or not re.fullmatch(r'[0-9a-f]{64}',value['sha256'])):
            raise ValueError('Invalid note observation')
        _identifier(value['review_request_id'])
        content=_raw(value['note_base64'])
        if hashlib.sha256(content).hexdigest()!=value['sha256'] or validate_note(content,legacy=True)['kind']!=value['kind']:
            raise ValueError('Note content differs from its observation')
        if 'source_event_id' in value:
            if value['kind']!='session_end': raise ValueError('Unexpected session end source')
            _identifier(value['source_event_id'])
        return SessionEvent(sequence,principal,session_id,'note',value['note_id'],value['recorded_ns'],content)
    if kind=='session_chat_message':
        required={'version','source','principal','session_id','message_id','role','recorded_ns','text_base64'}
        if value['version']==2:
            required |= {'source_message_ids','review_request_id'}
            ids=value.get('source_message_ids')
            if (value.get('role')!='assistant' or not isinstance(ids,list) or not 1<=len(ids)<1000
                    or any(not isinstance(item,str) for item in ids) or len(set(ids))!=len(ids)):
                raise ValueError('Invalid delivery provenance')
            for item in ids: _identifier(item)
            _identifier(value.get('review_request_id'))
        if (set(value)!=required
                or value['role'] not in ('user','assistant')
                or value['source'] != ('trusted_ingress' if value['role']=='user' else 'trusted_delivery')
                or type(value['recorded_ns']) is not int or value['recorded_ns']<=0):
            raise ValueError('Invalid scoped chat observation')
        content=_raw(value['text_base64']); content.decode('utf-8')
        return SessionEvent(sequence,principal,session_id,'chat',_identifier(value['message_id']),value['recorded_ns'],content,value['role'])
    if (set(value)!={'version','source','principal','session_id','event_id','category','recorded_ns','raw_base64'}
            or value['source']!='trusted_observer' or value['category'] not in ('tool','governance','outcome')
            or type(value['recorded_ns']) is not int or value['recorded_ns']<=0):
        raise ValueError('Invalid scoped activity observation')
    return SessionEvent(sequence,principal,session_id,value['category'],_identifier(value['event_id']),
                        value['recorded_ns'],_raw(value['raw_base64']))


def _descriptor(event, *, include_content):
    result={'sequence':event.sequence,'category':event.category,'event_id':event.event_id,
            'recorded_ns':event.recorded_ns,'sha256':event.sha256,'bytes':len(event.content)}
    if event.role is not None: result['role']=event.role
    if include_content: result['content_base64']=_b64(event.content)
    else: result['content_omitted']='size_budget'
    return result


def _mediation_request_id(value):
    try:
        if not isinstance(value,str) or str(uuid.UUID(value))!=value: raise ValueError
    except (ValueError,AttributeError,TypeError):
        raise ValueError('Invalid mediation request ID') from None
    return value


def _validate_worker_tool_chunks(events):
    """Refuse incomplete or altered scoped tool observations at this watermark."""
    from .worker_events import is_incomplete_tool_observation, is_tool_observation
    groups={}
    chats={event.event_id for event in events if event.category=='chat' and event.role=='user'}
    for event in events:
        if event.category!='tool' or not event.event_id.startswith('worker-tool:'): continue
        chunk=_json(event.content)
        fields={'version','worker_event_id','turn_id','sha256','total_bytes','offset','chunks',
                'source_message_ids','data_base64'}
        if (not isinstance(chunk,dict) or set(chunk)!=fields or type(chunk['version']) is not int
                or chunk['version']!=1):
            raise SessionHistoryUnavailable('Worker tool chunk is invalid')
        worker_id=_identifier(chunk['worker_event_id']); turn=_identifier(chunk['turn_id'])
        digest=chunk['sha256']; total=chunk['total_bytes']; offset=chunk['offset']; count=chunk['chunks']
        sources=chunk['source_message_ids']
        if (not isinstance(digest,str) or not re.fullmatch(r'[0-9a-f]{64}',digest)
                or type(total) is not int or not 1<=total<=_MAX_TOOL_EVENT
                or type(offset) is not int or offset<0 or offset>=total or offset%_TOOL_CHUNK
                or type(count) is not int or count!=(total+_TOOL_CHUNK-1)//_TOOL_CHUNK
                or not isinstance(sources,list) or len(sources)!=1 or not isinstance(sources[0],str)
                or sources[0] not in chats):
            raise SessionHistoryUnavailable('Worker tool chunk metadata is invalid')
        _identifier(sources[0])
        data=_raw(chunk['data_base64'])
        if len(data)!=min(_TOOL_CHUNK,total-offset):
            raise SessionHistoryUnavailable('Worker tool chunk length is invalid')
        key=hashlib.sha256(worker_id.encode('utf-8')).hexdigest()
        if event.event_id!='worker-tool:'+key+':'+str(offset//_TOOL_CHUNK):
            raise SessionHistoryUnavailable('Worker tool identity is invalid')
        identity=(worker_id,turn,digest,total,count,tuple(sources))
        group=groups.setdefault(key,{'identity':identity,'parts':{}})
        if group['identity']!=identity or (offset in group['parts'] and group['parts'][offset]!=data):
            raise SessionHistoryUnavailable('Worker tool chunks conflict')
        group['parts'][offset]=data
    for group in groups.values():
        worker_id,turn,digest,total,count,_=group['identity']; parts=group['parts']
        offsets=range(0,total,_TOOL_CHUNK)
        if len(parts)!=count or any(offset not in parts for offset in offsets):
            raise SessionHistoryUnavailable('Worker tool observation is incomplete')
        raw=b''.join(parts[offset] for offset in offsets)
        if len(raw)!=total or hashlib.sha256(raw).hexdigest()!=digest:
            raise SessionHistoryUnavailable('Worker tool observation differs from its digest')
        value=_json(raw)
        if (not isinstance(value,dict) or set(value)!={'id','event'} or value['id']!=worker_id
                or not (is_tool_observation(value['event']) or is_incomplete_tool_observation(value['event']))
                or value['event']['turn_id']!=turn):
            raise SessionHistoryUnavailable('Worker tool observation is invalid')


@dataclass(frozen=True, init=False)
class SessionAuditSnapshot:
    """A fixed, authenticated scope and immutable point-in-time event set."""

    principal: str = field(repr=False)
    session_id: str = field(repr=False)
    watermark: int
    events: tuple[SessionEvent, ...] = field(repr=False)
    decision_responses: tuple[ScopedDecisionResponse, ...] = field(repr=False)
    audit: AuditLatch = field(repr=False, compare=False)

    def __init__(self, *, principal, session_id, watermark, events, audit, decision_responses=()):
        _scope(principal,session_id)
        if (type(watermark) is not int or watermark<0 or not isinstance(events,tuple)
                or not isinstance(audit,AuditLatch) or any(not isinstance(event,SessionEvent) for event in events)
                or any(type(event.sequence) is not int or not 0<event.sequence<=watermark
                       or (event.principal,event.session_id)!=(principal,session_id)
                       or event.category not in ('start','note','chat','tool','governance','outcome')
                       or not isinstance(event.event_id,str) or not event.event_id
                       or type(event.recorded_ns) is not int or event.recorded_ns<=0
                       or not isinstance(event.content,bytes)
                       or (event.category=='chat' and event.role not in ('user','assistant'))
                       or (event.category!='chat' and event.role is not None) for event in events)
                or any(a.sequence>=b.sequence for a,b in zip(events,events[1:]))):
            raise ValueError('Invalid session audit snapshot')
        starts=[event for event in events if event.category=='start']
        if (not starts or events[0]!=starts[0]
                or any((item.event_id,item.recorded_ns,item.content)!=
                       (starts[0].event_id,starts[0].recorded_ns,starts[0].content) for item in starts[1:])):
            raise SessionHistoryUnavailable('Session coverage is not established')
        seen={}
        for event in events:
            if event.category not in ('note','chat') and not (
                    event.category=='outcome' and event.event_id.startswith('slack-reply-gap:')) and not (
                    event.category=='tool' and event.event_id.startswith('worker-tool:')) and not (
                    event.category=='governance' and event.event_id.startswith('checkbox-review:')): continue
            if event.category=='note':
                if not _ID.fullmatch(event.event_id): raise ValueError('Invalid note ID')
                validate_note(event.content,legacy=True)
            elif event.category=='chat':
                event.content.decode('utf-8')
            key=(event.category,event.event_id)
            previous=seen.setdefault(key,(event.content,event.role))
            if previous!=(event.content,event.role):
                raise SessionHistoryUnavailable('A session event ID has conflicting contents')
        _validate_worker_tool_chunks(events)
        event_by_sequence={event.sequence:event for event in events}
        if (not isinstance(decision_responses,tuple)
                or any(not isinstance(item,ScopedDecisionResponse) or type(item.sequence) is not int
                       or type(item.activity_sequence) is not int or not isinstance(item.content,bytes)
                       or not 0<item.sequence<item.activity_sequence<=watermark for item in decision_responses)
                or len({item.sequence for item in decision_responses})!=len(decision_responses)
                or any(item.sequence in event_by_sequence for item in decision_responses)):
            raise ValueError('Invalid scoped decision responses')
        for response in decision_responses:
            activity=event_by_sequence.get(response.activity_sequence)
            reference=_prepared_reference(activity) if activity is not None else None
            if (reference is None or reference['response_sequence']!=response.sequence
                    or reference['response_bytes']!=len(response.content)
                    or reference['response_sha256']!=hashlib.sha256(response.content).hexdigest()):
                raise ValueError('Scoped decision response does not match its activity')
            decision=parse_decision(response.content)
            if (decision.decision,decision.mutating)!=(reference['decision'],reference['mutating']):
                raise ValueError('Scoped decision response does not match its classification')
        object.__setattr__(self,'principal',principal)
        object.__setattr__(self,'session_id',session_id)
        object.__setattr__(self,'watermark',watermark)
        object.__setattr__(self,'events',events)
        object.__setattr__(self,'decision_responses',decision_responses)
        object.__setattr__(self,'audit',audit)

    async def initial_context(self, *, chat_limit=24, max_bytes=256*1024):
        if (type(chat_limit) is not int or not 1<=chat_limit<=1000
                or type(max_bytes) is not int or not 8192<=max_bytes<=_MAX_CONTEXT):
            raise ValueError('Invalid context bounds')
        # Duplicate deliveries of the same note ID are one logical note; the
        # earliest confirmed observation fixes its place in session history.
        unique={}
        for event in self.events:
            if event.category=='note' and validate_note(event.content,legacy=True)['kind']!='session_end':
                unique.setdefault(event.event_id,event)
        notes=sorted(unique.values(),key=lambda event:event.sequence)[-5:]
        unique_chat={}
        for event in self.events:
            if event.category=='chat': unique_chat.setdefault(event.event_id,event)
        chats=sorted(unique_chat.values(),key=lambda event:event.sequence)
        selected=chats[-chat_limit:]
        result={'principal':self.principal,'session_id':self.session_id,'watermark':self.watermark,
                'notes':[_descriptor(event,include_content=True) for event in notes],
                'chat':[_descriptor(event,include_content=False) for event in selected],
                'older_chat_count':max(0,len(chats)-len(selected))}
        gaps={}
        for item in self.events:
            if item.category=='outcome' and item.event_id.startswith('slack-reply-gap:'):
                gaps.setdefault(item.event_id,item)
        ordered_gaps=sorted(gaps.values(),key=lambda item:item.sequence)
        if ordered_gaps:
            result['delivery_gaps']=[_descriptor(item,include_content=False) for item in ordered_gaps[-100:]]
            result['older_delivery_gap_count']=max(0,len(ordered_gaps)-100)
        if len(_encode(result))>max_bytes:
            raise SessionHistoryUnavailable('The five notes and chat references exceed the context budget')
        for index in range(len(selected)-1,-1,-1):
            old=result['chat'][index]
            result['chat'][index]=_descriptor(selected[index],include_content=True)
            if len(_encode(result))>max_bytes: result['chat'][index]=old
        if ordered_gaps:
            for index,item in enumerate(ordered_gaps[-100:]):
                old=result['delivery_gaps'][index]
                result['delivery_gaps'][index]=_descriptor(item,include_content=True)
                if len(_encode(result))>max_bytes: result['delivery_gaps'][index]=old
        evidence={'principal':self.principal,
            'session_id':self.session_id,'watermark':self.watermark,
            'notes':[event.sequence for event in notes],'chat':[event.sequence for event in selected],
            'context_sha256':hashlib.sha256(_encode(result)).hexdigest()}
        if ordered_gaps: evidence['delivery_gaps']=[item.sequence for item in ordered_gaps[-100:]]
        await self.audit.record('governance_session_context',_encode(evidence))
        return result

    async def query(self, *, categories, before=None, limit=50, max_bytes=256*1024):
        if (not isinstance(categories,(tuple,list)) or not 1<=len(categories)<=5
                or any(not isinstance(item,str) or item not in ('note','chat','tool','governance','outcome') for item in categories)
                or len(set(categories))!=len(categories)
                or (before is not None and (type(before) is not int or not 1<=before<=self.watermark+1))
                or type(limit) is not int or not 1<=limit<=_MAX_QUERY
                or type(max_bytes) is not int or not 4096<=max_bytes<=_MAX_CONTEXT):
            raise ValueError('Invalid scoped audit query')
        before=self.watermark+1 if before is None else before
        tool_chunks={}
        review_records={}
        for event in self.events:
            if event.category=='tool' and event.event_id.startswith('worker-tool:'):
                tool_chunks.setdefault(event.event_id,event)
            if event.category=='governance' and event.event_id.startswith('checkbox-review:'):
                review_records.setdefault(event.event_id,event)
        candidates=[event for event in reversed(self.events) if event.category in categories and event.sequence<before
                    and (event.category!='tool' or not event.event_id.startswith('worker-tool:')
                         or tool_chunks[event.event_id] is event)
                    and (event.category!='governance' or not event.event_id.startswith('checkbox-review:')
                         or review_records[event.event_id] is event)]
        chosen=candidates[:limit]
        result={'records':[_descriptor(event,include_content=False) for event in chosen],
                'next_before':chosen[-1].sequence if len(candidates)>len(chosen) else None}
        if len(_encode(result))>max_bytes: raise SessionHistoryUnavailable('Audit query references exceed the limit')
        for index,event in enumerate(chosen):
            old=result['records'][index]; result['records'][index]=_descriptor(event,include_content=True)
            if len(_encode(result))>max_bytes: result['records'][index]=old
        await self.audit.record('governance_history_query',_encode({'principal':self.principal,
            'session_id':self.session_id,'watermark':self.watermark,'categories':list(categories),
            'before':before,'limit':limit,'sequences':[event.sequence for event in chosen],
            'result_sha256':hashlib.sha256(_encode(result)).hexdigest()}))
        return result

    async def mediation(self, *, request_id, provenance=None, max_bytes=256*1024):
        """Find one request's validated records within this authenticated scope."""
        _mediation_request_id(request_id)
        if (provenance is not None and not isinstance(provenance,dict)
                or type(max_bytes) is not int or not 4096<=max_bytes<=_MAX_CONTEXT):
            raise ValueError('Invalid mediation lookup')
        identifiers={'mediation:'+kind+':'+request_id for kind in _MEDIATION_TYPES}
        selected=tuple(event for event in self.events if event.event_id in identifiers)
        selected=_validated_mediation_events(selected,principal=self.principal)
        def describe(event,include_content):
            result=_descriptor(event,include_content=include_content)
            if event.event_id.startswith('mediation:checkbox_decision:'):
                result['reviewer_provenance']=(provenance or {}).get(event.sequence)
            return result
        result={'records':[describe(event,False) for event in selected]}
        if len(_encode(result))>max_bytes: raise SessionHistoryUnavailable('Audit references exceed the limit')
        for index,event in enumerate(selected):
            old=result['records'][index]; result['records'][index]=describe(event,True)
            if len(_encode(result))>max_bytes: result['records'][index]=old
        await self.audit.record('governance_history_mediation',_encode({'principal':self.principal,
            'session_id':self.session_id,'watermark':self.watermark,'request_id':request_id,
            'sequences':[event.sequence for event in selected],
            'result_sha256':hashlib.sha256(_encode(result)).hexdigest()}))
        return result

    async def read_record(self, *, sequence, offset=0, length=MAX_HISTORY_READ_BYTES):
        if (type(sequence) is not int or type(offset) is not int or offset<0
                or type(length) is not int or not 1<=length<=MAX_HISTORY_READ_BYTES):
            raise ValueError('Invalid audit record range')
        event=next((item for item in self.events if item.sequence==sequence and item.category!='start'),None)
        if event is None:
            event=next((item for item in self.decision_responses if item.sequence==sequence),None)
        if event is None or offset>len(event.content):
            await self.audit.record('governance_history_refused',_encode({'principal':self.principal,
                'session_id':self.session_id,'watermark':self.watermark,'sequence':sequence,'offset':offset}))
            raise SessionHistoryUnavailable('Scoped record is unavailable')
        chunk=event.content[offset:offset+length]
        result={'sequence':sequence,'offset':offset,'data_base64':_b64(chunk),
                'total_bytes':len(event.content),'sha256':hashlib.sha256(event.content).hexdigest(),
                'eof':offset+len(chunk)==len(event.content)}
        await self.audit.record('governance_history_read',_encode({'principal':self.principal,
            'session_id':self.session_id,'watermark':self.watermark,'sequence':sequence,'offset':offset,
            'bytes':len(chunk),'sha256':hashlib.sha256(chunk).hexdigest()}))
        return result


class PostgresSessionAuditReader:
    """Capture a bounded scope from a read-only repeatable-read DB snapshot.

    Indexed candidates are decoded and validated from the authoritative raw
    observations. Malformed or over-limit candidates fail closed; an index is
    not proof that ingress supplied every scoped event.
    """

    @classmethod
    async def capture(cls, secret_path, audit, *, principal, session_id,
                      allow_insecure_loopback_fixture=False, max_rows=_MAX_ROWS, checkbox_uid=None,
                      native_session_id=None, inkbox_uid=None):
        import asyncpg
        _scope(principal,session_id)
        if (not isinstance(audit,AuditLatch) or type(max_rows) is not int or not 1<=max_rows<=_MAX_ROWS
                or type(allow_insecure_loopback_fixture) is not bool):
            raise ValueError('A trusted audit and bounded scan are required')
        if checkbox_uid is not None and (type(checkbox_uid) is not int or checkbox_uid<0):
            raise ValueError('A trusted CheckBox UID is required')
        if (native_session_id is None)!=(inkbox_uid is None):
            raise ValueError('A native session and trusted InkBox UID must be configured together')
        if native_session_id is not None:
            from .mediation import _native_session_id
            _native_session_id(native_session_id)
            if type(inkbox_uid) is not int or inkbox_uid<0: raise ValueError('A trusted InkBox UID is required')
        connection=transaction=None
        try:
            dsn=postgres_dsn(read_secret(secret_path),allow_insecure_loopback_fixture=allow_insecure_loopback_fixture)
            connection=await asyncpg.connect(dsn,timeout=10,command_timeout=15,
                server_settings={'application_name':'maple-session-audit-reader'})
            role=await connection.fetchrow(_READER_CHECK)
            if (role is None or not role['schema_usage'] or not role['can_select']
                    or any(role[key] for key in ('schema_create','can_insert','can_update','can_update_column',
                        'can_delete','can_truncate','can_trigger','owns_table','superuser','bypass_rls'))):
                raise ValueError('Session audit role must be read-only')
            transaction=connection.transaction(isolation='repeatable_read',readonly=True)
            await transaction.start()
            watermark=await connection.fetchval('SELECT COALESCE(MAX(sequence),0) FROM maple_checkbox_audit.observations')
            if type(watermark) is not int or watermark<0: raise ValueError('Invalid audit watermark')
            await audit.record('governance_history_snapshot_open',_encode({'principal':principal,
                'session_id':session_id,'watermark':watermark}))
            cursor=0; count=0; total=0; events=[]; sources={}; bindings={}
            types=sorted(_TYPES|({_CONTEXT_BOUND} if checkbox_uid is not None else set()))
            while True:
                rows=await connection.fetch(_SCOPED_SCAN,cursor,watermark,types,_PAGE,principal,session_id)
                if not rows: break
                for row in rows:
                    count+=1
                    raw=bytes(row['raw']); total+=len(raw)
                    if count>max_rows or total>_MAX_SCAN_BYTES:
                        raise SessionHistoryUnavailable('Scoped audit scan exceeds its limit')
                    cursor=row['sequence']
                    if row['invalid']:
                        raise ValueError('Invalid trusted audit envelope')
                    kind,content=_unwrap(row['kind'],raw)
                    if kind==_CONTEXT_BOUND:
                        binding=_bound_context(cursor,content,principal=principal,session_id=session_id)
                        if binding is not None:
                            if _trusted_uid(row['kind'],raw)!=checkbox_uid:
                                raise ValueError('Untrusted session context binding')
                            key=(binding['request_id'],binding['review_digest'],binding['context_sha256'],binding['watermark'])
                            bindings[key]=min(bindings.get(key,cursor),cursor)
                        continue
                    event=_event(cursor,kind,content,principal=principal,session_id=session_id)
                    if event is not None:
                        events.append(event)
                        if checkbox_uid is not None and event.category=='governance' and event.event_id.startswith('checkbox-review:'):
                            sources[event.sequence]=_trusted_uid(row['kind'],raw)
            if native_session_id is not None:
                starts=[event for event in events if event.category=='start']
                if not starts: raise ValueError('Session coverage is not established')
                cursor=starts[0].sequence; mediation=[]; owners={}
                while True:
                    rows=await connection.fetch(_MEDIATION_SCAN,cursor,watermark,sorted(_MEDIATION_TYPES),
                                                str(inkbox_uid),native_session_id,_MEDIATION_PAGE)
                    if not rows: break
                    for row in rows:
                        cursor=row['sequence']; raw=bytes(row['raw']); count+=1; total+=len(raw)
                        if count>max_rows or total>_MAX_SCAN_BYTES:
                            raise SessionHistoryUnavailable('Scoped audit scan exceeds its limit')
                        mediation.append(_mediation_event(cursor,row['observed_ns'],raw,principal=principal,
                            session_id=session_id,native_session_id=native_session_id,inkbox_uid=inkbox_uid,owners=owners))
                events=sorted([*events,*_validated_mediation_events(mediation,principal=principal)],key=lambda item:item.sequence)
            references={}
            if checkbox_uid is not None:
                for event in events:
                    reference=_prepared_reference(event)
                    if reference is None: continue
                    if sources.get(event.sequence)!=checkbox_uid: raise ValueError('Untrusted prepared decision source')
                    if (not events or events[0].category!='start'
                            or reference['context_watermark']<events[0].sequence):
                        raise ValueError('Decision context predates session coverage')
                    key=(reference['request_id'],reference['review_digest'],reference['context_sha256'],
                         reference['context_watermark'])
                    if key not in bindings or bindings[key]>=reference['response_sequence']:
                        raise ValueError('Prepared decision has no matching context binding')
                    existing=references.get(reference['response_sequence'])
                    if existing is not None:
                        if existing[0].event_id!=event.event_id or existing[1]!=reference:
                            raise ValueError('Decision response reference is ambiguous')
                    else: references[reference['response_sequence']]=(event,reference)
            responses=[]; sequences=list(references)
            if count+len(sequences)>max_rows:
                raise SessionHistoryUnavailable('Scoped audit scan exceeds its limit')
            for offset in range(0,len(sequences),_PAGE):
                batch=sequences[offset:offset+_PAGE]
                sizes=await connection.fetch('SELECT sequence,kind,octet_length(raw) AS size '
                    'FROM maple_checkbox_audit.observations WHERE sequence=ANY($1::bigint[]) AND sequence<=$2',
                    batch,watermark)
                if len(sizes)!=len(batch): raise ValueError('Referenced decision response is unavailable')
                for row in sizes:
                    if row['size']>2*_MAX_RECORD: raise ValueError('Decision response envelope exceeds limit')
                    total+=row['size']
                if total>_MAX_SCAN_BYTES: raise SessionHistoryUnavailable('Scoped audit scan exceeds its limit')
                rows=await connection.fetch('SELECT sequence,kind,raw FROM maple_checkbox_audit.observations '
                    'WHERE sequence=ANY($1::bigint[]) AND sequence<=$2',batch,watermark)
                if len(rows)!=len(batch): raise ValueError('Referenced decision response is unavailable')
                for row in rows:
                    event,reference=references[row['sequence']]
                    response=_response_observation(row['kind'],bytes(row['raw']),checkbox_uid=checkbox_uid)
                    decision=parse_decision(response)
                    if (len(response)!=reference['response_bytes']
                            or hashlib.sha256(response).hexdigest()!=reference['response_sha256']
                            or (decision.decision,decision.mutating)!=(reference['decision'],reference['mutating'])):
                        raise ValueError('Decision response does not match its scoped reference')
                    responses.append(ScopedDecisionResponse(row['sequence'],event.sequence,response))
            snapshot=SessionAuditSnapshot(principal=principal,session_id=session_id,watermark=watermark,
                                          events=tuple(events),audit=audit,decision_responses=tuple(responses))
            await transaction.commit(); transaction=None
            await audit.record('governance_history_snapshot_ready',_encode({'principal':principal,
                'session_id':session_id,'watermark':watermark,'events':len(events),
                'decision_responses':len(responses)}))
            return snapshot
        except asyncio.CancelledError:
            raise
        except Exception as error:
            if not audit.failed:
                try:
                    await audit.record('governance_history_snapshot_failure',_encode({'principal':principal,
                        'session_id':session_id,'type':type(error).__name__}))
                except Exception: pass
            raise SessionHistoryUnavailable('Scoped audit snapshot is unavailable') from None
        finally:
            if transaction is not None:
                try: await transaction.rollback()
                except Exception: pass
            if connection is not None: await connection.close()
