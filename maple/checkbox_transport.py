"""Audited local transport from trusted InkBox to a separate CheckBox.

Peer UIDs and mounts must be isolated by the host. CheckBox independently
loads its trusted approved rules and must use an audited reviewer. The current
service uses an isolated requirements-aware governance reviewer.
This transport is not deployed identity, complete audit or permanent storage.
"""

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import struct
import uuid

from .audit_latch import AuditLatch
from .deadlines import (CHECKBOX_CLIENT_SECONDS, CHECKBOX_INPUT_SECONDS,
                        CHECKBOX_QUEUE_AND_REVIEW_SECONDS, CHECKBOX_SNAPSHOT_SECONDS,
                        TRANSPORT_DELIVERY_SECONDS)
from .governor_schema import parse_decision
from .governance_requirements_reference import RequirementsReference
from .governance_requirements_snapshot import RequirementsSnapshot
from .mediation import CapturedFile, ReviewMaterial, _native_session_id
from .model_limits import MAX_REQUEST_BYTES
from .request_binding import BoundRequest
from .rules_snapshot import RulesSnapshot
from .worker_transport import _LIMIT, _close, _json, _read_observed, _write


_INPUT_TIMEOUT = CHECKBOX_INPUT_SECONDS
_REVIEW_TIMEOUT = CHECKBOX_QUEUE_AND_REVIEW_SECONDS
_CLIENT_TIMEOUT = CHECKBOX_CLIENT_SECONDS
_SNAPSHOT_TIMEOUT = CHECKBOX_SNAPSHOT_SECONDS
_WAKE_TIMEOUT = 3
_DELIVERY_TIMEOUT = TRANSPORT_DELIVERY_SECONDS
# Model requests can expand when JSON-escaped and base64-wrapped for review.
# Leave room for the full request and metadata without changing action limits.
_MODEL_REVIEW_LIMIT = 6 * MAX_REQUEST_BYTES
# A trusted InkBox puts this discriminator first, before any model context.
_MODEL_PARTIAL_PREFIX = b'{"model_context":true,'


class CheckBoxTransportError(RuntimeError):
    """A CheckBox review was unavailable or not confirmed."""


def _encode(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(',', ':')).encode()


def _b64(value):
    return base64.b64encode(value).decode('ascii')


def _decode(value):
    if not isinstance(value, str): raise ValueError('Expected base64 text')
    return base64.b64decode(value, validate=True)


def _peer(writer):
    sock = writer.get_extra_info('socket')
    if sock is None: raise ValueError('Peer socket is unavailable')
    return struct.unpack('3i', sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i')))[1]


def _path(value):
    path = Path(value)
    if not path.is_absolute() or '..' in path.parts: raise ValueError('Absolute CheckBox socket path required')
    return path


def _history_request(value):
    """Validate a request from authenticated InkBox, never directly from a Sandbox."""
    from .native_user_sessions import _thread
    if (not isinstance(value,dict) or set(value)!={'operation','request_id','principal','native_thread','query'}
            or value['operation']!='session_history' or not isinstance(value['request_id'],str)
            or re.fullmatch(r'[0-9a-f]{32}',value['request_id']) is None
            or not isinstance(value['principal'],str) or not value['principal'] or len(value['principal'])>512
            or not isinstance(value['native_thread'],str) or _thread(value['native_thread'])!=value['native_thread']
            or not isinstance(value['query'],dict)):
        raise ValueError('Invalid scoped history request')
    query=value['query']
    if not (query.get('operation')=='query' and set(query)=={'operation','categories','before','limit'}
            or query.get('operation')=='read' and set(query)=={'operation','sequence','offset','length'}
            or query.get('operation')=='mediation' and set(query)=={'operation','request_id'}
            or query.get('operation')=='git_approval'
            and set(query)=={'operation','approval_sequence','record_sequence','offset','length'}):
        raise ValueError('Invalid history query')
    return value


def _payload(material):
    if not isinstance(material, ReviewMaterial): raise ValueError('Review material required')
    bound, rules, files = material.bound, material.rules, material.files
    native_session_id = _native_session_id(material.native_session_id)
    if (not isinstance(bound, BoundRequest) or material.session_history is not None or material.review_scope is not None
            or not isinstance(material.request_id, str) or not material.request_id or len(material.request_id) > 128
            or not isinstance(files, tuple) or any(not isinstance(item, CapturedFile) for item in files)
            or tuple(item.identity() for item in files) != bound.files
            or type(material.model_context) is not bool or material.model_context and files):
        raise ValueError('Inconsistent review material')
    if isinstance(rules,RequirementsReference):
        if bound.rules_revision!=rules.revision or bound.rules_identity!=rules.digest():
            raise ValueError('Inconsistent requirements reference')
        policy={'requirements_reference':rules.value()}
    elif (isinstance(rules,RulesSnapshot) and isinstance(rules.content,bytes) and rules.content
          and bound.rules_revision==rules.revision and bound.rules_identity is None
          and rules.sha256==hashlib.sha256(rules.content).hexdigest()):
        policy={'rules_revision':rules.revision,'rules_sha256':rules.sha256}
    else: raise ValueError('Inconsistent review policy')
    return _encode({**({'model_context':True} if material.model_context else {}),
                    'request_id':material.request_id, 'principal':bound.principal,
                    **({'native_session_id':native_session_id} if native_session_id is not None else {}),
                    'request_base64':_b64(bound.request), 'justification_base64':_b64(bound.justification),
                    **policy, 'digest':bound.digest(),
                    'files':[{'path':item.path, 'content_base64':_b64(item.content)} for item in files]})


def _material(raw, rules):
    value = _json(raw)
    common={'request_id','principal','request_base64','justification_base64','digest','files'}
    if (not isinstance(value, dict) or set(value)-{'model_context','native_session_id'} not in (common|{'rules_revision','rules_sha256'},
                                                                             common|{'requirements_reference'})
            or 'model_context' in value and value['model_context'] is not True
            or not isinstance(value['request_id'], str) or not value['request_id'] or len(value['request_id']) > 128
            or not isinstance(value['files'], list) or len(value['files']) > 1024):
        raise ValueError('Invalid review request')
    if 'requirements_reference' in value:
        reference=RequirementsReference.from_value(value['requirements_reference'])
        if not isinstance(rules,RequirementsSnapshot) or reference!=RequirementsReference.from_snapshot(rules):
            raise ValueError('Trusted requirements differ from review request')
        revision,identity=reference.revision,reference.digest()
    elif (isinstance(rules,RulesSnapshot) and isinstance(rules.content,bytes) and rules.content
          and rules.revision==value['rules_revision'] and rules.sha256==value['rules_sha256']
          and rules.sha256==hashlib.sha256(rules.content).hexdigest()):
        revision,identity=rules.revision,None
    else: raise ValueError('Trusted approved rules differ from review request')
    files = []
    for item in value['files']:
        if not isinstance(item, dict) or set(item) != {'path','content_base64'}: raise ValueError('Invalid file')
        files.append(CapturedFile(item['path'], _decode(item['content_base64'])))
    files = tuple(files)
    bound = BoundRequest(_decode(value['request_base64']), _decode(value['justification_base64']),
                         value['principal'], revision, tuple(item.identity() for item in files),identity)
    if not bound.request or bound.digest() != value['digest']:
        raise ValueError('Review request binding differs')
    model_context=value.get('model_context',False)
    if model_context and files: raise ValueError('Model review cannot have attachments')
    if 'native_session_id' in value and value['native_session_id'] is None:
        raise ValueError('Invalid native session ID')
    native_session_id = _native_session_id(value.get('native_session_id'))
    return ReviewMaterial(value['request_id'], bound, rules, files, model_context=model_context,
                          native_session_id=native_session_id)


class CheckBoxClient:
    """InkBox client; verify the CheckBox UID before disclosing review data."""

    def __init__(self, path, audit, *, peer_uid):
        if not isinstance(audit, AuditLatch) or type(peer_uid) is not int or peer_uid < 0:
            raise ValueError('Latched audit and CheckBox UID are required')
        self.path, self.audit, self.peer_uid = str(_path(path)), audit, peer_uid
        self.last_policy = None

    async def _record(self, kind, request_id, raw):
        await self.audit.record(kind, _encode({'request_id':request_id, 'raw_base64':_b64(raw)}))

    async def review(self, material):
        raw = _payload(material)
        limit=_MODEL_REVIEW_LIMIT if material.model_context else _LIMIT
        if len(raw) > limit: raise ValueError('Review request exceeds transport limit')
        # Keep only transport metadata here. Action bytes are retained by
        # mediation and CheckBox; model context is retained as metadata.
        await self.audit.record('checkbox_transport_request', _encode({
            'request_id':material.request_id, 'bytes':len(raw),
            'sha256':hashlib.sha256(raw).hexdigest(), 'content':'omitted'}))
        writer = None
        try:
            async with asyncio.timeout(_CLIENT_TIMEOUT):
                reader, writer = await asyncio.open_unix_connection(self.path)
                if _peer(writer) != self.peer_uid: raise CheckBoxTransportError('Untrusted CheckBox peer')
                await _write(writer, raw, limit=limit)
                response = await _read_observed(reader, lambda partial:self._record(
                    'checkbox_transport_response_partial', material.request_id, partial))
                await self._record('checkbox_transport_response', material.request_id, response)
                if response[:1] != b'\x01': raise CheckBoxTransportError('CheckBox did not confirm the review')
                parse_decision(response[1:])
                return response[1:]
        except asyncio.CancelledError:
            await self.audit.record('checkbox_transport_failure', _encode({'request_id':material.request_id,
                                                                            'type':'CancelledError'}))
            raise
        except Exception as error:
            await self.audit.record('checkbox_transport_failure', _encode({'request_id':material.request_id,
                                                                            'type':type(error).__name__}))
            raise CheckBoxTransportError('CheckBox review was not confirmed') from None
        finally:
            if writer is not None: await _close(writer)

    def _observed(self, snapshot):
        # Chat context only. Review authorization always loads a fresh policy.
        from .development_reviewer import SNAPSHOT
        self.last_policy = ({'mode': 'development_allow_all', 'active_rules': False}
                            if snapshot == SNAPSHOT else {'mode': 'verified_snapshot', 'revision': snapshot.revision})
        return snapshot

    async def load_current(self):
        """Read the policy CheckBox has pulled and independently validated."""
        request = b'{"operation":"rules_snapshot"}'
        await self._record('checkbox_snapshot_request', 'rules', request)
        writer = None
        try:
            async with asyncio.timeout(_SNAPSHOT_TIMEOUT):
                reader, writer = await asyncio.open_unix_connection(self.path)
                if _peer(writer) != self.peer_uid: raise CheckBoxTransportError('Untrusted CheckBox peer')
                await _write(writer, request)
                raw = await _read_observed(reader, lambda partial:self._record(
                    'checkbox_snapshot_partial', 'rules', partial))
                await self._record('checkbox_snapshot_response', 'rules', raw)
                if raw[:1] != b'\x02': raise CheckBoxTransportError('CheckBox policy unavailable')
                value = _json(raw[1:])
                if isinstance(value,dict) and set(value)=={'requirements_reference'}:
                    return self._observed(RequirementsReference.from_value(value['requirements_reference']))
                if not isinstance(value, dict) or set(value) != {'revision','blob','sha256','content_base64'}:
                    raise ValueError('Invalid CheckBox snapshot')
                content = _decode(value['content_base64'])
                if (not isinstance(value['revision'], str) or not value['revision']
                        or not isinstance(value['blob'], str) or not value['blob']
                        or not content or hashlib.sha256(content).hexdigest() != value['sha256']):
                    raise ValueError('Invalid CheckBox snapshot binding')
                return self._observed(RulesSnapshot(value['revision'], value['blob'], value['sha256'], content))
        except asyncio.CancelledError:
            raise
        except Exception:
            self.last_policy = None
            raise CheckBoxTransportError('CheckBox policy was not confirmed') from None
        finally:
            if writer is not None: await _close(writer)

    async def notify_requirements_changed(self):
        """Wake an available rules watcher without supplying policy or approval."""
        request=b'{"operation":"requirements_changed"}'
        await self._record('checkbox_rules_wake_request','rules',request)
        writer=None
        try:
            async with asyncio.timeout(_WAKE_TIMEOUT):
                reader,writer=await asyncio.open_unix_connection(self.path)
                if _peer(writer)!=self.peer_uid: raise CheckBoxTransportError('Untrusted CheckBox peer')
                await _write(writer,request)
                raw=await _read_observed(reader,lambda partial:self._record('checkbox_rules_wake_partial','rules',partial))
                await self._record('checkbox_rules_wake_response','rules',raw)
                if raw[:1]!=b'\x04': raise ValueError('Rules wake was not confirmed')
                value=_json(raw[1:])
                if not isinstance(value,dict) or set(value)!={'supported'} or type(value['supported']) is not bool:
                    raise ValueError('Invalid rules wake response')
                return value['supported']
        except asyncio.CancelledError:
            raise
        except Exception:
            raise CheckBoxTransportError('Rules wake was not confirmed') from None
        finally:
            if writer is not None: await _close(writer)

    async def history(self, *, principal, native_thread, query):
        """Request a host-bound session snapshot from the authenticated CheckBox."""
        identifier=uuid.uuid4().hex
        raw=_encode(_history_request({'operation':'session_history','request_id':identifier,
                                      'principal':principal,'native_thread':native_thread,'query':query}))
        await self._record('checkbox_history_request',identifier,raw)
        writer=None
        try:
            async with asyncio.timeout(_CLIENT_TIMEOUT):
                reader,writer=await asyncio.open_unix_connection(self.path)
                if _peer(writer)!=self.peer_uid: raise CheckBoxTransportError('Untrusted CheckBox peer')
                await _write(writer,raw)
                response=await _read_observed(reader,lambda partial:self._record(
                    'checkbox_history_partial',identifier,partial))
                await self._record('checkbox_history_response',identifier,response)
                if response[:1]!=b'\x03': raise ValueError('Scoped history unavailable')
                value=_json(response[1:])
                if (not isinstance(value,dict)
                        or set(value)!={'request_id','session_id','native_thread','watermark','result'}
                        or value['request_id']!=identifier or value['native_thread']!=native_thread
                        or not isinstance(value['session_id'],str) or not value['session_id']
                        or type(value['watermark']) is not int or value['watermark']<0
                        or not isinstance(value['result'],dict)):
                    raise ValueError('Invalid scoped history response')
                return value
        except asyncio.CancelledError:
            raise
        except Exception:
            raise CheckBoxTransportError('Scoped audit history was not confirmed') from None
        finally:
            if writer is not None: await _close(writer)


def _is_slack_receipt_acknowledgement(material, *, loopback=False):
    """Add or clear the receipt indicator without requiring a native session."""
    if material.native_session_id is not None or material.model_context or material.files:
        return False
    try:
        operation = _json(material.bound.request)
    except (ValueError, UnicodeError, RecursionError):
        return False
    if not isinstance(operation, dict) or set(operation) != {
        "source", "method", "destination", "action", "name", "team_id", "event_id", "channel", "timestamp",
    }:
        return False
    return (
        operation["source"] == "slack_receipt"
        and operation["method"] == "POST"
        and operation["action"] in ("add", "remove")
        and (operation["destination"] == "https://slack.com/api/reactions." + operation["action"]
             or loopback and re.fullmatch(r"http://127\.0\.0\.1:[0-9]+/api/reactions\." + operation["action"],
                                           operation["destination"]))
        and (operation["name"] == "eyes" or (operation["action"] == "add" and operation["name"] == "x"))
        and all(isinstance(operation[field], str) and re.fullmatch(pattern, operation[field])
                for field, pattern in (("team_id", r"T[A-Z0-9]{1,31}"), ("channel", r"D[A-Z0-9]{1,31}"),
                                       ("event_id", r"event:[A-Za-z0-9-]{1,128}"),
                                       ("timestamp", r"[0-9]{1,20}\.[0-9]{1,20}")))
    )


class CheckBoxServer:
    """CheckBox endpoint with its own trusted rules loader and reviewer."""

    def __init__(self, reviewer, rules_loader, audit, *, peer_uid, context_binder=None, history_binder=None):
        if (not callable(getattr(reviewer, 'review', None)) or getattr(reviewer, 'audit', audit) is not audit
                or not callable(getattr(rules_loader, 'load_current', None))
                or getattr(rules_loader, 'audit', audit) is not audit or not isinstance(audit, AuditLatch)
                or type(peer_uid) is not int or peer_uid < 0
                or (context_binder is not None and
                    (not callable(getattr(context_binder,'bind',None)) or getattr(context_binder,'audit',None) is not audit))
                or (history_binder is not None and
                    (not callable(getattr(history_binder,'capture',None))
                     or not callable(getattr(history_binder,'confirm_scope',None))
                     or getattr(history_binder,'audit',None) is not audit))
                or context_binder is not None and history_binder is not None):
            raise ValueError('Trusted reviewer, rules loader, audit and InkBox UID are required')
        self.reviewer, self.rules_loader, self.audit, self.peer_uid = reviewer, rules_loader, audit, peer_uid
        self.context_binder=context_binder
        self.history_binder=history_binder if history_binder is not None else context_binder
        self.review_lock = asyncio.Lock()

    async def _review(self, reader, raw):
        """Wait fairly and cancel work when the requesting peer disconnects."""
        acquiring = asyncio.create_task(self.review_lock.acquire())
        peer = asyncio.create_task(reader.read(1))
        acquired = False; review = None
        try:
            await asyncio.wait((acquiring, peer), return_when=asyncio.FIRST_COMPLETED)
            if peer.done(): raise CheckBoxTransportError('Review peer disconnected or sent extra data')
            acquired = acquiring.result()
            async def evaluate():
                rules = await self.rules_loader.load_current()
                material=_material(raw, rules)
                loopback = getattr(self.context_binder, "allow_insecure_loopback_fixture", False) is True
                if self.context_binder is not None and not _is_slack_receipt_acknowledgement(material, loopback=loopback):
                    material=await self.context_binder.bind(material)
                response=await self.reviewer.review(material)
                if material.session_history is not None:
                    if not isinstance(response,bytes): raise ValueError('Invalid reviewer output')
                    sequence=await self.audit.record('checkbox_server_response',_encode({'raw_base64':_b64(response)}))
                    parse_decision(response)
                    if self.context_binder is not None and callable(getattr(self.context_binder,'confirm',None)):
                        await self.context_binder.confirm(material)
                    from .session_review_context import record_prepared_decision
                    await record_prepared_decision(self.audit,material,response,sequence,reviewer=self.reviewer)
                    return response,True
                return response,False
            review=asyncio.create_task(evaluate())
            await asyncio.wait((review, peer), return_when=asyncio.FIRST_COMPLETED)
            if peer.done(): raise CheckBoxTransportError('Review peer disconnected or sent extra data')
            return await review
        finally:
            tasks=[task for task in (acquiring,peer,review) if task is not None]
            for task in tasks:
                if not task.done(): task.cancel()
            try:
                await asyncio.gather(*tasks, return_exceptions=True)
            finally:
                if (not acquired and acquiring.done() and not acquiring.cancelled()
                        and acquiring.exception() is None):
                    acquired = acquiring.result()
                if acquired: self.review_lock.release()

    async def handle(self, reader, writer):
        async def record(kind, raw):
            return await self.audit.record(kind, _encode({'raw_base64':_b64(raw)}))
        async def record_partial(raw):
            if raw[4:].startswith(_MODEL_PARTIAL_PREFIX):
                return await self.audit.record('checkbox_server_request_partial',_encode({'bytes':len(raw),
                    'sha256':hashlib.sha256(raw).hexdigest(),'content':'omitted','reason':'model_context'}))
            if len(raw)>_LIMIT:
                return await self.audit.record('checkbox_server_request_partial',_encode({'bytes':len(raw),
                    'sha256':hashlib.sha256(raw).hexdigest(),'content':'omitted','reason':'size_limit'}))
            return await record('checkbox_server_request_partial',raw)
        try:
            if _peer(writer) != self.peer_uid:
                await self.audit.record('checkbox_transport_peer_refused', _encode({'uid':_peer(writer)}))
                raise CheckBoxTransportError('Untrusted InkBox peer')
            async with asyncio.timeout(_INPUT_TIMEOUT):
                raw = await _read_observed(reader, record_partial,
                                           limit=_MODEL_REVIEW_LIMIT)
            try: value=_json(raw)
            except (ValueError,UnicodeError,RecursionError): value=None
            model_context=(isinstance(value,dict) and value.get('model_context') is True
                           and isinstance(value.get('request_id'),str) and 0<len(value['request_id'])<=128)
            request_id=value['request_id'] if model_context else None
            history=(isinstance(value,dict) and value.get('operation')=='session_history')
            if model_context:
                await self.audit.record('checkbox_server_request',_encode({'bytes':len(raw),
                    'sha256':hashlib.sha256(raw).hexdigest(),'content':'omitted','request_class':'model',
                    'request_id':request_id}))
            else:
                if len(raw)>_LIMIT:
                    await self.audit.record('checkbox_server_request',_encode({'bytes':len(raw),
                        'sha256':hashlib.sha256(raw).hexdigest(),'content':'omitted','reason':'size_limit'}))
                    raise ValueError('Action review exceeds transport limit')
                await record('checkbox_server_request', raw)
            if raw == b'{"operation":"rules_snapshot"}':
                async with asyncio.timeout(_SNAPSHOT_TIMEOUT):
                    rules = await self.rules_loader.load_current()
                    if isinstance(rules,RequirementsSnapshot):
                        response=_encode({'requirements_reference':RequirementsReference.from_snapshot(rules).value()})
                    elif (isinstance(rules,RulesSnapshot) and isinstance(rules.content,bytes) and rules.content
                          and hashlib.sha256(rules.content).hexdigest()==rules.sha256):
                        response = _encode({'revision':rules.revision, 'blob':rules.blob, 'sha256':rules.sha256,
                                            'content_base64':_b64(rules.content)})
                    else: raise ValueError('Invalid current rules snapshot')
                    await record('checkbox_server_snapshot', response)
                    await _write(writer, b'\x02' + response)
                return
            if raw == b'{"operation":"requirements_changed"}':
                wake=getattr(self.rules_loader,'wake',None)
                supported=callable(wake)
                await record('checkbox_server_rules_wake',_encode({'supported':supported}))
                if supported: wake()
                await _write(writer,b'\x04'+_encode({'supported':supported}))
                return
            if history:
                request=_history_request(value)
                if (self.history_binder is None or not callable(getattr(self.history_binder,'capture',None))
                        or not callable(getattr(self.history_binder,'confirm_scope',None))):
                    raise ValueError('Scoped audit history is unavailable')
                async with asyncio.timeout(_SNAPSHOT_TIMEOUT):
                    query=request['query']
                    if callable(getattr(self.history_binder,'query_page',None)):
                        scope,watermark,result=await self.history_binder.query_page(request['principal'],query,
                            native_thread=request['native_thread'])
                    else:
                        scope,snapshot=await self.history_binder.capture(request['principal'],
                            native_thread=request['native_thread'])
                        if query['operation']=='query':
                            result=await snapshot.query(categories=query['categories'],before=query['before'],limit=query['limit'])
                        elif query['operation']=='read':
                            result=await snapshot.read_record(sequence=query['sequence'],offset=query['offset'],length=query['length'])
                        elif query['operation']=='mediation':
                            result=await snapshot.mediation(request_id=query['request_id'])
                        else:
                            raise ValueError('Git approval evidence requires paged history')
                        watermark=snapshot.watermark
                    response=_encode({'request_id':request['request_id'],'session_id':scope.session,
                        'native_thread':scope.thread,'watermark':watermark,'result':result})
                    await record('checkbox_server_history_response',response)
                    await self.history_binder.confirm_scope(scope)
                    await _write(writer,b'\x03'+response)
                return
            async with asyncio.timeout(_REVIEW_TIMEOUT):
                response,recorded = await self._review(reader, raw)
            async with asyncio.timeout(_DELIVERY_TIMEOUT):
                if not isinstance(response, bytes): raise ValueError('Invalid reviewer output')
                if not recorded: await record('checkbox_server_response', response)
                parse_decision(response)
                await _write(writer, b'\x01' + response)
        except asyncio.CancelledError:
            await self.audit.record('checkbox_server_failure', _encode({'type':'CancelledError'}))
            raise
        except Exception as error:
            try:
                await self.audit.record('checkbox_server_failure', _encode({'type':type(error).__name__}))
                async with asyncio.timeout(1): await _write(writer, b'\x00')
            except Exception:
                pass
        finally:
            await _close(writer)

    async def listen(self, path):
        path = _path(path)
        if os.path.lexists(path): raise FileExistsError('CheckBox socket already exists')
        server = await asyncio.start_unix_server(self.handle, path=str(path))
        try:
            os.chmod(path, 0o660)
            return server
        except BaseException:
            server.close(); await server.wait_closed()
            raise
