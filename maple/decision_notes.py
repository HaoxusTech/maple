"""Governed, session-bound recording of agent-authored decision accounts.

The host must authenticate and isolate the Sandbox peer and choose the principal
and session. The injected audit writer must confirm durable CheckBox storage.
This relay is not yet wired to session lifecycle, audit lookup or deployed ingress.
"""

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import time
import unicodedata

from .audit_latch import AuditLatch
from .checkbox_transport import _peer
from .mediation import CapturedFile, EffectUncertain, Mediator, _native_session_id
from .model_relay import _parse, _read, _write
from .worker_transport import _close


_ID = re.compile(r'[0-9a-f]{32}\Z')
_SESSION = re.compile(r'[A-Za-z0-9._:-]{1,128}\Z')
_MAX_NOTE = 32 * 1024
_MAX_FRAME = 48 * 1024
_MAX_TEXT = 16 * 1024
_MAX_EVIDENCE = 100
_MAX_DECISIONS = 200
_TIMEOUT = 30
_MISSING_EVIDENCE = ('A complete retrospective requires evidence for every decision; '
                     'mark it incomplete when evidence is missing.')


class NoteInvalid(ValueError):
    """A trusted note relay confirmed that a submission was invalid."""


def _encode(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(',', ':')).encode()


def _b64(raw):
    return base64.b64encode(raw).decode('ascii')


def _text(value, *, required=True, limit=_MAX_TEXT):
    if (not isinstance(value, str) or (required and not value.strip())
            or len(value.encode('utf-8')) > limit
            or any(unicodedata.category(char) == 'Cs'
                   or (unicodedata.category(char) == 'Cc' and char not in '\n\r\t') for char in value)):
        raise ValueError('Invalid note text')


def _references(value):
    if not isinstance(value, list) or len(value) > _MAX_EVIDENCE:
        raise ValueError('Invalid evidence references')
    for item in value:
        _text(item, limit=512)


async def _read_note_frame(reader, observed):
    async def take(size):
        chunks = bytearray()
        while len(chunks) < size:
            chunk = await reader.read(size - len(chunks))
            if not chunk: raise EOFError('Note frame ended early')
            chunks.extend(chunk); observed.extend(chunk)
        return bytes(chunks)
    size = struct.unpack('!I', await take(4))[0]
    if not 0 < size <= _MAX_FRAME: raise ValueError('Invalid note frame size')
    return await take(size)


def validate_note(raw, *, legacy=False):
    """Validate exact JSON bytes; legacy preserves the earlier recorded format."""
    if type(legacy) is not bool:
        raise ValueError('Invalid note validation mode')
    text_limit = 48 * 1024 if legacy else _MAX_TEXT
    note_limit = 96 * 1024 if legacy else _MAX_NOTE
    if not isinstance(raw, bytes) or not 0 < len(raw) <= note_limit:
        raise ValueError('Invalid note size')
    try:
        value = _parse(raw)
        if not isinstance(value, dict): raise ValueError('Invalid note')
        if value.get('kind') == 'decision_note':
            if set(value) - {'kind', 'action', 'reason', 'evidence', 'uncertainty'} or not {
                    'kind', 'action', 'reason', 'evidence'} <= set(value):
                raise ValueError('Invalid decision note fields')
            _text(value['action'], limit=text_limit); _text(value['reason'], limit=text_limit); _references(value['evidence'])
            if 'uncertainty' in value: _text(value['uncertainty'], required=False, limit=text_limit)
        elif value.get('kind') == 'retrospective':
            required={'kind', 'summary', 'decisions', 'outcome', 'uncertainties', 'status'}
            if not required<=set(value) or set(value)-required-{'goal_id'}:
                raise ValueError('Invalid retrospective fields')
            if 'goal_id' in value and (not isinstance(value['goal_id'],str) or not _ID.fullmatch(value['goal_id'])):
                raise ValueError('Invalid retrospective goal')
            _text(value['summary'], limit=text_limit); _text(value['outcome'], limit=text_limit)
            if value['status'] not in ('complete', 'incomplete'):
                raise ValueError('Invalid retrospective status')
            if not isinstance(value['uncertainties'], list) or len(value['uncertainties']) > _MAX_EVIDENCE:
                raise ValueError('Invalid uncertainties')
            for item in value['uncertainties']: _text(item, limit=text_limit)
            decisions = value['decisions']
            if not isinstance(decisions, list) or len(decisions) > _MAX_DECISIONS:
                raise ValueError('Invalid decisions')
            for item in decisions:
                if not isinstance(item, dict) or set(item) != {'action', 'reason', 'evidence'}:
                    raise ValueError('Invalid retrospective decision')
                _text(item['action'], limit=text_limit); _references(item['evidence'])
                if value['status']=='complete' and not item['evidence'] and not legacy:
                    raise ValueError(_MISSING_EVIDENCE)
                if item['reason'] is None:
                    if value['status'] != 'incomplete': raise ValueError('Unknown reason requires incomplete status')
                else:
                    _text(item['reason'], limit=text_limit)
        elif value.get('kind') == 'session_end':
            source=value.get('last_message_id')
            if (set(value)!={'kind','last_message_id'} or not isinstance(source,str)
                    or not re.fullmatch(r'u-[0-9]{4,19}',source) or not 0<int(source[2:])<2**63):
                raise ValueError('Invalid session end source')
        else:
            raise ValueError('Invalid note kind')
        return value
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise ValueError('Invalid decision note or retrospective') from None


def _note_for_submission(raw):
    """Allow an earlier uncited report only as a candidate for retry verification."""
    try:
        return validate_note(raw), False
    except ValueError:
        note=validate_note(raw,legacy=True)
        if (len(raw)>_MAX_NOTE or note['kind']!='retrospective' or note['status']!='complete'
                or not any(not decision['evidence'] for decision in note['decisions'])):
            raise ValueError('Invalid decision note or retrospective') from None
        return note, True


class _NoteExecutor:
    """Append only the exact note and trusted identity reviewed by CheckBox."""

    def __init__(self, audit, operation, files, *, principal, session_id, note_id, raw, kind, session_ledger=None,
                 session_resolver=None, native_thread=None, source_resolver=None):
        self.audit, self.operation, self.files = audit, operation, files
        self.principal, self.session_id, self.note_id = principal, session_id, note_id
        self.raw, self.kind = raw, kind
        self.session_ledger=session_ledger
        self.session_resolver,self.native_thread=session_resolver,native_thread
        self.source_resolver=source_resolver

    async def execute(self, material):
        if (material.bound.request != self.operation or material.bound.principal != self.principal
                or material.files != self.files):
            raise ValueError('Reviewed note differs from the request')
        if self.session_resolver is not None and await self.session_resolver()!=self.native_thread:
            raise ValueError('Native session changed before note recording')
        if self.session_ledger is not None:
            if (self.session_ledger.audit is not self.audit
                    or self.session_ledger.principal!=self.principal):
                raise ValueError('Session ledger binding changed')
            kwargs={}
            if self.kind=='session_end':
                source=validate_note(self.raw)['last_message_id']
                kwargs['source_event_id']=await self.source_resolver(source)
            sequence=await self.session_ledger.record_note(self.session_id,self.note_id,self.raw,material.request_id,**kwargs)
        else:
            validate_note(self.raw)
            observation = _encode({'version':1, 'source':'sandbox_process', 'principal':self.principal,
                'session_id':self.session_id, 'note_id':self.note_id, 'kind':self.kind,
                'recorded_ns':time.time_ns(), 'sha256':hashlib.sha256(self.raw).hexdigest(),
                'note_base64':_b64(self.raw), 'review_request_id':material.request_id})
            sequence = await self.audit.record('agent_session_note', observation)
        if type(sequence) is not int or sequence <= 0:
            raise ValueError('Trusted audit did not confirm the note')
        return _encode({'note_id':self.note_id, 'audit_sequence':sequence})


class DecisionNoteRelay:
    """Review and append notes for one host-bound principal and session."""

    def __init__(self, audit, rules_loader, checkbox, *, principal, session_id, peer_uid, session_ledger=None,
                 session_resolver=None, source_resolver=None):
        if (not isinstance(audit, AuditLatch) or getattr(rules_loader, 'audit', None) is not audit
                or not callable(getattr(rules_loader, 'load_current', None))
                or not callable(getattr(checkbox, 'review', None))
                or getattr(checkbox, 'audit', audit) is not audit
                or not isinstance(principal, str) or not principal or len(principal.encode('utf-8')) > 512
                or any(char.isspace() or unicodedata.category(char).startswith('C') for char in principal)
                or (session_id is not None and (not isinstance(session_id, str) or not _SESSION.fullmatch(session_id)))
                or (session_id is None and session_ledger is None)
                or session_resolver is not None and not callable(session_resolver)
                or source_resolver is not None and not callable(source_resolver)
                or type(peer_uid) is not int or peer_uid < 0):
            raise ValueError('Trusted audit, review, session and peer are required')
        if (session_ledger is not None and (getattr(session_ledger,'audit',None) is not audit
                or getattr(session_ledger,'principal',None)!=principal
                or not callable(getattr(session_ledger,'record_note',None))
                or not callable(getattr(session_ledger,'current_session',None)))):
            raise ValueError('Session ledger must share the audit and principal')
        self.audit, self.rules_loader, self.checkbox = audit, rules_loader, checkbox
        self.principal, self.session_id, self.peer_uid = principal, session_id, peer_uid
        self.session_ledger=session_ledger
        self.session_resolver=session_resolver
        self.source_resolver=source_resolver
        self.session_lock=asyncio.Lock()

    async def _session(self):
        if self.session_ledger is None: return self.session_id
        async with self.session_lock:
            current=await self.session_ledger.current_session()
            if self.session_id is None: self.session_id=current
            if current!=self.session_id:
                raise ValueError('Note relay session changed; restart under the lifecycle barrier')
            return current

    async def handle(self, reader, writer):
        observed = bytearray()
        complete = False
        session_id = self.session_id
        try:
            if self.audit.failed: raise OSError('Audit unavailable')
            uid = _peer(writer)
            if uid != self.peer_uid:
                await self.audit.record('agent_note_peer_refused', _encode({'peer_uid':uid}))
                return
            async with asyncio.timeout(_TIMEOUT):
                frame = await _read_note_frame(reader, observed)
            complete = True
            await self.audit.record('agent_note_unbound_ingress', _encode({'principal':self.principal,
                'request_base64':_b64(frame)}))
            session_id=await self._session()
            native_thread=None
            if self.session_resolver is not None:
                native_thread=_native_session_id(await self.session_resolver())
                if native_thread is None: raise ValueError('Native session is unavailable')
            await self.audit.record('agent_note_ingress', _encode({'principal':self.principal,
                'session_id':session_id, 'request_base64':_b64(frame)}))
            value = _parse(frame)
            if (not isinstance(value, dict)
                    or set(value) not in ({'note_id','note_base64'},{'note_id','note_base64','retry_only'})
                    or not isinstance(value['note_id'], str) or not _ID.fullmatch(value['note_id'])
                    or not isinstance(value['note_base64'], str)
                    or 'retry_only' in value and value['retry_only'] is not True):
                raise ValueError('Invalid note envelope')
            raw = base64.b64decode(value['note_base64'], validate=True)
            note,retry_only = _note_for_submission(raw)
            if value.get('retry_only') is True and not retry_only:
                raise ValueError('Unexpected retry-only note')
            if retry_only:
                retained=getattr(self.session_ledger,'has_retained_note',None)
                if not callable(retained) or not await retained(session_id,value['note_id'],raw):
                    response={'type':'invalid','note_id':value['note_id'],'reason':_MISSING_EVIDENCE}
                    await self.audit.record('agent_note_validation_refused',_encode({'principal':self.principal,
                        'session_id':session_id,'note_id':value['note_id'],'reason':_MISSING_EVIDENCE}))
                    await self.audit.record('agent_note_delivery_intent',_encode({'principal':self.principal,
                        'session_id':session_id,'response':response}))
                    async with asyncio.timeout(_TIMEOUT): await _write(writer,_encode(response))
                    return
            if note['kind']=='session_end' and (self.session_ledger is None or self.session_resolver is None
                                                 or self.source_resolver is None):
                raise ValueError('A trusted session and source resolver are required')
            operation = _encode({'operation':'record_session_note', 'principal':self.principal,
                'session_id':session_id, 'note_id':value['note_id'], 'kind':note['kind'],
                'note_sha256':hashlib.sha256(raw).hexdigest()})
            files = (CapturedFile('/session/note.json', raw),)
            executor = _NoteExecutor(self.audit, operation, files, principal=self.principal,
                session_id=session_id, note_id=value['note_id'], raw=raw, kind=note['kind'],
                session_ledger=self.session_ledger,session_resolver=self.session_resolver,native_thread=native_thread,
                source_resolver=self.source_resolver)
            result = await Mediator(self.audit, self.rules_loader, self.checkbox, executor,
                                    review_native_session_id=native_thread).handle(
                principal=self.principal, request=operation, files=files)
            if not result.decision:
                response = {'type':'denied', 'decision':False, 'reason':result.reason, 'note_id':value['note_id']}
            else:
                observation = _parse(result.output)
                response = {'type':'recorded', 'decision':True, **observation}
            await self.audit.record('agent_note_delivery_intent', _encode({'principal':self.principal,
                'session_id':session_id, 'response':response}))
            async with asyncio.timeout(_TIMEOUT): await _write(writer, _encode(response))
        except asyncio.CancelledError:
            if observed and not complete and not self.audit.failed:
                await self.audit.record('agent_note_partial', _encode({'principal':self.principal,
                    'session_id':session_id, 'raw_base64':_b64(bytes(observed))}))
            raise
        except Exception as error:
            try:
                if not self.audit.failed:
                    if observed and not complete:
                        await self.audit.record('agent_note_partial', _encode({'principal':self.principal,
                            'session_id':session_id, 'raw_base64':_b64(bytes(observed))}))
                    await self.audit.record('agent_note_failure', _encode({'principal':self.principal,
                        'session_id':session_id, 'type':type(error).__name__}))
                async with asyncio.timeout(1):
                    await _write(writer, _encode({'type':'error', 'reason':'Note recording was not confirmed'}))
            except Exception:
                pass
        finally:
            await _close(writer)

    async def listen(self, path):
        path = Path(path)
        if not path.is_absolute() or '..' in path.parts or os.path.lexists(path):
            raise ValueError('A fresh absolute note socket is required')
        server = await asyncio.start_unix_server(self.handle, path=str(path))
        try:
            os.chmod(path, 0o600)
            return server
        except BaseException:
            server.close(); await server.wait_closed()
            raise


class DecisionNoteClient:
    """Sandbox client; an unconfirmed response may have followed an append."""

    def __init__(self, path, *, peer_uid):
        path = Path(path)
        if (not path.is_absolute() or '..' in path.parts or type(peer_uid) is not int or peer_uid < 0):
            raise ValueError('A note socket and trusted InkBox UID are required')
        self.path, self.peer_uid = str(path), peer_uid

    async def record(self, note_id, raw):
        if not isinstance(note_id, str) or not _ID.fullmatch(note_id): raise ValueError('Invalid note ID')
        _,retry_only=_note_for_submission(raw)
        writer = None
        try:
            async with asyncio.timeout(_TIMEOUT):
                reader, writer = await asyncio.open_unix_connection(self.path)
                if _peer(writer) != self.peer_uid: raise ValueError('Untrusted note relay')
                envelope={'note_id':note_id,'note_base64':_b64(raw)}
                if retry_only: envelope['retry_only']=True
                await _write(writer,_encode(envelope))
                response = _parse(await _read(reader))
            if (isinstance(response, dict) and set(response) == {'type','decision','note_id','audit_sequence'}
                    and response['type'] == 'recorded' and response['decision'] is True
                    and response['note_id'] == note_id and type(response['audit_sequence']) is int
                    and response['audit_sequence'] > 0):
                return response
            if (isinstance(response, dict) and set(response) == {'type','decision','note_id','reason'}
                    and response['type'] == 'denied' and response['decision'] is False
                    and response['note_id'] == note_id and isinstance(response['reason'], str)
                    and response['reason'].strip()):
                return response
            if (isinstance(response, dict) and set(response)=={'type','note_id','reason'}
                    and response['type']=='invalid' and response['note_id']==note_id
                    and response['reason']==_MISSING_EVIDENCE):
                raise NoteInvalid(_MISSING_EVIDENCE)
            raise ValueError('Invalid note response')
        except asyncio.CancelledError:
            raise
        except NoteInvalid:
            raise
        except Exception:
            raise EffectUncertain('Note recording was not confirmed; reconcile the same note ID') from None
        finally:
            if writer is not None: await _close(writer)
