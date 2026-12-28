"""Expose exact evidence for one bound review to its isolated governance agent.

The host owns the material, socket, audit latch and role identities. Neither the
agent nor the client can select a different review or substitute a file path.
"""

import asyncio
import base64
import hashlib
import os
from pathlib import Path
import re

from .audit_latch import AuditLatch
from .checkbox_transport import _MODEL_REVIEW_LIMIT, _peer
from .decision_notes import _read_note_frame
from .governance_requirements_reference import RequirementsReference
from .governance_requirements_snapshot import validate_snapshot
from .mediation import CapturedFile, ReviewMaterial
from .model_relay import _encode, _parse, _read, _write
from .request_binding import BoundRequest
from .worker_transport import _close


_TIMEOUT = 30
_CHUNK = 32768
_PAGE = 2048
_TEXT_WINDOW = 8192
_MAX_ITEM = 1024 * 1024
# A model review frame contains base64 request bytes. The decoded request
# cannot exceed three quarters of the frame limit.
_MAX_MODEL_REQUEST = (_MODEL_REVIEW_LIMIT // 4) * 3
_REQUIREMENTS_LIST_LIMIT = 8192


def is_ascii_text(raw):
    """Allow common text whitespace while excluding other control bytes."""
    return all(byte in (9, 10, 13) or 32 <= byte <= 126 for byte in raw)


def is_readable_utf8(raw):
    """Accept UTF-8 text without terminal control characters."""
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        return False
    return re.search(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]', text) is None


def _text_window_end(raw, offset):
    end = min(offset + _TEXT_WINDOW, len(raw))
    while end < len(raw) and raw[end] & 0xc0 == 0x80:
        end -= 1
    return end


def text_window_offsets(raw):
    """Return byte offsets that do not split UTF-8 code points."""
    if not is_readable_utf8(raw): raise ValueError('Request is not readable UTF-8 text')
    offsets=[]; offset=0
    while offset < len(raw):
        offsets.append(offset)
        offset = _text_window_end(raw, offset)
    return offsets


def _review_binding(request_id, request_digest, requirements_identity):
    if (not isinstance(request_id,str) or not request_id or len(request_id)>128
            or not isinstance(request_digest,str) or not re.fullmatch(r'[0-9a-f]{64}',request_digest)
            or not isinstance(requirements_identity,str) or not re.fullmatch(r'[0-9a-f]{64}',requirements_identity)):
        raise ValueError('Invalid review binding')
    review_id=request_id.encode('utf-8')
    return hashlib.sha256(b'maple-requirements-review-v1\0'+len(review_id).to_bytes(2,'big')
        +review_id+bytes.fromhex(request_digest)+bytes.fromhex(requirements_identity)).hexdigest()


class ReviewEvidence:
    """Capture immutable bytes and a manifest after checking the request binding."""

    def __init__(self, material):
        if not isinstance(material, ReviewMaterial):
            raise ValueError('Bound review material is required')
        bound, files = material.bound, material.files
        reference = RequirementsReference.from_snapshot(material.rules)
        if (not isinstance(bound, BoundRequest) or not bound.request
                or not isinstance(material.request_id, str) or not material.request_id
                or len(material.request_id) > 128 or not isinstance(files, tuple)
                or len(files) > 1024 or any(not isinstance(item, CapturedFile) for item in files)
                or tuple(item.identity() for item in files) != bound.files
                or bound.rules_revision != reference.revision or bound.rules_identity != reference.digest()):
            raise ValueError('Review material does not match its binding')
        validate_snapshot(material.rules)
        values = [('request', bound.request, None), ('justification', bound.justification, None)]
        values.extend((f'file:{index}', item.content, item.path) for index, item in enumerate(files))
        request_limit=_MAX_MODEL_REQUEST if material.model_context else _MAX_ITEM
        if (type(material.model_context) is not bool or len(bound.request)>request_limit
                or any(len(raw)>_MAX_ITEM for key,raw,_ in values if key!='request')):
            raise ValueError('Review evidence exceeds the supported item size')
        self.request_id, self.digest, self.requirements_identity = material.request_id, bound.digest(), reference.digest()
        self.principal=bound.principal
        self.review_binding=_review_binding(self.request_id,self.digest,self.requirements_identity)
        self._values = {key: raw for key, raw, _ in values}
        self._request_is_text = is_readable_utf8(bound.request)
        self._delivered_request = bytearray(len(bound.request))
        self._delivered_count = 0
        self._items = tuple({'key': key, 'size': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
                             **({'path': path} if path is not None else {})}
                            for key, raw, path in values)
        self._requirements = {item.path: item for item in material.rules.files}
        self._requirement_items = tuple({'path':item.path,'mode':item.mode,'size':len(item.content),
                                         'sha256':hashlib.sha256(item.content).hexdigest()}
                                        for item in material.rules.files)
        self._requirement_hashes={item['path']:item['sha256'] for item in self._requirement_items}
        self._requirements_delivered = False

    def manifest(self):
        return {'request_id': self.request_id, 'request_digest': self.digest,
                'requirements_identity':self.requirements_identity,'review_binding':self.review_binding,
                'items': [dict(item) for item in self._items]}

    def read(self, key, offset, length):
        if (not isinstance(key, str) or key not in self._values or type(offset) is not int or offset < 0
                or type(length) is not int or not 1 <= length <= _CHUNK):
            raise ValueError('Invalid evidence selection')
        raw = self._values[key]
        if offset > len(raw):
            raise ValueError('Evidence offset is outside the item')
        return raw[offset:offset + length]

    def read_text_window(self, offset):
        if type(offset) is not int or offset < 0:
            raise ValueError('A nonnegative byte offset is required')
        raw = self._values['request']
        if offset > len(raw):
            raise ValueError('Evidence offset is outside the item')
        if (not self._request_is_text or offset < len(raw) and raw[offset] & 0xc0 == 0x80):
            raise ValueError('Request evidence is not aligned UTF-8 text')
        return raw[offset:_text_window_end(raw, offset)]

    def requirements_list(self, cursor):
        """List a bounded page of files from this review's captured snapshot."""
        if type(cursor) is not int or not 0 <= cursor <= len(self._requirement_items):
            raise ValueError('Invalid requirements cursor')
        result={'request_digest':self.digest,'requirements_identity':self.requirements_identity,
                'review_binding':self.review_binding,
                'cursor':cursor,'total_files':len(self._requirement_items),'next_cursor':None,'items':[]}
        index=cursor
        while index<len(self._requirement_items):
            item=self._requirement_items[index]
            candidate={**result,'items':[*result['items'],item],
                       'next_cursor':index+1 if index+1<len(self._requirement_items) else None}
            if len(_encode(candidate))>_REQUIREMENTS_LIST_LIMIT:
                if not result['items']: raise ValueError('Requirements listing item exceeds limit')
                result['next_cursor']=index
                break
            result=candidate; index+=1
        return result

    def requirements_page(self, path, offset):
        """Read exact captured bytes by manifest path, never by filesystem path."""
        if (not isinstance(path,str) or path not in self._requirements
                or type(offset) is not int or offset<0):
            raise ValueError('Invalid requirements selection')
        entry=self._requirements[path]; raw=entry.content
        if offset>len(raw): raise ValueError('Requirements offset is outside the file')
        chunk=raw[offset:offset+_PAGE]
        result={'request_digest':self.digest,'requirements_identity':self.requirements_identity,
                'review_binding':self.review_binding,
                'path':path,'offset':offset,'total_size':len(raw),'file_sha256':self._requirement_hashes[path],
                'size':len(chunk),'sha256':hashlib.sha256(chunk).hexdigest(),
                'data_base64':base64.b64encode(chunk).decode('ascii')}
        try:
            decoded=chunk.decode('utf-8')
            if all(char.isprintable() or char in '\n\r\t' for char in decoded): result['text']=decoded
        except UnicodeDecodeError:
            pass
        return result

    def mark_requirements_delivered(self, length):
        if length: self._requirements_delivered=True

    def requirements_delivered(self):
        """Whether an agent-side peer acknowledged a nonempty page."""
        return self._requirements_delivered

    def mark_delivered(self, key, offset, length):
        if key == 'request' and length:
            old = self._delivered_request[offset:offset + length]
            self._delivered_count += length - sum(old)
            self._delivered_request[offset:offset + length] = b'\x01' * length

    def request_delivered(self):
        """Whether all request bytes were sent; this does not establish comprehension."""
        return self._delivered_count == len(self._delivered_request)


class GovernanceEvidenceServer:
    """Serve only the host-selected review, auditing before releasing evidence."""

    def __init__(self, evidence, audit, *, peer_uid):
        if (not isinstance(evidence, ReviewEvidence) or not isinstance(audit, AuditLatch)
                or type(peer_uid) is not int or peer_uid < 0):
            raise ValueError('Bound evidence, audit and governance agent UID are required')
        self.evidence, self.audit, self.peer_uid = evidence, audit, peer_uid

    async def handle(self, reader, writer):
        observed=bytearray(); complete=False; acknowledgement=bytearray(); acknowledgement_complete=False
        acknowledgement_partial_kind='governance_requirements_ack_partial'
        common = {'request_id': self.evidence.request_id, 'request_digest': self.evidence.digest}
        try:
            if self.audit.failed:
                raise OSError('Audit unavailable')
            uid = _peer(writer)
            if uid != self.peer_uid:
                await self.audit.record('governance_evidence_peer_refused', _encode({**common, 'peer_uid': uid}))
                return
            async with asyncio.timeout(_TIMEOUT):
                raw = await _read_note_frame(reader, observed)
            complete = True
            await self.audit.record('governance_evidence_request', _encode({
                **common, 'raw_base64': base64.b64encode(raw).decode('ascii')}))
            value = _parse(raw)
            if value == {'operation': 'manifest'}:
                result = self.evidence.manifest()
            elif (isinstance(value, dict) and value.get('operation') == 'read'
                  and set(value) == {'operation', 'key', 'offset', 'length'}):
                chunk = self.evidence.read(value['key'], value['offset'], value['length'])
                result = {'key': value['key'], 'offset': value['offset'], 'size': len(chunk),
                          'sha256': hashlib.sha256(chunk).hexdigest(),
                          'data_base64': base64.b64encode(chunk).decode('ascii')}
            elif (isinstance(value, dict) and value.get('operation') == 'window'
                  and set(value) == {'operation', 'offset'}):
                chunk = self.evidence.read_text_window(value['offset'])
                result = {'key': 'request', 'offset': value['offset'], 'size': len(chunk),
                          'sha256': hashlib.sha256(chunk).hexdigest(),
                          'data_base64': base64.b64encode(chunk).decode('ascii')}
            elif (isinstance(value,dict) and value.get('operation')=='requirements_list'
                  and set(value)=={'operation','cursor','binding','review_binding','requirements_identity'}
                  and value['binding']==self.evidence.digest and value['review_binding']==self.evidence.review_binding
                  and value['requirements_identity']==self.evidence.requirements_identity):
                result=self.evidence.requirements_list(value['cursor'])
            elif (isinstance(value,dict) and value.get('operation')=='requirements_page'
                  and set(value)=={'operation','path','offset','binding','review_binding','requirements_identity'}
                  and value['binding']==self.evidence.digest and value['review_binding']==self.evidence.review_binding
                  and value['requirements_identity']==self.evidence.requirements_identity):
                result=self.evidence.requirements_page(value['path'],value['offset'])
            else:
                raise ValueError('Invalid evidence request')
            scope=({'request_id':self.evidence.request_id,'request_digest':self.evidence.digest,
                    'review_binding':self.evidence.review_binding,
                    'requirements_identity':self.evidence.requirements_identity}
                   if value.get('operation') in ('read','window') else None)
            response = _encode({'type': 'result', 'result': result,**({'scope':scope} if scope else {})})
            await self.audit.record('governance_evidence_send_intent', _encode({
                **common, 'bytes': len(response), 'sha256': hashlib.sha256(response).hexdigest(),
                **({'requirements_identity':self.evidence.requirements_identity,
                    'response_base64':base64.b64encode(response).decode('ascii')}
                   if value.get('operation') in ('requirements_list','requirements_page') else {})}))
            async with asyncio.timeout(_TIMEOUT):
                await _write(writer, response)
            if value.get('operation') in ('read','window'):
                acknowledgement_partial_kind='governance_evidence_ack_partial'
                response_hash=hashlib.sha256(response).hexdigest()
                async with asyncio.timeout(_TIMEOUT):
                    acknowledgement_raw=await _read_note_frame(reader,acknowledgement)
                acknowledgement_complete=True
                await self.audit.record('governance_evidence_ack_request',_encode({
                    **common,'review_binding':self.evidence.review_binding,
                    'requirements_identity':self.evidence.requirements_identity,
                    'raw_base64':base64.b64encode(acknowledgement_raw).decode('ascii')}))
                if _parse(acknowledgement_raw)!={'operation':'ack','response_sha256':response_hash}:
                    raise ValueError('Evidence acknowledgement differs')
                await self.audit.record('governance_evidence_page_ack',_encode({
                    **common,'review_binding':self.evidence.review_binding,
                    'requirements_identity':self.evidence.requirements_identity,
                    'key':result['key'],'offset':result['offset'],'size':result['size'],
                    'sha256':result['sha256'],'response_sha256':response_hash}))
                self.evidence.mark_delivered(result['key'],result['offset'],len(chunk))
                async with asyncio.timeout(_TIMEOUT):
                    await _write(writer,_encode({'type':'acknowledged','response_sha256':response_hash}))
            elif value.get('operation') == 'requirements_page':
                response_hash=hashlib.sha256(response).hexdigest()
                async with asyncio.timeout(_TIMEOUT):
                    acknowledgement_raw=await _read_note_frame(reader,acknowledgement)
                acknowledgement_complete=True
                await self.audit.record('governance_requirements_ack_request',_encode({
                    **common,'raw_base64':base64.b64encode(acknowledgement_raw).decode('ascii')}))
                if _parse(acknowledgement_raw)!={'operation':'ack','binding':self.evidence.digest,
                                                 'review_binding':self.evidence.review_binding,
                                                 'requirements_identity':self.evidence.requirements_identity,
                                                 'response_sha256':response_hash}:
                    raise ValueError('Requirements acknowledgement differs')
                await self.audit.record('governance_requirements_page_ack',_encode({
                    **common,'requirements_identity':self.evidence.requirements_identity,
                    'review_binding':self.evidence.review_binding,
                    'response_sha256':response_hash}))
                self.evidence.mark_requirements_delivered(result['size'])
                async with asyncio.timeout(_TIMEOUT):
                    await _write(writer,_encode({'type':'acknowledged','response_sha256':response_hash}))
        except asyncio.CancelledError:
            if observed and not complete and not self.audit.failed:
                await self.audit.record('governance_evidence_partial', _encode({
                    **common, 'raw_base64': base64.b64encode(observed).decode('ascii')}))
            if acknowledgement and not acknowledgement_complete and not self.audit.failed:
                await self.audit.record(acknowledgement_partial_kind,_encode({
                    **common,'raw_base64':base64.b64encode(acknowledgement).decode('ascii')}))
            raise
        except Exception as error:
            try:
                if not self.audit.failed:
                    if observed and not complete:
                        await self.audit.record('governance_evidence_partial', _encode({
                            **common, 'raw_base64': base64.b64encode(observed).decode('ascii')}))
                    if acknowledgement and not acknowledgement_complete:
                        await self.audit.record(acknowledgement_partial_kind,_encode({
                            **common,'raw_base64':base64.b64encode(acknowledgement).decode('ascii')}))
                    await self.audit.record('governance_evidence_failure', _encode({**common, 'type': type(error).__name__}))
                async with asyncio.timeout(1):
                    await _write(writer, _encode({'type': 'error', 'reason': 'Review evidence is unavailable'}))
            except Exception:
                pass
        finally:
            await _close(writer)

    async def listen(self, path):
        path = Path(path)
        if not path.is_absolute() or '..' in path.parts or os.path.lexists(path):
            raise ValueError('A fresh absolute evidence socket is required')
        server = await asyncio.start_unix_server(self.handle, path=str(path))
        try:
            os.chmod(path, 0o600)
            return server
        except BaseException:
            server.close(); await server.wait_closed()
            raise


class GovernanceEvidenceClient:
    """Retrieve bound evidence, verifying each returned chunk."""

    def __init__(self, path, *, peer_uid):
        path = Path(path)
        if not path.is_absolute() or '..' in path.parts or type(peer_uid) is not int or peer_uid < 0:
            raise ValueError('An evidence socket and trusted CheckBox UID are required')
        self.path, self.peer_uid = str(path), peer_uid

    async def call(self, request, *, binding=None, expected_scope=None):
        writer = None
        try:
            async with asyncio.timeout(_TIMEOUT):
                reader, writer = await asyncio.open_unix_connection(self.path)
                if _peer(writer) != self.peer_uid:
                    raise ValueError('Untrusted evidence peer')
                await _write(writer, _encode(request))
                response_raw=await _read(reader)
                response=_parse(response_raw)
            expected_fields=({'type','result','scope'} if request.get('operation') in ('read','window')
                             else {'type','result'})
            if (not isinstance(response, dict) or set(response) != expected_fields
                    or response['type'] != 'result' or not isinstance(response['result'], dict)):
                raise ValueError('Evidence result unavailable')
            if request.get('operation') in ('read','window'):
                scope=response['scope']
                if (not isinstance(scope,dict) or set(scope)!={'request_id','request_digest','review_binding','requirements_identity'}
                        or _review_binding(scope['request_id'],scope['request_digest'],scope['requirements_identity'])
                           !=scope['review_binding']
                        or binding is not None and scope['request_digest']!=binding
                        or expected_scope is not None and scope!=expected_scope):
                    raise ValueError('Evidence review scope differs')
                result=response['result']; operation=request['operation']
                chunk=base64.b64decode(result['data_base64'],validate=True)
                expected_key=request['key'] if operation=='read' else 'request'
                maximum=request['length'] if operation=='read' else _TEXT_WINDOW
                if (set(result)!={'key','offset','size','sha256','data_base64'}
                        or result['key']!=expected_key or result['offset']!=request['offset']
                        or type(result['offset']) is not int or type(result['size']) is not int
                        or not 0<=result['size']<=maximum or len(chunk)!=result['size']
                        or result['sha256']!=hashlib.sha256(chunk).hexdigest()
                        or operation=='window' and not is_readable_utf8(chunk)):
                    raise ValueError('Invalid evidence page')
                response_hash=hashlib.sha256(response_raw).hexdigest()
                async with asyncio.timeout(_TIMEOUT):
                    await _write(writer,_encode({'operation':'ack','response_sha256':response_hash}))
                    confirmation=_parse(await _read(reader))
                if confirmation!={'type':'acknowledged','response_sha256':response_hash}:
                    raise ValueError('Evidence acknowledgement was not confirmed')
            elif request.get('operation')=='requirements_page':
                self._validate_requirements_page(response['result'],request['path'],request['offset'],
                                                 request['binding'],request['review_binding'],
                                                 request['requirements_identity'])
                response_hash=hashlib.sha256(response_raw).hexdigest()
                async with asyncio.timeout(_TIMEOUT):
                    await _write(writer,_encode({'operation':'ack','binding':request['binding'],
                                                 'review_binding':request['review_binding'],
                                                 'requirements_identity':request['requirements_identity'],
                                                 'response_sha256':response_hash}))
                    confirmation=_parse(await _read(reader))
                if confirmation!={'type':'acknowledged','response_sha256':response_hash}:
                    raise ValueError('Requirements acknowledgement was not confirmed')
            return response['result']
        except asyncio.CancelledError:
            raise
        except Exception:
            raise OSError('Bound review evidence is unavailable') from None
        finally:
            if writer is not None:
                await _close(writer)

    async def _item(self, key, binding, *, expected_scope=None):
        manifest = await self.call({'operation': 'manifest'})
        if (not isinstance(binding, str) or manifest.get('request_digest') != binding
                or not isinstance(manifest.get('items'), list)):
            raise OSError('Evidence binding differs')
        matches = [item for item in manifest['items'] if isinstance(item, dict) and item.get('key') == key]
        if len(matches) != 1:
            raise OSError('Evidence item is unavailable')
        item = matches[0]; size = item.get('size'); expected = item.get('sha256')
        limit=_MAX_MODEL_REQUEST if key=='request' else _MAX_ITEM
        if (type(size) is not int or not 0 <= size <= limit or not isinstance(expected, str)
                or len(expected) != 64 or any(char not in '0123456789abcdef' for char in expected)):
            raise OSError('Evidence manifest is invalid')
        try:
            scope={key:manifest[key] for key in ('request_id','request_digest','review_binding','requirements_identity')}
            if (_review_binding(scope['request_id'],scope['request_digest'],scope['requirements_identity'])!=scope['review_binding']
                    or expected_scope is not None and scope!=expected_scope):
                raise ValueError('Invalid evidence scope')
        except (KeyError,TypeError,ValueError,UnicodeError,OverflowError):
            raise OSError('Evidence scope is invalid') from None
        return size, expected, scope

    async def _requirements_reference(self,binding,review_binding):
        manifest=await self.call({'operation':'manifest'})
        try:
            identity=manifest['requirements_identity']
            if (manifest['request_digest']!=binding or manifest['review_binding']!=review_binding
                    or _review_binding(manifest['request_id'],binding,identity)!=review_binding):
                raise ValueError('Requirements reference differs')
        except (KeyError,TypeError,ValueError,UnicodeError,OverflowError):
            raise OSError('Bound requirements reference is invalid') from None
        return identity

    async def requirements_list(self, cursor, *, binding, review_binding):
        if type(cursor) is not int or cursor<0: raise ValueError('A nonnegative cursor is required')
        identity=await self._requirements_reference(binding,review_binding)
        result=await self.call({'operation':'requirements_list','cursor':cursor,'binding':binding,
                                'review_binding':review_binding,'requirements_identity':identity})
        try:
            items=result['items']; following=result['next_cursor']; total=result['total_files']
            if (set(result)!={'request_digest','requirements_identity','review_binding','cursor','total_files','next_cursor','items'}
                    or result['request_digest']!=binding or result['review_binding']!=review_binding or result['cursor']!=cursor
                    or type(result['cursor']) is not int
                    or type(total) is not int or not 0<=cursor<=total or not isinstance(items,list)
                    or cursor+len(items)>total or (cursor<total and not items)
                    or result['requirements_identity']!=identity
                    or (following is None and cursor+len(items)!=total)
                    or (following is not None and (type(following) is not int
                                                   or following!=cursor+len(items) or following>=total))
                    or any(not isinstance(item,dict) or set(item)!={'path','mode','size','sha256'}
                           or not isinstance(item['path'],str) or not item['path']
                           or item['mode'] not in ('100644','100755')
                           or type(item['size']) is not int or item['size']<0
                           or not isinstance(item['sha256'],str)
                           or not re.fullmatch(r'[0-9a-f]{64}',item['sha256']) for item in items)):
                raise ValueError('Invalid requirements listing')
        except (KeyError,TypeError,ValueError,RecursionError):
            raise OSError('Bound requirements listing is invalid') from None
        return result

    async def requirements_page(self, path, offset, *, binding, review_binding):
        if not isinstance(path,str) or not path or type(offset) is not int or offset<0:
            raise ValueError('A requirements path and nonnegative offset are required')
        identity=await self._requirements_reference(binding,review_binding)
        result=await self.call({'operation':'requirements_page','path':path,'offset':offset,'binding':binding,
                                'review_binding':review_binding,'requirements_identity':identity})
        self._validate_requirements_page(result,path,offset,binding,review_binding,identity)
        return result

    @staticmethod
    def _validate_requirements_page(result,path,offset,binding,review_binding,identity):
        try:
            raw=base64.b64decode(result['data_base64'],validate=True)
            fields={'request_digest','requirements_identity','review_binding','path','offset','total_size',
                    'file_sha256','size','sha256','data_base64'}
            if (set(result) not in (fields,fields|{'text'})
                    or result['request_digest']!=binding or result['review_binding']!=review_binding
                    or result['path']!=path or result['offset']!=offset
                    or type(result['offset']) is not int or type(result['total_size']) is not int
                    or result['total_size']<offset or type(result['size']) is not int
                    or result['size']!=min(_PAGE,result['total_size']-offset) or len(raw)!=result['size']
                    or result['sha256']!=hashlib.sha256(raw).hexdigest()
                    or result['requirements_identity']!=identity
                    or not isinstance(result['file_sha256'],str)
                    or not re.fullmatch(r'[0-9a-f]{64}',result['file_sha256'])
                    or ('text' in result and (not isinstance(result['text'],str)
                                              or result['text'].encode('utf-8')!=raw))):
                raise ValueError('Invalid requirements page')
        except (KeyError,TypeError,ValueError,UnicodeError,RecursionError):
            raise OSError('Bound requirements page is invalid') from None

    async def _chunk(self, key, offset, length, *, binding, scope, window=False):
        request = ({'operation': 'window', 'offset': offset} if window else
                   {'operation': 'read', 'key': key, 'offset': offset, 'length': length})
        result = await self.call(request,binding=binding,expected_scope=scope)
        try:
            chunk = base64.b64decode(result['data_base64'], validate=True)
            if (set(result) != {'key', 'offset', 'size', 'sha256', 'data_base64'}
                    or result['key'] != key or result['offset'] != offset or result['size'] != len(chunk)
                    or (not 0 < len(chunk) <= length if window else len(chunk) != length)
                    or result['sha256'] != hashlib.sha256(chunk).hexdigest()):
                raise ValueError('Evidence chunk differs')
        except (KeyError, TypeError, ValueError):
            raise OSError('Evidence chunk is invalid') from None
        return chunk

    async def read_page(self, key, offset, *, binding, expected_scope=None):
        """Return one small raw page for a separate native tool observation."""
        if type(offset) is not int or offset < 0:
            raise ValueError('A nonnegative byte offset is required')
        size, _, scope = await self._item(key, binding,expected_scope=expected_scope)
        if offset > size: raise ValueError('Evidence offset is outside the item')
        length = min(_PAGE, size - offset)
        return await self._chunk(key, offset, length,binding=binding,scope=scope) if length else b''

    async def read_text_window(self, offset, *, binding, expected_scope=None):
        """Return a bounded UTF-8 segment for one native tool result."""
        if type(offset) is not int or offset < 0:
            raise ValueError('A nonnegative byte offset is required')
        size, _, scope = await self._item('request', binding,expected_scope=expected_scope)
        if offset > size:
            raise ValueError('Evidence offset is outside the item')
        length = min(_TEXT_WINDOW, size - offset)
        return await self._chunk('request', offset, length,binding=binding,scope=scope,window=True) if length else b''

    async def read_ascii_window(self, offset, *, binding, expected_scope=None):
        """Retain the ASCII-only client contract for existing callers."""
        chunk = await self.read_text_window(offset,binding=binding,expected_scope=expected_scope)
        if not is_ascii_text(chunk): raise OSError('Evidence is not ASCII text')
        return chunk

    async def read_all(self, key, *, binding, expected_scope=None):
        size, expected, scope = await self._item(key, binding,expected_scope=expected_scope)
        output = bytearray()
        while len(output) < size:
            offset = len(output); length = min(_CHUNK, size - offset)
            output.extend(await self._chunk(key, offset, length,binding=binding,scope=scope))
        if hashlib.sha256(output).hexdigest() != expected:
            raise OSError('Evidence item differs from its manifest')
        return bytes(output)
