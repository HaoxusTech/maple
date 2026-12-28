"""Bounded, conservative audit capture for a worker model response.

This projection does not change the bytes sent to the worker. Unknown content
is explicitly marked as a capture gap; it must not be presented as full audit.
"""

import base64
import hashlib
import json
import re

from .response_classification import DeclaredEvent, classify
from .response_frames import ResponseFrameError, ResponseFrames
from .json_response_capture import select as select_json
from .model_limits import MAX_REQUEST_BYTES
from .worker_transport import _json


_RETAINED = frozenset((DeclaredEvent.OUTPUT_TEXT, DeclaredEvent.OUTPUT_PART,
                       DeclaredEvent.OUTPUT_ITEM, DeclaredEvent.TOOL_ARGUMENTS,
                       DeclaredEvent.TOOL_ITEM))
_IDENTIFIER = re.compile(r'[A-Za-z0-9_.:/-]{1,256}\Z')
_GAP_BATCH = 512  # Bound the metadata in a single audit record.


def _provider_usage(frame):
    """Extract bounded provider-reported usage without retaining response text."""
    def unique(pairs):
        result={}
        for key,value in pairs:
            if key in result: raise ValueError('Duplicate response field')
            result[key]=value
        return result
    def invalid(_): raise ValueError('Invalid response constant')
    try:
        if frame.comments or any(key not in ('event','data') for key,_ in frame.fields): return None
        names=[value for key,value in frame.fields if key=='event']
        data=[value for key,value in frame.fields if key=='data']
        if len(names)>1 or not data or (names and names[0]!='response.completed'): return None
        value=json.loads('\n'.join(data),object_pairs_hook=unique,parse_constant=invalid)
        if not isinstance(value,dict) or value.get('type')!='response.completed': return None
        response=value.get('response')
        usage=response.get('usage') if isinstance(response,dict) else None
        if not isinstance(usage,dict): return None
        inputs,outputs=usage.get('input_tokens'),usage.get('output_tokens')
        if any(type(item) is not int or not 0<=item<=100000000 for item in (inputs,outputs)): return None
        return inputs,outputs
    except (ValueError,TypeError,RecursionError,OverflowError):
        return None


def _safe_identifiers(frame):
    """Avoid storing arbitrary free text in otherwise structural identifiers."""
    try:
        value=json.loads('\n'.join(value for key,value in frame.fields if key=='data'))
        identifiers=[value['item_id']] if 'item_id' in value else []
        if isinstance(value.get('item'),dict):
            identifiers.extend(value['item'][key] for key in ('id','call_id','name') if key in value['item'])
        return all(isinstance(item,str) and _IDENTIFIER.fullmatch(item) for item in identifiers)
    except (ValueError,TypeError,KeyError,RecursionError):
        return False


def _requested_model(request):
    """Use only a safe alias from the exact request, never a response claim."""
    if not isinstance(request,bytes) or not 0<len(request)<=MAX_REQUEST_BYTES:
        return None
    try:
        value=_json(request)
        model=value.get('model') if isinstance(value,dict) else None
        return model if isinstance(model,str) and _IDENTIFIER.fullmatch(model) else None
    except (ValueError,TypeError,UnicodeError,RecursionError,OverflowError):
        return None


def _project_visible_delta(frame, expected_model):
    """Select a declared text delta without retaining provider-only fields.

    The projection is not the original wire frame. Unknown or omitted fields
    remain a capture gap and must never be described as fully classified.
    """
    try:
        if frame.comments or any(key not in ('event','data') for key,_ in frame.fields): return None
        names=[value for key,value in frame.fields if key=='event']
        data=[value for key,value in frame.fields if key=='data']
        if len(names)>1 or not data: return None
        value=_json('\n'.join(data).encode('utf-8'))
        if (not isinstance(value,dict) or value.get('type')!='response.output_text.delta'
                or names and names[0]!=value['type']): return None
        omitted=set(value)&{'obfuscation','safety_buffering'}
        if not omitted: return None
        projected={key:item for key,item in value.items() if key not in omitted}
        raw=b'data: '+json.dumps(projected,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()+b'\n\n'
        frames=ResponseFrames().feed(raw)
        if (len(frames)!=1 or classify(frames[0],expected_model=expected_model) is not DeclaredEvent.OUTPUT_TEXT
                or not _safe_identifiers(frames[0])): return None
        return projected,sorted(omitted)
    except (ValueError,TypeError,UnicodeError,RecursionError,OverflowError,ResponseFrameError):
        return None


class ModelResponseCapture:
    def __init__(self, audit, request_id, *, content_type, request=None):
        self.audit, self.request_id = audit, request_id
        self.requested_model = _requested_model(request)
        self.frames = ResponseFrames() if content_type.split(';', 1)[0].strip().lower() == 'text/event-stream' else None
        self.json_body = (bytearray() if content_type.split(';', 1)[0].strip().lower() == 'application/json' else None)
        self.unclassified = self.frames is None
        self.sequence = 0

    async def _record(self, kind, **values):
        await self.audit.record(kind, json.dumps({'request_id':self.request_id, **values},
                                ensure_ascii=True, allow_nan=False).encode())

    async def feed(self, chunk):
        await self._record('model_http_response_chunk', sequence=self.sequence, bytes=len(chunk),
                           content_capture='pending_classification')
        self.sequence += 1
        if self.json_body is not None:
            if len(self.json_body)+len(chunk)>8*1024*1024:
                self.json_body=None
                await self._record('model_http_response_capture_gap', reason='oversized_json')
            else:
                self.json_body.extend(chunk)
            return
        if self.frames is None:
            return
        try:
            frames = self.frames.feed(chunk)
        except ResponseFrameError:
            self.frames = None
            self.unclassified = True
            await self._record('model_http_response_capture_gap', reason='invalid_or_oversized_sse')
            return
        gaps=[]
        async def flush_gaps():
            if gaps:
                await self._record('model_http_response_capture_gap',reason='unclassified_sse',
                                   bytes=sum(gaps),frame_bytes=gaps)
                gaps.clear()
        for frame in frames:
            usage=_provider_usage(frame)
            if usage is not None:
                await flush_gaps()
                await self._record('model_http_response_usage', source='provider_reported',
                                   input_tokens=usage[0], output_tokens=usage[1])
            category = classify(frame,expected_model=self.requested_model)
            if category in _RETAINED and _safe_identifiers(frame):
                await flush_gaps()
                await self._record('model_http_response_event', category=category.value,
                                   raw_base64=base64.b64encode(frame.raw).decode('ascii'))
            elif category is DeclaredEvent.REASONING_TEXT:
                await flush_gaps()
                await self._record('model_http_response_excluded', category=category.value, bytes=len(frame.raw))
            else:
                projected=_project_visible_delta(frame,self.requested_model)
                if projected is not None:
                    await flush_gaps()
                    value,omitted=projected
                    await self._record('model_http_response_projected',category='output_text',
                                       projection=value,omitted_fields=omitted,
                                       source_sha256=hashlib.sha256(frame.raw).hexdigest())
                self.unclassified = True
                gaps.append(len(frame.raw))
                if len(gaps)==_GAP_BATCH: await flush_gaps()
        await flush_gaps()

    async def finish(self):
        if self.json_body is not None:
            raw=bytes(self.json_body)
            self.json_body=None
            try:
                selected,reasoning=select_json(raw)
            except (ValueError,TypeError,UnicodeError,RecursionError):
                await self._record('model_http_response_capture_gap', reason='invalid_or_unsupported_json')
            else:
                for category,index,part,start,end in selected:
                    await self._record('model_http_response_json_value', category=category,
                        output_index=index,part_index=part,raw_json_base64=base64.b64encode(raw[start:end]).decode('ascii'))
                for index,start,end in reasoning:
                    await self._record('model_http_response_excluded', category='reasoning_item',
                                       output_index=index,bytes=end-start)
        if self.frames is not None:
            try:
                remaining = self.frames.finish()
            except ResponseFrameError:
                self.unclassified = True
                await self._record('model_http_response_capture_gap', reason='incomplete_sse')
            else:
                # The framer normally returns completed frames during feed. A
                # final CR-delimited frame is conservatively left unclassified.
                if remaining:
                    self.unclassified = True
                    await self._record('model_http_response_capture_gap', reason='final_sse',
                                       bytes=sum(len(frame.raw) for frame in remaining))
        if self.unclassified:
            await self._record('model_http_response_capture_incomplete', reason='content_not_fully_classified')
