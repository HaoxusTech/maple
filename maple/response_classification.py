"""Recognize a narrow subset of OpenAI Responses SSE events in memory.

This is not an audit policy or proof of a provider's behavior. Unknown events,
mixed response objects and later requests need separate handling. Never log an
unclassified frame or infer that all content is safe from a declared type.
"""

from enum import Enum
import json
import math
import re
from dataclasses import dataclass

from .response_frames import ResponseFrame, ResponseFrameError, ResponseFrames
from .json_byte_spans import parse_json_spans


class DeclaredEvent(Enum):
    LIFECYCLE = 'lifecycle'
    OUTPUT_TEXT = 'output_text'
    OUTPUT_PART = 'output_part'
    OUTPUT_ITEM = 'output_item'
    REASONING_TEXT = 'reasoning_text'
    TOOL_ARGUMENTS = 'tool_arguments'
    TOOL_ITEM = 'tool_item'
    UNKNOWN = 'unknown'


@dataclass(frozen=True)
class ReasoningSpan:
    """Half-open byte offsets of a declared reasoning text value in a frame."""

    start: int
    end: int


def _unique(pairs):
    result={}
    for key,value in pairs:
        if key in result: raise ValueError('Duplicate JSON key')
        result[key]=value
    return result


def _invalid(_): raise ValueError('Invalid JSON constant')


def _output_part(part):
    return (isinstance(part,dict) and set(part) in ({'type','text','annotations'},
                                                    {'type','text','annotations','logprobs'})
            and part['type']=='output_text' and isinstance(part['text'],str)
            and part['annotations']==[] and part.get('logprobs',[])==[])


_IDENTIFIER=re.compile(r'[A-Za-z0-9_.:/-]{1,256}\Z')


def _lifecycle(response, expected_model, expected_backend_model, expected_request):
    """Compare declared echoed fields to a request; equality is not provenance."""
    if (not isinstance(expected_backend_model,str) or not expected_backend_model or len(expected_backend_model)>256
            or not isinstance(expected_request,bytes) or not 0<len(expected_request)<=1024*1024):
        return False
    request=json.loads(expected_request.decode('utf-8'),object_pairs_hook=_unique,parse_constant=_invalid)
    if not isinstance(request,dict) or request.get('model')!=expected_model: return False
    tools=request.get('tools',[]); metadata=request.get('metadata',{})
    if not isinstance(tools,list) or not isinstance(metadata,dict): return False
    required={'background','created_at','frequency_penalty','id','metadata','model','object','output',
              'parallel_tool_calls','presence_penalty','reasoning','service_tier','status','store',
              'temperature','text','tool_choice','tools','top_logprobs','top_p','truncation'}
    if not isinstance(response,dict) or set(response)!=required: return False
    canonical=lambda item: json.dumps(item,sort_keys=True,ensure_ascii=True,allow_nan=False,separators=(',',':'))
    if (not isinstance(response['tools'],list) or not isinstance(response['metadata'],dict)
            or canonical(response['tools'])!=canonical(tools) or canonical(response['metadata'])!=canonical(metadata)):
        return False
    if (response['model']!=expected_backend_model or response['object']!='response' or response['output']!=[]
            or response['status'] not in ('queued','in_progress')
            or any(not isinstance(response[key],str) or not _IDENTIFIER.fullmatch(response[key])
                   for key in ('id','service_tier','truncation'))
            or response['tool_choice'] not in ('auto','none','required')
            or any(type(response[key]) is not bool for key in ('background','parallel_tool_calls','store'))
            or type(response['created_at']) is not int or response['created_at']<0
            or type(response['top_logprobs']) is not int or response['top_logprobs']<0
            or any(type(response[key]) not in (int,float) or not math.isfinite(response[key])
                   for key in ('frequency_penalty','presence_penalty','temperature','top_p'))):
        return False
    reasoning=response['reasoning']; text=response['text']
    return (isinstance(reasoning,dict) and set(reasoning)=={'effort','summary'}
            and reasoning['effort'] in ('none','minimal','low','medium','high','xhigh')
            and reasoning['summary'] is None and text=={'format':{'type':'text'}})


def classify(frame, *, expected_model=None, expected_backend_model=None, expected_request=None):
    """Return a declared event category without retaining or logging content.

    Only a narrow empty-output lifecycle envelope and selected output-text,
    output-part, assistant-message item, reasoning-text, function-call argument
    and function-call item event shapes are recognized. Lifecycle tools and
    metadata must compare equal to a separately supplied original request, and
    alias and backend model names must be supplied independently by a trusted host;
    equality does not prove where a particular copy originated.
    An absent SSE event label is allowed when JSON declares a supported type. A
    model field must equal a separately configured expected model. Other events,
    fields, comments and malformed inputs are unknown; this result is not
    permission to persist or discard a frame. Strictly shaped added output
    items, visible output-text and part events, and function-call argument
    events may omit a sequence number; its absence is preserved, not inferred.
    """
    if (type(frame) is not ResponseFrame or not isinstance(frame.raw,bytes)
            or (expected_model is not None and (not isinstance(expected_model,str)
                or not expected_model or len(expected_model)>256))): return DeclaredEvent.UNKNOWN
    try:
        # Do not trust detached decoded fields to describe different raw bytes.
        parser=ResponseFrames(max_frame_bytes=max(1,len(frame.raw)))
        parsed=parser.feed(frame.raw)+parser.finish()
        if len(parsed)!=1 or parsed[0]!=frame or frame.comments: return DeclaredEvent.UNKNOWN
        names=[value for key,value in frame.fields if key=='event']
        data=[value for key,value in frame.fields if key=='data']
        if len(names)>1 or not data or any(key not in ('event','data') for key,_ in frame.fields):
            return DeclaredEvent.UNKNOWN
        value=json.loads('\n'.join(data),object_pairs_hook=_unique,parse_constant=_invalid)
        if not isinstance(value,dict): return DeclaredEvent.UNKNOWN
        name=names[0] if names else value.get('type')
        if value.get('type')!=name: return DeclaredEvent.UNKNOWN
        optional_model={'model'} if expected_model is not None else set()
        def envelope(required):
            return (required<=set(value) and not set(value)-required-optional_model
                    and ('model' not in value or value['model']==expected_model))
        def index(key): return type(value.get(key)) is int and value[key]>=0
        if name in ('response.created','response.in_progress'):
            required={'type','response','sequence_number','model'}
            if (expected_model is not None and envelope(required) and index('sequence_number')
                    and _lifecycle(value['response'],expected_model,expected_backend_model,expected_request)):
                return DeclaredEvent.LIFECYCLE
            return DeclaredEvent.UNKNOWN
        if name in ('response.output_item.added','response.output_item.done'):
            required={'type','item','output_index','sequence_number'}
            if name=='response.output_item.added' and 'sequence_number' not in value:
                required.remove('sequence_number')
            if (not envelope(required) or not index('output_index')
                    or ('sequence_number' in value and not index('sequence_number'))):
                return DeclaredEvent.UNKNOWN
            item=value['item']
            if (isinstance(item,dict) and set(item) in ({'type','id','role','status','content'},
                                                        {'type','id','role','status','content','phase'})
                    and item.get('phase') in (None,'commentary','final_answer')
                    and item['type']=='message' and item['role']=='assistant'
                    and isinstance(item['id'],str) and item['id']
                    and item['status'] in ('in_progress','completed','incomplete')
                    and isinstance(item['content'],list) and all(_output_part(part) for part in item['content'])):
                return DeclaredEvent.OUTPUT_ITEM
            if (not isinstance(item,dict) or set(item)!={'type','id','call_id','name','arguments','status'}
                    or item['type']!='function_call' or item['status'] not in ('in_progress','completed','incomplete')
                    or any(not isinstance(item[key],str) or not item[key] for key in ('id','call_id','name'))
                    or not isinstance(item['arguments'],str)):
                return DeclaredEvent.UNKNOWN
            return DeclaredEvent.TOOL_ITEM
        if name in ('response.content_part.added','response.content_part.done'):
            required={'type','part','item_id','output_index','content_index','sequence_number'}
            if 'sequence_number' not in value: required.remove('sequence_number')
            if (not envelope(required) or not isinstance(value.get('item_id'),str) or not value['item_id']
                    or any(not index(key) for key in ('output_index','content_index'))
                    or ('sequence_number' in value and not index('sequence_number'))):
                return DeclaredEvent.UNKNOWN
            part=value['part']
            if not _output_part(part): return DeclaredEvent.UNKNOWN
            return DeclaredEvent.OUTPUT_PART
        known={
            'response.output_text.delta':(DeclaredEvent.OUTPUT_TEXT,'delta'),
            'response.output_text.done':(DeclaredEvent.OUTPUT_TEXT,'text'),
            'response.reasoning_text.delta':(DeclaredEvent.REASONING_TEXT,'delta'),
            'response.reasoning_text.done':(DeclaredEvent.REASONING_TEXT,'text'),
            'response.function_call_arguments.delta':(DeclaredEvent.TOOL_ARGUMENTS,'delta'),
            'response.function_call_arguments.done':(DeclaredEvent.TOOL_ARGUMENTS,'arguments'),
        }
        if name not in known: return DeclaredEvent.UNKNOWN
        category,content=known[name]
        indices=('output_index','sequence_number') if category is DeclaredEvent.TOOL_ARGUMENTS else (
                'output_index','content_index','sequence_number')
        if category in (DeclaredEvent.OUTPUT_TEXT,DeclaredEvent.TOOL_ARGUMENTS) and 'sequence_number' not in value:
            indices=tuple(key for key in indices if key!='sequence_number')
        required={'type','item_id',*indices,content}
        optional={'logprobs'} if category is DeclaredEvent.OUTPUT_TEXT else set()
        if expected_model is not None: optional.add('model')
        if (not isinstance(value,dict) or not required<=set(value) or set(value)-required-optional
                or value['type']!=name or not isinstance(value['item_id'],str) or not value['item_id']
                or not isinstance(value[content],str)
                or ('model' in value and value['model']!=expected_model)
                or any(type(value[key]) is not int or value[key]<0 for key in indices)
                or ('logprobs' in value and value['logprobs']!=[])):
            return DeclaredEvent.UNKNOWN
        return category
    except (ResponseFrameError,ValueError,TypeError,UnicodeError,RecursionError,OverflowError):
        return DeclaredEvent.UNKNOWN


def reasoning_text_span(frame, *, expected_model=None):
    """Locate one declared reasoning text value without returning its contents.

    Only a single SSE data line is supported. This span is not an audit policy:
    other fields, mixed responses, nested transports and replayed requests may
    contain hidden reasoning and require independent classification.
    """
    if classify(frame,expected_model=expected_model) is not DeclaredEvent.REASONING_TEXT: return None
    if sum(key=='data' for key,_ in frame.fields)!=1: return None
    try:
        raw=frame.raw; position=0; data_start=data_end=None; first=True
        while position<len(raw):
            end=position
            while end<len(raw) and raw[end] not in (10,13): end+=1
            line_start=position
            if first and raw[line_start:line_start+3]==b'\xef\xbb\xbf': line_start+=3
            first=False
            line=raw[line_start:end]
            name,separator,value=line.partition(b':')
            if name==b'data' and separator:
                data_start=line_start+len(name)+1
                if value.startswith(b' '): data_start+=1
                data_end=end
            position=end+1
            if end<len(raw) and raw[end]==13 and position<len(raw) and raw[position]==10: position+=1
        if data_start is None: return None
        document=parse_json_spans(raw[data_start:data_end],max_bytes=8*1024*1024)
        if document.root.kind!='object': return None
        target='delta' if any(item.key=='delta' for item in document.root.members) else 'text'
        matches=[item.value for item in document.root.members if item.key==target]
        if len(matches)!=1 or matches[0].kind!='string': return None
        return ReasoningSpan(data_start+matches[0].start+1,data_start+matches[0].end-1)
    except (ValueError,UnicodeError,RecursionError,IndexError):
        return None
