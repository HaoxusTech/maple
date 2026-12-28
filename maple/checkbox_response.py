"""Recognize a narrow, tool-free CheckBox response before raw audit capture.

This guard does not classify requests, partial responses, other model streams or
all provider formats. A declared decision explanation remains model output;
this code cannot prove its semantic provenance.
"""

import json
import re

from .governor_schema import InvalidDecision, parse_decision
from .json_byte_spans import parse_json_spans

_IDENTIFIER=re.compile(r'^[A-Za-z0-9_.:/-]{1,256}$')
_MAX=1024*1024


def _unique(pairs):
    value={}
    for key,item in pairs:
        if key in value: raise ValueError('Duplicate JSON key')
        value[key]=item
    return value


def _constant(_): raise ValueError('Invalid JSON constant')


def _counters(value,allowed):
    return (isinstance(value,dict) and not set(value)-allowed
            and all(type(item) is int and item>=0 for item in value.values()))


def is_classified_response(raw):
    """Recognize only the expected fixed-decision chat-completion envelope."""
    if not isinstance(raw,bytes) or not 0<len(raw)<=_MAX: return False
    try:
        value=json.loads(raw.decode('utf-8'),object_pairs_hook=_unique,parse_constant=_constant)
        if not isinstance(value,dict) or set(value)-{'choices','id','object','created','model',
                'system_fingerprint','service_tier','usage'} or 'choices' not in value: return False
        for key in ('id','object','model','system_fingerprint','service_tier'):
            if key in value and value[key] is not None and (not isinstance(value[key],str)
                    or not _IDENTIFIER.fullmatch(value[key])): return False
        if 'created' in value and (type(value['created']) is not int or value['created']<0): return False
        if 'usage' in value and value['usage'] is not None:
            usage=value['usage']
            if not isinstance(usage,dict) or set(usage)-{'prompt_tokens','completion_tokens','total_tokens',
                    'prompt_tokens_details','completion_tokens_details'}: return False
            for key in ('prompt_tokens','completion_tokens','total_tokens'):
                if key in usage and (type(usage[key]) is not int or usage[key]<0): return False
            for key,allowed in (('prompt_tokens_details',{'cached_tokens','audio_tokens'}),
                    ('completion_tokens_details',{'reasoning_tokens','audio_tokens',
                                                   'accepted_prediction_tokens','rejected_prediction_tokens'})):
                if key in usage and usage[key] is not None and not _counters(usage[key],allowed): return False
        choices=value['choices']
        if not isinstance(choices,list) or len(choices)!=1 or not isinstance(choices[0],dict): return False
        choice=choices[0]
        if (set(choice)-{'index','finish_reason','message','logprobs','provider_specific_fields'}
                or choice.get('finish_reason')!='stop'
                or ('index' in choice and (type(choice['index']) is not int or choice['index']<0))
                or choice.get('logprobs') is not None
                or ('provider_specific_fields' in choice and choice['provider_specific_fields']!={})): return False
        message=choice.get('message')
        if (not isinstance(message,dict) or set(message)-{'role','content','refusal','function_call','tool_calls',
                                                          'audio','annotations','reasoning_content','provider_specific_fields'}
                or message.get('role')!='assistant' or not isinstance(message.get('content'),str)
                or message.get('refusal') is not None or message.get('function_call') is not None
                or message.get('tool_calls') not in (None,[]) or message.get('audio') is not None
                or message.get('annotations') not in (None,[]) or message.get('reasoning_content') is not None
                or ('provider_specific_fields' in message and message['provider_specific_fields'] not in ({},{'refusal':None}))):
            return False
        parse_decision(message['content'].encode('utf-8'))
        return True
    except (ValueError,TypeError,UnicodeError,InvalidDecision,RecursionError):
        return False


def reasoning_response_span(raw):
    """Locate one known reasoning field when the remaining envelope is supported.

    The returned half-open range includes the complete JSON value. It does not
    prove the remaining model output has no hidden content, and it does not
    authorize execution. Unknown or multiple reasoning shapes return None.
    """
    try:
        document=parse_json_spans(raw,max_bytes=_MAX)
        def get(node,key):
            if node.kind!='object': return None
            matches=[item.value for item in node.members if item.key==key]
            return matches[0] if len(matches)==1 else None
        choices=get(document.root,'choices')
        if choices is None or choices.kind!='array' or len(choices.elements)!=1: return None
        message=get(choices.elements[0],'message')
        if message is None: return None
        reasoning=get(message,'reasoning_content')
        if reasoning is None or reasoning.kind!='string': return None
        replacement=raw[:reasoning.start]+b'null'+raw[reasoning.end:]
        if not is_classified_response(replacement): return None
        return reasoning.start,reasoning.end
    except (ValueError,TypeError,UnicodeError,RecursionError):
        return None
