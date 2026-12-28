"""Select exact JSON response spans for declared visible output and tool calls.

These structural checks do not establish semantic provenance or classify the
rest of a provider response. Returned spans still contain sensitive data.
"""

import json
import re

from .json_byte_spans import parse_json_spans


_ID = re.compile(r'[A-Za-z0-9_.:/-]{1,256}\Z')


def _members(node):
    return {item.key:item.value for item in node.members} if node.kind=='object' else {}


def _value(raw,node):
    return json.loads(raw[node.start:node.end])


def _identifier(value):
    return isinstance(value,str) and _ID.fullmatch(value) is not None


def select(raw):
    """Return (selected spans, reasoning spans) from a complete JSON response.

    A selection is (category, output index, part index, start, end). The text
    span includes its original JSON string quotes and escapes. A function call
    span includes its whole original item, including the requested arguments.
    These are provider declarations, not proof an action was executed.
    """
    document=parse_json_spans(raw,max_bytes=8*1024*1024)
    root=_members(document.root); output=root.get('output')
    if output is None or output.kind!='array':
        raise ValueError('Response has no supported output collection')
    selected=[]; reasoning=[]
    for index,item in enumerate(output.elements):
        fields=_members(item)
        kind=fields.get('type')
        if kind is None or kind.kind!='string': continue
        kind=_value(raw,kind)
        if kind=='reasoning':
            reasoning.append((index,item.start,item.end))
            continue
        if kind=='function_call':
            required={'type','call_id','name','arguments'}
            if (not required<=fields.keys() or fields.keys()-required-{'id','status'}
                    or any(fields[key].kind!='string' for key in fields)
                    or any(not _identifier(_value(raw,fields[key])) for key in ('call_id','name'))
                    or ('id' in fields and not _identifier(_value(raw,fields['id'])))
                    or ('status' in fields and _value(raw,fields['status']) not in ('completed','in_progress','incomplete'))):
                continue
            selected.append(('tool_item',index,None,item.start,item.end))
            continue
        if kind!='message': continue
        required={'type','role','status','content'}
        if (not required<=fields.keys() or fields.keys()-required-{'id'}
                or fields['role'].kind!='string' or _value(raw,fields['role'])!='assistant'
                or fields['status'].kind!='string'
                or _value(raw,fields['status']) not in ('completed','in_progress','incomplete')
                or fields['content'].kind!='array'
                or ('id' in fields and (fields['id'].kind!='string' or not _identifier(_value(raw,fields['id']))))):
            continue
        for part_index,part in enumerate(fields['content'].elements):
            parts=_members(part)
            if (not {'type','text'}<=parts.keys() or parts.keys()-{'type','text','annotations','logprobs'}
                    or parts['type'].kind!='string' or _value(raw,parts['type'])!='output_text'
                    or parts['text'].kind!='string'
                    or any(parts[key].kind!='array' or parts[key].elements
                           for key in ('annotations','logprobs') if key in parts)):
                continue
            text=parts['text']
            selected.append(('output_text',index,part_index,text.start,text.end))
    return tuple(selected),tuple(reasoning)
