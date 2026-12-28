"""Locate exact byte ranges in bounded, untrusted JSON without logging it.

Spans are structure only. This module does not identify reasoning, establish
provenance, or decide which bytes may be persisted to audit.
"""

from array import array
from dataclasses import dataclass
import json
import re


class JsonSpanError(ValueError):
    """The input cannot be safely indexed; the message excludes input data."""


@dataclass(frozen=True,repr=False)
class JsonMember:
    key: str
    key_start: int
    key_end: int
    value: object

    def __repr__(self): return '<JsonMember: unclassified>'


@dataclass(frozen=True,repr=False)
class JsonSpan:
    kind: str
    start: int
    end: int
    members: tuple = ()
    elements: tuple = ()

    def __repr__(self): return '<JsonSpan: unclassified>'


@dataclass(frozen=True,repr=False)
class JsonDocument:
    raw: bytes
    root: JsonSpan

    def __repr__(self): return '<JsonDocument: unclassified>'


_NUMBER=re.compile(r'-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?')
_WS=' \t\r\n'
_MAX_DEPTH=64
_MAX_NODES=65536
_MAX_BYTES=8*1024*1024


def parse_json_spans(raw, *, max_bytes=1024*1024):
    """Return bounded JSON structure and half-open offsets into exact UTF-8 bytes.

    Duplicate keys, malformed or trailing data, excessive depth and node counts
    fail closed. The returned document contains unclassified input bytes and
    decoded key names; its representation omits them but explicit access must
    remain in trusted memory until classification.
    """
    if type(max_bytes) is not int or not 1<=max_bytes<=_MAX_BYTES:
        raise ValueError('A bounded positive JSON limit is required')
    if not isinstance(raw,bytes) or not 0<len(raw)<=max_bytes:
        raise JsonSpanError('JSON input is absent or exceeds the configured limit')
    try:
        text=raw.decode('utf-8')
        offsets=array('I',[0]); total=0
        for char in text:
            total+=len(char.encode('utf-8')); offsets.append(total)
        parser=_Parser(text,offsets)
        root=parser.value(0)
        parser.space()
        if parser.at!=len(text): raise JsonSpanError('JSON has trailing data')
        return JsonDocument(raw,root)
    except JsonSpanError:
        raise
    except (ValueError,UnicodeError,RecursionError,IndexError,OverflowError):
        raise JsonSpanError('JSON input is malformed') from None


class _Parser:
    def __init__(self,text,offsets):
        self.text,self.offsets,self.at,self.nodes=text,offsets,0,0

    def space(self):
        while self.at<len(self.text) and self.text[self.at] in _WS: self.at+=1

    def string(self):
        if self.at>=len(self.text) or self.text[self.at]!='"': raise JsonSpanError('Expected a JSON string')
        start=self.at
        try: decoded,self.at=json.decoder.scanstring(self.text,self.at+1,True)
        except (ValueError,UnicodeError,RecursionError): raise JsonSpanError('Invalid JSON string') from None
        return decoded,start,self.at

    def value(self,depth):
        self.space(); self.nodes+=1
        if depth>_MAX_DEPTH or self.nodes>_MAX_NODES: raise JsonSpanError('JSON structure exceeds limits')
        if self.at>=len(self.text): raise JsonSpanError('Incomplete JSON value')
        start=self.at; char=self.text[self.at]
        if char=='"':
            _,_,end=self.string(); return JsonSpan('string',self.offsets[start],self.offsets[end])
        if char=='{':
            self.at+=1; self.space(); members=[]; seen=set()
            if self.at<len(self.text) and self.text[self.at]=='}': self.at+=1
            else:
                while True:
                    key,key_start,key_end=self.string()
                    if key in seen: raise JsonSpanError('Duplicate JSON key')
                    seen.add(key); self.space()
                    if self.at>=len(self.text) or self.text[self.at]!=':': raise JsonSpanError('Expected a JSON colon')
                    self.at+=1; item=self.value(depth+1)
                    members.append(JsonMember(key,self.offsets[key_start],self.offsets[key_end],item))
                    self.space()
                    if self.at>=len(self.text): raise JsonSpanError('Incomplete JSON object')
                    if self.text[self.at]=='}': self.at+=1; break
                    if self.text[self.at]!=',': raise JsonSpanError('Expected a JSON object delimiter')
                    self.at+=1; self.space()
            return JsonSpan('object',self.offsets[start],self.offsets[self.at],tuple(members))
        if char=='[':
            self.at+=1; self.space(); elements=[]
            if self.at<len(self.text) and self.text[self.at]==']': self.at+=1
            else:
                while True:
                    elements.append(self.value(depth+1)); self.space()
                    if self.at>=len(self.text): raise JsonSpanError('Incomplete JSON array')
                    if self.text[self.at]==']': self.at+=1; break
                    if self.text[self.at]!=',': raise JsonSpanError('Expected a JSON array delimiter')
                    self.at+=1
            return JsonSpan('array',self.offsets[start],self.offsets[self.at],elements=tuple(elements))
        for literal,kind in (('true','boolean'),('false','boolean'),('null','null')):
            if self.text.startswith(literal,self.at):
                self.at+=len(literal); return JsonSpan(kind,self.offsets[start],self.offsets[self.at])
        match=_NUMBER.match(self.text,self.at)
        if match:
            self.at=match.end(); return JsonSpan('number',self.offsets[start],self.offsets[self.at])
        raise JsonSpanError('Invalid JSON value')
