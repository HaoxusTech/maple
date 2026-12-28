"""Shared worker-event validation and bounded output decoding."""

import json
import re

from .public_read_request import recorded_read_command
from .worker_events import command_output_progress, is_tool_observation


_BATCH_MAX_EVENTS=100
_BATCH_MAX_TEXT_BYTES=16384
_BATCH_MAX_RAW_BYTES=2*1024*1024
_TAIL_MAX_EVENTS=32
_TAIL_MAX_CHARACTERS=16000
_TAIL_OMITTED='[Earlier output omitted from this live update]\n'

# A bounded lookup can leave old or incomplete observations unconfirmed.
_READ_DIAGNOSTIC_WINDOW=4096


def observed_reader_command(event,turn_id,url):
    """Match a completed native command observation from the requested turn."""
    if (not is_tool_observation(event) or event['turn_id']!=turn_id
            or event['method']!='item/completed'):
        return None
    item=event['params']['item']
    if (item['type']=='commandExecution' and item.get('status') in ('completed','failed')
            and type(item.get('exitCode')) is int):
        return recorded_read_command(item.get('command'),url)
    return None


def first_observed_read(rows,turn_id,url):
    for raw in rows:
        command=observed_reader_command(json.loads(bytes(raw)).get('event'),turn_id,url)
        if command is not None:
            return command
    return None


_GIT_COMMIT = re.compile(r'(?<![\w-])git(?:\s+(?:-C|--git-dir)\s+\S+)*\s+commit\b')
_GIT_COMMIT_RESULT = re.compile(r'^\[[^\n\]]+ ([0-9a-f]{7,64})\]\s', re.MULTILINE)
_GIT_REVISION = re.compile(r'[0-9a-f]{40}|[0-9a-f]{64}')


def observed_save_revision(rows,turn_id):
    """Read a Git commit receipt or a storage tool's saved revision."""
    for raw in rows:
        event=json.loads(bytes(raw)).get('event')
        if (not is_tool_observation(event) or event['turn_id']!=turn_id
                or event['method']!='item/completed'):
            continue
        item=event['params']['item']
        if item['type']!='commandExecution' or item.get('exitCode')!=0:
            continue
        output=item.get('aggregatedOutput')
        if not isinstance(output,str):
            continue
        command=item.get('command')
        if isinstance(command,str) and _GIT_COMMIT.search(command):
            commit = _GIT_COMMIT_RESULT.search(output)
            if commit:
                return commit[1]
        try:
            result=json.loads(output)
        except ValueError:
            continue
        if (isinstance(result,dict) and isinstance(result.get('revision'),str)
                and _GIT_REVISION.fullmatch(result['revision']) and type(result.get('changed')) is bool
                and isinstance(result.get('document'),dict)):
            return result['revision']
    return None


class EventConflict(ValueError):
    """A source reused an event identifier with different content."""


class CommandOutputLimitExceeded(ValueError):
    """Retained deltas exceed the bounded command-output reconciliation."""


def command_tail_text(text,*,omitted=False):
    """Bound a live command snapshot and disclose any omitted prefix."""
    if not isinstance(text,str) or type(omitted) is not bool: raise ValueError('Invalid command output')
    try: text.encode('utf-8')
    except UnicodeError: raise ValueError('Command output is not valid UTF-8') from None
    if omitted or len(text)>_TAIL_MAX_CHARACTERS:
        return _TAIL_OMITTED+text[-(_TAIL_MAX_CHARACTERS-len(_TAIL_OMITTED)):],True
    return text,False


def decode_command_tail(current_id,identity,rows,*,omitted):
    """Validate retained delta sources in chronological order."""
    fragments=[]; ids=[]
    for event_id,raw in rows:
        if (not isinstance(event_id,str) or not event_id or len(event_id)>256
                or any(ord(char)<33 or ord(char)==127 for char in event_id)):
            raise ValueError('Invalid retained command output identifier')
        try: event_id.encode('utf-8')
        except UnicodeError: raise ValueError('Invalid retained command output identifier') from None
        event=json.loads(raw); native=event.get('event') if isinstance(event,dict) else None
        if (not isinstance(event,dict) or event.get('id')!=event_id or not is_tool_observation(native)
                or native['method']!='item/commandExecution/outputDelta'
                or (native['turn_id'],native['params']['threadId'],native['params']['itemId'])!=identity):
            raise ValueError('Invalid retained command output delta')
        fragments.append(native['params']['delta']); ids.append(event_id)
    if not ids or ids[-1]!=current_id: raise ValueError('Command output tail is incomplete')
    text,truncated=command_tail_text(''.join(fragments),omitted=omitted)
    return {'text':text,'event_ids':tuple(ids),'omitted':truncated}


def decode_output_batch(anchor,members):
    """Validate the immutable, ordered members shared by both inbox backends."""
    ids=[]; text=[]; identity=None; size=0; raw_size=0; completed=False
    for index,(ordinal,member_id,raw) in enumerate(members):
        if (index>=_BATCH_MAX_EVENTS or ordinal!=index or raw is None
                or index==0 and member_id!=anchor): raise ValueError('Invalid output batch')
        raw_size+=len(raw)
        if index and raw_size>_BATCH_MAX_RAW_BYTES: raise ValueError('Output batch exceeds raw limit')
        event=json.loads(raw); native=event.get('event') if isinstance(event,dict) else None
        projected=command_output_progress(native)
        if projected is None or event.get('id')!=member_id or completed:
            raise ValueError('Invalid output batch member')
        params=native['params']; method=native['method']
        if method=='item/commandExecution/outputDelta': item_id=params['itemId']
        elif method=='item/completed' and ids:
            item_id=params['item']['id']; completed=True
        else: raise ValueError('Invalid output batch member')
        current=(native['turn_id'],params['threadId'],item_id)
        if identity is None: identity=current
        if current!=identity: raise ValueError('Output batch crosses commands')
        if completed:
            if ''.join(text) not in projected['text']: raise ValueError('Output batch does not match completion')
            text=[projected['text']]; size=0
        else: text.append(projected['text'])
        try: size+=len(projected['text'].encode('utf-8'))
        except UnicodeError: raise ValueError('Command output is not valid UTF-8') from None
        if index and size>_BATCH_MAX_TEXT_BYTES: raise ValueError('Output batch exceeds limit')
        ids.append(member_id)
    if not ids: raise ValueError('Invalid output batch')
    return {'anchor':anchor,'event_ids':tuple(ids),'turn_id':identity[0],'text':''.join(text)}
