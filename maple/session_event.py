"""Send a sandbox process observation to the owner's existing worker session.

This is a client of the ordinary worker input socket, not a Slack sender.  The
worker's retained native observations remain claims from the sandbox.
"""

import asyncio
import json
import os
from pathlib import Path
import re
import uuid

from .agent import InputDeferred, UncertainDelivery
from .worker_transport import _AUDIT_UNAVAILABLE, _close, _json, _peer_uid, _read, _write


PREFIX = '[Maple sandbox event v1]\n'
SUFFIX = '\n[/Maple sandbox event]'
LEVELS = frozenset(('DEBUG', 'INFO', 'WARNING', 'ERROR'))
MAX_BYTES = 64 * 1024


def event_text(*, origin, level, context, output):
    """Encode context without allowing a process to choose another user."""
    if (not isinstance(origin, str) or re.fullmatch(r'u-[0-9]{4,19}', origin) is None
            or not 0 < int(origin[2:]) < 2**63 or not isinstance(level, str) or level not in LEVELS
            or not isinstance(context, str) or not context.strip() or not isinstance(output, str)):
        raise ValueError('An originating message, level, context and output are required')
    value = {'origin':origin, 'level':level, 'context':context, 'output':output}
    try:
        encoded = json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(',', ':'))
        result = PREFIX + encoded + SUFFIX
        if len(result.encode('utf-8')) > MAX_BYTES: raise ValueError
    except (UnicodeError, ValueError):
        raise ValueError('Sandbox event exceeds the supported size') from None
    return result


def parse_event(text):
    """Recognize the exact event envelope without treating it as a user message."""
    if not isinstance(text, str) or not text.startswith(PREFIX) or not text.endswith(SUFFIX):
        return None
    try:
        value = _json(text[len(PREFIX):-len(SUFFIX)].encode('utf-8'))
        if not isinstance(value, dict) or set(value) != {'origin','level','context','output'}:
            raise ValueError
        if event_text(**value) != text: raise ValueError
        return value
    except (ValueError, TypeError, UnicodeError, RecursionError):
        return None


def native_event(event):
    """Extract an event only from a validated retained native input."""
    from .worker_events import is_native_user_observation
    if not is_native_user_observation(event): return None
    content = event['params']['item']['content']
    if len(content) != 1 or not isinstance(content[0], dict) or content[0].get('type') != 'text':
        return None
    text = content[0].get('text')
    value = parse_event(text)
    return (value, text) if value is not None else None


class SessionEventClient:
    """Use the existing worker input socket from a process in its sandbox."""

    def __init__(self, path, *, peer_uid=None):
        path = Path(path)
        if not path.is_absolute() or '..' in path.parts:
            raise ValueError('An absolute worker socket is required')
        if peer_uid is None: peer_uid = os.getuid()
        if type(peer_uid) is not int or peer_uid < 0: raise ValueError('A worker UID is required')
        self.path, self.peer_uid = str(path), peer_uid

    async def send(self, *, origin, level, context, output, correlation=None):
        text = event_text(origin=origin, level=level, context=context, output=output)
        if correlation is None: correlation = uuid.uuid4().hex
        if not isinstance(correlation, str) or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}', correlation) is None:
            raise ValueError('A bounded correlation is required')
        raw = json.dumps({'text':text, 'correlation':correlation}, ensure_ascii=True,
                         allow_nan=False, separators=(',', ':')).encode()
        writer = None
        try:
            async with asyncio.timeout(60):
                reader, writer = await asyncio.open_unix_connection(self.path)
                if _peer_uid(writer) != self.peer_uid: raise ValueError('Untrusted worker')
                await _write(writer, raw)
                result = _json(await _read(reader))
            if (isinstance(result, dict) and set(result) == {'ok','deferred','reason'}
                    and result['ok'] is False and result['deferred'] is True
                    and result['reason'] in (_AUDIT_UNAVAILABLE,
                        'Terminal is attached; input was not attempted.',
                        'Native session changed; input was not attempted.')):
                raise InputDeferred(result['reason'])
            if not isinstance(result, dict) or set(result) != {'ok','result'} or result['ok'] is not True:
                raise ValueError('Submission not confirmed')
            return result['result']
        except asyncio.CancelledError:
            raise
        except InputDeferred:
            raise
        except Exception:
            raise UncertainDelivery('Event submission was not confirmed; do not blindly retry') from None
        finally:
            if writer is not None: await _close(writer)
