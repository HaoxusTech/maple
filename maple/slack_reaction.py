"""Governed, idempotent status reactions on verified Slack messages."""

import asyncio
from collections import OrderedDict
import json
import re
import time
from urllib.parse import urlsplit
from weakref import WeakValueDictionary

import aiohttp

from .audit_latch import AuditLatch
from .mediation import EffectNotApplied, EffectUncertain, Mediator, ReviewUnavailable, _native_session_id
from .slack_ingress import SlackRequest, identifier
from .slack_reply import _b64, _invalid, _unique
from .slack_reply_limits import HTTP_TIMEOUT_SECONDS
from .slack_reply_contract import _encode, rate_limit_deadline


REPLIED_REACTION = 'speech_balloon'
_NAMES = frozenset(('eyes', REPLIED_REACTION, 'x', 'black_square_for_stop', 'warning'))
_LIMIT = 1024 * 1024


class SlackReactionLifecycle:
    """Share message ordering and terminal status within one Slack deployment."""

    def __init__(self):
        self.locks = WeakValueDictionary()
        self.finished = OrderedDict()

    def finish(self, key):
        self.finished[key] = None
        self.finished.move_to_end(key)
        if len(self.finished) > 4096:
            self.finished.popitem(last=False)


class _Executor:
    def __init__(self, owner, operation, native_session):
        self.owner, self.operation, self.native_session = owner, operation, native_session
        self.session_ledger=owner.session_ledger

    async def execute(self, material):
        if material.bound.request != self.operation or material.native_session_id!=self.native_session:
            raise ValueError('Reviewed reaction differs from the trusted operation')
        operation = json.loads(self.operation)
        if self.owner.session_ledger is not self.session_ledger:
            raise EffectNotApplied('Reaction session ledger changed before Slack was called')
        if self.session_ledger is not None:
            try:
                current=await self.session_ledger.review_session_for_reply([operation['event_id']])
                if current!=self.native_session or material.bound.principal!=self.session_ledger.principal:
                    raise ValueError('Reaction session changed')
            except Exception as error:
                raise EffectNotApplied('Reaction session is unavailable or changed before Slack was called') from error
        payload = _encode({key: operation[key] for key in ('channel', 'timestamp', 'name')})
        await self.owner.audit.record('slack_reaction_http_request', _encode({
            'request_id': material.request_id, 'destination': operation['destination'],
            'raw_base64': _b64(payload)}))
        if time.monotonic_ns() < self.owner.not_before[operation['action']]:
            raise EffectNotApplied('Slack reaction method is rate limited')
        async with aiohttp.ClientSession(trust_env=False, auto_decompress=False,
                timeout=aiohttp.ClientTimeout(total=HTTP_TIMEOUT_SECONDS)) as session:
            async with session.post(operation['destination'], data=payload, allow_redirects=False,
                    headers={'Authorization': 'Bearer ' + self.owner.token, 'Content-Type': 'application/json',
                             'Accept-Encoding': 'identity'}) as response:
                if response.status == 429:
                    deadline = rate_limit_deadline(response.raw_headers, time.monotonic_ns())
                    self.owner.not_before[operation['action']] = max(
                        self.owner.not_before[operation['action']], deadline)
                chunks, size = [], 0
                try:
                    async for chunk in response.content.iter_chunked(65536):
                        chunks.append(chunk); size += len(chunk)
                        if size > _LIMIT: raise ValueError('Slack reaction response exceeded limit')
                except BaseException:
                    await self.owner.audit.record('slack_reaction_http_response_partial', _encode({
                        'request_id': material.request_id, 'status': response.status,
                        'raw_base64': _b64(b''.join(chunks))}))
                    raise
                raw = b''.join(chunks)
                await self.owner.audit.record('slack_reaction_http_response', _encode({
                    'request_id': material.request_id, 'status': response.status,
                    'raw_headers_base64': [[_b64(n), _b64(v)] for n, v in response.raw_headers],
                    'raw_base64': _b64(raw)}))
                if response.status != 200: raise ValueError('Slack reaction was not confirmed')
        result = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique, parse_constant=_invalid)
        harmless = 'already_reacted' if operation['action'] == 'add' else 'no_reaction'
        if not isinstance(result, dict) or not (result.get('ok') is True or
                (result.get('ok') is False and result.get('error') == harmless)):
            raise ValueError('Slack reaction was not confirmed')
        return raw


class SlackReaction:
    """Apply one reaction to the verified message, reviewing every attempt."""

    def __init__(self, audit, rules_loader, checkbox, *, team_id, token,
                 reply_endpoint='https://slack.com/api/chat.postMessage', allow_loopback_fixture=False,
                 session_ledger=None, lifecycle=None):
        url = urlsplit(reply_endpoint)
        fixture = url.scheme == 'http' and url.hostname in ('127.0.0.1', '::1')
        if (not isinstance(audit, AuditLatch) or getattr(rules_loader, 'audit', None) is not audit
                or not callable(getattr(rules_loader, 'load_current', None))
                or not callable(getattr(checkbox, 'review', None)) or getattr(checkbox, 'audit', audit) is not audit
                or not isinstance(team_id, str) or not re.fullmatch(r'T[A-Z0-9]{1,31}', team_id)
                or not isinstance(token, str) or not re.fullmatch(r'xoxb-[A-Za-z0-9-]+', token)
                or session_ledger is not None and (getattr(session_ledger,'audit',None) is not audit
                    or getattr(session_ledger,'team_id',None)!=team_id
                    or not isinstance(getattr(session_ledger,'principal',None),str)
                    or not callable(getattr(session_ledger,'review_session_for_reply',None)))
                or lifecycle is not None and not isinstance(lifecycle, SlackReactionLifecycle)
                or url.username is not None or url.password is not None or url.query or url.fragment
                or not (reply_endpoint == 'https://slack.com/api/chat.postMessage' or
                        (allow_loopback_fixture and fixture and url.path == '/api/chat.postMessage'))):
            raise ValueError('Invalid trusted Slack reaction configuration')
        self.audit, self.rules_loader, self.checkbox = audit, rules_loader, checkbox
        self.session_ledger=session_ledger
        self.team_id, self.token = team_id, token
        self.base = reply_endpoint.removesuffix('chat.postMessage')
        self.not_before = {'add': 0, 'remove': 0}
        self.lifecycle = lifecycle if lifecycle is not None else SlackReactionLifecycle()
        # A receipt and a worker-start event can refer to the same Slack
        # message. Remember confirmed eyes within this process so they do not
        # each cause a separate review and identical external call.
        self.confirmed_eyes=OrderedDict()

    def _message_key(self, request):
        if not isinstance(request, SlackRequest):
            raise ValueError('Invalid verified Slack reaction')
        return identifier(request.channel_id), identifier(request.message_ts)

    def _message_lock(self, key):
        lock = self.lifecycle.locks.get(key)
        if lock is None:
            lock = self.lifecycle.locks[key] = asyncio.Lock()
        return lock

    async def apply(self, *, request, principal, worker_event_id, turn_id, action, name):
        identifier(worker_event_id); identifier(turn_id)
        return await self._apply_status(request=request, principal=principal, worker_event_id=worker_event_id,
                                        turn_id=turn_id, action=action, name=name)

    async def apply_receipt(self, *, request, principal, still_eligible):
        """Add eyes to a verified receipt only while its status is current."""
        if not callable(still_eligible): raise ValueError('A current receipt check is required')
        key = self._message_key(request)
        async with self._message_lock(key):
            if key in self.lifecycle.finished or not await still_eligible(): return None
            return await self._apply(request=request, principal=principal, worker_event_id=None,
                                     turn_id=None, action='add', name='eyes')

    async def fail_receipt(self, *, request, principal):
        return await self._apply_status(request=request, principal=principal, worker_event_id=None,
                                        turn_id=None, action='add', name='x')

    async def finish_silent(self, *, request, principal):
        # No message was posted, so remove eyes without claiming a reply.
        key = self._message_key(request)
        async with self._message_lock(key):
            self.lifecycle.finish(key)
            await self._remove_eyes(request, principal=principal, worker_event_id=None, turn_id=None)

    async def apply_chat_completion(self, *, request, principal, reply_job_id):
        """Mark the source of an already delivered direct chat reply."""
        identifier(reply_job_id)
        return await self._apply_status(request=request, principal=principal, worker_event_id=None,
                                        turn_id=None, action='add', name=REPLIED_REACTION, reply_job_id=reply_job_id)

    async def _apply_status(self, *, request, action, name, **source):
        key = self._message_key(request)
        async with self._message_lock(key):
            if action == 'add' and name == 'eyes' and key in self.lifecycle.finished:
                return None
            confirmed = await self._apply(request=request, action=action, name=name, **source)
            if confirmed and action == 'add' and name in (REPLIED_REACTION, 'x', 'black_square_for_stop'):
                self.lifecycle.finish(key)
                removed = await self._remove_eyes(request, **source)
                if name == 'x' and source.get('worker_event_id') is None:
                    # The receipt sweeper must keep retrying until both reactions are settled.
                    return removed
            return confirmed

    async def _remove_eyes(self, request, **source):
        try:
            return await self._apply(request=request, action='remove', name='eyes', **source)
        except (EffectNotApplied, EffectUncertain, ReviewUnavailable, OSError, TimeoutError) as error:
            await self.audit.record('slack_terminal_reaction_cleanup_failed', _encode({
                'event_id': request.event_id, 'type': type(error).__name__}))
            return False

    async def _apply(self, *, request, principal, worker_event_id, turn_id, action, name,
                     reply_job_id=None):
        if (not isinstance(request, SlackRequest) or request.team_id != self.team_id or request.command is not None
                or not isinstance(principal, str) or not principal or action not in ('add', 'remove')
                or name not in _NAMES or not isinstance(request.message_ts, str)
                or not re.fullmatch(r'[0-9]+\.[0-9]+', request.message_ts)):
            raise ValueError('Invalid verified Slack reaction')
        for value in (request.event_id, request.channel_id): identifier(value)
        native_session=None
        if self.session_ledger is not None:
            if self.session_ledger.principal!=principal:
                raise ValueError('Reaction principal does not match its session ledger')
            native_session=_native_session_id(await self.session_ledger.review_session_for_reply([request.event_id]))
            if native_session is None: raise ValueError('Reaction native session is unavailable')
        queued=worker_event_id is None and turn_id is None
        if not queued:
            identifier(worker_event_id); identifier(turn_id)
        key=(principal,request.event_id,request.channel_id,request.message_ts,native_session)
        if action=='add' and name=='eyes' and key in self.confirmed_eyes:
            self.confirmed_eyes.move_to_end(key)
            await self.audit.record('slack_reaction_duplicate',_encode({
                'principal':principal,'event_id':request.event_id,'action':action,'name':name}))
            return True
        if time.monotonic_ns() < self.not_before[action]:
            raise ReviewUnavailable('Slack reaction method is rate limited')
        operation = {'method': 'POST', 'destination': self.base + 'reactions.' + action,
            'action': action, 'name': name, 'channel': request.channel_id, 'timestamp': request.message_ts,
            'team_id': self.team_id, 'event_id': request.event_id}
        if reply_job_id is not None:
            operation.update(source='slack_chat_reply', reply_job_id=reply_job_id)
        elif queued:
            operation['source']='slack_receipt'
        else:
            operation.update({'worker_event_id':worker_event_id,'turn_id':turn_id})
        operation_source = operation.get('source', 'worker_event')
        operation=_encode(operation)
        try:
            result = await Mediator(self.audit, self.rules_loader, self.checkbox,
                _Executor(self, operation, native_session),native_session_id=native_session).handle(
                    principal=principal, request=operation)
        except EffectNotApplied as error:
            raise ReviewUnavailable(str(error)) from error
        if not result.decision and result.retryable:
            raise ReviewUnavailable(result.reason)
        if result.decision and name=='eyes':
            if action=='add':
                self.confirmed_eyes[key]=None
                if len(self.confirmed_eyes)>4096: self.confirmed_eyes.popitem(last=False)
            else:
                self.confirmed_eyes.pop(key,None)
        await self.audit.record('slack_reaction_outcome', _encode({
            'request_id': result.request_id, 'event_id': request.event_id, 'worker_event_id': worker_event_id,
            'source':operation_source,
            'action': action, 'name': name, 'decision': result.decision, 'reason': result.reason}))
        return result.decision
