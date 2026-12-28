"""Audited Slack user lookup for trusted ingress; no agent credentials."""

import asyncio
import base64
import json
import re
import uuid
from urllib.parse import urlencode, urlsplit

import aiohttp

from .slack_ingress import (InvalidIngress, SlackRequest, canonical_principal, principal_matches_slack,
                            verified_slack_email, verify_slack_user)
from .slack_interaction import SlackInteraction

_USER = re.compile(r'[UW][A-Z0-9]{1,31}\Z')
_LIMIT = 1024 * 1024


class IdentityUnavailable(RuntimeError):
    """Slack or the trusted identity lookup could not confirm an account."""


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result


def _invalid_constant(_):
    raise ValueError('invalid JSON constant')


class SlackIdentity:
    """Perform and audit Slack users.info lookups for trusted ingress.

    The bearer token and audit writer must be owned by trusted ingress. This
    helper does not establish a deployed network boundary or audit durability.
    A None principal resolves confirmed workspace users by email; a configured
    principal continues to admit only that person.
    """

    def __init__(self, audit, *, token, team_id, bot_id, principal,
                 endpoint='https://slack.com/api/users.info', allow_loopback_fixture=False, shared=None):
        url = urlsplit(endpoint)
        fixture = url.scheme == 'http' and url.hostname in ('127.0.0.1', '::1')
        if (not callable(getattr(audit, 'record', None)) or not isinstance(token, str)
                or not re.fullmatch(r'xoxb-[A-Za-z0-9-]+', token)
                or not isinstance(team_id, str) or not re.fullmatch(r'T[A-Z0-9]{1,31}', team_id)
                or not isinstance(bot_id, str) or not re.fullmatch(r'[BU][A-Z0-9]{1,31}', bot_id)
                or url.username is not None or url.password is not None or url.query or url.fragment
                or not ((endpoint == 'https://slack.com/api/users.info') or
                        (allow_loopback_fixture and fixture and url.path == '/api/users.info'))):
            raise ValueError('Invalid trusted Slack identity configuration')
        self.audit, self.token, self.team_id, self.bot_id = audit, token, team_id, bot_id
        self.principal = None if principal is None else canonical_principal(principal)
        self.endpoint = endpoint
        if shared is not None and (shared.audit is not audit or shared.principal is not None
                or (shared.team_id, shared.bot_id, shared.token, shared.endpoint) != (team_id, bot_id, token, endpoint)):
            raise ValueError('Identity lookups must belong to the same deployment')
        self._shared = shared
        self._lookups = {}
        self._not_before = 0.0
        if self.principal is not None and self.principal.startswith('slack:') and self.principal.split(':')[1] != team_id:
            raise ValueError('Slack principal belongs to another workspace')

    async def _record(self, kind, **fields):
        await self.audit.record(kind, json.dumps(fields, ensure_ascii=True, allow_nan=False).encode())

    async def users_info(self, *, user):
        if not isinstance(user, str) or not _USER.fullmatch(user):
            raise InvalidIngress('Slack user identifier is invalid')
        if self._shared is not None:
            return await self._shared.users_info(user=user)
        # Acknowledgement and routing often verify the same sender concurrently.
        # Share only the HTTP request in flight. Each caller checks its own scope.
        lookup, waiters = self._lookups.get(user, (None, 0))
        if lookup is None or lookup.done():
            lookup, waiters = asyncio.create_task(self._lookup(user)), 0
        self._lookups[user] = lookup, waiters + 1
        try:
            return await asyncio.shield(lookup)
        finally:
            current, count = self._lookups.get(user, (None, 0))
            if current is lookup:
                if count > 1:
                    self._lookups[user] = lookup, count - 1
                else:
                    del self._lookups[user]
                    if not lookup.done():
                        lookup.cancel()
                        await asyncio.gather(lookup, return_exceptions=True)

    async def _lookup(self, user):
        for _ in range(2):
            result = await self._fetch(user)
            if result is not None:
                return result
        raise IdentityUnavailable('Slack identity lookup rate limited')

    async def _wait_for_provider(self):
        loop = asyncio.get_running_loop()
        while (delay := self._not_before - loop.time()) > 0:
            await asyncio.sleep(delay)

    async def _fetch(self, user):
        await self._wait_for_provider()
        call_id = str(uuid.uuid4())
        payload = urlencode({'user': user}).encode('ascii')
        await self._record('slack_identity_request', call_id=call_id, team_id=self.team_id,
                           raw_base64=base64.b64encode(payload).decode())
        try:
            async with aiohttp.ClientSession(trust_env=False, timeout=aiohttp.ClientTimeout(total=30)) as session:
                # Another lookup can receive 429 while our audit write is pending.
                await self._wait_for_provider()
                async with session.post(self.endpoint, data=payload,
                                        headers={'Authorization': 'Bearer ' + self.token,
                                                 'Content-Type': 'application/x-www-form-urlencoded'},
                                        allow_redirects=False) as response:
                    if response.status == 429:
                        # Share the method deadline as soon as headers arrive, even
                        # if the caller times out while reading the response body.
                        value = response.headers.get('Retry-After', '')
                        seconds = int(value) if value.isascii() and value.isdigit() and len(value) <= 10 else 1
                        self._not_before = max(self._not_before, asyncio.get_running_loop().time() + seconds)
                    chunks, size = [], 0
                    try:
                        async for chunk in response.content.iter_chunked(65536):
                            chunks.append(chunk); size += len(chunk)
                            if size >= _LIMIT:
                                raise IdentityUnavailable('Slack identity response exceeded the limit')
                    except BaseException:
                        await self._record('slack_identity_response_partial', call_id=call_id, status=response.status,
                                           raw_base64=base64.b64encode(b''.join(chunks)).decode())
                        raise
                    raw = b''.join(chunks)
                    await self._record('slack_identity_response', call_id=call_id, status=response.status,
                                       raw_base64=base64.b64encode(raw).decode())
                    if response.status == 429:
                        return None
                    if response.status != 200:
                        raise IdentityUnavailable('Slack identity lookup was unavailable')
        except asyncio.CancelledError:
            await self._record('slack_identity_failure', call_id=call_id, type='CancelledError')
            raise
        except Exception as error:
            await self._record('slack_identity_failure', call_id=call_id, type=type(error).__name__)
            raise IdentityUnavailable('Slack identity lookup was unavailable') from None
        try:
            result = json.loads(raw.decode('utf-8'), object_pairs_hook=_object, parse_constant=_invalid_constant)
            if not isinstance(result, dict) or result.get('ok') is not True:
                raise ValueError('Slack lookup did not succeed')
        except (UnicodeError, ValueError, TypeError, RecursionError):
            await self._record('slack_identity_failure', call_id=call_id, type='InvalidResponse')
            raise IdentityUnavailable('Slack identity lookup returned an invalid response') from None
        return result

    async def __call__(self, request):
        principal, _ = await self._resolve(request, require_email=False)
        return principal

    async def resolve(self, request):
        """Return the principal and its confirmed Slack email."""
        return await self._resolve(request, require_email=True)

    async def resolve_chat(self, request):
        return await self._resolve(request, require_email=True, include_zone=True)

    async def _resolve(self, request, *, require_email, include_zone=False):
        if not isinstance(request, (SlackRequest,SlackInteraction)) or request.team_id != self.team_id:
            raise InvalidIngress('Slack request is from an unexpected workspace')
        try:
            slack_bound = self.principal is not None and self.principal.startswith('slack:')
            if slack_bound:
                if not principal_matches_slack(self.principal, request.team_id, request.user_id):
                    raise InvalidIngress('Slack account does not match the configured principal')
            user = await verify_slack_user(request, self, bot_id=self.bot_id)
            email = verified_slack_email(user) if require_email or not slack_bound else None
            if self.principal is not None and not slack_bound and email.casefold() != self.principal.casefold():
                raise InvalidIngress('Slack account does not match the configured verified principal')
            principal = self.principal if self.principal is not None else email.casefold()
        except InvalidIngress:
            await self._record('slack_identity_refused', event_id=request.event_id, user_id=request.user_id)
            raise
        await self._record('slack_identity_verified', event_id=request.event_id, user_id=request.user_id,
                           team_id=self.team_id, principal=principal)
        if include_zone:
            return principal, user.get('tz')
        return principal, email
