"""Issue one-use pane grants to already verified Slack principals.

The caller must verify the Slack interaction and authorize the session before
issuing a grant. This in-memory store belongs to one trusted service process;
restart invalidates its outstanding grants.
"""

import asyncio
import hashlib
import json
import re
import secrets
import time
from dataclasses import dataclass

from .slack_ingress import canonical_principal, identifier, principal_matches_slack


_TOKEN = re.compile(r'[A-Za-z0-9_-]{43}\Z')


@dataclass(frozen=True)
class PanePrincipal:
    principal: str
    team_id: str
    user_id: str
    session_id: str


TerminalPrincipal = PanePrincipal


class PaneGrants:
    """Bounded, atomically consumed opaque grants. Each purpose has a separate store."""

    purpose = "view"

    def __init__(self,audit,*,lifetime=30,capacity=128):
        timed = type(lifetime) is int and 1 <= lifetime <= 120
        if (not callable(getattr(audit,'record',None))
                or not (timed or (self.purpose == "view" and lifetime is None))
                or type(capacity) is not int or not 1<=capacity<=4096):
            raise ValueError('A trusted audit, bounded lifetime and capacity are required')
        self.audit,self.lifetime,self.capacity=audit,lifetime,capacity
        self.lock=asyncio.Lock()
        self.grants={}

    async def _record(self,kind,**fields):
        await self.audit.record(kind,json.dumps(fields,ensure_ascii=True,separators=(',',':')).encode())

    async def issue(self,*,principal,team_id,user_id,session_id,token=None):
        """Activate a trusted random token after verifying the person and session."""
        principal=canonical_principal(principal)
        team_id,user_id,session_id=(identifier(value) for value in (team_id,user_id,session_id))
        if (not re.fullmatch(r'T[A-Z0-9]{1,31}',team_id)
                or not re.fullmatch(r'[UW][A-Z0-9]{1,31}',user_id)
                or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}',session_id)
                or not principal_matches_slack(principal,team_id,user_id)):
            raise ValueError('A verified Slack user and bounded session are required')
        subject=PanePrincipal(principal,team_id,user_id,session_id)
        if token is None: token=secrets.token_urlsafe(32)
        if not isinstance(token,str) or not _TOKEN.fullmatch(token):
            raise ValueError('Pane grant is invalid')
        async with self.lock:
            now=time.monotonic()
            self.grants={key:value for key,value in self.grants.items() if value[1] is None or value[1]>now}
            if len(self.grants)>=self.capacity: raise RuntimeError('Pane grant capacity is exhausted')
            digest=hashlib.sha256(token.encode('ascii')).hexdigest()
            if digest in self.grants: raise RuntimeError('Pane grant collision')
            await self._record(f'{self.purpose}_grant_issued',grant_id=digest,principal=principal,
                               team_id=team_id,user_id=user_id,session_id=session_id,lifetime=self.lifetime)
            self.grants[digest]=(subject,time.monotonic()+self.lifetime if self.lifetime else None)
            return token

    async def consume(self,token,*,session_id):
        """Consume a matching grant before returning its authorized principal."""
        if not isinstance(token,str) or not _TOKEN.fullmatch(token):
            await self._record(f'{self.purpose}_grant_refused',grant_id=None,reason='invalid_format')
            raise ValueError('Pane grant is invalid or expired')
        if not isinstance(session_id,str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}',session_id):
            await self._record(f'{self.purpose}_grant_refused',grant_id=None,reason='invalid_session')
            raise ValueError('Pane grant is invalid or expired')
        digest=hashlib.sha256(token.encode('ascii')).hexdigest()
        async with self.lock:
            grant=self.grants.pop(digest,None)
            if grant is None or (grant[1] is not None and grant[1]<=time.monotonic()) or grant[0].session_id!=session_id:
                await self._record(f'{self.purpose}_grant_refused',grant_id=digest,session_id=session_id)
                raise ValueError('Pane grant is invalid or expired')
            subject=grant[0]
            await self._record(f'{self.purpose}_grant_consumed',grant_id=digest,principal=subject.principal,
                               team_id=subject.team_id,user_id=subject.user_id,session_id=subject.session_id)
            return subject

    async def revoke_session(self, session_id):
        """Discard any unused link when its card closes or Slack requests a replacement."""
        async with self.lock:
            for key, (subject, _) in list(self.grants.items()):
                if subject.session_id == session_id:
                    del self.grants[key]
                    await self._record(f"{self.purpose}_grant_revoked", grant_id=key, existed=True)

    async def revoke(self,token):
        """Invalidate an unexposed or uncertain grant without recording its value."""
        if not isinstance(token,str) or not _TOKEN.fullmatch(token):
            raise ValueError('Pane grant is invalid')
        digest=hashlib.sha256(token.encode('ascii')).hexdigest()
        async with self.lock:
            existed=self.grants.pop(digest,None) is not None
            await self._record(f'{self.purpose}_grant_revoked',grant_id=digest,existed=existed)
            return existed


class TerminalGrants(PaneGrants):
    purpose = "terminal"
