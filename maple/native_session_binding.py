"""Resolve request attribution from the trusted Slack-to-native-session mapping."""

import uuid

from .slack_ingress import slack_principal, verified_email


class NativeSessionUnbound(ValueError):
    """No native session has been bound to the verified identity yet."""


class NativeSessionBinding:
    """Confirm that one verified user's saved and running sessions still match."""

    def __init__(self,sessions,worker,*,principal,team_id,user_id):
        if (not callable(getattr(sessions,'lookup',None))
                or not callable(getattr(worker,'session_identity',None))
                or verified_email(principal).casefold()!=principal):
            raise ValueError('A verified principal and native session sources are required')
        slack_principal(team_id,user_id)
        self.sessions,self.worker=sessions,worker
        self.principal,self.team_id,self.user_id=principal,team_id,user_id

    async def saved(self):
        return await self.sessions.lookup(email=self.principal,team_id=self.team_id,user_id=self.user_id)

    async def __call__(self):
        stored=await self.saved()
        if stored is None: raise NativeSessionUnbound('A saved native session is required')
        observed=await self.worker.session_identity(uuid.uuid4().hex)
        if observed!=stored: raise ValueError('The running native session differs from its saved binding')
        return stored
