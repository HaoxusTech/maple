"""Route Slack terminal cards to the verified person's existing native worker."""

import asyncio
import json
import re
import uuid
from urllib.parse import urlsplit

from aiohttp import web
from nacl.secret import SecretBox

from .agent import UncertainDelivery
from .local_terminal_connection import LocalTerminalConnection
from .slack_ingress import InvalidIngress
from .slack_terminal_handoff import SlackTerminalHandoff, extract_details, terminal_entity
from .terminal_grants import TerminalGrants
from .terminal_web import SlackTerminalPane, terminal_asset, terminal_headers
from .worker_transport import _json


class SharedSlackTerminal:
    """Use the existing one-use pane and handoff for each shared Slack user."""

    def __init__(self,audit,identity,sessions,delivery,checkbox,*,team_id,origin,bot_token,audit_key,
                 endpoint='https://slack.com/api/entity.presentDetails',allow_loopback_fixture=False):
        try:
            parsed=urlsplit(endpoint); parsed.port
        except (TypeError,ValueError):
            raise ValueError('Invalid shared terminal endpoint') from None
        fixture=(parsed.scheme=='http' and parsed.hostname in ('127.0.0.1','::1')
                 and parsed.path=='/api/entity.presentDetails')
        if (getattr(identity,'audit',None) is not audit or getattr(delivery,'audit',None) is not audit
                or getattr(delivery,'identity',None) is not identity or getattr(delivery,'native_sessions',None) is not sessions
                or getattr(checkbox,'audit',None) is not audit or getattr(identity,'team_id',None)!=team_id
                or not callable(getattr(delivery,'terminal_delivery',None))
                or not isinstance(bot_token,str) or not re.fullmatch(r'xoxb-[A-Za-z0-9-]+',bot_token)
                or not isinstance(audit_key,bytes) or len(audit_key)!=SecretBox.KEY_SIZE
                or type(allow_loopback_fixture) is not bool or parsed.username is not None
                or parsed.password is not None or parsed.query or parsed.fragment
                or not (endpoint=='https://slack.com/api/entity.presentDetails' or allow_loopback_fixture and fixture)):
            raise ValueError('A shared Slack identity, delivery, session mapping and audit are required')
        terminal_entity(origin,'U0')
        self.audit,self.identity,self.sessions,self.delivery,self.checkbox=audit,identity,sessions,delivery,checkbox
        self.team_id,self.origin,self.bot_token,self.audit_key=team_id,origin,bot_token,audit_key
        self.headers=terminal_headers(origin)
        self.endpoint,self.allow_loopback_fixture=endpoint,allow_loopback_fixture
        self.grants=TerminalGrants(audit)
        self.panes={}; self.tasks=set(); self.failed=asyncio.Event(); self.error=None

    def routes(self,app):
        app.router.add_get('/terminal/{session_id}',self.page)
        app.router.add_get('/terminal-assets/{name}',self.asset)
        app.router.add_get('/terminal-ws/{session_id}',self.socket)

    def _pane(self,request):
        entry=self.panes.get(request.match_info['session_id'])
        if entry is None: raise web.HTTPNotFound()
        return entry[1]

    async def page(self,request): return await self._pane(request).page(request)
    async def asset(self,request): return await terminal_asset(request,self.headers)
    async def socket(self,request): return await self._pane(request).socket(request)

    async def offer(self,raw):
        """Accept authenticated Socket Mode frames without delaying other users."""
        try:
            frame=_json(raw)
            if not isinstance(frame,dict) or frame.get('type')!='events_api': return
            event=frame.get('payload',{}).get('event',{})
            if not isinstance(event,dict) or event.get('type')!='entity_details_requested': return
            selected=extract_details(raw,team_id=self.team_id,session_id=event.get('user'),origin=self.origin)
            if selected is None: return
        except (InvalidIngress,TypeError,ValueError,AttributeError):
            await self.audit.record('shared_terminal_event_refused',b'{}')
            return
        if len(self.tasks)>=32:
            await self.audit.record('shared_terminal_event_dropped',b'{"reason":"capacity"}')
            return
        task=asyncio.create_task(self._handle(raw,selected[0]))
        self.tasks.add(task)
        task.add_done_callback(self._finished)

    def _finished(self,task):
        self.tasks.discard(task)
        if not task.cancelled() and task.exception() is not None:
            self.error=task.exception(); self.failed.set()

    async def _handle(self,raw,interaction):
        try:
            principal,email=await self.identity.resolve(interaction)
            thread=await self.sessions.lookup(email=email,team_id=self.team_id,user_id=interaction.user_id)
            if thread is None: raise InvalidIngress('No saved native session exists')
            async with asyncio.timeout(15):
                delivery=await self.delivery.terminal_delivery(interaction)
                if delivery.principal!=principal: raise InvalidIngress('Terminal principal changed')
                while True:
                    try:
                        actual=await delivery.worker.session_identity(uuid.uuid4().hex)
                        break
                    except UncertainDelivery:
                        if getattr(self.audit,'failed',False) or delivery.failed: raise
                        # Reading identity has no external effect and may be retried
                        # while the saved worker opens its socket after restart.
                        await asyncio.sleep(.25)
            if actual!=thread: raise InvalidIngress('Native session differs from the saved binding')
            async def current_session():
                saved=await self.sessions.lookup(email=email,team_id=self.team_id,user_id=interaction.user_id)
                if saved!=thread: raise ValueError('Saved native session changed')
                actual=await delivery.worker.session_identity(uuid.uuid4().hex)
                if actual!=saved: raise ValueError('Worker native session changed')
                return saved
            entry=self.panes.get(interaction.user_id)
            if entry is None or entry[0] is not delivery or entry[1].expected_session!=thread:
                terminal=LocalTerminalConnection(delivery.worker,self.audit,principal=principal,
                                                 peer_uid=delivery.worker.peer_uid,delivery=delivery)
                pane=SlackTerminalPane(terminal,self.grants,session_id=interaction.user_id,
                                       public_origin=self.origin,expected_session=thread)
                self.panes[interaction.user_id]=(delivery,pane)
            handoff=SlackTerminalHandoff(self.audit,delivery.verify,self.checkbox,self.checkbox,self.grants,
                principal=principal,team_id=self.team_id,session_id=interaction.user_id,origin=self.origin,
                bot_token=self.bot_token,audit_key=self.audit_key,endpoint=self.endpoint,
                allow_loopback_fixture=self.allow_loopback_fixture,native_session_id=thread,
                session_resolver=current_session)
            await handoff.handle(raw)
        except asyncio.CancelledError:
            raise
        except Exception as error:
            await self.audit.record('shared_terminal_event_failed',json.dumps({
                'user_id':interaction.user_id,'type':type(error).__name__},ensure_ascii=True).encode())

    async def watch(self):
        await self.failed.wait()
        raise RuntimeError('Shared terminal event handling failed') from self.error

    async def close(self):
        tasks=list(self.tasks)
        for task in tasks: task.cancel()
        results=await asyncio.gather(*tasks,return_exceptions=True)
        failures=[item for item in results if isinstance(item,Exception)]
        if failures: raise RuntimeError('Shared terminal cleanup failed') from failures[0]
