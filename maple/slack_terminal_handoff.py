"""Verify a Slack Work Object click and present a one-use terminal pane.

The caller must supply frames from its authenticated Slack Socket Mode client.
The actual Slack request and response are encrypted in trusted audit storage;
the reviewed request binds their non-secret fields and credential digests.
"""

import asyncio
import base64
import hashlib
import json
import re
import secrets
from urllib.parse import urlsplit

import aiohttp
from nacl.secret import SecretBox

from .mediation import EffectNotApplied, Mediator, _native_session_id
from .slack_ingress import InvalidIngress, identifier, canonical_principal
from .slack_interaction import SlackInteraction
from .terminal_grants import TerminalGrants
from .worker_transport import _json


_SLACK_ENDPOINT='https://slack.com/api/entity.presentDetails'
_MAX_RESPONSE=256*1024


def _encoded(value):
    return json.dumps(value,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()


def _origin(value):
    try:
        parsed=urlsplit(value)
        if (parsed.scheme!='https' or not parsed.hostname or parsed.username is not None
                or parsed.password is not None or parsed.path not in ('','/') or parsed.query or parsed.fragment
                or not parsed.netloc.isascii() or any(ord(c)<33 or ord(c)==127 for c in parsed.netloc)):
            raise ValueError
        parsed.port
        return 'https://'+parsed.netloc
    except (TypeError,ValueError):
        raise ValueError('An HTTPS terminal origin is required') from None


def terminal_entity(origin,session_id,*,grant=None):
    """Build public card metadata, optionally adding a private preview grant."""
    origin=_origin(origin)
    if not isinstance(session_id,str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}',session_id):
        raise ValueError('A bounded terminal session ID is required')
    if grant is not None and (not isinstance(grant,str) or not re.fullmatch(r'[A-Za-z0-9_-]{43}',grant)):
        raise ValueError('Invalid terminal grant')
    url=origin+'/terminal/'+session_id
    preview={'is_supported':True,'mime_type':'application/vnd.slack-embed'}
    if grant is not None: preview['preview_url']=url+'#'+grant
    return {'entity_type':'slack#/entities/file','url':url,
            'external_ref':{'id':session_id,'type':'maple-session'},
            'entity_payload':{'attributes':{'title':{'text':'Live session'},'product_name':'Maple',
                                            'full_size_preview':preview},'fields':{}}}


def extract_details(raw,*,team_id,session_id,origin):
    """Select only a click for the configured private Slack session."""
    if not isinstance(raw,bytes) or len(raw)>1024*1024: raise InvalidIngress('Invalid Slack event')
    try:
        frame=_json(raw)
        if not isinstance(frame,dict) or frame.get('type')!='events_api': return None
        payload=frame['payload']; event=payload['event']
        if not isinstance(event,dict) or event.get('type')!='entity_details_requested': return None
        entity=terminal_entity(origin,session_id)
        if (payload['team_id']!=team_id or event['external_ref']!=entity['external_ref']
                or event['entity_url']!=entity['url'] or not re.fullmatch(r'D[A-Z0-9]{1,31}',event['channel'])):
            raise InvalidIngress('Slack terminal event does not match the configured session')
        envelope=identifier(frame['envelope_id']); event_id=identifier(payload['event_id'])
        user=identifier(event['user']); trigger=identifier(event['trigger_id'])
        if (len(envelope)>200 or len(event_id)>200 or len(trigger)>256
                or not re.fullmatch(r'[UW][A-Z0-9]{1,31}',user)):
            raise InvalidIngress('Invalid Slack terminal event')
        return SlackInteraction(envelope,'terminal:'+event_id,team_id,user,'terminal_details',raw),trigger
    except (KeyError,TypeError,ValueError,UnicodeError):
        raise InvalidIngress('Malformed Slack terminal event') from None


class _PresentExecutor:
    def __init__(self,audit,*,key,token,endpoint,intent,body,grants,grant,subject,
                 native_session_id,session_resolver):
        self.audit,self.box,self.token,self.endpoint=audit,SecretBox(key),token,endpoint
        self.key_id=hashlib.sha256(key).hexdigest()
        self.intent,self.body=intent,body
        self.grants,self.grant,self.subject=grants,grant,subject
        self.native_session_id,self.session_resolver=native_session_id,session_resolver

    async def _sealed(self,kind,request_id,raw,**fields):
        kind = kind.replace('terminal_details', self.grants.purpose + '_details')
        await self.audit.record(kind,_encoded({'request_id':request_id,
            'key_id':self.key_id,
            'sha256':hashlib.sha256(raw).hexdigest(),
            'sealed_base64':base64.b64encode(self.box.encrypt(raw)).decode(),**fields}))

    async def execute(self,material):
        if (material.bound.request!=self.intent or material.bound.principal!=self.subject['principal']
                or material.native_session_id!=self.native_session_id):
            raise ValueError('Terminal details differ from the reviewed request')
        if self.session_resolver is not None:
            try:
                async with asyncio.timeout(15): current=await self.session_resolver()
                if current!=self.native_session_id: raise ValueError('Native session changed')
            except asyncio.CancelledError:
                raise
            except Exception:
                raise EffectNotApplied('Native session is unavailable or changed') from None
        await self._sealed('terminal_details_http_request',material.request_id,self.body)
        # Review binds the token digest; its usable lifetime begins at delivery.
        if self.grant is not None:
            await self.grants.issue(**self.subject,token=self.grant)
        async with aiohttp.ClientSession(trust_env=False,timeout=aiohttp.ClientTimeout(total=20)) as client:
            async with client.post(self.endpoint,data=self.body,allow_redirects=False,
                    headers={'Authorization':'Bearer '+self.token,'Content-Type':'application/json'}) as response:
                chunks=[]; size=0
                try:
                    async for chunk in response.content.iter_chunked(65536):
                        size+=len(chunk)
                        if size>_MAX_RESPONSE: raise ValueError('Slack response exceeded the limit')
                        chunks.append(chunk)
                except BaseException:
                    await self._sealed('terminal_details_http_response_partial',material.request_id,
                                       b''.join(chunks),status=response.status)
                    raise
                raw=b''.join(chunks)
                await self._sealed('terminal_details_http_response',material.request_id,raw,status=response.status)
                if response.status!=200: raise ValueError('Slack details response was not confirmed')
        value=_json(raw)
        if not isinstance(value,dict) or value.get('ok') is not True:
            raise ValueError('Slack details response was not confirmed')
        return b'{"ok":true}'


class SlackTerminalHandoff:
    """Issue and present a grant only after Slack identity and review succeed."""

    def __init__(self,audit,identity,rules_loader,checkbox,grants,*,principal,team_id,session_id,origin,
                 bot_token,audit_key,endpoint=_SLACK_ENDPOINT,allow_loopback_fixture=False,
                 native_session_id=None,session_resolver=None):
        try:
            parsed=urlsplit(endpoint)
            parsed.port
            principal=canonical_principal(principal)
            native_session_id=_native_session_id(native_session_id)
        except (TypeError,ValueError):
            raise ValueError('Trusted Slack terminal dependencies are required') from None
        fixture=parsed.scheme=='http' and parsed.hostname in ('127.0.0.1','::1') and parsed.path=='/api/entity.presentDetails'
        if (not callable(getattr(audit,'record',None)) or getattr(identity,'audit',None) is not audit
                or not callable(identity) or getattr(identity,'team_id',None)!=team_id
                or getattr(identity,'principal',None)!=principal
                or getattr(rules_loader,'audit',None) is not audit
                or not callable(getattr(rules_loader,'load_current',None))
                or not callable(getattr(checkbox,'review',None)) or getattr(checkbox,'audit',audit) is not audit
                or not isinstance(team_id,str) or not re.fullmatch(r'T[A-Z0-9]{1,31}',team_id)
                or not isinstance(grants,TerminalGrants) or grants.audit is not audit
                or not isinstance(bot_token,str) or not re.fullmatch(r'xoxb-[A-Za-z0-9-]+',bot_token)
                or not isinstance(audit_key,bytes) or len(audit_key)!=SecretBox.KEY_SIZE
                or (native_session_id is None)!=(session_resolver is None)
                or session_resolver is not None and not callable(session_resolver)
                or type(allow_loopback_fixture) is not bool or parsed.query or parsed.fragment
                or parsed.username is not None or parsed.password is not None
                or not (endpoint==_SLACK_ENDPOINT or allow_loopback_fixture and fixture)):
            raise ValueError('Trusted Slack terminal dependencies are required')
        self.audit,self.identity,self.rules_loader,self.checkbox,self.grants=(audit,identity,rules_loader,checkbox,grants)
        self.principal,self.team_id,self.session_id,self.origin=principal,team_id,session_id,_origin(origin)
        terminal_entity(self.origin,self.session_id)
        self.bot_token,self.audit_key,self.endpoint=bot_token,audit_key,endpoint
        self.native_session_id,self.session_resolver=native_session_id,session_resolver

    async def handle(self,raw):
        selected=extract_details(raw,team_id=self.team_id,session_id=self.session_id,origin=self.origin)
        if selected is None: return False
        interaction,trigger=selected
        if await self.identity(interaction)!=self.principal: raise InvalidIngress('Slack principal mismatch')
        grant=secrets.token_urlsafe(32)
        accepted=False
        try:
            public=terminal_entity(self.origin,self.session_id)
            body=_encoded({'trigger_id':trigger,'metadata':terminal_entity(self.origin,self.session_id,grant=grant)})
            intent=_encoded({'method':'POST','destination':self.endpoint,'event_id':interaction.event_id,
                'team_id':self.team_id,'user_id':interaction.user_id,'session_id':self.session_id,
                'trigger_sha256':hashlib.sha256(trigger.encode()).hexdigest(),
                'grant_sha256':hashlib.sha256(grant.encode()).hexdigest(),'metadata':public})
            executor=_PresentExecutor(self.audit,key=self.audit_key,token=self.bot_token,endpoint=self.endpoint,
                intent=intent,body=body,grants=self.grants,grant=grant,
                subject={'principal':self.principal,'team_id':self.team_id,'user_id':interaction.user_id,
                         'session_id':self.session_id},native_session_id=self.native_session_id,
                session_resolver=self.session_resolver)
            result=await Mediator(self.audit,self.rules_loader,self.checkbox,executor,
                                  native_session_id=self.native_session_id).handle(
                principal=self.principal,request=intent)
            accepted=result.decision is True
            return accepted
        finally:
            if not accepted: await self.grants.revoke(grant)


class SlackTerminalEvents:
    """Supervise bounded terminal events after their Socket Mode ACK."""

    def __init__(self,handoff):
        if not isinstance(handoff,SlackTerminalHandoff): raise ValueError('Trusted terminal handoff required')
        self.handoff,self.audit=handoff,handoff.audit
        self.queue=asyncio.Queue(maxsize=32)

    async def offer(self,raw):
        try:
            selected=extract_details(raw,team_id=self.handoff.team_id,session_id=self.handoff.session_id,
                                     origin=self.handoff.origin)
        except InvalidIngress:
            await self.audit.record('terminal_event_refused',b'{}')
            return
        if selected is None: return
        try: self.queue.put_nowait(raw)
        except asyncio.QueueFull:
            await self.audit.record('terminal_event_dropped',b'{"reason":"queue_full"}')

    async def run(self):
        while True:
            raw=await self.queue.get()
            try:
                await self.handoff.handle(raw)
            except Exception as error:
                await self.audit.record('terminal_event_failed',_encoded({'type':type(error).__name__}))
            finally:
                self.queue.task_done()
