"""Govern one Slack thread reply using trusted ingress context.

The caller must bind the request to an authenticated principal. This component is not an outbound queue,
stream publisher, deployed audit plane, or complete Slack service.
"""

import asyncio
import base64
import json
import re
import uuid
from urllib.parse import urlsplit

import aiohttp

from .scheduled_actions import scheduled_send, timing

from .audit_latch import AuditLatch
from .mediation import EffectNotApplied, EffectUncertain, Mediator, ReviewUnavailable
from .slack_ingress import SlackRequest, control_operation, identifier
from .slack_question import question_content, question_delivery
from .slack_question_notice_source import QuestionNotice
from .slack_reply_contract import SlackRateLimited
from .slack_reply_limits import HTTP_TIMEOUT_SECONDS, UPDATE_TEXT_BYTE_LIMIT
from .slack_presentation import (MAX_VISIBLE_CHARS, needs_safe_fallback, prefix_within, reply_preview,
                                 safe_preview, suffix_within, visible_length)
from .slack_terminal_handoff import terminal_entity

_LIMIT = 1024 * 1024
_OPTIONS = {'parse':'none','mrkdwn':False,'unfurl_links':False,'unfurl_media':False,'unfurl_app_links':False}
_UPDATE_OPTIONS = {'parse':'none','as_user':True}






def _b64(raw): return base64.b64encode(raw).decode('ascii')


def _unique(pairs):
    result = {}
    for key,value in pairs:
        if key in result: raise ValueError('duplicate JSON key')
        result[key]=value
    return result


def _invalid(_): raise ValueError('invalid JSON constant')




def _rich_text_parts(elements):
    if not isinstance(elements,list): return None
    plain=[]; aliases=[]; emoji=False
    for item in elements:
        if not isinstance(item,dict): return None
        if item.get('type')=='text' and set(item)=={'type','text'} and isinstance(item['text'],str):
            plain.append(item['text']); aliases.append(item['text'])
        elif item.get('type')=='emoji' and set(item) in ({'type','name','unicode'},
                                                       {'type','name','unicode','skin_tone'}):
            name,code=item['name'],item['unicode']
            if (not isinstance(name,str) or re.fullmatch(r'[a-z0-9_+\-]+(?:::skin-tone-[2-6])?',name) is None
                    or not isinstance(code,str) or re.fullmatch(r'[0-9a-f]{1,6}(?:-[0-9a-f]{1,6})*',code) is None):
                return None
            points=[int(value,16) for value in code.split('-')]
            if any(value>0x10ffff or 0xd800<=value<=0xdfff for value in points): return None
            if '::skin-tone-' in name and 0x1f3f9+int(name[-1]) not in points: return None
            if 'skin_tone' in item:
                tone=item['skin_tone']
                if (type(tone) is not int or not 2<=tone<=6 or '::skin-tone-' in name
                        or 0x1f3f9+tone not in points): return None
                name+='::skin-tone-'+str(tone)
            plain.append(''.join(chr(value) for value in points)); aliases.append(':'+name+':'); emoji=True
        else:
            return None
    return ''.join(plain),''.join(aliases),emoji


def _answer_parts(message):
    """Read the single returned rich-text answer section."""
    blocks = message.get('blocks') if isinstance(message,dict) else None
    if not isinstance(blocks,list) or len(blocks)!=1 or not isinstance(blocks[0],dict): return None
    block=blocks[0]; sections=block.get('elements')
    if (block.get('type')!='rich_text' or set(block)-{'type','block_id','elements'}
            or not isinstance(sections,list) or len(sections)!=1 or not isinstance(sections[0],dict)):
        return None
    section=sections[0]
    if section.get('type')!='rich_text_section' or set(section)!={'type','elements'}: return None
    return _rich_text_parts(section['elements'])


def _emoji_alias_matches(message, expected, observed, *, require_emoji=True):
    """Verify a returned rich-text section and its equivalent fallback text."""
    parts=_answer_parts(message)
    return (parts is not None and (parts[2] or not require_emoji) and parts[0]==expected
            and isinstance(observed,str) and parts[1] in (observed,_unescape_slack_text(observed)))


def _explicit_answer_matches(message, expected, fallback):
    """Confirm both a bounded fallback and the complete displayed answer."""
    if not isinstance(message,dict) or not isinstance(message.get('text'),str): return False
    if message['text']!=fallback and _unescape_slack_text(message['text'])!=fallback: return False
    parts=_answer_parts(message)
    return parts is not None and parts[0]==expected


def _unescape_slack_text(text):
    return text.replace('&lt;','<').replace('&gt;','>').replace('&amp;','&')








def _question_blocks_confirmed(expected,message,fallback):
    """Confirm question text, Slack's fallback and the single reviewed button."""
    blocks=message.get('blocks') if isinstance(message,dict) else None
    if not isinstance(blocks,list) or len(blocks)!=len(expected): return False
    plain=[]; aliases=[]
    def text_matches(actual,wanted):
        return (isinstance(actual,dict) and set(actual)<={'type','text','emoji'}
                and actual.get('type')==wanted['type'] and actual.get('text')==wanted['text']
                and ('emoji' not in actual or type(actual['emoji']) is bool))
    for actual,wanted in zip(blocks,expected):
        if not isinstance(actual,dict) or actual.get('type')!=wanted['type']: return False
        if wanted['type']=='rich_text':
            elements=actual.get('elements')
            if (set(actual)-{'type','elements','block_id'} or not isinstance(elements,list) or len(elements)!=1
                    or not isinstance(elements[0],dict) or set(elements[0])!={'type','elements'}
                    or elements[0].get('type')!='rich_text_section'):
                return False
            parts=_rich_text_parts(elements[0]['elements'])
            source=wanted['elements'][0]['elements'][0]['text']
            if parts is None or parts[0]!=source: return False
            plain.append(source); aliases.append(parts[1])
        else:
            if wanted['type']!='actions': return False
            if set(actual)-{'type','elements','block_id'}: return False
            elements=actual.get('elements')
            if not isinstance(elements,list) or len(elements)!=1: return False
            button=elements[0]; target=wanted['elements'][0]
            if (not isinstance(button,dict) or set(button)!={'type','text','action_id','value'}
                    or button['type']!=target['type'] or button['action_id']!=target['action_id']
                    or button['value']!=target['value'] or not text_matches(button['text'],target['text'])):
                return False
    observed=message.get('text')
    if fallback!='\n\n'.join(plain) or not isinstance(observed,str): return False
    expected_fallback='\n\n'.join(aliases)
    return any(value in (expected_fallback,expected_fallback.replace('\n',' '))
               for value in (observed,_unescape_slack_text(observed)))


async def _record(audit, kind, **fields):
    await audit.record(kind,json.dumps(fields,ensure_ascii=True,allow_nan=False).encode())


class _ReplyExecutor:
    def __init__(self, audit, endpoint, token, event_id, team_id, channel, thread, ingress_id, provenance, rate_limiter,
                 anchor=None,blocks=None,metadata=None,auto_fallback=False,view_report=None):
        self.audit,self.endpoint,self.token=audit,endpoint,token
        self.event_id,self.team_id,self.channel,self.thread=event_id,team_id,channel,thread
        self.ingress_id,self.provenance,self.rate_limiter=ingress_id,provenance,rate_limiter
        self.anchor=anchor
        self.blocks=blocks
        self.metadata=metadata
        self.view_report=view_report
        self.auto_fallback=auto_fallback
    async def execute(self, material):
        operation=json.loads(material.bound.request.decode('utf-8'),object_pairs_hook=_unique,parse_constant=_invalid)
        fields={'method','destination','event_id','team_id','channel','thread_ts','ingress_id','options','provenance'}
        if not self.auto_fallback: fields.add('text')
        if self.anchor is not None: fields.add('anchor')
        if self.blocks is not None: fields.add('blocks')
        if self.metadata is not None: fields.add('metadata')
        if self.view_report is not None: fields.add('view_report')
        options=_UPDATE_OPTIONS if self.anchor is not None else _OPTIONS
        if (not isinstance(operation,dict) or set(operation)!=fields
                or operation['method']!='POST' or operation['destination']!=self.endpoint or operation['event_id']!=self.event_id
                or operation['team_id']!=self.team_id or operation['channel']!=self.channel
                or operation['thread_ts']!=self.thread or operation['ingress_id']!=self.ingress_id
                or operation['provenance']!=self.provenance
                or operation.get('view_report')!=self.view_report
                or (self.anchor is not None and operation['anchor']!=self.anchor)
                or (self.blocks is not None and operation['blocks']!=self.blocks)
                or (self.metadata is not None and operation['metadata']!=self.metadata)
                or json.dumps(operation['options'],sort_keys=True)!=json.dumps(options,sort_keys=True)
                or (not self.auto_fallback and not isinstance(operation['text'],str))):
            raise ValueError('Reviewed Slack reply does not match trusted context')
        target=({'ts':self.anchor['ts']} if self.anchor is not None else
                {} if self.thread is None else {'thread_ts':self.thread})
        payload=json.dumps({'channel':self.channel,**target,
                            **({'text':operation['text']} if not self.auto_fallback else {}),**options,
                            **({'blocks':self.blocks} if self.blocks is not None else {}),
                            **({'metadata':self.metadata} if self.metadata is not None else {})},
                           ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()
        if self.rate_limiter is not None:
            pacing={'spacing':5} if self.anchor is not None else {}
            await self.rate_limiter.pace_channel(self.channel,starting=True,**pacing)
        try:
            return await self._send(material,payload)
        finally:
            if self.rate_limiter is not None:
                await self.rate_limiter.pace_channel(self.channel,starting=False,**pacing)

    async def _send(self,material,payload):
        request_id=material.request_id
        await _record(self.audit,'slack_reply_http_request',request_id=request_id,ingress_id=self.ingress_id,
                      destination=self.endpoint,
                      method='POST',content_type='application/json',raw_base64=_b64(payload))
        async with aiohttp.ClientSession(trust_env=False,auto_decompress=False,
                                         timeout=aiohttp.ClientTimeout(total=HTTP_TIMEOUT_SECONDS)) as session:
            if scheduled_send.get() is not None:
                timing("http_post", sequence=scheduled_send.get())
            async with session.post(self.endpoint,data=payload,
                    headers={'Authorization':'Bearer '+self.token,'Content-Type':'application/json',
                             'Accept-Encoding':'identity'},allow_redirects=False) as response:
                if response.status==429 and self.rate_limiter is not None:
                    if self.anchor is None: await self.rate_limiter.observe_rate_limit(response.raw_headers)
                    else: await self.rate_limiter.observe_rate_limit(response.raw_headers,method='chat.update')
                chunks,size=[],0
                try:
                    async for chunk in response.content.iter_chunked(65536):
                        chunks.append(chunk); size+=len(chunk)
                        if size>=_LIMIT: raise ValueError('Slack reply response exceeded limit')
                except BaseException:
                    await _record(self.audit,'slack_reply_http_response_partial',request_id=request_id,
                                  status=response.status,raw_base64=_b64(b''.join(chunks)))
                    raise
                raw=b''.join(chunks)
                await _record(self.audit,'slack_reply_http_response',request_id=request_id,status=response.status,
                              raw_headers_base64=[[_b64(n),_b64(v)] for n,v in response.raw_headers],raw_base64=_b64(raw))
                if response.status==429 and self.rate_limiter is not None:
                    raise SlackRateLimited(response.raw_headers)
                if response.status!=200: raise ValueError('Slack reply response was not confirmed')
        try:
            result=json.loads(raw.decode('utf-8'),object_pairs_hook=_unique,parse_constant=_invalid)
            if not isinstance(result,dict) or type(result.get('ok')) is not bool: raise ValueError
            if result['ok'] and (result.get('channel')!=self.channel or not isinstance(result.get('ts'),str)
                                 or not re.fullmatch(r'[0-9]+\.[0-9]+',result['ts'])): raise ValueError
            if result['ok'] and self.anchor is not None and result['ts']!=self.anchor['ts']: raise ValueError
            message=result.get('message')
            if result['ok'] and isinstance(message,dict) and 'thread_ts' in message:
                expected=self.thread if self.thread is not None else result['ts']
                if message['thread_ts']!=expected: raise ValueError
            if not result['ok'] and (not isinstance(result.get('error'),str)
                                     or not re.fullmatch(r'[a-z0-9_]{1,128}',result['error'])): raise ValueError
            if not result['ok']:
                raise ValueError('Slack did not confirm delivery')
        except (ValueError,TypeError,UnicodeError,RecursionError):
            raise ValueError('Slack reply response was invalid') from None
        return raw


class SlackReply:
    """Post or update a reviewed reply to the original trusted Slack thread."""

    def __init__(self, audit, rules_loader, checkbox, *, team_id, token,
                 endpoint='https://slack.com/api/chat.postMessage',allow_loopback_fixture=False,rate_limiter=None,
                 markdown=False,terminal_origin=None,terminal_session_id=None):
        url=urlsplit(endpoint); fixture=url.scheme=='http' and url.hostname in ('127.0.0.1','::1')
        if (not isinstance(audit,AuditLatch) or getattr(rules_loader,'audit',None) is not audit
                or not callable(getattr(rules_loader,'load_current',None))
                or not callable(getattr(checkbox,'review',None)) or getattr(checkbox,'audit',audit) is not audit
                or not isinstance(team_id,str) or not re.fullmatch(r'T[A-Z0-9]{1,31}',team_id)
                or not isinstance(token,str) or not re.fullmatch(r'xoxb-[A-Za-z0-9-]+',token)
                or type(markdown) is not bool
                or (rate_limiter is not None and (getattr(rate_limiter,'audit',None) is not audit
                    or getattr(rate_limiter,'team_id',None)!=team_id
                    or not callable(getattr(rate_limiter,'observe_rate_limit',None))
                    or not callable(getattr(rate_limiter,'pace_channel',None))))
                or url.username is not None or url.password is not None or url.query or url.fragment
                or not (endpoint=='https://slack.com/api/chat.postMessage' or
                        (allow_loopback_fixture and fixture and url.path=='/api/chat.postMessage'))):
            raise ValueError('Invalid trusted Slack reply configuration')
        self.audit,self.rules_loader,self.checkbox=audit,rules_loader,checkbox
        self.team_id,self.token,self.endpoint,self.rate_limiter=team_id,token,endpoint,rate_limiter
        self.markdown=markdown
        if (terminal_origin is None)!=(terminal_session_id is None):
            raise ValueError('Terminal origin and session must be configured together')
        self.terminal_metadata=({'entities':[terminal_entity(terminal_origin,terminal_session_id)]}
                                if terminal_origin is not None else None)

    async def post(self, *, request, principal, text, justification=b'', provenance=None, markdown=False,
                   review_native_session_id=None,view=None):
        """Review and post; an unconfirmed attempt raises EffectUncertain.

        The trusted caller must resolve `request` from the original retained
        receipt and verify it belongs to `principal`; neither is agent supplied.
        """
        return await self._deliver(request=request,principal=principal,text=text,justification=justification,
                                   provenance=provenance,anchor=None,markdown=markdown,
                                   review_native_session_id=review_native_session_id,view=view)

    async def post_control(self,*,request,principal,text,attempt,correlation,status,historical_dm=False):
        """Post a reviewed control result to its verified direct-message destination.

        The trusted caller must verify the retained receipt and exact outcome.
        """
        if (not isinstance(request,SlackRequest) or type(historical_dm) is not bool
                or historical_dm!=(request.command is None)):
            raise ValueError('A slash event or a verified historical DM result is required')
        provenance={'control_event_id':request.event_id,
                    'attempt':attempt,'correlation':correlation,'status':status}
        return await self._deliver(request=request,principal=principal,text=text,justification=b'',
                                   provenance=provenance,anchor=None,control=True)

    async def post_question(self,*,request,principal,event,worker_event_id,event_ids):
        """Review and post one retained native question to a verified thread.

        The trusted caller must revalidate the retained prompt and turn bindings.
        """
        content=question_content(event,worker_event_id)
        provenance={'worker_event_id':worker_event_id,'event_ids':event_ids}
        return await self._deliver(request=request,principal=principal,text=content['text'],justification=b'',
                                   provenance=provenance,anchor=None,question_blocks=content['blocks'])

    async def post_question_unavailable(self,*,request,principal,event,worker_event_id,event_ids):
        """Review an explanation for a retained prompt that Slack cannot show."""
        content,unsupported=question_delivery(event,worker_event_id)
        if not unsupported: raise ValueError('A prompt unsupported in Slack is required')
        result=await self._deliver(request=request,principal=principal,text=content['text'],justification=b'',
            provenance={'worker_event_id':worker_event_id,'event_ids':event_ids},anchor=None)
        if result.get('decision') is True and (result.get('thread')!='confirmed' or result.get('fidelity')!='exact'):
            raise EffectUncertain('Unsupported-question notice was not confirmed')
        return result

    async def post_question_notice(self,*,notice,principal):
        """Review a notice whose source and destination were verified by the caller."""
        if not isinstance(notice,QuestionNotice): raise ValueError('A verified question notice is required')
        labels={'expired':'The question form expired before it could be opened.',
                'denied':'The question form was not approved.',
                'rejected':'The answer could not be accepted.',
                'refused':'The agent could not accept the answer.',
                'uncertain':'The question interaction could not be confirmed.'}
        if notice.status not in labels: raise ValueError('Invalid question notice status')
        prefix=labels[notice.status]+'\nReason: '
        reason=notice.reason
        suffix='\n[The full reason is retained in the audit record.]'
        if visible_length(prefix+reason)>MAX_VISIBLE_CHARS:
            reason=prefix_within(reason,MAX_VISIBLE_CHARS-visible_length(prefix+suffix))+suffix
        text=prefix+reason
        provenance={'worker_event_id':notice.worker_event_id,'event_ids':notice.event_ids,
                    'question_interaction_id':notice.interaction_id,'outcome_attempt':notice.attempt,
                    'outcome_status':notice.status}
        return await self._deliver(request=notice.request,principal=principal,text=text,justification=b'',
                                   provenance=provenance,anchor=None)

    async def update(self, *, request, principal, text, anchor, justification=b'', provenance=None, markdown=False,
                     review_native_session_id=None):
        """Update a confirmed, trusted earlier post; the caller must verify its stored provenance."""
        if anchor is None: raise ValueError('A confirmed reply anchor is required')
        return await self._deliver(request=request,principal=principal,text=text,justification=justification,
                                   provenance=provenance,anchor=anchor,markdown=markdown,
                                   review_native_session_id=review_native_session_id)

    async def _deliver(self, *, request, principal, text, justification, provenance, anchor,control=False,
                       question_blocks=None,markdown=False,review_native_session_id=None,view=None):
        if (not isinstance(request,SlackRequest) or request.team_id!=self.team_id
                or not isinstance(principal,str) or not principal or not isinstance(text,str) or not text
                or not isinstance(justification,bytes) or type(markdown) is not bool
                or markdown and (control or question_blocks is not None)):
            raise ValueError('Invalid trusted Slack reply input')
        if markdown and not self.markdown:
            raise ValueError('Markdown reply is not enabled')
        event_id,channel=identifier(request.event_id),identifier(request.channel_id)
        if control:
            if (not re.fullmatch(r'D[A-Z0-9]+',channel) or anchor is not None
                    or request.command is not None and
                    (request.thread_ts is not None or control_operation(request) is None)):
                raise ValueError('A supported direct-message control is required')
            try: text.encode('utf-8')
            except UnicodeError: raise ValueError('Control reply must be valid UTF-8') from None
            thread=identifier(request.thread_ts) if request.command is None else None
        else:
            if request.command is not None: raise ValueError('A Slack message is required')
            thread=identifier(request.thread_ts)
        if anchor is not None:
            if (not isinstance(anchor,dict) or set(anchor)!={'event_id','channel','thread_ts','ts','request_id','thread'}
                    or anchor['event_id']!=event_id or anchor['channel']!=channel or anchor['thread_ts']!=thread
                    or anchor['thread']!='confirmed'
                    or not isinstance(anchor['ts'],str) or not re.fullmatch(r'[0-9]+\.[0-9]+',anchor['ts'])
                    or len(anchor['ts'])>64 or not isinstance(anchor['request_id'],str)
                    or not anchor['request_id'] or len(anchor['request_id'])>256):
                raise ValueError('A confirmed reply anchor matching the trusted thread is required')
            identifier(anchor['request_id'])
            anchor=dict(anchor)
        if control:
            if (not isinstance(provenance,dict) or set(provenance)!={'control_event_id','attempt','correlation','status'}
                    or provenance['control_event_id']!=event_id or type(provenance['attempt']) is not int
                    or provenance['attempt']<=0 or provenance['status'] not in ('completed','refused')):
                raise ValueError('Invalid control outcome provenance')
            identifier(provenance['correlation'])
            if len(provenance['correlation'])>256: raise ValueError('Invalid control outcome provenance')
            provenance=dict(provenance)
        elif isinstance(provenance, dict) and set(provenance) == {"chat_source_event_id"}:
            if provenance["chat_source_event_id"] != event_id or anchor is not None or not thread:
                raise ValueError("Invalid chat reply receipt")
        elif provenance is not None:
            if (not isinstance(provenance,dict) or set(provenance) not in ({'worker_event_id','event_ids'},
                    {'worker_event_id','event_ids','worker_event_ids'},
                    {'worker_event_id','event_ids','question_interaction_id','outcome_attempt','outcome_status'})
                    or not isinstance(provenance['event_ids'],(list,tuple))
                    or not 1<=len(provenance['event_ids'])<1000):
                raise ValueError('Invalid reply provenance')
            worker_event_id=identifier(provenance['worker_event_id'])
            event_ids=[identifier(value) for value in provenance['event_ids']]
            if (len(worker_event_id)>256 or any(len(value)>256 for value in event_ids)
                    or event_id not in event_ids or len(set(event_ids))!=len(event_ids)):
                raise ValueError('Reply provenance does not match the retained request')
            normalized={'worker_event_id':worker_event_id,'event_ids':event_ids}
            if 'question_interaction_id' in provenance:
                interaction=identifier(provenance['question_interaction_id'])
                if (len(interaction)>256 or type(provenance['outcome_attempt']) is not int
                        or provenance['outcome_attempt']<1
                        or provenance['outcome_status'] not in ('expired','denied','rejected','refused','uncertain')):
                    raise ValueError('Invalid question notice provenance')
                normalized.update(question_interaction_id=interaction,outcome_attempt=provenance['outcome_attempt'],
                                  outcome_status=provenance['outcome_status'])
            if 'worker_event_ids' in provenance:
                raw_ids=provenance['worker_event_ids']
                if not isinstance(raw_ids,(tuple,list)) or not 2<=len(raw_ids)<=100:
                    raise ValueError('Invalid worker observation batch')
                worker_ids=[identifier(value) for value in raw_ids]
                if (worker_ids[0]!=worker_event_id or len(set(worker_ids))!=len(worker_ids)
                        or any(len(value)>256 for value in worker_ids)):
                    raise ValueError('Invalid worker observation batch')
                normalized['worker_event_ids']=worker_ids
            provenance=normalized
        explicit_answer=False
        shortened=False
        if question_blocks is None:
            text,shortened=reply_preview(text)
            if shortened: markdown=False
        ingress_id=str(uuid.uuid4())
        ingress={'ingress_id':ingress_id,'event_id':event_id,'principal':principal,'text':text,
                 'justification_base64':_b64(justification),'provenance':provenance}
        blocks=question_blocks if question_blocks is not None else (
            [{'type':'markdown','text':text}] if markdown and len(text)<=12000 else None)
        auto_fallback=False
        answer_text=text
        if question_blocks is None and not shortened and needs_safe_fallback(text):
            # Bound the notification fallback without dropping emoji from the
            # visible answer when Slack expands them into longer aliases.
            blocks=[{'type':'rich_text','elements':[{'type':'rich_text_section',
                'elements':[{'type':'text','text':text}]}]}]
            text=' '.join(safe_preview(text,' [Some characters are omitted from this notification.]')
                          .splitlines()).replace('\t',' ').strip()
            explicit_answer=True
        elif anchor is not None and (len(text.encode('utf-8'))>UPDATE_TEXT_BYTE_LIMIT or not text.isascii()):
            # Slack can expand Unicode emoji into longer aliases in its text
            # field. Rich text avoids estimating the size of that expansion.
            blocks=[{'type':'rich_text','elements':[{'type':'rich_text_section',
                'elements':[{'type':'text','text':text}]}]}]
            auto_fallback=True
        ingress['text']=text
        if auto_fallback: ingress['fallback']='slack_generated'
        metadata=self.terminal_metadata if anchor is None and not control and question_blocks is None else None
        if view is not None:
            if metadata or not thread or control or anchor or question_blocks or shortened:
                raise ValueError("Incompatible view delivery")
            metadata = {"entities": [view.entity]}
        if blocks is not None: ingress['blocks']=blocks
        if metadata is not None: ingress['metadata']=metadata
        if anchor is not None: ingress['anchor']=anchor
        endpoint=self.endpoint if anchor is None else self.endpoint.removesuffix('chat.postMessage')+'chat.update'
        options=_OPTIONS if anchor is None else _UPDATE_OPTIONS
        body={'method':'POST','destination':endpoint,'event_id':event_id,'team_id':self.team_id,
              'channel':channel,'thread_ts':thread,'ingress_id':ingress_id,'options':options,
              'provenance':provenance}
        if not auto_fallback: body['text']=text
        if anchor is not None: body['anchor']=anchor
        if blocks is not None: body['blocks']=blocks
        if metadata is not None: body['metadata']=metadata
        # Review the exact snapshot served by InkBox. Only public card metadata goes to Slack.
        if view is not None: body['view_report']=view.report
        operation=json.dumps(body,
                             ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()
        executor=_ReplyExecutor(self.audit,endpoint,self.token,event_id,self.team_id,channel,thread,ingress_id,
                                provenance,self.rate_limiter,anchor=anchor,blocks=blocks,metadata=metadata,
                                auto_fallback=auto_fallback,view_report=view.report if view else None)
        await _record(self.audit,'slack_reply_ingress',**ingress)
        result=await Mediator(self.audit,self.rules_loader,self.checkbox,executor,
                                  review_native_session_id=review_native_session_id).handle(
                principal=principal,request=operation,justification=justification)
        if not result.decision:
            if result.retryable: raise ReviewUnavailable(result.reason)
            return {'decision':False,'reason':result.reason}
        outcome=json.loads(result.output.decode('utf-8'),object_pairs_hook=_unique,parse_constant=_invalid)
        message=outcome.get('message')
        observed=message.get('text',outcome.get('text')) if isinstance(message,dict) else outcome.get('text')
        metadata=outcome.get('response_metadata')
        warnings=metadata.get('warnings',[]) if isinstance(metadata,dict) else []
        normalized=_unescape_slack_text(observed) if isinstance(observed,str) else None
        escaped=(not auto_fallback and blocks is None and observed!=text and normalized==text)
        emoji_alias=(not auto_fallback and observed!=text and
                     _emoji_alias_matches(message,text,observed))
        generated=(explicit_answer and _explicit_answer_matches(message,answer_text,text)
                       or auto_fallback and isinstance(observed,str) and _emoji_alias_matches(
                           message,text,observed,require_emoji=False))
        question_confirmed=(question_blocks is not None and _question_blocks_confirmed(question_blocks,message,text))
        fidelity=('truncated' if isinstance(warnings,list) and 'message_truncated' in warnings else
                  'exact' if question_confirmed or generated or not auto_fallback and not explicit_answer
                  and (observed==text or escaped or emoji_alias) else
                  'changed' if isinstance(observed,str) else 'unconfirmed')
        if shortened and fidelity=='exact': fidelity='preview'
        thread_status=('not_applicable' if thread is None else
                       'confirmed' if anchor is not None or isinstance(message,dict) and
                       message.get('thread_ts')==thread else 'unconfirmed')
        if question_blocks is not None and (thread_status!='confirmed' or fidelity!='exact'
                                             or not question_confirmed):
            try:
                await _record(self.audit,'slack_question_unconfirmed',request_id=result.request_id,
                              ingress_id=ingress_id,timestamp=outcome['ts'])
            except asyncio.CancelledError:
                raise
            except Exception:
                raise EffectUncertain('Slack question outcome could not be audited') from None
            raise EffectUncertain('Slack question content or thread was not confirmed')
        try:
            await _record(self.audit,'slack_reply_outcome',request_id=result.request_id,ingress_id=ingress_id,
                          timestamp=outcome['ts'],thread=thread_status,fidelity=fidelity,
                          **({'comparison':'slack_explicit_answer' if explicit_answer else
                             'slack_generated_answer'}
                             if generated and fidelity=='exact' else
                             {'comparison':'slack_control_escape'} if escaped and fidelity=='exact' else
                             {'comparison':'slack_emoji_alias'} if emoji_alias and fidelity=='exact' else {}))
        except asyncio.CancelledError:
            raise
        except Exception:
            raise EffectUncertain('Slack reply outcome could not be audited') from None
        return {'decision':True,'delivered':True,'ts':outcome['ts'],'thread':thread_status,
                'fidelity':fidelity,'request_id':result.request_id}
