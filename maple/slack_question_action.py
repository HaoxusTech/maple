"""Resolve a retained Slack question click to a confirmed question post."""

import base64
from dataclasses import dataclass, field
import json
import re

from .audit_latch import AuditLatch
from .receipt_storage import receipt_call
from .slack_ingress import InvalidIngress, identifier
from .slack_interaction import extract_interaction
from .slack_question import question_content
from .slack_reply_targets import resolve_targets
from .worker_transport import _json


@dataclass(frozen=True)
class QuestionAction:
    interaction_id: str = field(repr=False)
    worker_event_id: str
    channel: str
    thread_ts: str
    message_ts: str
    principal: str
    user_id: str
    trigger_id: str = field(repr=False)
    view: dict = field(repr=False)


async def resolve_question_action(row,receipts,inbox,outbox,verify,audit,*,principal,team_id,bot_id):
    """Revalidate one unattempted interaction and its exact confirmed post.

    This does not claim the interaction or open a modal. A caller must claim
    the still-current receipt, enforce Slack's trigger deadline and review the
    external operation before using the returned trigger.
    """
    if (not isinstance(audit,AuditLatch) or getattr(inbox,'audit',None) is not audit
            or getattr(outbox,'audit',None) is not audit or getattr(verify,'audit',None) is not audit
            or getattr(inbox,'principal',None)!=principal or getattr(outbox,'principal',None)!=principal
            or getattr(verify,'principal',None)!=principal or getattr(outbox,'team_id',None)!=team_id
            or getattr(outbox,'bot_id',None)!=bot_id or not callable(verify)
            or not callable(getattr(receipts,'pending_interactions',None))
            or not callable(getattr(inbox,'get',None)) or not callable(getattr(inbox,'has_completion',None))
            or not callable(getattr(outbox,'confirmed_reply',None))):
        raise ValueError('Shared trusted question action dependencies are required')
    if (not isinstance(row,(tuple,list)) or len(row)!=5 or type(row[0]) is not int or not 1<=row[0]<2**63
            or row[2]!='received' or type(row[3]) is not int or row[3]!=0 or not isinstance(row[4],bytes)):
        raise ValueError('An unattempted retained interaction is required')
    page=await receipt_call(receipts.pending_interactions,after=row[0]-1,limit=1)
    if len(page)!=1 or tuple(page[0])!=tuple(row): raise ValueError('Interaction receipt is no longer current')
    interaction=extract_interaction(row[4],team_id=team_id,bot_id=bot_id)
    if interaction is None or interaction.event_id!=row[1] or interaction.kind!='block_actions':
        raise ValueError('Retained interaction is not a question click')
    frame=_json(row[4]); payload=frame['payload']; action=payload['actions'][0]
    try:
        if action.get('type')!='button': raise ValueError
        event_id=identifier(action['value'])
        event_id.encode('utf-8')
        channel=identifier(payload['channel']['id']); message=payload['message']
        timestamp=message['ts']; thread=message.get('thread_ts')
        trigger=identifier(payload['trigger_id'])
        if (len(event_id)>256 or not re.fullmatch(r'D[A-Z0-9]{1,31}',channel)
                or not isinstance(timestamp,str) or not re.fullmatch(r'[0-9]{1,20}\.[0-9]{1,20}',timestamp)
                or thread is not None and (not isinstance(thread,str)
                                           or not re.fullmatch(r'[0-9]{1,20}\.[0-9]{1,20}',thread))):
            raise ValueError
    except (KeyError,TypeError,ValueError,UnicodeError):
        raise ValueError('Question click has an invalid source') from None
    if await verify(interaction)!=principal: raise InvalidIngress('Question actor does not match the principal')
    event=await receipt_call(inbox.get,event_id)
    if not isinstance(event,dict) or event.get('id')!=event_id or not isinstance(event.get('event'),dict):
        raise ValueError('Retained question observation is unavailable')
    native=event['event']; content=question_content(native,event_id)
    completed=await receipt_call(inbox.has_completion,native['turn_id'])
    if completed is None: raise ValueError('Turn completion is indeterminate')
    if type(completed) is not bool or completed: raise ValueError('Native question is no longer active')
    class SameActor:
        def __init__(self): self.audit=audit
        async def __call__(self,request):
            if request.user_id!=interaction.user_id: raise InvalidIngress('Question actor differs from the source')
            return principal
    targets=await resolve_targets(receipts,event,audit,SameActor(),principal=principal,team_id=team_id,bot_id=bot_id)
    matched=[]
    for target in targets:
        if target.request.channel_id!=channel or thread is not None and target.request.thread_ts!=thread: continue
        saved=await outbox.confirmed_reply(event_id,channel,target.request.thread_ts)
        if saved is None: continue
        prepared=saved['payload']; outcome=saved['result']
        if (prepared.get('question') is not True or prepared.get('worker_event_id')!=event_id
                or prepared.get('text')!=content['text'] or prepared.get('event_ids')!=list(target.event_ids)
                or base64.b64decode(prepared['raw_envelope_base64'],validate=True)!=target.request.raw_envelope
                or outcome.get('ts')!=timestamp or outcome.get('thread')!='confirmed'):
            continue
        matched.append(target)
    if len(matched)!=1: raise ValueError('Question click does not match a confirmed post')
    target=matched[0]
    await audit.record('slack_question_action_resolved',json.dumps({'interaction_id':interaction.event_id,
        'worker_event_id':event_id,'channel':channel,'thread_ts':target.request.thread_ts,'message_ts':timestamp,
        'principal':principal,'user_id':interaction.user_id},ensure_ascii=True,allow_nan=False).encode())
    return QuestionAction(interaction.event_id,event_id,channel,target.request.thread_ts,timestamp,principal,
                          interaction.user_id,trigger,content['view'])
