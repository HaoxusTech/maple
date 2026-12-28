"""Resolve a retained question outcome to its verified original Slack thread."""

import base64
from dataclasses import dataclass, field

from .audit_latch import AuditLatch
from .receipt_storage import receipt_call
from .slack_ingress import InvalidIngress, identifier
from .slack_interaction import extract_interaction
from .slack_question import retained_question_text
from .slack_reply_targets import resolve_targets
from .worker_transport import _json


@dataclass(frozen=True)
class QuestionNotice:
    interaction_id: str = field(repr=False)
    attempt: int
    status: str
    reason: str = field(repr=False)
    worker_event_id: str
    request: object = field(repr=False)
    event_ids: tuple


async def resolve_question_notice(row,receipts,inbox,outbox,verify,audit,*,principal,team_id,bot_id):
    """Recheck the immutable outcome, verified actor, and exact confirmed post."""
    if (not isinstance(audit,AuditLatch) or getattr(inbox,'audit',None) is not audit
            or getattr(outbox,'audit',None) is not audit or getattr(verify,'audit',None) is not audit
            or getattr(inbox,'principal',None)!=principal or getattr(outbox,'principal',None)!=principal
            or getattr(verify,'principal',None)!=principal or getattr(outbox,'team_id',None)!=team_id
            or getattr(outbox,'bot_id',None)!=bot_id or not callable(verify)
            or not callable(getattr(receipts,'pending_question_notices',None))
            or not callable(getattr(receipts,'question_view',None)) or not callable(getattr(inbox,'get',None))
            or not callable(getattr(outbox,'confirmed_reply',None))):
        raise ValueError('Shared trusted question notice dependencies are required')
    if (not isinstance(row,dict) or set(row)!={'sequence','interaction_id','attempt','status','reason','raw_frame'}
            or type(row['sequence']) is not int or not 1<=row['sequence']<2**63
            or type(row['attempt']) is not int or row['attempt']<1 or not isinstance(row['reason'],str)
            or not row['reason'] or not isinstance(row['raw_frame'],bytes)
            or row['status'] not in ('expired','denied','rejected','refused','uncertain')):
        raise ValueError('A retained question outcome is required')
    page=await receipt_call(receipts.pending_question_notices,after=row['sequence']-1,limit=1)
    if len(page)!=1 or page[0]!=row: raise ValueError('Question outcome is no longer pending')
    interaction=extract_interaction(row['raw_frame'],team_id=team_id,bot_id=bot_id)
    if interaction is None or interaction.event_id!=row['interaction_id']:
        raise ValueError('Question interaction differs from its retained outcome')
    if await verify(interaction)!=principal: raise InvalidIngress('Question actor does not match the principal')
    payload=_json(row['raw_frame'])['payload']
    try:
        if interaction.kind=='block_actions' and row['status'] in ('expired','denied','uncertain'):
            action=payload['actions'][0]
            if action.get('type')!='button': raise ValueError
            event_id=identifier(action['value']); channel=identifier(payload['channel']['id'])
            message=payload['message']; message_ts=message['ts']; thread=message.get('thread_ts')
        elif interaction.kind=='view_submission' and row['status'] in ('rejected','refused','uncertain'):
            binding=await receipt_call(receipts.question_view,payload['view']['id'])
            if not isinstance(binding,dict): raise ValueError('Question view binding is unavailable')
            if binding.get('principal')!=principal or binding.get('user_id')!=interaction.user_id:
                raise InvalidIngress('Question actor differs from the confirmed view')
            event_id=binding['worker_event_id']; channel=binding['channel']
            message_ts=binding['message_ts']; thread=binding['thread_ts']
        else: raise ValueError
    except (KeyError,TypeError): raise ValueError('Question outcome source is incomplete') from None
    event=await receipt_call(inbox.get,event_id)
    if not isinstance(event,dict) or event.get('id')!=event_id or not isinstance(event.get('event'),dict):
        raise ValueError('Question observation is unavailable')
    original_text=retained_question_text(event['event'],event_id)
    class SameActor:
        def __init__(self): self.audit=audit
        async def __call__(self,request):
            if request.user_id!=interaction.user_id: raise InvalidIngress('Question actor differs from the source')
            return principal
    targets=await resolve_targets(receipts,event,audit,SameActor(),principal=principal,team_id=team_id,bot_id=bot_id)
    matches=[]
    for target in targets:
        if target.request.channel_id!=channel or thread is not None and target.request.thread_ts!=thread: continue
        saved=await outbox.confirmed_reply(event_id,channel,target.request.thread_ts)
        if saved is None: continue
        prepared=saved['payload']; result=saved['result']
        if (prepared.get('question') is True and prepared.get('worker_event_id')==event_id
                and prepared.get('text')==original_text and prepared.get('event_ids')==list(target.event_ids)
                and base64.b64decode(prepared['raw_envelope_base64'],validate=True)==target.request.raw_envelope
                and result.get('ts')==message_ts and result.get('thread')=='confirmed'):
            matches.append(target)
    if len(matches)!=1: raise ValueError('Question outcome does not match a confirmed post')
    target=matches[0]
    return QuestionNotice(row['interaction_id'],row['attempt'],row['status'],row['reason'],event_id,
                          target.request,tuple(target.event_ids))
