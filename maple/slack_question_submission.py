"""Resolve a retained Slack modal submission to one native question answer."""

import base64
from dataclasses import dataclass, field
import json

from .audit_latch import AuditLatch
from .receipt_storage import receipt_call
from .slack_ingress import InvalidIngress
from .slack_interaction import extract_interaction
from .slack_question import matches_question_view, question_answers, question_content, question_view_digest
from .slack_reply_targets import resolve_targets
from .worker_transport import _json


class QuestionRejected(ValueError):
    """The immutable submission cannot be accepted; record its rejection."""


@dataclass(frozen=True)
class QuestionSubmission:
    interaction_id: str = field(repr=False)
    view_id: str
    worker_event_id: str
    principal: str
    user_id: str
    token: str = field(repr=False)
    answers: dict = field(repr=False)
    native_thread: str
    questions_json: bytes = field(repr=False)
    resolved_sequence: int | None = None


async def resolve_question_submission(row,receipts,inbox,outbox,verify,audit,*,principal,team_id,bot_id,
                                      recovery=False):
    """Validate a submission, including an uncertain one for read-only recovery."""
    if type(recovery) is not bool: raise ValueError('A valid submission mode is required')
    if (not isinstance(audit,AuditLatch) or getattr(inbox,'audit',None) is not audit
            or getattr(outbox,'audit',None) is not audit or getattr(verify,'audit',None) is not audit
            or getattr(inbox,'principal',None)!=principal or getattr(outbox,'principal',None)!=principal
            or getattr(verify,'principal',None)!=principal or getattr(outbox,'team_id',None)!=team_id
            or getattr(outbox,'bot_id',None)!=bot_id or not callable(verify)
            or not callable(getattr(receipts,'pending_interactions',None))
            or not callable(getattr(receipts,'question_view',None)) or not callable(getattr(inbox,'get',None))
            or not callable(getattr(inbox,'has_completion',None)) or not callable(getattr(outbox,'confirmed_reply',None))):
        raise ValueError('Shared trusted question submission dependencies are required')
    if (not isinstance(row,(tuple,list)) or len(row)!=5 or type(row[0]) is not int or not 1<=row[0]<2**63
            or row[2]!=('uncertain' if recovery else 'received') or type(row[3]) is not int
            or row[3]<(1 if recovery else 0) or not isinstance(row[4],bytes)):
        raise ValueError('A retained submission in the expected state is required')
    page=await receipt_call(receipts.pending_interactions,after=row[0]-1,limit=1)
    if len(page)!=1 or tuple(page[0])!=tuple(row): raise ValueError('Submission receipt is no longer current')
    interaction=extract_interaction(row[4],team_id=team_id,bot_id=bot_id)
    if interaction is None or interaction.event_id!=row[1] or interaction.kind!='view_submission':
        raise ValueError('Retained interaction is not a question submission')
    frame=_json(row[4])
    try:
        view=frame['payload']['view']; view_id=view['id']; event_id=view['private_metadata']
        values=view['state']['values']
    except (KeyError,TypeError):
        raise ValueError('Question submission is incomplete') from None
    binding=await receipt_call(receipts.question_view,view_id)
    if (not isinstance(binding,dict) or any(not isinstance(binding.get(key),str) or not binding[key] for key in
            ('view_id','worker_event_id','principal','user_id','channel','thread_ts','message_ts','view_sha256'))):
        raise ValueError('Question view binding is not yet available')
    if (binding.get('view_id')!=view_id or binding.get('worker_event_id')!=event_id or binding.get('principal')!=principal
            or binding.get('user_id')!=interaction.user_id):
        raise QuestionRejected('Question submission does not match a confirmed view')
    if await verify(interaction)!=principal: raise InvalidIngress('Question actor does not match the principal')
    event=await receipt_call(inbox.get,event_id)
    if not isinstance(event,dict) or event.get('id')!=event_id or not isinstance(event.get('event'),dict):
        raise ValueError('Retained question observation is unavailable')
    native=event['event']
    questions=native.get('prompt',{}).get('params',{}).get('questions',[])
    if isinstance(questions,list) and any(isinstance(q,dict) and q.get('id')=='maple_local_git_review' for q in questions):
        raise QuestionRejected('Review this change on GitHub; Slack approval is retired.')
    content=question_content(native,event_id)
    if question_view_digest(content['view'])!=binding.get('view_sha256'):
        raise ValueError('Confirmed view differs from the retained question')
    if not matches_question_view(view,content['view'],event_id,team_id):
        raise QuestionRejected('Submitted view differs from the confirmed question')
    if not recovery:
        completed=await receipt_call(inbox.has_completion,native['turn_id'])
        if completed is None: raise ValueError('Turn completion is indeterminate')
        if type(completed) is not bool: raise ValueError('Turn completion is invalid')
        if completed: raise QuestionRejected('Native question is no longer active')
    class SameActor:
        def __init__(self): self.audit=audit
        async def __call__(self,request):
            if request.user_id!=interaction.user_id: raise InvalidIngress('Question actor differs from the source')
            return principal
    targets=await resolve_targets(receipts,event,audit,SameActor(),principal=principal,team_id=team_id,bot_id=bot_id)
    matches=[target for target in targets if target.request.channel_id==binding.get('channel')
             and target.request.thread_ts==binding.get('thread_ts')]
    if len(matches)!=1: raise ValueError('Confirmed question target is unavailable')
    target=matches[0]
    saved=await outbox.confirmed_reply(event_id,binding['channel'],binding['thread_ts'])
    if saved is None: raise ValueError('Confirmed question post is unavailable')
    prepared=saved['payload']; outcome=saved['result']
    if (prepared.get('question') is not True or prepared.get('worker_event_id')!=event_id
            or prepared.get('text')!=content['text'] or prepared.get('event_ids')!=list(target.event_ids)
            or base64.b64decode(prepared['raw_envelope_base64'],validate=True)!=target.request.raw_envelope
            or outcome.get('ts')!=binding.get('message_ts') or outcome.get('thread')!='confirmed'):
        raise ValueError('Confirmed question post no longer matches its source')
    try: answers=question_answers(native,event_id,values)
    except ValueError as error: raise QuestionRejected(str(error)) from error
    params=native['prompt']['params']
    questions_json=json.dumps(params['questions'],ensure_ascii=True,allow_nan=False,
                              sort_keys=True,separators=(',',':')).encode()
    sequence=None
    if not recovery:
        sequence=await audit.record('slack_question_submission_resolved',json.dumps({'interaction_id':interaction.event_id,
            'view_id':view_id,'worker_event_id':event_id,'principal':principal,'user_id':interaction.user_id,
            'native_thread':params['threadId'],'questions':params['questions'],'answers':answers},
            ensure_ascii=True,allow_nan=False).encode())
    return QuestionSubmission(interaction.event_id,view_id,event_id,principal,interaction.user_id,
                              native['prompt']['token'],answers,params['threadId'],questions_json,sequence)
