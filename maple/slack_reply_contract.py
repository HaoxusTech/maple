"""Shared Slack reply validation and provenance encoding."""

import base64
import hashlib
import json
import re

from .mediation import EffectNotApplied
from .slack_ingress import SlackRequest, extract, identifier
from .slack_presentation import limit_response, response_fits



class ReplyConflict(ValueError):
    """A worker event and destination were staged with different content."""


class StaleReplyAttempt(ValueError):
    """An outcome does not match the active attempt."""


class SlackRateLimited(EffectNotApplied):
    def __init__(self, headers):
        super().__init__("Slack rate limited the reply")
        self.delay = rate_limit_deadline(headers, 0) / 1_000_000_000


class PacingBusy(EffectNotApplied):
    """The shared Slack channel or method is not ready for another request."""


def chat_turn(event_id):
    """Name the work-message stream for an original Slack input."""
    return 'maple-chat:'+hashlib.sha256(identifier(event_id).encode('utf-8')).hexdigest()


def _encode(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, allow_nan=False, separators=(',', ':')).encode()


def prepare_reply(*, request, worker_event_id, event_ids, text, justification, worker_event_ids, team_id, bot_id,
                  stream=None,question=False,answered_event_ids=None,incomplete=False):
    """Validate and encode the immutable reply shared by both storage backends."""
    if (not isinstance(request,SlackRequest) or request.command is not None or type(question) is not bool
            or type(incomplete) is not bool
            or not isinstance(request.raw_envelope,bytes) or not isinstance(text,str) or not text
            or not isinstance(justification,bytes)
            or len(justification)>1024*1024 or not isinstance(event_ids,(tuple,list))
            or not 1<=len(event_ids)<1000):
        raise ValueError('Invalid prepared reply')
    if question and (stream is not None or worker_event_ids is not None or justification):
        raise ValueError('A question needs its own immutable source')
    if not response_fits(text):
        try: text, response_incomplete = limit_response(text)
        except UnicodeError: raise ValueError('Invalid prepared reply') from None
    else:
        response_incomplete = False
    if extract(request.raw_envelope,team_id=team_id,bot_id=bot_id)!=request:
        raise ValueError('Prepared reply does not match its retained Slack frame')
    event_id,channel,thread=identifier(request.event_id),identifier(request.channel_id),identifier(request.thread_ts)
    worker_event_id=identifier(worker_event_id); ids=[identifier(value) for value in event_ids]
    if (worker_event_id.startswith(('maple-chat:','maple-schedule:')) or len(worker_event_id)>256 or any(len(value)>256 for value in ids)
            or event_id not in ids or len(ids)!=len(set(ids))):
        raise ValueError('Prepared reply provenance is invalid')
    if isinstance(answered_event_ids,(list,tuple)):
        answered_event_ids=list(answered_event_ids)
    if worker_event_id.startswith('maple-notice:') or answered_event_ids==[]:
        raise ValueError('Reserved notice type')
    if answered_event_ids is not None:
        if (not isinstance(answered_event_ids,(list,tuple))
                or any(not isinstance(item,str) or item not in ids for item in answered_event_ids)
                or len(set(answered_event_ids))!=len(answered_event_ids)
                or not isinstance(stream,dict) or stream.get('kind')!='final' or question
                or not answered_event_ids):
            raise ValueError('Invalid answered message provenance')
    worker_ids=None
    if worker_event_ids is not None:
        if not isinstance(worker_event_ids,(tuple,list)) or not 2<=len(worker_event_ids)<=100:
            raise ValueError('Invalid worker observation batch')
        worker_ids=[identifier(value) for value in worker_event_ids]
        if (worker_ids[0]!=worker_event_id or len(set(worker_ids))!=len(worker_ids)
                or any(len(value)>256 for value in worker_ids)):
            raise ValueError('Invalid worker observation batch')
    value={'event_id':event_id,'team_id':request.team_id,'channel':channel,'thread_ts':thread,
        'raw_envelope_base64':base64.b64encode(request.raw_envelope).decode(),
        'worker_event_id':worker_event_id,'event_ids':ids,'text':text,
        'justification_base64':base64.b64encode(justification).decode()}
    if response_incomplete or incomplete: value['response_incomplete']=True
    if worker_ids is not None: value['worker_event_ids']=worker_ids
    if answered_event_ids is not None: value['answered_event_ids']=list(answered_event_ids)
    if question: value['question']=True
    if stream is not None:
        if (not isinstance(stream,dict) or set(stream)!={'turn_id','position','kind'}
                or not isinstance(stream['turn_id'],str) or not stream['turn_id']
                or len(stream['turn_id'])>256 or type(stream['position']) is not int
                or not 1<=stream['position']<2**63 or stream['kind'] not in ('progress','final')):
            raise ValueError('Invalid live reply provenance')
        identifier(stream['turn_id'])
        try: stream['turn_id'].encode('utf-8')
        except UnicodeError: raise ValueError('Invalid live reply turn identifier') from None
        value['stream']=dict(stream)
    return worker_event_id,channel,thread,_encode(value)


def outcome_state(job_id,attempt,result):
    """Reject outcomes that do not prove a delivery or a governed denial."""
    if (not isinstance(job_id,str) or not job_id or type(attempt) is not int or attempt<1
            or not isinstance(result,dict) or type(result.get('decision')) is not bool):
        raise ValueError('Invalid reply outcome')
    if result['decision']:
        if (set(result)!={'decision','delivered','ts','thread','fidelity','request_id'}
                or result.get('delivered') is not True or not isinstance(result.get('ts'),str)
                or not re.fullmatch(r'[0-9]+\.[0-9]+',result['ts'])
                or result.get('thread') not in ('confirmed','unconfirmed')
                or result.get('fidelity') not in ('exact','changed','truncated','unconfirmed','preview')
                or not isinstance(result.get('request_id'),str) or not result['request_id']):
            raise ValueError('Delivery was not confirmed')
        return 'delivered'
    if set(result)!={'decision','reason'} or not isinstance(result.get('reason'),str) or not result['reason']:
        raise ValueError('Denial reason is required')
    return 'denied'


def rate_limit_deadline(raw_headers, now):
    if not isinstance(raw_headers,(tuple,list)) or any(
            not isinstance(pair,tuple) or len(pair)!=2 or any(not isinstance(x,bytes) for x in pair)
            for pair in raw_headers): raise ValueError('Raw Slack headers required')
    values=[value.strip() for name,value in raw_headers if name.lower()==b'retry-after']
    maximum=2**63-1; deadlines=[]
    for value in values or [b'']:
        if value.isdigit():
            significant=value.lstrip(b'0') or b'0'
            deadlines.append(maximum if len(significant)>18 else
                             min(maximum,now+int(significant)*1_000_000_000))
        else: deadlines.append(min(maximum,now+60_000_000_000))
    return max(deadlines)
