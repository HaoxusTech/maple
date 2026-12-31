"""Common Slack receipt types and the interim storage bridge."""

import hashlib
import inspect
import json
import re

from .cancellation import finish_on_cancel

SLACK_DELIVERY_ATTEMPTS = 4  # Initial attempt plus three retries.
UNCERTAIN_ANSWER='The answer may or may not have reached the agent. Check its state before retrying.'
UNCERTAIN_MODAL='The question form may or may not have opened. Check Slack before trying again.'


class ReceiptConflict(ValueError):
    """A repeated event ID carried a different Slack payload."""


class StaleAttempt(ValueError):
    """A confirmation does not match the current unconfirmed attempt."""


class RetryExhausted(StaleAttempt):
    """The original delivery and its permitted retries have been admitted."""


MAX_MESSAGE_ATTEMPTS = 4  # The original attempt plus at most three retries.


def message_identifier(sequence, *, legacy=False):
    """Render an existing durable receipt sequence as a user-message ID."""
    if type(sequence) is not int or sequence < 1:
        raise ValueError('A retained message sequence is required')
    return f'u-{sequence:05d}' if legacy else f'u-{sequence:04d}'


def check_private_message_ids(text, message_ids):
    """Keep internal routing references out of user-facing chat content."""
    if ('Internal follow-up:' in text or any(re.search(r'(?<![A-Za-z0-9])'+re.escape(message_id)+r'(?![0-9])',text)
                                            for message_id in message_ids)):
        raise ValueError('Chat reply contains an internal message ID')


def redact_private_message_ids(text, message_ids):
    """Omit confirmed routing IDs from a proposed public answer."""
    for message_id in message_ids:
        text = re.sub(r'\[Reply to:\s*'+re.escape(message_id)+r'\]',
                      '[detail omitted]', text)
        text = re.sub(r'(?<![A-Za-z0-9])'+re.escape(message_id)+r'(?![0-9])',
                      '[detail omitted]', text)
    return text


def possible_message_ids(text):
    """Extract bounded routing-shaped values for a user's receipt lookup."""
    return {value for value in re.findall(r'(?<![A-Za-z0-9])u-[0-9]{4,19}(?![0-9])',text)
            if 0<int(value[2:])<2**63}


def followup_correlation(event_id, observation_id=None):
    """Stable identifier for one private question about a retained message."""
    if not isinstance(event_id,str) or not event_id or len(event_id)>256:
        raise ValueError('A retained event ID is required')
    prefix='followup-'+hashlib.sha256(event_id.encode('utf-8','surrogatepass')).hexdigest()
    if observation_id is None: return prefix
    if not isinstance(observation_id,str) or not observation_id or len(observation_id)>256:
        raise ValueError('A retained observation ID is required')
    return prefix+'-'+hashlib.sha256(observation_id.encode('utf-8','surrogatepass')).hexdigest()[:32]


def is_followup_correlation(event_id, correlation):
    prefix=followup_correlation(event_id)
    if correlation==prefix: return True
    return (isinstance(correlation,str) and correlation.startswith(prefix+'-')
            and len(correlation)==len(prefix)+33
            and all(char in '0123456789abcdef' for char in correlation[-32:]))


def followup_turn(result):
    """Validate the native turn claim returned by an internal follow-up."""
    def valid(value):
        return isinstance(value,str) and 0<len(value)<=256 and not any(ord(c)<33 or ord(c)==127 for c in value)
    if not isinstance(result,dict): raise ValueError('Native result is invalid')
    start=result.get('turn'); start_id=start.get('id') if isinstance(start,dict) else None
    steer_id=result.get('turnId')
    if (('turn' in result)==('turnId' in result)) or valid(start_id)==valid(steer_id):
        raise ValueError('Native result has no unique turn claim')
    return start_id if valid(start_id) else steer_id


def question_outcome(event_id,attempt,status,reason):
    """Validate the immutable reason for a completed question interaction."""
    if (not isinstance(event_id,str) or not event_id.startswith(('interaction:action:','interaction:view:'))
            or type(attempt) is not int or attempt<1 or status not in ('expired','denied','rejected','refused','uncertain')
            or status in ('expired','denied') and not event_id.startswith('interaction:action:')
            or status in ('rejected','refused') and not event_id.startswith('interaction:view:')
            or not isinstance(reason,str) or not reason or len(reason)>1000000):
        raise ValueError('A valid question outcome and reason are required')
    try:
        if len(reason.encode('utf-8'))>1000000: raise ValueError
    except (UnicodeError,ValueError):
        raise ValueError('Question outcome reason is invalid') from None


def question_notice_outcome(event_id,attempt,result):
    """Require evidence that a question notice reached its verified thread."""
    from .slack_reply_contract import outcome_state
    if isinstance(result,dict) and result.get('decision') is True:
        if result.get('thread')!='confirmed' or result.get('fidelity')!='exact':
            raise ValueError('A confirmed exact question notice is required')
    state=outcome_state(event_id,attempt,result)
    return state,json.dumps(result,ensure_ascii=True,sort_keys=True,allow_nan=False,separators=(',',':')).encode()


def question_view_source(raw,*,interaction_id,view_id,worker_event_id,principal,user_id,team_id,bot_id,
                         channel,thread_ts,message_ts,request_id,view_sha256):
    """Validate a view binding against the exact retained click."""
    from .slack_ingress import canonical_principal, identifier, principal_matches_slack
    from .slack_interaction import extract_interaction
    interaction=extract_interaction(raw,team_id=team_id,bot_id=bot_id)
    if (interaction is None or interaction.kind!='block_actions' or interaction.event_id!=interaction_id
            or interaction.user_id!=user_id or canonical_principal(principal)!=principal
            or not principal_matches_slack(principal,team_id,user_id)
            or not isinstance(view_id,str) or not re.fullmatch(r'V[A-Z0-9]{1,31}',view_id)
            or not isinstance(view_sha256,str) or not re.fullmatch(r'[0-9a-f]{64}',view_sha256)
            or not isinstance(channel,str) or not re.fullmatch(r'D[A-Z0-9]{1,31}',channel)
            or not isinstance(user_id,str) or not re.fullmatch(r'[UW][A-Z0-9]{1,31}',user_id)):
        raise ValueError('Invalid confirmed question view source')
    for value in (worker_event_id,request_id):
        identifier(value)
        if len(value)>256: raise ValueError('Question view identifier is too long')
        try: value.encode('utf-8')
        except UnicodeError: raise ValueError('Question view identifier is invalid') from None
    for value in (thread_ts,message_ts):
        if not isinstance(value,str) or not re.fullmatch(r'[0-9]{1,20}\.[0-9]{1,20}',value):
            raise ValueError('Question view timestamp is invalid')
    def unique(pairs):
        value={}
        for key,item in pairs:
            if key in value: raise ValueError('Duplicate interaction field')
            value[key]=item
        return value
    def invalid(_): raise ValueError('Invalid interaction constant')
    try:
        payload=json.loads(raw,object_pairs_hook=unique,parse_constant=invalid)['payload']
        action=payload['actions'][0]; message=payload['message']
        if (action.get('type')!='button' or action.get('value')!=worker_event_id
                or payload['channel']['id']!=channel or message['ts']!=message_ts
                or message.get('thread_ts',thread_ts)!=thread_ts):
            raise ValueError
    except (KeyError,TypeError,ValueError):
        raise ValueError('Question view does not match its retained click') from None


def control_outcome(event_id,attempt,*,principal,operation,correlation,status,result):
    """Validate an observed control result while retaining its exact text bytes."""
    if (not isinstance(event_id,str) or not event_id or type(attempt) is not int or attempt<=0
            or not isinstance(principal,str) or not principal or operation not in ('clear','stop')
            or not isinstance(correlation,str) or not correlation or status not in ('completed','refused')
            or not isinstance(result,str)):
        raise ValueError('A control outcome and its provenance are required')
    return result.encode('utf-8','surrogatepass')


def control_reply_outcome(event_id, attempt, result):
    """Validate delivery evidence for the original control's destination."""
    from .slack_reply_contract import outcome_state
    if isinstance(result,dict) and result.get('decision') is True:
        if event_id.startswith('command:'):
            if result.get('thread')!='not_applicable':
                raise ValueError('A slash-command reply must be a top-level message')
            normalized={**result,'thread':'unconfirmed'}
        elif event_id.startswith('event:'):
            if result.get('thread')!='confirmed':
                raise ValueError('A threaded control reply requires confirmed thread evidence')
            normalized=result
        else:
            raise ValueError('A control reply needs a recognized source')
    else:
        normalized=result
    state=outcome_state(event_id,attempt,normalized)
    return state,json.dumps(result,ensure_ascii=True,sort_keys=True,allow_nan=False,separators=(',',':')).encode()


def payload_digest(raw):
    frame=json.loads(raw)
    canonical=json.dumps({'type':frame['type'],'payload':frame['payload']},
                         ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False)
    return hashlib.sha256(canonical.encode('utf-8')).hexdigest()


async def receipt_call(method, *args, **kwargs):
    result=method(*args,**kwargs)
    if inspect.isawaitable(result) and getattr(getattr(method,'__self__',None),'requires_native_sessions',False):
        return await finish_on_cancel(result)
    return await result if inspect.isawaitable(result) else result
