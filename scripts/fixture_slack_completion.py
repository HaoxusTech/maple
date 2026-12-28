"""Helpers for a single synthetic Slack-to-worker fixture journey."""

import json


STEERING_TARGETS = {'123.45': ('event:one','25'), '123.46': ('event:two','156')}


def steering_answer_matches(thread, text):
    """Compare the complete answer, allowing only simple presentation markup."""
    if thread not in STEERING_TARGETS or not isinstance(text,str):
        return False
    expected=STEERING_TARGETS[thread][1]
    return text.strip() in (expected,'*'+expected+'*','**'+expected+'**','`'+expected+'`')


def steering_completed(events, replies, visible, reply_markers, premature):
    """Match both confirmed final outbox replies to their visible Slack threads."""
    if premature: raise ValueError('Completion reaction preceded the correct visible answer')
    if not events or not replies: return None
    states=[(row['worker_event_id'],reply_state(row['state'],superseded=row['superseded'],
                                               effect_uncertain=row['effect_uncertain'])) for row in replies]
    if not _settled(events,states): return None
    done={envelope['event'].get('turn_id') for envelope,_ in events
          if envelope['event'].get('type')=='turn/completed' and envelope['event'].get('status')=='completed'
          and isinstance(envelope['event'].get('turn_id'),str) and envelope['event']['turn_id']}
    final_ids={envelope['id'] for envelope,_ in events if envelope['event'].get('type')=='final_answer'
               and isinstance(envelope['event'].get('text'),str) and envelope['event']['text']
               and envelope['event'].get('turn_id') in done}
    finals={}
    for row in replies:
        if (row['state']!='delivered' or row['superseded'] or row['effect_uncertain'] or row['outcome'] is None
                or row['worker_event_id'] not in final_ids):
            continue
        payload=json.loads(bytes(row['payload'])); thread=payload.get('thread_ts')
        outcome=json.loads(bytes(row['outcome']))
        if (thread in STEERING_TARGETS and (payload.get('stream') or {}).get('kind')=='final'
                and payload.get('event_ids')==[STEERING_TARGETS[thread][0]]
                and outcome.get('thread')=='confirmed' and outcome.get('fidelity')=='exact'
                and steering_answer_matches(thread,payload['text'])
                and any(item['thread_ts']==thread and item['text']==payload['text']
                        for item in visible[:reply_markers.get(thread,0)])):
            finals[thread]=payload['text']
    return finals if set(finals)==set(STEERING_TARGETS) and set(reply_markers)==set(STEERING_TARGETS) else None


def reply_state(state, *, superseded, effect_uncertain):
    """Do not hide an uncertain effect when a later update is superseded."""
    if type(superseded) is not bool or type(effect_uncertain) is not bool:
        raise ValueError('Invalid synthetic reply state')
    if effect_uncertain: return 'uncertain'
    return 'superseded' if superseded else state


def message_from_request(body, thread):
    """Model Slack's accessible text for the fixture's rich-text progress."""
    text=body.get('text')
    if text is None:
        blocks=body['blocks']; sections=blocks[0]['elements']
        if (len(blocks)!=1 or blocks[0]['type']!='rich_text' or len(sections)!=2
                or sections[0]['type']!='rich_text_section' or sections[1]['type']!='rich_text_quote'):
            raise ValueError('Unsupported synthetic Slack blocks')
        header=sections[0]['elements'][0]['text']; quote=sections[1]['elements'][0]['text']
        text=header+'\n'+'\n'.join('> '+line for line in quote.split('\n'))
    message={'thread_ts':thread,'text':text}
    if 'blocks' in body: message['blocks']=body['blocks']
    return message


def _settled(events, replies):
    """Require every observed event and reply effect to have settled."""
    if (not isinstance(events,list) or not events or not isinstance(replies,list) or not replies
            or any(not isinstance(row,tuple) or len(row)!=2 or not isinstance(row[0],dict)
                   or type(row[1]) is not bool for row in events)
            or any(not isinstance(row,tuple) or len(row)!=2 or not isinstance(row[0],str)
                   or not isinstance(row[1],str) for row in replies)):
        raise ValueError('Invalid synthetic fixture state')
    if any(state=='denied' for _,state in replies):
        raise ValueError('Synthetic Slack reply was denied')
    if any(not processed for _,processed in events) or any(state not in ('delivered','superseded') for _,state in replies):
        return False
    ids=[envelope.get('id') for envelope,_ in events]
    if any(not isinstance(value,str) or not value for value in ids) or len(set(ids))!=len(ids):
        raise ValueError('Invalid synthetic event identities')
    if any(worker_id not in ids for worker_id,_ in replies):
        raise ValueError('Invalid synthetic reply provenance')
    return True


def completed(events, replies):
    """Require the fixture's final answer, completed turn and delivered replies.

    The caller supplies retained event envelopes and outbox state. Intermediate
    progress may produce more than one reply, including superseded updates; the
    final answer must have its own delivered reply and no observed work may
    remain pending or uncertain.
    """
    if not _settled(events,replies): return False
    reply_ids=[worker_id for worker_id,_ in replies]
    if len(set(reply_ids))!=len(reply_ids): raise ValueError('Invalid synthetic reply provenance')
    finals=[]
    for envelope,_ in events:
        event=envelope.get('event')
        if not isinstance(event,dict): raise ValueError('Invalid synthetic event')
        if (event.get('type')=='final_answer' and isinstance(event.get('text'),str)
                and event['text'] and isinstance(event.get('turn_id'),str)
                and event['turn_id']):
            finals.append((envelope['id'],event['turn_id']))
    if len(finals)!=1: return False
    final_id,turn_id=finals[0]
    if not any(envelope['event'].get('type')=='turn/completed'
               and envelope['event'].get('turn_id')==turn_id
               and envelope['event'].get('status')=='completed' for envelope,_ in events):
        return False
    return sum(worker_id==final_id and state=='delivered' for worker_id,state in replies)==1


def reviewed_replies(requests,expected_event_id='event:one'):
    """Accept repeated reviews while requiring each Slack reply's provenance."""
    replies=[value for value in requests if value['destination'].endswith('/api/chat.postMessage')]
    return bool(replies) and all(value['provenance']['event_ids']==[expected_event_id]
                                 and isinstance(value['provenance']['worker_event_id'],str)
                                 and value['provenance']['worker_event_id'] for value in replies)
