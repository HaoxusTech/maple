"""Select Slack-native question interactions without authorizing their sender."""

from dataclasses import dataclass, field
import json

from .slack_ingress import InvalidIngress, identifier


def _id(value):
    value=identifier(value)
    if len(value)>200: raise InvalidIngress('Slack interaction identifier is too long')
    try: value.encode('utf-8')
    except UnicodeError: raise InvalidIngress('Slack interaction identifier is invalid') from None
    return value


@dataclass(frozen=True)
class SlackInteraction:
    envelope_id: str
    event_id: str = field(repr=False)
    team_id: str
    user_id: str
    kind: str
    raw_envelope: bytes = field(repr=False)


def extract_interaction(raw,*,team_id,bot_id):
    """Select a native-question button or modal submission; keep its raw frame trusted."""
    if not isinstance(raw,bytes): raise InvalidIngress('A raw Slack interaction is required')
    try:
        frame=json.loads(raw)
        if not isinstance(frame,dict): raise InvalidIngress('Slack frame must be an object')
        if frame.get('type')!='interactive': return None
        payload=frame['payload']
        if not isinstance(payload,dict): raise InvalidIngress('Slack interaction payload must be an object')
        kind=payload.get('type')
        if kind=='block_actions':
            actions=payload.get('actions')
            if (not isinstance(actions,list) or len(actions)!=1 or not isinstance(actions[0],dict)
                    or actions[0].get('action_id')!='native_question'):
                return None
            source=_id(payload['trigger_id']); event_id='interaction:action:'+source
        elif kind=='view_submission':
            view=payload.get('view')
            if not isinstance(view,dict) or view.get('callback_id')!='native_answers': return None
            source=_id(view['id']); event_id='interaction:view:'+source
        else:
            return None
        actual_team=_id(payload['team']['id']); user=_id(payload['user']['id'])
        if actual_team!=_id(team_id): raise InvalidIngress('Slack interaction belongs to another workspace')
        if user==_id(bot_id): raise InvalidIngress('A bot cannot submit a native answer')
        return SlackInteraction(_id(frame['envelope_id']),event_id,actual_team,user,kind,raw)
    except (KeyError,TypeError,json.JSONDecodeError,UnicodeDecodeError):
        raise InvalidIngress('Malformed Slack interaction') from None
