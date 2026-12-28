"""Resolve a retained control outcome back to its verified Slack source."""

import re

from .slack_ingress import control_operation, extract, identifier


async def resolve_control_result(row, verify, *, principal, team_id, bot_id):
    """Validate the retained operation and recheck its destination's identity.

    The raw Slack frame remains trusted; it may contain a response URL. The
    returned request must only be passed to trusted Slack delivery code.
    """
    if not isinstance(row, dict):
        raise ValueError('A retained control result is required')
    required={'sequence','event_id','attempt','principal','operation','correlation','status','result_raw','raw_frame'}
    if set(row)!=required or type(row['sequence']) is not int or row['sequence']<1:
        raise ValueError('Invalid retained control result')
    if (row['principal']!=principal or type(row['attempt']) is not int or row['attempt']<1
            or row['status'] not in ('completed','refused') or not isinstance(row['result_raw'],bytes)
            or not isinstance(row['raw_frame'],bytes)):
        raise ValueError('Control result provenance does not match the principal')
    identifier(row['correlation'])
    if len(row['correlation'])>256: raise ValueError('Invalid control correlation')
    request=extract(row['raw_frame'],team_id=team_id,bot_id=bot_id)
    # A historical DM control is identified by its stored operation. Reading
    # that outcome cannot execute the operation again.
    if (request is None or request.event_id!=row['event_id'] or row['operation'] not in ('clear','stop')
            or (request.command is not None and control_operation(request)!=row['operation'])
            or not re.fullmatch(r'D[A-Z0-9]+',request.channel_id)):
        raise ValueError('Control result does not match a direct-message command')
    try:
        text=row['result_raw'].decode('utf-8')
    except UnicodeError:
        raise ValueError('Control result is not valid UTF-8') from None
    if not text and row['status']=='refused': text='Control refused.'
    if not text or len(text)>40000:
        raise ValueError('Control result requires a supported message length')
    if await verify(request)!=principal:
        raise ValueError('Control sender no longer matches the configured principal')
    return request, text
