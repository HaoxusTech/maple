"""Resolve a claimed native message to verified retained Slack threads.

The worker can forge its turn claim. Resolution does not review or send text;
all subsequent external effects still require the governed Slack reply path.
"""

from dataclasses import dataclass
import json

from .audit_latch import AuditLatch
from .receipt_storage import receipt_call
from .slack_ingress import SlackRequest, extract
from .worker_events import (command_output_progress, is_incomplete_native_prompt,
                            is_lifecycle_observation, is_native_prompt, is_native_user_observation)


@dataclass(frozen=True)
class ReplyTarget:
    request: SlackRequest
    event_ids: tuple[str, ...]
    requests: tuple[SlackRequest, ...]


async def resolve_targets(receipts, event, audit, verify, *, principal, team_id, bot_id):
    """Return verified distinct threads, or no targets while no binding exists.

    Fail before returning any target if a retained source is invalid, identity
    cannot be confirmed, or audit fails. The caller must retain unresolved
    events and must independently govern each eventual Slack operation.
    """
    if (not isinstance(audit, AuditLatch) or getattr(verify, 'audit', None) is not audit
            or not callable(verify) or not callable(getattr(receipts, 'bindings', None))
            or not isinstance(principal, str) or not principal or not isinstance(event, dict)
            or set(event) != {'id','event'} or not isinstance(event['id'], str) or not event['id']
            or not isinstance(event['event'], dict)):
        raise ValueError('A trusted audit, verifier, principal and event are required')
    native = event['event']
    if native.get('type') == 'tool_activity':
        native=command_output_progress(native)
        if native is None: raise ValueError('A validated command-output observation is required')
    elif native.get('type') in ('native_prompt','native_prompt_incomplete'):
        if not (is_native_prompt(native) or is_incomplete_native_prompt(native)):
            raise ValueError('A validated native prompt observation is required')
    kind = native.get('type')
    fields = {'progress': {'type','turn_id','text'}, 'final_answer': {'type','turn_id','text'}}
    if native.get('private_workspace_save') in ('saved', 'unconfirmed'):
        fields['final_answer'].add('private_workspace_save')
    if kind not in ('native_prompt','native_prompt_incomplete'):
        message=(kind in fields and set(native)==fields[kind]
                 and isinstance(native.get('turn_id'),str) and bool(native['turn_id'])
                 and isinstance(native.get('text'),str))
        if not message and not is_lifecycle_observation(native):
            raise ValueError('A native progress, final-answer or lifecycle observation is required')
    bindings = await receipt_call(receipts.bindings,native['turn_id'],principal=principal,limit=1000)
    if len(bindings) >= 1000:
        raise ValueError('Too many retained turn bindings to resolve safely')
    # An unbound event remains in the audited inbox for a later retry. No
    # destination or external operation has been selected yet; avoid recording
    # the same empty lookup on every pass.
    if not bindings:
        if audit.failed: raise OSError('Trusted audit is unavailable')
        return ()
    targets = {}
    verified=set()
    for event_id, attempt, correlation, raw in bindings:
        request = extract(raw, team_id=team_id, bot_id=bot_id)
        if (request is None or request.event_id != event_id or request.command is not None
                or not request.thread_ts):
            raise ValueError('Retained turn binding does not match a Slack DM')
        # Only reuse the same verified sender during this resolution.
        sender=(request.team_id,request.user_id)
        if sender not in verified:
            if await verify(request) != principal:
                raise ValueError('Retained Slack sender does not match the principal')
            verified.add(sender)
        key = (request.channel_id, request.thread_ts)
        if key not in targets: targets[key] = [request, [], []]
        if event_id not in targets[key][1]:
            targets[key][1].append(event_id)
            targets[key][2].append(request)
    resolved = tuple(ReplyTarget(request, tuple(ids), tuple(requests)) for request, ids, requests in targets.values())
    await audit.record('slack_reply_targets', json.dumps({
        'worker_event_id':event['id'], 'turn_id':native['turn_id'], 'principal':principal,
        'targets':[{'channel':target.request.channel_id, 'thread_ts':target.request.thread_ts,
                    'event_ids':target.event_ids} for target in resolved],
    }, ensure_ascii=True, allow_nan=False).encode())
    return resolved
