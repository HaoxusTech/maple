"""Compose the shared Slack service from existing trusted transports."""

from pathlib import Path
from types import SimpleNamespace

from .slack_file_reply import SlackFileReply
from .slack_reaction import SlackReaction
from .slack_reply import SlackReply
from .worker_event_collector import WorkerEventCollector
from .worker_events import WorkerEventClient


def require_chat_runtime():
    raise RuntimeError("Use the shared, thread-scoped Slack deployment")


def build_reply_service(client, receipts, inbox, outbox, audit, rules_loader, checkbox, *,
                        bot_token, team_id, bot_id, principal, worker_socket, event_socket,
                        composer_socket, identity_endpoint, reply_endpoint,
                        allow_loopback_fixture=False, worker_peer_uid=None, native_sessions=None,
                        session_ledger=None, reaction_lifecycle=None, shared_identity=None, **options):
    from .slack_service import SlackService

    if receipts.conversation is None or worker_peer_uid is None or native_sessions is None:
        require_chat_runtime()
    if (len({Path(path) for path in (worker_socket, event_socket, composer_socket)}) != 3
            or not Path(composer_socket).is_absolute() or receipts.principal != principal
            or receipts.team_id != team_id or receipts.bot_id != bot_id):
        raise ValueError("Mismatched Slack service scope")
    events = WorkerEventClient(event_socket, audit, principal=principal, peer_uid=worker_peer_uid,
                               conversation=receipts.conversation)
    service = SlackService(client, receipts, audit, bot_token=bot_token, team_id=team_id,
                           bot_id=bot_id, principal=principal, worker_socket=worker_socket,
                           identity_endpoint=identity_endpoint, allow_loopback_fixture=allow_loopback_fixture,
                           shared_identity=shared_identity,
                           worker_peer_uid=worker_peer_uid, native_sessions=native_sessions,
                           session_ledger=session_ledger, event_collector=WorkerEventCollector(inbox, events, audit))
    service.composer = Path(composer_socket)
    service.sandbox_uid = worker_peer_uid
    replies = reply_senders(audit, rules_loader, checkbox, outbox, team_id, bot_token,
                            reply_endpoint, allow_loopback_fixture)
    service.sender, service.file_sender = replies.sender, replies.file_sender
    service.reactions = SlackReaction(audit, rules_loader, checkbox, team_id=team_id,
                                     token=bot_token, reply_endpoint=reply_endpoint,
                                     allow_loopback_fixture=allow_loopback_fixture, lifecycle=reaction_lifecycle)
    return service


def reply_senders(audit, rules_loader, checkbox, outbox, team_id, bot_token,
                  reply_endpoint, allow_loopback_fixture):
    service = SimpleNamespace()
    service.sender = SlackReply(audit, rules_loader, checkbox, team_id=team_id, token=bot_token,
                                endpoint=reply_endpoint, allow_loopback_fixture=allow_loopback_fixture,
                                rate_limiter=outbox)
    origin = reply_endpoint.removesuffix("/api/chat.postMessage")
    endpoints = dict(api_origin=origin, upload_origin=origin, fixture=True) if allow_loopback_fixture else {}
    service.file_sender = SlackFileReply(audit, rules_loader, checkbox, team_id=team_id,
                                         token=bot_token, outbox=outbox, **endpoints)
    return service
