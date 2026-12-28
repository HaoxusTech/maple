"""Slack transport configuration for the shared thread runtime."""

import asyncio
import json

from .slack_reply_service import require_chat_runtime
import os
from pathlib import Path
import re
import stat

from .private_storage import private_directory
from .native_session_binding import NativeSessionBinding
from .slack_coordination import SlackCoordinator
from .slack_delivery import SlackDelivery
from .slack_identity import SlackIdentity
from .slack_socket import SocketIntake
from .slack_terminal_handoff import SlackTerminalEvents, SlackTerminalHandoff
from .worker_transport import WorkerClient
from .session_preservation_supervisor import SessionPreservationSupervisor


def read_token(path, prefix):
    """Read one provisioned token from an owner-only, non-Git host directory."""
    path = Path(path)
    if not path.is_absolute() or '..' in path.parts or prefix not in ('xapp-', 'xoxb-'):
        raise ValueError('Invalid trusted token path or type')
    if not path.parent.is_dir():
        raise ValueError('Trusted token directory does not exist')
    private_directory(path.parent, require_absolute=True)
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077
                or info.st_nlink != 1 or info.st_size > 4096):
            raise ValueError('Trusted token file must be an owner-only regular file')
        with os.fdopen(descriptor, 'rb', closefd=False) as source:
            raw = source.read(4097)
        try:
            token = raw.decode('ascii').strip()
        except UnicodeError:
            raise ValueError('Trusted token file is invalid') from None
        if len(raw) > 4096 or not re.fullmatch(re.escape(prefix) + r'[A-Za-z0-9-]+', token):
            raise ValueError('Trusted token file is invalid')
        return token
    finally:
        os.close(descriptor)


class SlackService:
    """Wire one trusted Slack principal to one selected Sandbox worker socket."""

    def __init__(self, client, receipts, audit, *, bot_token, team_id, bot_id, principal, worker_socket,
                 identity_endpoint='https://slack.com/api/users.info', allow_loopback_fixture=False,
                 event_collector=None,
                 enable_session_preservation=False, session_ledger=None,acknowledgements=None,
                 control_reply_supervisor=None,question_supervisor=None,question_notice_supervisor=None,
                 worker_peer_uid=None,native_sessions=None,shared_identity=None):
        path = Path(worker_socket)
        if not path.is_absolute() or '..' in path.parts:
            raise ValueError('A configured absolute worker socket path is required')
        identity = SlackIdentity(audit, token=bot_token, team_id=team_id, bot_id=bot_id,
                                 principal=principal, endpoint=identity_endpoint,
                                 allow_loopback_fixture=allow_loopback_fixture, shared=shared_identity)
        intake = SocketIntake(client, receipts, audit, team_id=team_id, bot_id=bot_id,
                              receipt_notify=acknowledgements.offer if acknowledgements is not None else None)
        worker = WorkerClient(path, audit,peer_uid=worker_peer_uid)
        if type(enable_session_preservation) is not bool:
            raise ValueError('Session preservation setting must be boolean')
        delivery = SlackDelivery(receipts, audit, identity, worker, team_id=team_id,
                                 bot_id=bot_id, principal=identity.principal,session_ledger=session_ledger,
                                 native_sessions=native_sessions)
        if (event_collector is not None and (getattr(event_collector, 'audit', None) is not audit
                or getattr(getattr(event_collector, 'inbox', None), 'principal', None) != identity.principal
                or not callable(getattr(event_collector, 'run', None)))):
            raise ValueError('Event collector must share the service audit and principal')
        if (control_reply_supervisor is not None and (getattr(control_reply_supervisor,'audit',None) is not audit
                or getattr(control_reply_supervisor,'principal',None)!=identity.principal
                or getattr(control_reply_supervisor,'receipts',None) is not receipts
                or getattr(control_reply_supervisor,'team_id',None)!=team_id
                or getattr(control_reply_supervisor,'bot_id',None)!=bot_id
                or not callable(getattr(control_reply_supervisor,'run',None)))):
            raise ValueError('Control reply supervisor must share the service audit and principal')
        if (question_supervisor is not None and (getattr(question_supervisor,'audit',None) is not audit
                or getattr(question_supervisor,'principal',None)!=identity.principal
                or getattr(question_supervisor,'receipts',None) is not receipts
                or getattr(question_supervisor,'team_id',None)!=team_id
                or getattr(question_supervisor,'bot_id',None)!=bot_id
                or not callable(getattr(question_supervisor,'run',None)))):
            raise ValueError('Question supervisor must share the service audit and principal')
        if (question_notice_supervisor is not None and (getattr(question_notice_supervisor,'audit',None) is not audit
                or getattr(question_notice_supervisor,'principal',None)!=identity.principal
                or getattr(question_notice_supervisor,'receipts',None) is not receipts
                or getattr(question_notice_supervisor,'team_id',None)!=team_id
                or getattr(question_notice_supervisor,'bot_id',None)!=bot_id
                or not callable(getattr(question_notice_supervisor,'run',None)))):
            raise ValueError('Question notice supervisor must share the service audit and principal')
        if acknowledgements is not None:
            delivery.acknowledgements=acknowledgements
        self.coordinator = SlackCoordinator(intake, delivery, audit)
        self.attachment_inputs = {}
        self.event_collector = event_collector
        self.acknowledgements=acknowledgements
        self.control_reply_supervisor=control_reply_supervisor
        self.question_supervisor=question_supervisor
        self.question_notice_supervisor=question_notice_supervisor
        self.terminal_events=None
        binding=(NativeSessionBinding(native_sessions,worker,principal=identity.principal,
                                      team_id=team_id,user_id=receipts.user_id)
                 if enable_session_preservation and getattr(receipts,'requires_native_sessions',False) else None)
        self.preservation = (SessionPreservationSupervisor(receipts,worker,audit,session_ledger=session_ledger,
                                                            session_binding=binding)
                             if enable_session_preservation else None)

    def enable_terminal_handoff(self,handoff):
        if (not isinstance(handoff,SlackTerminalHandoff) or handoff.identity is not self.coordinator.delivery.verify
                or handoff.audit is not self.coordinator.audit or self.terminal_events is not None):
            raise ValueError('Terminal handoff must share the Slack service identity and audit')
        events=SlackTerminalEvents(handoff)
        self.coordinator.set_event_notify(events.offer)
        self.terminal_events=events

    async def chat_source(self, event_id, body):
        from .slack_ingress import extract
        delivery = self.coordinator.delivery
        receipt = await delivery.receipts.retained_request(event_id)
        original = extract(receipt["raw_frame"], team_id=delivery.team_id, bot_id=delivery.bot_id)
        try:
            context, current = json.loads(body)["input"][:2]
            if context["role"] != "user" or current["role"] != "user":
                return False
            # The envelope identifies the event. Never interpret a human's
            # message as a callback, even when the message itself is JSON.
            kind = json.loads(context["content"])["current_event"]
            request = current["content"]
            if kind == "worker_outcome":
                outcome = json.loads(request)
                if not isinstance(outcome, dict) or outcome.get("worker") is None:
                    return False
                request = outcome["original_request"]
            elif kind != "message":
                return False
            elif isinstance(request, list):
                parts = self.attachment_inputs.get(event_id)
                if not parts:
                    return False
                caption = [{"type": "input_text", "text": original.text}] if original.text else []
                return original.event_id == event_id and request == caption + parts
            return original.event_id == event_id and request == original.text
        except (ValueError, KeyError, IndexError, TypeError):
            return False

    def validate_user_pipeline(self):
        if self.event_collector is None or not hasattr(self, "sender"):
            require_chat_runtime()

    async def run_user_pipeline(self, *, worker_started=None):
        self.validate_user_pipeline()
        if worker_started is not None:
            await worker_started.wait()
        await self.event_collector.run()

    async def run(self):
        require_chat_runtime()
