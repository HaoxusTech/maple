"""Slack direct-message extraction and identity verification.

Adapted from maple-ref's SlackBridge.extract and SlackBridge.verify. This is a
trusted-ingress component: it owns no credential, socket, acknowledgement,
receipt store, worker dispatch or outbound Slack operation.
"""

from dataclasses import dataclass, field
import hashlib
import json
import re


class InvalidIngress(ValueError):
    """A Slack envelope or authenticated identity did not validate."""


def identifier(value):
    if not isinstance(value, str) or not value or any(ord(char) < 33 or ord(char) == 127 for char in value):
        raise InvalidIngress("Slack identifier is missing or invalid")
    return value


def history_event_id(channel, timestamp):
    """Give one Slack message a stable ID when history has no event ID."""
    channel, timestamp = identifier(channel), identifier(timestamp)
    value = json.dumps([channel, timestamp], ensure_ascii=True, separators=(',', ':')).encode()
    return 'event:history-' + hashlib.sha256(value).hexdigest()


def valid_chat_source(value):
    """Check the local wire form of a Slack message receipt ID."""
    return (isinstance(value,str) and 6<len(value)<=256 and value.startswith('event:')
            and all(ord(char)>=33 and ord(char)!=127 for char in value))


def verified_email(value):
    """Normalize only the domain; retain mailbox aliases and local-part case."""
    if not isinstance(value, str) or value.count("@") != 1:
        raise InvalidIngress("A verified mailbox is required")
    local, domain = value.rsplit("@", 1)
    if (not re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+", local)
            or local.startswith(".") or local.endswith(".") or ".." in local):
        raise InvalidIngress("Unsupported verified mailbox")
    try:
        domain = domain.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise InvalidIngress("Invalid mailbox domain") from None
    if not domain or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
                         for part in domain.split(".")):
        raise InvalidIngress("Invalid mailbox domain")
    return local + "@" + domain


def slack_principal(team_id, user_id):
    """Identify one Slack user without depending on their email address."""
    if (not isinstance(team_id, str) or not re.fullmatch(r'T[A-Z0-9]{1,31}', team_id)
            or not isinstance(user_id, str) or not re.fullmatch(r'[UW][A-Z0-9]{1,31}', user_id)):
        raise InvalidIngress('A valid Slack workspace and user are required')
    return f'slack:{team_id}:{user_id}'


def canonical_principal(value):
    """Accept a Slack identity or a legacy verified-email principal."""
    if isinstance(value, str) and value.startswith('slack:'):
        parts = value.split(':')
        if len(parts) != 3:
            raise InvalidIngress('Invalid Slack principal')
        return slack_principal(parts[1], parts[2])
    return verified_email(value)


def principal_matches_slack(principal, team_id, user_id):
    """Bind Slack principals to their source; legacy email needs lookup."""
    principal = canonical_principal(principal)
    return not principal.startswith('slack:') or principal == slack_principal(team_id, user_id)


@dataclass(frozen=True)
class SlackRequest:
    """The message and original frame; the raw frame stays in trusted ingress.

    A Slack frame can contain privileged transport material such as a slash
    command response URL. Do not give it to the Sandbox as a credential.
    """

    envelope_id: str
    event_id: str
    team_id: str
    user_id: str
    channel_id: str
    text: str = field(repr=False)
    raw_envelope: bytes = field(repr=False)
    thread_ts: str | None = None
    message_ts: str | None = None
    command: str | None = None


def control_operation(request):
    """Read an argument-free control from the structured slash command event."""
    if not isinstance(request,SlackRequest) or request.command is None or request.text.strip():
        return None
    commands={'/new':'clear','/session':'clear','/stop':'stop'}
    return commands.get(request.command)


def extract(raw_envelope, *, team_id, bot_id):
    """Select a human DM or slash request without rewriting its content.

    Slack may attach bot and app metadata to a message posted with a human's
    user token. Such a message still requires the normal verified-human lookup
    before delivery. Other events return None for the caller to handle
    separately; this function neither acknowledges nor dispatches requests.
    """
    if not isinstance(raw_envelope, bytes):
        raise InvalidIngress("A raw Slack frame is required")
    try:
        frame = json.loads(raw_envelope)
        if not isinstance(frame, dict):
            raise InvalidIngress("Slack frame must be an object")
        kind = frame.get("type")
        if kind not in {"events_api", "slash_commands"}:
            return None
        envelope_id = identifier(frame["envelope_id"])
        payload = frame["payload"]
        if not isinstance(payload, dict):
            raise InvalidIngress("Slack payload must be an object")
        expected_team, own_bot = identifier(team_id), identifier(bot_id)
        if kind == "events_api":
            event = payload["event"]
            if not isinstance(event, dict):
                raise InvalidIngress("Slack event must be an object")
            if (event.get("type") != "message" or event.get("channel_type") != "im"
                    or event.get("bot_id") == own_bot or event.get("user") == own_bot
                    or event.get("bot_id") and not event.get("user")
                    or event.get("subtype") in {"bot_message", "message_changed", "message_deleted"}):
                return None
            actual_team = identifier(payload["team_id"])
            if actual_team != expected_team:
                raise InvalidIngress("Slack event belongs to another workspace")
            text = event.get("text", "")
            if not isinstance(text, str):
                raise InvalidIngress("Slack message text must be a string")
            timestamp = identifier(event["ts"])
            return SlackRequest(envelope_id, "event:" + identifier(payload["event_id"]), actual_team,
                                identifier(event["user"]), identifier(event["channel"]), text, raw_envelope,
                                identifier(event.get("thread_ts") or timestamp), timestamp)
        if kind == "slash_commands":
            actual_team = identifier(payload["team_id"])
            if actual_team != expected_team:
                raise InvalidIngress("Slack command belongs to another workspace")
            text = payload.get("text", "")
            if not isinstance(text, str):
                raise InvalidIngress("Slack command text must be a string")
            return SlackRequest(envelope_id, "command:" + identifier(payload["trigger_id"]), actual_team,
                                identifier(payload["user_id"]), identifier(payload["channel_id"]), text,
                                raw_envelope, command=identifier(payload["command"]))
        return None
    except (KeyError, TypeError, json.JSONDecodeError, UnicodeDecodeError):
        raise InvalidIngress("Malformed Slack envelope") from None


async def verify_slack_user(request, client, *, bot_id):
    """Verify the human user and workspace reported by the trusted Slack API."""
    if request.user_id == identifier(bot_id):
        raise InvalidIngress("A bot is not an authorized sender")
    result = await client.users_info(user=request.user_id)
    try:
        user = result["user"]
        if (user.get("id") != request.user_id or user.get("deleted") or user.get("is_bot")
                or user.get("is_app_user") or user.get("team_id", request.team_id) != request.team_id):
            raise InvalidIngress("Slack account is not an active human in this workspace")
    except (KeyError, TypeError, AttributeError):
        raise InvalidIngress("Slack account response is incomplete") from None
    return user


def verified_slack_email(user):
    """Read an email confirmed by the already-validated Slack account."""
    try:
        if user.get("is_email_confirmed") is not True:
            raise InvalidIngress("Slack account has no confirmed email")
        return verified_email(user["profile"].get("email"))
    except (KeyError, TypeError, AttributeError):
        raise InvalidIngress("Slack account response is incomplete") from None


async def verify_sender(request, client, *, expected_email, bot_id):
    """Verify a legacy email-bound Slack principal before dispatch."""
    user = await verify_slack_user(request, client, bot_id=bot_id)
    if verified_slack_email(user).casefold() != verified_email(expected_email).casefold():
        raise InvalidIngress("Slack account does not match the configured verified principal")
    return verified_email(expected_email)
