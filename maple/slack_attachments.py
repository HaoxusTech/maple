"""Read originals from verified Slack DM events inside InkBox."""

import base64
import hashlib
import json
import re
from urllib.parse import unquote, urlsplit

import aiohttp

from .slack_ingress import extract


# Leave room for history, tools and base64 in the existing turn socket.
MAX_BYTES = 2 * 1024 * 1024
MAX_FILES = 5
SIGNATURES = {"application/pdf": b"%PDF-", "image/png": b"\x89PNG\r\n\x1a\n",
              "image/jpeg": b"\xff\xd8\xff"}


def files(request):
    if not getattr(request, "raw_envelope", None) or getattr(request, "command", None):
        return []
    payload = json.loads(request.raw_envelope).get("payload", {})
    items = payload.get("event", {}).get("files")
    return items if isinstance(items, list) else []


async def originals(request, log, token):
    items = files(request)
    origin = request.event_id
    if not items:
        # Only a previously verified user message in this exact action scope.
        if request.message_ts == request.thread_ts:
            return []
        async with log.receipts._operation() as db:
            origin = await db.fetchval(
                "SELECT source FROM maple_slack_receipts.actions WHERE team=$1 AND person=$2 "
                "AND principal=$3 AND channel=$4 AND thread=$5 AND kind='user' "
                "AND payload->>'attachments'='true' ORDER BY sequence DESC LIMIT 1", *log.scope)
        if not origin:
            return []
        saved = await log.receipts.retained_requests([origin])
        prior = extract(saved[origin], team_id=request.team_id, bot_id=log.receipts.bot_id) if origin in saved else None
        if (not prior or prior.event_id != origin or prior.user_id != request.user_id
                or prior.channel_id != request.channel_id or prior.thread_ts != request.thread_ts):
            return [{"type": "input_text", "text": "Earlier attachment unavailable."}]
        items = files(prior)
    remaining = MAX_BYTES
    parts = []
    async with aiohttp.ClientSession(trust_env=False, auto_decompress=False,
                                     headers={"Accept-Encoding": "identity"},
                                     timeout=aiohttp.ClientTimeout(total=10)) as session:
        for index, item in enumerate(items[:MAX_FILES], 1):
            evidence = dict(scope=log.scope, source=request.event_id, origin=origin, position=index)
            await log.audit.record("slack_attachment_request", json.dumps(evidence).encode())
            try:
                mime, data = await download(session, token, request, item, remaining)
            except (ValueError, aiohttp.ClientError, TimeoutError) as error:
                evidence["failure"] = type(error).__name__
                if isinstance(error, AttachmentUnavailable):
                    evidence["reason"] = str(error)
                parts.append({"type": "input_text", "text": f"Attachment {index} unavailable."})
            else:
                remaining -= len(data)
                evidence.update(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
                url = f"data:{mime};base64," + base64.b64encode(data).decode("ascii")
                if mime == "application/pdf":
                    parts.append(dict(type="input_file", filename=f"attachment-{index}.pdf", file_data=url))
                else:
                    parts.append(dict(type="input_image", image_url=url, detail="auto"))
            await log.audit.record("slack_attachment_result", json.dumps(evidence).encode())
    if len(items) > MAX_FILES:
        parts.append({"type": "input_text", "text": "Additional attachments unavailable."})
    return parts


def worker_files(parts):
    """Only host-verified originals, in Slack order. Never accept a path from the sender."""
    uploads = []
    for index, part in enumerate(parts, 1):
        if part["type"] == "input_text":
            continue
        url = part.get("file_data") or part["image_url"]
        header, data = url.split(",", 1)
        suffix = {"data:application/pdf;base64": "pdf", "data:image/png;base64": "png",
                  "data:image/jpeg;base64": "jpg"}[header]
        uploads.append((f"attachment-{index}.{suffix}", base64.b64decode(data, validate=True)))
    return uploads


class AttachmentUnavailable(ValueError):
    """A safe diagnostic with no private provider data."""


async def download(session, token, request, item, remaining):
    if not isinstance(item, dict) or item.get("user") != request.user_id or item.get("is_external"):
        raise AttachmentUnavailable("Unsupported file owner")
    mime = item.get("mimetype")
    size = item.get("size")
    file_id = item.get("id")
    url = item.get("url_private_download") or item.get("url_private")
    if (not isinstance(mime, str) or mime not in SIGNATURES or type(size) is not int
            or not 0 < size <= remaining or not isinstance(file_id, str)
            or not re.fullmatch(r"F[A-Z0-9]+", file_id) or not isinstance(url, str)):
        raise AttachmentUnavailable("Unsupported file")
    target = urlsplit(url)
    prefix = f"/files-pri/{request.team_id}-{file_id}/"
    filename = unquote(target.path[len(prefix):].removeprefix("download/"))
    if (target.scheme != "https" or target.netloc != "files.slack.com"
            or not target.path.startswith(prefix) or target.fragment
            or not filename or "/" in filename or "\\" in filename or filename in (".", "..")
            or any(ord(char) < 32 for char in filename)):
        raise AttachmentUnavailable("Unexpected Slack file location")
    async with session.get(url, headers={"Authorization": "Bearer " + token},
                           allow_redirects=False) as response:
        if response.status != 200:
            raise AttachmentUnavailable(f"Slack file HTTP {response.status}")
        data = bytearray()
        async for chunk in response.content.iter_chunked(65536):
            if len(data) + len(chunk) > size:
                raise AttachmentUnavailable("Unexpected file size")
            data.extend(chunk)
        if len(data) != size or not data.startswith(SIGNATURES[mime]):
            raise AttachmentUnavailable(f"Unexpected file content ({len(data)} bytes)")
        return mime, bytes(data)
