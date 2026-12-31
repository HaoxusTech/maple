"""Share one governed full response and reconcile an uncertain Slack share."""

import asyncio
import hashlib
import json
import re
import uuid
from urllib.parse import urlsplit

import aiohttp

from .mediation import CapturedFile, EffectNotApplied, EffectUncertain, Mediator, ReviewUnavailable
from .slack_ingress import SlackRequest, identifier
from .slack_reply_limits import HTTP_TIMEOUT_SECONDS
from .slack_presentation import FULL_FILE_NOTICE, MAX_RESPONSE_BYTES, PARTIAL_FILE_NOTICE, safe_preview
from .outbound_files import FileRejected, check_file, MAX_IMAGE
from .slack_workspace_attachment import ATTACHMENT_REPLY, valid_attachment_path


_FILE_PATH = '/slack/full-response.txt'
_MAX_RESPONSE_BYTES = 1024 * 1024


def file_preview(text, *, incomplete=False):
    """Keep a bounded preview while the attachment retains the exact bytes."""
    return safe_preview(text, PARTIAL_FILE_NOTICE if incomplete else FULL_FILE_NOTICE)

def _binding(expected):
    keys = ('job_id', 'channel', 'thread_ts', 'sha256', 'response_incomplete')
    return {key: expected[key] for key in (*keys, 'filename') if key in expected}


def _json(raw):
    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value: raise ValueError('Duplicate Slack response key')
            value[key] = item
        return value
    result = json.loads(raw, object_pairs_hook=unique,
                        parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Invalid JSON')))
    if not isinstance(result, dict) or type(result.get('ok')) is not bool:
        raise ValueError('Invalid Slack response')
    return result


def _file_id(value):
    if not isinstance(value, str) or re.fullmatch(r'F[A-Z0-9]{1,31}', value) is None:
        raise ValueError('Invalid Slack file ID')
    return value


def _share_timestamp(result, *, file_id, channel, thread):
    """Accept only a file share confirmed in the original thread."""
    file = result.get('file')
    if not result.get('ok') or not isinstance(file, dict) or file.get('id') != file_id:
        return None
    shares = file.get('shares')
    if not isinstance(shares, dict): return None
    matches = []
    for visibility in ('public', 'private'):
        entries = shares.get(visibility, {})
        if not isinstance(entries, dict): return None
        rows = entries.get(channel, [])
        if not isinstance(rows, list): return None
        for row in rows:
            if not isinstance(row, dict): return None
            timestamp = row.get('ts')
            if (row.get('thread_ts') == thread and isinstance(timestamp, str)
                    and re.fullmatch(r'[0-9]+\.[0-9]+', timestamp)):
                matches.append(timestamp)
    return matches[0] if len(matches) == 1 else None


class _FileExecutor:
    def __init__(self, *, token, api_origin, upload_origin, outbox, key, expected, image_metadata=None):
        self.image_metadata = image_metadata
        self.token, self.api_origin, self.upload_origin = token, api_origin, upload_origin
        self.outbox, self.key, self.expected = outbox, key, expected

    async def _request(self, session, method, url, **kwargs):
        # Never expose the upload URL, response body or authorization in errors.
        try:
            async with session.request(method, url, allow_redirects=False, **kwargs) as response:
                if response.status != 200: raise ValueError('Slack file request was not confirmed')
                chunks, size = [], 0
                async for chunk in response.content.iter_chunked(65536):
                    size += len(chunk)
                    if size > _MAX_RESPONSE_BYTES: raise ValueError('Slack response exceeded its limit')
                    chunks.append(chunk)
                return b''.join(chunks)
        except Exception:
            raise ValueError('Slack file request was not confirmed') from None

    async def _api(self, session, method, *, data=None, params=None):
        raw = await self._request(session, 'GET' if params is not None else 'POST',
                                  self.api_origin + '/api/' + method,
                                  headers={'Authorization': 'Bearer ' + self.token},
                                  **({'params': params} if params is not None else {'data': data}))
        return _json(raw)

    def _upload_url(self, value):
        if not isinstance(value, str) or len(value) > 4096: raise ValueError('Invalid upload URL')
        parsed = urlsplit(value)
        expected = urlsplit(self.upload_origin)
        if (parsed.scheme != expected.scheme or parsed.netloc != expected.netloc
                or parsed.username is not None or parsed.password is not None or parsed.fragment
                or not parsed.path.startswith('/upload/v1/')):
            raise ValueError('Invalid upload URL')
        return value

    async def execute(self, material):
        if (json.loads(material.bound.request) != self.expected or len(material.files) != 1
                or material.files[0].path != _FILE_PATH
                or hashlib.sha256(material.files[0].content).hexdigest() != self.expected['sha256']
                or len(material.files[0].content) != self.expected['bytes']):
            raise ValueError('The reviewed file does not match the reply')
        binding = _binding(self.expected)
        filename = self.expected.get('filename', 'maple-response.txt')
        record = await self.outbox.association(self.key)
        if record is not None:
            if not isinstance(record, dict) or {k: record.get(k) for k in binding} != binding:
                raise ValueError('The retained file share does not match the reply')
            file_id = _file_id(record.get('file_id'))
        # Only an approved delivery attempt consumes this budget. Identity,
        # audit and CheckBox preflight failures do not suppress an unsent reply.
        for attempt in range(1, 5):
            attempt_key = self.key + ':attempt:' + str(attempt)
            previous = await self.outbox.association(attempt_key)
            if previous is None:
                await self.outbox.save_association(attempt_key, {**binding, 'attempt': attempt})
                break
            if previous != {**binding, 'attempt': attempt}:
                raise ValueError('The retained file attempt does not match the reply')
        else:
            return json.dumps({'status': 'exhausted', 'share_started': record is not None},
                              separators=(',', ':')).encode()
        timeout = aiohttp.ClientTimeout(total=HTTP_TIMEOUT_SECONDS)
        # Slack may compress API responses. Apply the response size limit to
        # decoded bytes so valid JSON and missing-scope errors remain readable.
        async with aiohttp.ClientSession(trust_env=False, auto_decompress=True, timeout=timeout) as session:
            if record is None:
                try:
                    prepared = await self._api(session, 'files.getUploadURLExternal', data={
                        'filename': filename, 'length': str(self.expected['bytes'])})
                    if not prepared['ok'] and prepared.get('error') == 'missing_scope':
                        # Slack has not created or shared a file; retrying this
                        # unchanged permission cannot make the upload succeed.
                        return json.dumps({'status':'unavailable'},separators=(',', ':')).encode()
                    if not prepared['ok']: raise ValueError('Slack declined the file upload')
                    file_id = _file_id(prepared.get('file_id'))
                    url = self._upload_url(prepared.get('upload_url'))
                    await self._request(session, 'POST', url, data=material.files[0].content,
                                        headers={'Content-Type': 'application/octet-stream'})
                except Exception:
                    # Nothing has been shared yet. A subsequent attempt may
                    # create another temporary, unshared upload safely.
                    raise EffectNotApplied('Slack did not prepare the response file') from None
                # Persist before the one-way share call. After a crash, inspect
                # this file instead of posting a second copy of the response.
                await self.outbox.save_association(self.key, {**binding, 'file_id': file_id})
                completed = await self._api(session, 'files.completeUploadExternal', data={
                    'files': json.dumps([{'id': file_id, 'title': self.expected.get('filename', 'Maple response')}]),
                    'channel_id': binding['channel'], 'thread_ts': binding['thread_ts'],
                    'initial_comment': self.expected['preview']})
                if not completed['ok']: raise ValueError('Slack did not confirm the file share')
            # Slack may acknowledge the upload before its thread appears in files.info.
            # Only repeat the read, never the upload or share.
            for delay in (0, .25, .5, 1):
                if delay:
                    await asyncio.sleep(delay)
                info = await self._api(session, 'files.info', params={'file': file_id})
                timestamp = _share_timestamp(info, file_id=file_id, channel=binding['channel'],
                                             thread=binding['thread_ts'])
                changed = False
                if timestamp and 'filename' in binding:
                    file = info['file']
                    size = file.get('size')
                    # Slack can re-encode a photo. The upload ID and original
                    # thread are still mandatory, as are the name and dimensions.
                    changed = size != self.expected['bytes']
                    if (file.get('name') != filename or type(size) is not int or size <= 0
                            or changed and (not self.image_metadata or any(
                                file.get(k) != v for k, v in self.image_metadata.items()))):
                        timestamp = None
                if timestamp or (not info['ok'] and info.get('error') != 'file_not_found'):
                    break
        if timestamp is None:
            raise ValueError('Slack did not confirm the expected file in the requested thread')
        return json.dumps({'status': 'confirmed', 'file_id': file_id, 'ts': timestamp, 'changed': changed},
                          separators=(',', ':')).encode()


class SlackFileReply:
    """Upload and confirm a single response file using trusted Slack routing."""

    def __init__(self, audit, rules_loader, checkbox, *, team_id, token, outbox,
                 api_origin='https://slack.com', upload_origin='https://files.slack.com', fixture=False):
        if (getattr(rules_loader, 'audit', None) is not audit or getattr(checkbox, 'audit', audit) is not audit
                or not callable(getattr(checkbox, 'review', None))
                or not callable(getattr(outbox, 'association', None))
                or not callable(getattr(outbox, 'save_association', None))
                or getattr(outbox, 'audit', audit) is not audit
                or getattr(outbox, 'team_id', team_id) != team_id
                or not isinstance(team_id, str) or re.fullmatch(r'T[A-Z0-9]{1,31}', team_id) is None
                or not isinstance(token, str) or re.fullmatch(r'xoxb-[A-Za-z0-9-]+', token) is None
                or type(fixture) is not bool):
            raise ValueError('Invalid Slack file reply configuration')
        if not fixture and (api_origin != 'https://slack.com' or upload_origin != 'https://files.slack.com'):
            raise ValueError('Invalid Slack file endpoint')
        if fixture:
            for origin in (api_origin, upload_origin):
                value = urlsplit(origin)
                if value.scheme != 'http' or value.hostname not in ('127.0.0.1', '::1') or value.path:
                    raise ValueError('Invalid Slack file fixture endpoint')
        self.audit, self.rules_loader, self.checkbox = audit, rules_loader, checkbox
        self.team_id, self.token, self.outbox = team_id, token, outbox
        self.api_origin, self.upload_origin = api_origin, upload_origin

    async def post(self, *, request, principal, text, preview, job_id, justification=b'', incomplete=False,
                   review_native_session_id=None, attachment=None, chat=False):
        if (not isinstance(request, SlackRequest) or request.team_id != self.team_id or request.command is not None
                or not isinstance(principal, str) or not principal or not isinstance(text, str) or not text
                or getattr(self.outbox, 'principal', principal) != principal
                or type(incomplete) is not bool or not isinstance(preview, str)
                or not isinstance(justification, bytes) or not isinstance(job_id, str)):
            raise ValueError('Invalid trusted Slack file reply')
        try:
            if str(uuid.UUID(job_id)) != job_id: raise ValueError
        except (ValueError, AttributeError):
            raise ValueError('Invalid trusted Slack file reply') from None
        if attachment is None:
            if preview!=file_preview(text,incomplete=incomplete):
                raise ValueError('Invalid trusted Slack file preview')
            filename, content = None, text.encode('utf-8')
        else:
            expected_preview = ATTACHMENT_REPLY
            filename, content = attachment
            if (incomplete or text!=expected_preview or preview!=expected_preview
                    or not valid_attachment_path(filename) or '/' in filename
                    or not isinstance(content,bytes) or not content):
                raise ValueError('Invalid saved attachment')
        limit = MAX_IMAGE if chat and filename in ("image.jpeg", "image.png") else MAX_RESPONSE_BYTES
        if len(content) > limit:
            raise ValueError('Slack response file exceeds the supported limit')
        image_metadata = await asyncio.to_thread(check_file, filename or "maple-response.txt", content)
        event_id, channel, thread = (identifier(request.event_id), identifier(request.channel_id),
                                     identifier(request.thread_ts))
        expected = {'method': 'slack_file_share', 'job_id': job_id, 'team_id': self.team_id,
                    'event_id': event_id, 'channel': channel, 'thread_ts': thread, 'preview': preview,
                    'sha256': hashlib.sha256(content).hexdigest(), 'bytes': len(content),
                    'response_incomplete': incomplete}
        if chat:
            expected['chat_source_event_id'] = event_id
        if filename is not None:
            expected['filename'] = filename
        executor = _FileExecutor(token=self.token, api_origin=self.api_origin, upload_origin=self.upload_origin,
                                 outbox=self.outbox, key='maple-file:'+job_id, expected=expected,
                                 image_metadata=image_metadata)
        result = await Mediator(self.audit, self.rules_loader, self.checkbox, executor,
                                review_native_session_id=review_native_session_id).handle(
            principal=principal, request=json.dumps(expected, sort_keys=True, separators=(',', ':')).encode(),
            justification=justification, files=(CapturedFile(_FILE_PATH, content),))
        if not result.decision:
            if result.retryable: raise ReviewUnavailable(result.reason)
            prior = await self.outbox.association('maple-file:'+job_id)
            if prior is not None:
                binding = _binding(expected)
                if not isinstance(prior,dict) or {key:prior.get(key) for key in binding} != binding:
                    raise ValueError('The retained file share does not match the reply')
                _file_id(prior.get('file_id'))
                # A denied lookup cannot establish whether the earlier share
                # happened. The caller must not claim it was undelivered.
                return {'decision':False,'reason':result.reason,'share_uncertain':True}
            return {'decision': False, 'reason': result.reason}
        output = json.loads(result.output)
        if output.get('status') == 'unavailable':
            return {'decision': True, 'unavailable': True}
        if output.get('status') == 'exhausted':
            if type(output.get('share_started')) is not bool: raise ValueError('Invalid file retry outcome')
            return {'decision': True, 'exhausted': True, 'share_started': output['share_started']}
        if output.get('status') != 'confirmed': raise ValueError('Invalid file delivery outcome')
        return {'decision': True, 'delivered': True, 'ts': output['ts'], 'thread': 'confirmed',
                'fidelity': 'preview' if incomplete else 'changed' if output.get('changed') else 'exact',
                'request_id': result.request_id}


async def share_attachment(service, request, principal, key, attachment):
    job = str(uuid.uuid5(uuid.NAMESPACE_URL, request.event_id + ":" + key))
    try:
        result = await service.file_sender.post(
            request=request, principal=principal, job_id=job, chat=True, attachment=attachment,
            text=ATTACHMENT_REPLY, preview=ATTACHMENT_REPLY)
    except (EffectNotApplied, ReviewUnavailable, FileRejected):
        return {"error": "The file could not be shared."}
    except (EffectUncertain, OSError, TimeoutError, ValueError):
        result = {}
    if result.get("delivered") and result.get("thread") == "confirmed":
        return {"delivered": True, "file": True, "ts": result["ts"], "text": ATTACHMENT_REPLY,
                "file_type": attachment[0].rsplit(".", 1)[-1].lower()}
    return {"uncertain": True, "error": "File delivery unconfirmed. Do not send it again."}
