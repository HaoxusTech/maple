"""Slack and GitHub clients for isolated qualification runs."""

from decimal import Decimal
import json
import re
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

from maple.slack_presentation import FULL_FILE_NOTICE, MAX_RESPONSE_BYTES, MAX_VISIBLE_CHARS


REPO = re.compile(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z')
_SLACK_TS = re.compile(r'[0-9]+\.[0-9]+\Z')


class QualificationError(RuntimeError):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def slack(token, method, payload, *, required_scopes=()):
    url = 'https://slack.com/api/' + method
    headers = {'Authorization': 'Bearer ' + token}
    if method in ('auth.test', 'users.info', 'conversations.info', 'conversations.history', 'conversations.replies',
                  'files.info'):
        query = urllib.parse.urlencode(payload)
        request = urllib.request.Request(url + ('?' + query if query else ''), headers=headers)
    elif method == 'chat.postMessage':
        headers['Content-Type'] = 'application/json; charset=utf-8'
        request = urllib.request.Request(url, data=json.dumps(payload).encode(), headers=headers)
    else:
        raise QualificationError('Unsupported Slack method')
    opener = urllib.request.build_opener(NoRedirect())
    for attempt in range(4):
        try:
            with opener.open(request, timeout=30) as response:
                result = json.load(response)
                scope_header = response.headers.get('x-oauth-scopes') if required_scopes else None
            break
        except urllib.error.HTTPError as error:
            code = error.code
            retry_after = error.headers.get('Retry-After', '') if error.headers is not None else ''
            error.close()
            delay = None
            if request.get_method() == 'GET' and attempt < 3:
                if (code == 429 and isinstance(retry_after, str) and retry_after.isascii()
                        and retry_after.isdecimal() and len(retry_after) <= 3 and int(retry_after) <= 60):
                    delay = int(retry_after)
                elif code in (500, 502, 503, 504):
                    delay = 2 ** attempt
            if delay is None:
                raise QualificationError(f'Slack {method} HTTP {code}') from None
            time.sleep(delay)
        except (OSError, ValueError) as error:
            raise QualificationError('Slack ' + method + ' request failed: ' + type(error).__name__) from None
    if not isinstance(result, dict):
        raise QualificationError('Slack response was not an object')
    if not result.get('ok'):
        raise QualificationError('Slack ' + method + ' failed: ' + str(result.get('error', 'unknown')))
    if required_scopes:
        if scope_header is None:
            raise QualificationError('Slack could not verify the bot token scopes')
        missing = sorted(set(required_scopes) - {scope.strip() for scope in scope_header.split(',')})
        if missing:
            raise QualificationError('Slack bot token lacks required scopes: ' + ', '.join(missing))
    return result


def preflight(user_token, bot_token, team, channel, maple_user):
    auth = slack(user_token, 'auth.test', {})
    if auth.get('team_id') != team or not auth.get('user_id') or auth.get('bot_id'):
        raise QualificationError('Token must belong to a human in the configured Slack workspace')
    bot = slack(bot_token, 'auth.test', {}, required_scopes=('files:read', 'files:write'))
    if bot.get('team_id') != team or bot.get('user_id') != maple_user or not bot.get('bot_id'):
        raise QualificationError('Read token must belong to the configured Maple bot')
    user = slack(bot_token, 'users.info', {'user': auth['user_id']}).get('user', {})
    if (user.get('is_bot') or user.get('is_app_user') or user.get('deleted')
            or user.get('is_email_confirmed') is not True or not user.get('profile', {}).get('email')):
        raise QualificationError('A human test identity with a confirmed Slack email is required')
    conversation = slack(bot_token, 'conversations.info', {'channel': channel}).get('channel', {})
    if not conversation.get('is_im') or conversation.get('user') != auth['user_id']:
        raise QualificationError('Configured channel must be the human test user\'s Maple DM')
    slack(bot_token, 'conversations.history', {'channel': channel, 'limit': 1})
    return auth['user_id']


def message_text(message):
    """Use the returned visible answer, preserving Slack's fallback separately."""
    from maple.slack_reply import _answer_parts, _unescape_slack_text
    parts=_answer_parts(message)
    if parts is not None:return parts[0]
    text=message.get('text')
    if isinstance(text,str) and text.endswith('[Some characters are omitted from this notification.]'):
        raise QualificationError('The complete visible Slack answer could not be reconstructed')
    return _unescape_slack_text(text) if isinstance(text,str) else text


def wait_reply(token, channel, timestamp, maple_user, timeout, *, after=None, enforce_display_limit=True):
    if after is not None and (not isinstance(after,str) or not _SLACK_TS.fullmatch(after)):
        raise QualificationError('Slack source timestamp is invalid')
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = slack(token, 'conversations.replies', {'channel': channel, 'ts': timestamp, 'limit': 100})
        if after is not None:
            metadata = result.get('response_metadata', {})
            if not isinstance(metadata, dict):
                raise QualificationError('Slack thread pagination is invalid')
            if result.get('has_more') or metadata.get('next_cursor'):
                raise QualificationError('Slack thread exceeds the supported test history')
        messages = result.get('messages', [])
        answers = []
        for item in messages:
            if item.get('ts') == timestamp or item.get('user') != maple_user:
                continue
            if after is not None and (not isinstance(item.get('ts'),str) or not _SLACK_TS.fullmatch(item['ts'])
                                      or Decimal(item['ts'])<=Decimal(after)):
                continue
            text = message_text(item)
            if not isinstance(text, str) or not text.strip():
                continue
            if len(text) > MAX_RESPONSE_BYTES:
                raise QualificationError('Slack response exceeds the supported limit')
            if enforce_display_limit and len(text) > MAX_VISIBLE_CHARS:
                raise QualificationError('Slack displayed a response over the message limit')
            if text.strip() in ('The full response is attached as a file.',
                                'A truncated response is attached as a file.'):
                continue
            answers.append(item)
        if after is not None:
            source=next((item for item in messages if item.get('ts')==after),None)
            reactions=(source.get('reactions') or []) if isinstance(source,dict) else []
            if not isinstance(reactions,list): raise QualificationError('Slack reactions are invalid')
            own={item['name'] for item in reactions if isinstance(item,dict) and isinstance(item.get('name'),str)
                 and isinstance(item.get('users'),list) and maple_user in item['users']}
            if own & {'x','black_square_for_stop','warning'}:
                raise QualificationError('The agent ended without a confirmed final answer')
            if 'eyes' not in own:
                time.sleep(2)
                continue
        if answers:
            replies = []
            for item in answers:
                reply = {'ts': item['ts'], 'text': message_text(item)}
                if reply['text']!=item.get('text'):
                    reply['notification_text']=item.get('text')
                    if 'blocks' in item:reply['blocks']=item['blocks']
                if reply['text'].endswith(FULL_FILE_NOTICE):
                    files = item.get('files')
                    reply['file_ids'] = ([file.get('id') for file in files]
                                         if isinstance(files, list) and all(isinstance(file, dict) for file in files)
                                         else [])
                replies.append(reply)
            return replies
        time.sleep(2)
    raise QualificationError('No final Slack reply before timeout; outcome is unknown')


def read_attachment(token, channel, thread, reply):
    """Read the bot's response file only after Slack confirms its thread."""
    ids = reply.get('file_ids')
    if not isinstance(ids, list) or len(ids) != 1 or not isinstance(ids[0], str) or not re.fullmatch(r'F[A-Z0-9]{1,31}', ids[0]):
        raise QualificationError('Slack response attachment was not identified')
    file_id = ids[0]
    info = slack(token, 'files.info', {'file': file_id}).get('file')
    if (not isinstance(info, dict) or info.get('id') != file_id or info.get('is_external') is not False
            or info.get('mode') == 'external' or info.get('filetype') == 'remote'
            or type(info.get('size')) is not int or not 0 < info['size'] <= MAX_RESPONSE_BYTES):
        raise QualificationError('Slack response attachment metadata is invalid')
    shares = info.get('shares')
    if not isinstance(shares, dict): raise QualificationError('Slack response attachment share is unconfirmed')
    matches = []
    for visibility in ('private', 'public'):
        channels = shares.get(visibility, {})
        if not isinstance(channels, dict): raise QualificationError('Slack response attachment share is unconfirmed')
        entries = channels.get(channel, [])
        if not isinstance(entries, list): raise QualificationError('Slack response attachment share is unconfirmed')
        matches.extend(item for item in entries if isinstance(item, dict)
                       and item.get('thread_ts') == thread and item.get('ts') == reply.get('ts'))
    if len(matches) != 1: raise QualificationError('Slack response attachment share is unconfirmed')
    url = info.get('url_private_download') or info.get('url_private')
    if not isinstance(url, str) or len(url) > 4096:
        raise QualificationError('Slack response attachment URL is invalid')
    try:
        parsed = urllib.parse.urlsplit(url)
        valid_url = (parsed.scheme == 'https' and parsed.netloc == 'files.slack.com'
                     and parsed.username is None and parsed.password is None and not parsed.fragment)
    except ValueError:
        valid_url = False
    if not valid_url: raise QualificationError('Slack response attachment URL is invalid')
    try:
        request = urllib.request.Request(url, headers={'Authorization': 'Bearer ' + token, 'Accept-Encoding': 'identity'})
        with urllib.request.build_opener(NoRedirect()).open(request, timeout=30) as response:
            if response.status != 200: raise ValueError('Unexpected status')
            data = response.read(MAX_RESPONSE_BYTES + 1)
        if len(data) != info['size']: raise ValueError('Unexpected size')
        text = data.decode('utf-8')
    except (OSError, ValueError, TypeError, AttributeError):
        raise QualificationError('Slack response attachment could not be read completely') from None
    return {'id': file_id, 'text': text}


def github(path):
    result = subprocess.run(['gh', 'api', path], capture_output=True, text=True, timeout=60)
    if result.returncode:
        raise QualificationError('GitHub evidence query failed; inspect gh authentication and access')
    try:
        return json.loads(result.stdout)
    except ValueError:
        raise QualificationError('GitHub evidence response was not JSON') from None


def wait_for_workspace(read,timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = read()
        if result['passed']:
            return result
        time.sleep(3)
    raise QualificationError('Workspace publication was not confirmed after session closure')
