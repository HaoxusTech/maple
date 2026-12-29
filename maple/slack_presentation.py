"""Bound Slack-visible text without asking the worker to repeat its work."""

from html import escape
import json
import unicodedata


# These non-emoji symbols carry meaning in signed values and units.
# Dropping a minus from a notification reverses the reported change.
_NUMERIC_SYMBOLS = frozenset("−°")

MAX_VISIBLE_CHARS = 1024
MAX_MODAL_SECTION_CHARS = 3000
# Bound both Slack's escaped text and the JSON carried through audited relays.
MAX_MODAL_TEXT_BYTES = 32 * 1024
# JSON escaping and two audit encodings can substantially expand the text.
MAX_RESPONSE_BYTES = 128 * 1024
TRUNCATED_REPLY_NOTICE = '\n\n[Truncated; the full response was not delivered.]'
FULL_FILE_NOTICE = '\n\n[Preview; full response attached as a file.]'
PARTIAL_FILE_NOTICE = '\n\n[Preview; a truncated response is attached.]'
RESPONSE_LIMIT_NOTICE = ('\n\n[Response truncated at the delivery limit; remaining content was not delivered. '
                         'A retry may be needed; earlier actions may have completed.]')


def response_fits(text):
    try:
        return isinstance(text, str) and len(text.encode('utf-8')) <= MAX_RESPONSE_BYTES
    except UnicodeError:
        return False


def limit_response(text):
    """Bound retained response bytes and explicitly label any missing tail."""
    raw = text.encode('utf-8')
    if len(raw) <= MAX_RESPONSE_BYTES: return text, False
    budget = MAX_RESPONSE_BYTES - len(RESPONSE_LIMIT_NOTICE.encode('utf-8'))
    return raw[:budget].decode('utf-8', errors='ignore') + RESPONSE_LIMIT_NOTICE, True


def visible_length(text):
    """Conservatively count Slack's escaped text, including the notice."""
    return len(escape(text, quote=False))


def modal_sections(text):
    """Split at line boundaries without dropping or changing review text."""
    if not isinstance(text, str) or not text:
        raise ValueError('A nonempty modal section is required')
    try:
        text.encode('utf-8')
        encoded = json.dumps(text, ensure_ascii=True).encode('ascii')
    except UnicodeError:
        raise ValueError('Modal text is not valid UTF-8') from None
    if len(encoded) > MAX_MODAL_TEXT_BYTES or visible_length(text) > MAX_MODAL_TEXT_BYTES:
        raise ValueError('Modal text exceeds the supported limit')
    sections = []
    while text:
        part = prefix_within(text, MAX_MODAL_SECTION_CHARS)
        if not part:
            raise ValueError('Modal text cannot be represented')
        if len(part) < len(text):
            boundary = part.rfind('\n') + 1
            if not boundary:
                raise ValueError('A line exceeds the Slack modal section limit')
            part = part[:boundary]
        sections.append(part)
        text = text[len(part):]
    return tuple(sections)


def needs_file(text):
    """Use a file only when the displayed text exceeds the limit."""
    return visible_length(text) > MAX_VISIBLE_CHARS


def needs_safe_fallback(text):
    """Account conservatively for Slack expanding Unicode emoji into aliases."""
    size = 0
    for char in text:
        category = unicodedata.category(char)
        # Slack's emoji dataset may include characters newer than the Python
        # Unicode tables, where they appear unassigned (category Cn).
        could_be_emoji = (ord(char) > 127 and char not in _NUMERIC_SYMBOLS and (category[0] in ('S','C') or char in
            ('\u203c', '\u2049', '\u2122', '\u2139', '\u3030', '\u303d', '\u3297', '\u3299',
             '\ufe0e', '\ufe0f', '\u20e3', '\u200d')))
        size += 128 if could_be_emoji else visible_length(char)
        if size > MAX_VISIBLE_CHARS: return True
    return False


def safe_preview(text, notice):
    """Do not let Slack turn Unicode symbols in a preview into long aliases."""
    safe = ''.join(' ' if (unicodedata.category(char)=='Cc' and char not in ('\n','\t')
                   or ord(char) > 127 and char not in _NUMERIC_SYMBOLS and (unicodedata.category(char)[0] in ('S', 'C')
                   or char in ('\u203c', '\u2049', '\u3030', '\u303d')
                   or char in ('\ufe0e', '\ufe0f', '\u20e3'))) else char for char in text)
    return prefix_within(safe, MAX_VISIBLE_CHARS-visible_length(notice)).rstrip() + notice


def prefix_within(text, budget):
    """Retain the longest prefix whose Slack-escaped form fits the budget."""
    used = 0
    for index, char in enumerate(text):
        used += visible_length(char)
        if used > budget:
            return text[:index]
    return text


def suffix_within(text, budget):
    """Retain the newest text whose Slack-escaped form fits the budget."""
    used = 0
    for index in range(len(text)-1, -1, -1):
        used += visible_length(text[index])
        if used > budget:
            return text[index+1:]
    return text


def reply_preview(text):
    if not needs_file(text):
        return text, False
    return safe_preview(text, TRUNCATED_REPLY_NOTICE), True
