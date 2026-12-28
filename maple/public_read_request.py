"""Identify a requested public page and its audited reader command."""

import re
import shlex

from .web_read import _url as validate_web_url


_EXPLICIT_READ_REQUEST = re.compile(
    r"\s*(?:(?:can|could|would)\s+you\s+)?(?:please\s+)?(?:read|open|inspect)\s+(?:the\s+)?"
    r"(?:link\s+)?(?P<link_open><)?(?P<public_url>https?://[^\s<>|]+)",
    re.IGNORECASE,
)


_NAMED_SOURCE_REQUEST = re.compile(
    r"(?:^|[.!?](?=\s)|\n)\s*use\s+(?:this|the following)\b"
    r"[^:\r\n<>\"']{0,80}:\s*(?P<link_open><)?(?P<public_url>https?://[^\s<>|\"']+)"
    r"(?(link_open)(?:\|[^<>\r\n]*)?>)\s*\Z",
    re.IGNORECASE,
)


_GITHUB_CLI_REQUEST = re.compile(
    r"\s*(?:(?:can|could|would)\s+you\s+)?(?:please\s+)?"
    r"(?:using|use|with)\s+(?:the\s+)?(?:native\s+)?(?:GitHub\s+CLI|[\x60]?gh[\x60]?)"
    r"(?=\s|[,.:]|$)",
    re.IGNORECASE,
)
_GITHUB_METADATA = re.compile(r"\b(?:default\s+branch|archived|archive\s+status)\b", re.IGNORECASE)
_GITHUB_LOOKUP = re.compile(
    r"\s*(?:(?:can|could|would)\s+you\s+)?(?:please\s+)?"
    r"(?:check|look\s+up|inspect|find|verify|confirm|tell\s+me|what(?:['\u2019]s|\s+is)|is)\b",
    re.IGNORECASE,
)
_GITHUB_REPOSITORY = re.compile(
    r"(?:https?://github\.com/|(?<![\w./-]))"
    r"(?P<repo>[a-z0-9-]+/[a-z0-9_.-]+)(?=\W|$)",
    re.IGNORECASE,
)


def github_metadata_requested(text):
    """Recognize a live GitHub metadata check without executing a command."""
    if not _GITHUB_METADATA.search(text):
        return False
    return (_GITHUB_CLI_REQUEST.match(text) is not None
            or (_GITHUB_LOOKUP.match(text) is not None and _GITHUB_REPOSITORY.search(text) is not None))


def github_metadata_context(text):
    """Tell the worker to verify a new read and leave prior answers as context."""
    if not github_metadata_requested(text):
        return ''
    instruction = (
        "[Verify the requested GitHub repository metadata with an authorized GitHub CLI read during this turn. "
        "Use the current result to answer. An earlier read or answer does not verify current repository state. "
        "If access or the read fails, say what you could not verify. "
        "Use exec_command with default permissions and omit justification and sandbox_permissions.]\n"
    )
    repositories = {match['repo'].rstrip('.') for match in _GITHUB_REPOSITORY.finditer(text)}
    if len(repositories) != 1:
        return instruction
    path = shlex.quote('repos/' + repositories.pop())
    fields = shlex.quote('{default_branch,archived,html_url}')
    return instruction + f'gh api {path} --jq {fields}\n'


def public_read_url(text):
    """Return the public page in an explicit read command."""
    return _validated_match_url(_EXPLICIT_READ_REQUEST.match(text), text)


def named_source_url(text):
    """Recognize an explicit single source supplied after the question."""
    if len(re.findall(r'https?://', text, re.IGNORECASE)) != 1:
        return None
    return _validated_match_url(_NAMED_SOURCE_REQUEST.search(text), text)


def _validated_match_url(match, text):
    if match is None or (url := match['public_url']) is None:
        return None
    if match['link_open']:
        if re.match(r'(?:\|[^<>\r\n]*)?>', text[match.end('public_url'):]) is None:
            return None
    elif url[-1] in '.,!?:;)]}':
        return None
    url = url.replace('&amp;', '&')
    try:
        validate_web_url(url)
    except ValueError:
        return None
    return url


_READER_DETAIL_TERMS = re.compile(r"\b(?:maple-web|commands?|commandes?|tools?|outils?)\b", re.IGNORECASE)
_READER_EXAMPLE = re.compile(
    r"(?:^|[.!?,;]\s+|\b(?:and|or|et|ou)\s+)(?:please\s+|veuillez\s+)?"
    r"(?:give|show|include|provide|donnez|montrez|incluez|fournissez)\s+"
    r"(?:(?:me|us)\s+)?(?:(?:only|just|seulement|simplement)\s+)?"
    r"(?:an?|un|une)\s+(?:(?:reader|command|tool)\s+)?(?:example|exemple)\b",
    re.IGNORECASE,
)


def reader_diagnostic_candidate(messages):
    """Allow the intent model to assess a named-page request about its reader."""
    return (len(messages)==1 and public_read_url(messages[0]) is not None
            and _READER_DETAIL_TERMS.search(messages[0]) is not None)


def reader_example_requested(messages):
    """Recognize directly requested examples even when no reader ran."""
    return reader_diagnostic_candidate(messages) and _READER_EXAMPLE.search(messages[0]) is not None


def public_read_context(text):
    url = public_read_url(text) or named_source_url(text)
    if url is None:
        return ''
    return ('[Suggested shell command for the link in the original message. Execution is a separate worker action. '
            'When the original message asks you to read or verify the page, run the command during this turn before answering, '
            'even if an earlier turn read the same URL. If this read fails, say what you could not verify. '
            'Use exec_command with default permissions and omit justification and sandbox_permissions. '
            'Use the result to verify the requested source. Honor the sources the user permits for each fact. '
            'When the user limits a fact to the named page, leave out values from linked documents and prior answers. '
            'Say when the page omits the requested fact. If the native result is shortened, filter the reader output '
            'or set max_output_tokens on the Codex command call. The reader command has no output-limit flag.]\n'
            f'{read_command(url)}\n')


def read_command(url):
    """Render the reader command using the requested page as one shell argument."""
    return 'maple-web read ' + shlex.quote(url)


def recorded_read_command(command, url):
    """Match a reader invocation or a single command in Codex's shell wrapper."""
    if not isinstance(command,str):
        return None
    command=command.strip()
    canonical=read_command(url)
    bare={canonical,'/usr/bin/'+canonical}
    if command in bare:
        return command
    try:
        words=shlex.split(command)
    except ValueError:
        return None
    # Require literal arguments; shell expansions and compound commands
    # cannot establish which page a reader actually requested.
    if (len(words)==3 and words[0] in ('bash','/bin/bash','/usr/bin/bash','sh','/bin/sh','/usr/bin/sh')
            and words[1] in ('-c','-lc') and words[2] in bare and shlex.join(words)==command):
        return words[2]
    return None
