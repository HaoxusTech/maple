"""Render public pages in the networkless Sandbox for both Maple agents."""

import asyncio
import base64
import codecs
from email.message import Message
from html.parser import HTMLParser
import re
import subprocess

from .web_search_results import SearchResults


class _InlineFilingHeaders(HTMLParser):
    """Locate complete Inline XBRL headers without re-encoding visible HTML."""

    def __init__(self, source):
        super().__init__(convert_charrefs=False)
        self.source = source
        self.newlines = re.finditer('\n', source)
        self.line = 1
        self.line_start = 0
        self.depth = 0
        self.start = 0
        self.ranges = []

    def source_offset(self):
        line, column = self.getpos()
        while self.line < line:
            self.line_start = next(self.newlines).end()
            self.line += 1
        return self.line_start + column

    def handle_starttag(self, tag, attrs):
        if tag == 'ix:header':
            if self.depth == 0:
                self.start = self.source_offset()
            self.depth += 1

    def handle_startendtag(self, tag, attrs):
        pass

    def handle_endtag(self, tag):
        if tag == 'ix:header' and self.depth:
            self.depth -= 1
            if self.depth == 0:
                end = self.source.index('>', self.source_offset()) + 1
                self.ranges.append((self.start, end))


def _html_preview_source(body):
    if b'<ix:header' not in body.lower():
        return body
    # Latin-1 keeps parser character positions aligned with the original bytes.
    parser = _InlineFilingHeaders(body.decode('latin-1'))
    try:
        parser.feed(parser.source)
        parser.close()
    except AssertionError:
        # HTMLParser can reject malformed declarations that w3m can still render.
        return body
    parts = []
    previous_end = 0
    for start, end in parser.ranges:
        parts.append(body[previous_end:start])
        previous_end = end
    parts.append(body[previous_end:])
    return b''.join(parts)


async def render_html(read_content, charset):
    options = ['-I', charset] if charset else []
    converted = await asyncio.to_thread(subprocess.run,
        ['w3m','-dump','-T','text/html','-O','UTF-8','-cols','100',*options],
        input=_html_preview_source(bytes(read_content)),stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,timeout=20,check=False)
    if converted.returncode:
        raise ValueError('Page could not be rendered')
    return converted.stdout.decode('utf-8',errors='replace')


async def preview(name, response):
    """Return only bounded readable evidence, never raw bytes or headers."""
    try:
        if response["content_encoding"].lower() not in ("", "identity"):
            raise ValueError("Unsupported encoding")
        headers = Message()
        headers["content-type"] = response["content_type"]
        media = headers.get_content_type().lower()
        charset = headers.get_content_charset() or "utf-8"
        codecs.lookup(charset)
        body = base64.b64decode(response["body"], validate=True)
        if name == "web_search" and media == "text/html":
            search = SearchResults()
            search.feed(body.decode("utf-8", errors="replace"))
            search.close()
            text = search.format()
        elif name == "web_read" and media == "text/html":
            text = await render_html(body, headers.get_content_charset())
        elif name == "web_read" and media in ("text/plain", "application/json"):
            text = body.decode(charset)
        else:
            text = ""
        if text.strip():
            return {"source": response["url"], "text": text[:16000], "truncated": len(text) > 16000}
    except (OSError, ValueError, LookupError, AssertionError, subprocess.TimeoutExpired):
        pass
    return {"error": "No readable evidence. Try another public source."}
