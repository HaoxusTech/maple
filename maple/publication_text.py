"""Shared text-content check for workspace and GitHub publication."""

import re


def decode_publication_text(content):
    """Decode UTF-8 and reject control characters outside text whitespace.

    This is a content check, not proof that arbitrary printable data is safe
    to publish. Authorization and governance still apply separately.
    """
    # PDFs can consist entirely of printable ASCII, and readers can accept a
    # short preamble before the header. A leading header also catches partial
    # documents; document-shaped header and EOF lines catch prefixed PDFs
    # without rejecting source code that merely mentions both marker strings.
    leading=content.removeprefix(b'\xef\xbb\xbf').lstrip(b' \t\r\n\f')
    header=re.search(rb'(?:\A|[\r\n])%PDF-[0-9]\.[0-9](?:[\r\n]|\Z)',content[:1040])
    end=re.search(rb'(?:\A|[\r\n])%%EOF(?:[ \t]*[\r\n]|\Z)',content)
    if leading.startswith(b'%PDF-') or (header and header.start()<1024 and end):
        raise ValueError('PDF documents are not text sources')
    text=content.decode('utf-8')
    if any((ord(char)<32 and char not in '\t\n\r\v\f') or 127<=ord(char)<=159 for char in text):
        raise ValueError('Text contains unsupported control characters')
    return text
