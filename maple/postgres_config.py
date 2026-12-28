"""Validate protected PostgreSQL connection settings for trusted services."""

import re
from urllib.parse import parse_qs, unquote, urlsplit


def postgres_dsn(value, *, allow_insecure_loopback_fixture):
    """Require verified TCP TLS or an explicitly selected local Unix socket.

    The host must isolate and authenticate the Unix socket's filesystem mount;
    this parser does not establish the server identity or protect the mount.
    """
    if (not isinstance(value,str) or not value or any(ord(char)<33 or ord(char)==127 for char in value)
            or type(allow_insecure_loopback_fixture) is not bool):
        raise ValueError('A protected PostgreSQL URI is required')
    try:
        parsed=urlsplit(value); options=parse_qs(parsed.query,keep_blank_values=True,strict_parsing=True)
        port=parsed.port
    except ValueError:
        raise ValueError('PostgreSQL URI is invalid') from None
    if (parsed.scheme not in ('postgres','postgresql') or not parsed.hostname or not parsed.username
            or parsed.netloc.count('@')!=1 or parsed.fragment or not parsed.path or parsed.path=='/'
            or port is None or not 1<=port<=65535
            or any(key not in ('sslmode',) or len(values)!=1 for key,values in options.items())):
        raise ValueError('PostgreSQL URI is invalid')
    mode=options.get('sslmode',[None])[0]
    try:
        if re.search(r'%(?![0-9a-fA-F]{2})',parsed.hostname): raise ValueError
        host=unquote(parsed.hostname,errors='strict')
    except (UnicodeError,ValueError):
        raise ValueError('PostgreSQL URI is invalid') from None
    if host.startswith('/'):
        parts=host.split('/')[1:]
        if (not re.fullmatch(r'/[A-Za-z0-9._/-]+',host) or any(part in ('','.','..') for part in parts)
                or len(host.encode('ascii'))+len('/.s.PGSQL.')+len(str(port))>107 or mode!='disable'):
            raise ValueError('A bounded local PostgreSQL socket and sslmode=disable are required')
        return value
    if '%' in parsed.hostname or ',' in host or '/' in host:
        raise ValueError('A single PostgreSQL TCP host is required')
    if mode!='verify-full' and not (allow_insecure_loopback_fixture and parsed.hostname=='127.0.0.1'
                                     and mode=='disable'):
        raise ValueError('PostgreSQL must use verified TLS')
    return value
