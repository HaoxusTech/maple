"""Read verified text and the stable main ref in an isolated qualification."""

import hashlib
import re

_OID = re.compile(r'(?:[0-9a-f]{40}|[0-9a-f]{64})\Z')


class LocalEvidenceError(ValueError):
    """Local Git evidence is unavailable, ambiguous or changed while reading."""


def _main(repo):
    if repo._git('symbolic-ref','-q','refs/heads/main',allowed=(0,1))[0]==0:
        raise LocalEvidenceError('Protected main must be a direct ref')
    oid=repo._git('rev-parse','--verify','refs/heads/main')[1].decode('ascii').strip()
    if not _OID.fullmatch(oid): raise LocalEvidenceError('Local main is invalid')
    return oid


def _text(repo,revision,path):
    raw=repo._git('ls-tree','-z',revision,'--',path,limit=8192)[1]
    if not raw.endswith(b'\0') or raw.count(b'\0')!=1:
        raise LocalEvidenceError('Expected local text file is unavailable')
    try:
        metadata,name=raw[:-1].split(b'\t',1)
        mode,kind,oid=metadata.decode('ascii').split(' ')
        if (name.decode('utf-8')!=path or mode not in ('100644','100755') or kind!='blob'
                or not _OID.fullmatch(oid)):
            raise ValueError
        content=repo._git('cat-file','blob',oid,limit=65536)[1]
        if b'\0' in content: raise ValueError
        digest=hashlib.new('sha1' if len(oid)==40 else 'sha256',
                           b'blob '+str(len(content)).encode()+b'\0'+content).hexdigest()
        if digest!=oid: raise ValueError
        return content.decode('utf-8')
    except (UnicodeError,ValueError):
        raise LocalEvidenceError('Local file is not verified text') from None
