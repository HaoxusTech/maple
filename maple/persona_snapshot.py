"""Capture a chat persona from exact local Git objects.

The host must supply an installed extension and its trusted pin. This reader
does not install extensions, authenticate that pin, audit local Git activity,
or activate a chat agent. It adapts the reference persona/SOUL.md and flat
persona/sops/*.md convention without its legacy routing or redaction logic.
"""

from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import re
import subprocess


_OBJECT_ID=re.compile(r'(?:[0-9a-f]{40}|[0-9a-f]{64})\Z')
_ENV={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C.UTF-8',
      'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null','GIT_CONFIG_SYSTEM':'/dev/null',
      'GIT_NO_REPLACE_OBJECTS':'1','GIT_NO_LAZY_FETCH':'1','GIT_TERMINAL_PROMPT':'0'}
_TREE_LIMIT=128*1024
_ROOT_LIMIT=4*1024*1024
_COMMIT_LIMIT=1024*1024
_FILE_LIMIT=16*1024
_SOPS_LIMIT=32*1024
_COUNT_LIMIT=256


class PersonaUnavailable(ValueError):
    """A pinned persona could not be captured safely."""


@dataclass(frozen=True)
class PersonaSnapshot:
    revision: str
    soul: str = field(repr=False)
    sops: tuple[tuple[str,str], ...] = field(repr=False)
    blobs: tuple[tuple[str,str], ...]


def capture_persona(repository, revision):
    """Read bounded persona files from one exact commit, never the worktree."""
    try: path=Path(repository)
    except (TypeError,ValueError): raise PersonaUnavailable('Absolute extension repository required') from None
    if (not path.is_absolute() or '..' in path.parts or not isinstance(revision,str)
            or not _OBJECT_ID.fullmatch(revision)):
        raise PersonaUnavailable('Absolute repository and full pinned commit required')

    def git(*args):
        try:
            return subprocess.run(['/usr/bin/git','--no-replace-objects','-C',str(path),*args],
                stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=_ENV,timeout=30,check=True).stdout
        except (OSError,subprocess.SubprocessError):
            raise PersonaUnavailable('Pinned extension objects are unavailable') from None

    def size(oid, limit):
        raw=git('cat-file','-s',oid).strip()
        if not raw.isdigit() or int(raw)>limit: raise PersonaUnavailable('Persona object exceeds its limit')
        return int(raw)

    def verified_object(kind, oid, limit):
        expected=size(oid,limit); content=git('cat-file',kind,oid)
        if len(content)!=expected: raise PersonaUnavailable('Persona object size changed')
        object_bytes=kind.encode()+b' '+str(len(content)).encode()+b'\0'+content
        algorithm='sha1' if len(oid)==40 else 'sha256'
        if hashlib.new(algorithm,object_bytes).hexdigest()!=oid:
            raise PersonaUnavailable('Persona object hash mismatch')
        return content

    def listing(tree):
        verified_object('tree',tree,_TREE_LIMIT)
        raw=git('ls-tree','-z',tree)
        if len(raw)>_TREE_LIMIT*3: raise PersonaUnavailable('Persona tree listing exceeds its limit')
        records=raw.split(b'\0')
        if records[-1]!=b'' or len(records)-1>_COUNT_LIMIT: raise PersonaUnavailable('Persona tree is too large')
        entries={}
        try:
            for record in records[:-1]:
                metadata,name=record.split(b'\t',1); mode,kind,oid=metadata.split(b' ')
                name=name.decode('utf-8'); oid=oid.decode('ascii')
                if (not name or '/' in name or any(ord(char)<32 or ord(char)==127 for char in name)
                        or name in entries or not _OBJECT_ID.fullmatch(oid)
                        or len(oid)!=len(revision)):
                    raise ValueError
                entries[name]=(mode,kind,oid)
        except (ValueError,UnicodeError): raise PersonaUnavailable('Invalid persona tree metadata') from None
        return entries

    def text(entry, shown):
        if entry is None or entry[0] not in (b'100644',b'100755') or entry[1]!=b'blob':
            raise PersonaUnavailable(shown+' must be a regular Git blob')
        oid=entry[2]; content=verified_object('blob',oid,_FILE_LIMIT)
        try: decoded=content.decode('utf-8')
        except UnicodeError: raise PersonaUnavailable('Persona must be valid UTF-8') from None
        return decoded

    if git('cat-file','-t',revision).strip()!=b'commit': raise PersonaUnavailable('Persona pin is not a commit')
    commit=verified_object('commit',revision,_COMMIT_LIMIT)
    try:
        first=commit.split(b'\n',1)[0]
        if not first.startswith(b'tree '): raise ValueError
        root=first[5:].decode('ascii')
        if not _OBJECT_ID.fullmatch(root) or len(root)!=len(revision): raise ValueError
    except (ValueError,UnicodeError): raise PersonaUnavailable('Persona commit metadata is invalid') from None
    verified_object('tree',root,_ROOT_LIMIT)
    raw=git('ls-tree','-z',revision,'--','persona')
    try:
        records=raw.split(b'\0')
        if len(records)!=2 or records[-1]!=b'': raise ValueError
        metadata,name=records[0].split(b'\t',1); mode,kind,oid=metadata.split(b' ')
        tree=oid.decode('ascii')
        if (name!=b'persona' or mode!=b'040000' or kind!=b'tree'
                or not _OBJECT_ID.fullmatch(tree) or len(tree)!=len(revision)):
            raise ValueError
    except (ValueError,UnicodeError): raise PersonaUnavailable('Persona directory is unavailable') from None
    entries=listing(tree); soul_entry=entries.get('SOUL.md'); soul=text(soul_entry,'SOUL.md')
    if not soul.strip(): raise PersonaUnavailable('Persona SOUL.md is empty')
    sops=[]; blobs=[('persona/SOUL.md',soul_entry[2])]
    directory=entries.get('sops')
    if directory is not None:
        if directory[0]!=b'040000' or directory[1]!=b'tree': raise PersonaUnavailable('Persona SOPs must be a tree')
        total=0
        for name,entry in sorted(listing(directory[2]).items()):
            if entry[0] not in (b'100644',b'100755') or entry[1]!=b'blob':
                raise PersonaUnavailable('Persona SOPs must be flat regular files')
            if not name.endswith('.md'): continue
            if name.lower() in ('agents.md','gemini.md','claude.md'):
                raise PersonaUnavailable('Persona SOP cannot be a native context file')
            value=text(entry,'SOP'); total+=len(value.encode('utf-8'))
            if total>_SOPS_LIMIT: raise PersonaUnavailable('Persona SOPs exceed their total limit')
            sops.append((name,value)); blobs.append(('persona/sops/'+name,entry[2]))
    return PersonaSnapshot(revision,soul,tuple(sops),tuple(blobs))
