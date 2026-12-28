"""Export a pinned extension from verified local Git objects.

Adapted from the reference extension export. The caller must authenticate the
pin, protect the object store and destination from concurrent mutation, and
audit local file activity. This does not install a native plugin.
"""

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import subprocess

from .private_storage import private_directory


_OBJECT_ID=re.compile(r'(?:[0-9a-f]{40}|[0-9a-f]{64})\Z')
_ENV={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C.UTF-8',
      'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null','GIT_CONFIG_SYSTEM':'/dev/null',
      'GIT_NO_REPLACE_OBJECTS':'1','GIT_NO_LAZY_FETCH':'1','GIT_TERMINAL_PROMPT':'0'}
_TREE_LIMIT=2*1024*1024
_FILE_LIMIT=16*1024*1024
_TOTAL_LIMIT=64*1024*1024
_NODE_LIMIT=4096
_DEPTH_LIMIT=32


class ExtensionExportError(ValueError):
    """A pinned extension cannot be exported safely."""


@dataclass(frozen=True)
class ExtensionExport:
    revision: str
    files: tuple[tuple[str,str], ...]


def export_extension(repository, revision, destination):
    """Write verified committed files into an empty owner-only directory.

    Invalid source trees are rejected before any file is written. An I/O error
    during export can leave a partial destination; callers must reconcile it.
    """
    try: source=Path(repository); target=Path(destination)
    except (TypeError,ValueError): raise ExtensionExportError('Absolute paths are required') from None
    if (not source.is_absolute() or '..' in source.parts or not target.is_absolute() or '..' in target.parts
            or not isinstance(revision,str) or not _OBJECT_ID.fullmatch(revision)):
        raise ExtensionExportError('Absolute paths and a full pinned commit are required')
    target=private_directory(target,require_absolute=True)
    if any(target.iterdir()): raise ExtensionExportError('Extension export destination must be empty')

    def git(*args):
        try:
            return subprocess.run(['/usr/bin/git','--no-replace-objects','-C',str(source),*args],
                stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=_ENV,timeout=30,check=True).stdout
        except (OSError,subprocess.SubprocessError):
            raise ExtensionExportError('Pinned extension objects are unavailable') from None

    total=0
    def object_bytes(kind,oid,limit):
        nonlocal total
        raw=git('cat-file','-s',oid).strip()
        if not raw.isdigit(): raise ExtensionExportError('Invalid extension object size')
        size=int(raw)
        if size>limit or total+size>_TOTAL_LIMIT: raise ExtensionExportError('Extension exceeds export limits')
        content=git('cat-file',kind,oid)
        if len(content)!=size: raise ExtensionExportError('Extension object size changed')
        hashed=kind.encode()+b' '+str(size).encode()+b'\0'+content
        algorithm='sha1' if len(oid)==40 else 'sha256'
        if hashlib.new(algorithm,hashed).hexdigest()!=oid: raise ExtensionExportError('Extension object hash mismatch')
        total+=size
        return content

    def entries(raw):
        position=0; seen=set(); width=len(revision)//2
        while position<len(raw):
            try:
                space=raw.index(b' ',position); end=raw.index(b'\0',space+1)
                mode=raw[position:space]; name_bytes=raw[space+1:end]
                oid_bytes=raw[end+1:end+1+width]
                if len(oid_bytes)!=width: raise ValueError
                name=name_bytes.decode('utf-8'); position=end+1+width
                if (not name or name in ('.','..') or name.casefold()=='.git' or '/' in name or '\\' in name
                        or len(name_bytes)>255 or any(ord(char)<32 or ord(char)==127 for char in name)
                        or name in seen or mode not in (b'40000',b'100644',b'100755')):
                    raise ValueError
                seen.add(name)
            except (ValueError,UnicodeError): raise ExtensionExportError('Unsafe extension tree entry') from None
            yield mode,name,oid_bytes.hex()

    if git('cat-file','-t',revision).strip()!=b'commit': raise ExtensionExportError('Extension pin is not a commit')
    commit=object_bytes('commit',revision,_TREE_LIMIT)
    try:
        first=commit.split(b'\n',1)[0]
        if not first.startswith(b'tree '): raise ValueError
        root=first[5:].decode('ascii')
        if not _OBJECT_ID.fullmatch(root) or len(root)!=len(revision): raise ValueError
    except (ValueError,UnicodeError): raise ExtensionExportError('Invalid extension commit metadata') from None
    pending=[((),b'40000',root)]; directories=[]; files=[]; count=0
    while pending:
        parts,mode,oid=pending.pop()
        count+=1
        if count>_NODE_LIMIT or len(parts)>_DEPTH_LIMIT: raise ExtensionExportError('Extension tree exceeds limits')
        if mode==b'40000':
            tree=object_bytes('tree',oid,_TREE_LIMIT)
            if parts: directories.append(parts)
            children=list(entries(tree))
            for child_mode,name,child_oid in reversed(children):
                child=(*parts,name)
                if len('/'.join(child).encode('utf-8'))>4096: raise ExtensionExportError('Extension path is too long')
                pending.append((child,child_mode,child_oid))
        else:
            content=object_bytes('blob',oid,_FILE_LIMIT)
            files.append((parts,mode,content))

    root_fd=os.open(target,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    descriptors={():root_fd}
    try:
        if os.listdir(root_fd): raise ExtensionExportError('Extension export destination changed')
        for parts in directories:
            parent=descriptors[parts[:-1]]
            os.mkdir(parts[-1],0o700,dir_fd=parent)
            descriptors[parts]=os.open(parts[-1],os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
        result=[]
        for parts,mode,content in files:
            flags=os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC
            descriptor=os.open(parts[-1],flags,0o700 if mode==b'100755' else 0o600,dir_fd=descriptors[parts[:-1]])
            with os.fdopen(descriptor,'wb') as output:
                os.fchmod(output.fileno(),0o700 if mode==b'100755' else 0o600)
                output.write(content); output.flush(); os.fsync(output.fileno())
            result.append(('/'.join(parts),hashlib.sha256(content).hexdigest()))
        for descriptor in reversed(list(descriptors.values())): os.fsync(descriptor)
        return ExtensionExport(revision,tuple(sorted(result)))
    finally:
        for descriptor in reversed(list(descriptors.values())): os.close(descriptor)
