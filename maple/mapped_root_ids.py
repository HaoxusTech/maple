"""Reserve distinct subordinate UID/GID ranges for local mapped-root workers."""

import fcntl
import json
import os
from pathlib import Path
import re
import stat
import uuid

from .private_storage import private_directory


_BASE=1 << 30
_SLOTS=8192
_WIDTH=65536
_KEY=re.compile(r'[0-9a-f]{32}\Z')


def _object(pairs):
    value={}
    for key,item in pairs:
        if key in value: raise ValueError('Duplicate worker identity allocation')
        value[key]=item
    return value


def reserve(directory, principal_key):
    """Durably allocate one non-overlapping range in a private host directory."""
    if not isinstance(principal_key,str) or not _KEY.fullmatch(principal_key):
        raise ValueError('A verified principal key is required')
    directory=Path(directory)
    if not directory.is_absolute() or '..' in directory.parts:
        raise ValueError('An absolute private allocation directory is required')
    try: directory.mkdir(mode=0o700)
    except FileExistsError: pass
    directory=private_directory(directory,require_absolute=True)
    lock=os.open(directory/'allocation.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        info=os.fstat(lock)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_nlink!=1
                or stat.S_IMODE(info.st_mode)!=0o600):
            raise ValueError('Worker identity allocation lock is unsafe')
        fcntl.flock(lock,fcntl.LOCK_EX)
        path=directory/'ranges.json'
        try: fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        except FileNotFoundError: allocations={}
        else:
            try:
                info=os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_nlink!=1
                        or stat.S_IMODE(info.st_mode)!=0o600 or info.st_size>1024*1024):
                    raise ValueError('Worker identity allocations are unsafe')
                with os.fdopen(fd,'r',encoding='ascii',closefd=False) as stream:
                    allocations=json.load(stream,object_pairs_hook=_object)
            finally: os.close(fd)
        if (not isinstance(allocations,dict) or len(allocations)>_SLOTS
                or any(not isinstance(key,str) or not _KEY.fullmatch(key) or type(slot) is not int
                       or not 0<=slot<_SLOTS for key,slot in allocations.items())
                or len(set(allocations.values()))!=len(allocations)):
            raise ValueError('Worker identity allocations are invalid')
        if principal_key not in allocations:
            used=set(allocations.values()); start=int(principal_key[:8],16)%_SLOTS
            slot=next((candidate for offset in range(_SLOTS)
                       if (candidate:=(start+offset)%_SLOTS) not in used),None)
            if slot is None: raise ValueError('No mapped worker identity ranges remain')
            allocations[principal_key]=slot
            temporary=directory/('.ranges-'+uuid.uuid4().hex)
            fd=os.open(temporary,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
            try:
                raw=json.dumps(allocations,sort_keys=True,separators=(',',':')).encode('ascii')
                with os.fdopen(fd,'wb',closefd=False) as stream:
                    stream.write(raw); stream.flush(); os.fsync(fd)
            finally: os.close(fd)
            os.replace(temporary,path)
            parent=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
            try: os.fsync(parent)
            finally: os.close(parent)
        return _BASE+allocations[principal_key]*_WIDTH
    finally:
        os.close(lock)
