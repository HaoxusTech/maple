"""Trusted, review-specific evidence command configuration."""

import os
from pathlib import Path
import stat

from .governance_evidence_tool import ReviewEvidence, _review_binding
from .model_relay import _encode, _parse


def _validate(value):
    fields={'request_id','request_digest','requirements_identity','review_binding'}
    if not isinstance(value,dict) or set(value)!=fields:
        raise ValueError('Invalid evidence scope')
    if _review_binding(value['request_id'],value['request_digest'],value['requirements_identity'])!=value['review_binding']:
        raise ValueError('Evidence scope binding differs')
    return value


def write_scope(path, evidence):
    """Create a fresh scope in a trusted directory, returning its inode identity."""
    if not isinstance(evidence,ReviewEvidence): raise ValueError('Bound evidence is required')
    path=Path(path)
    if not path.is_absolute() or '..' in path.parts: raise ValueError('An absolute scope path is required')
    value={key:evidence.manifest()[key] for key in
           ('request_id','request_digest','requirements_identity','review_binding')}
    raw=_encode(_validate(value))
    descriptor=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    created=os.fstat(descriptor)
    try:
        with os.fdopen(descriptor,'wb',closefd=False) as output:
            output.write(raw); output.flush(); os.fsync(descriptor)
        os.fchmod(descriptor,0o444)
        info=os.fstat(descriptor)
        return info.st_dev,info.st_ino
    except BaseException:
        info=path.lstat()
        if (info.st_dev,info.st_ino)==(created.st_dev,created.st_ino): path.unlink()
        raise
    finally:
        os.close(descriptor)


def read_scope(path, *, owner_uid):
    """Read only a stable, owner-controlled scope file; reject symlinks and writes."""
    path=Path(path)
    if (not path.is_absolute() or '..' in path.parts or type(owner_uid) is not int or owner_uid<0):
        raise ValueError('An absolute scope path and owner are required')
    descriptor=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        before=os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid!=owner_uid or before.st_nlink!=1
                or stat.S_IMODE(before.st_mode)!=0o444 or not 0<before.st_size<=4096):
            raise ValueError('Evidence scope file is not trusted')
        raw=os.read(descriptor,4097)
        after=os.fstat(descriptor)
        if (len(raw)!=before.st_size or (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)
                !=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)):
            raise ValueError('Evidence scope changed while reading')
        return _validate(_parse(raw))
    finally:
        os.close(descriptor)
