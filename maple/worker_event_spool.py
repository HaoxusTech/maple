"""Untrusted Sandbox-side recovery of one selected native event."""

import os
import json
import stat

from .private_storage import private_directory
from .worker_transport import _json, _LIMIT


class WorkerEventSpool:
    """Persist one pending event; the caller must fence a single owner."""

    def __init__(self, directory):
        self.directory = private_directory(directory, require_absolute=True)
        self.fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            self.pending, self.last_ack = self._load()
        except BaseException:
            os.close(self.fd)
            raise

    @staticmethod
    def _validate(value):
        if not isinstance(value,dict) or set(value)!={'pending','last_ack'}:
            raise ValueError('Invalid event spool state')
        pending, last = value['pending'], value['last_ack']
        if last is not None and (not isinstance(last,str) or not 0<len(last)<=128):
            raise ValueError('Invalid event acknowledgement')
        if pending is not None and (not isinstance(pending,dict) or set(pending)!={'id','event'}
                or not isinstance(pending['id'],str) or not 0<len(pending['id'])<=128
                or not isinstance(pending['event'],dict)):
            raise ValueError('Invalid pending event')
        if pending is not None and len(json.dumps(pending,ensure_ascii=True,allow_nan=False,
                                                  separators=(',',':')).encode())>_LIMIT:
            raise ValueError('Pending event exceeds transport limit')
        return pending, last

    def _load(self):
        try:
            fd=os.open('pending.json',os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,dir_fd=self.fd)
        except FileNotFoundError:
            return None, None
        try:
            info=os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode & 0o077
                    or info.st_nlink!=1 or info.st_size>_LIMIT+512):
                raise ValueError('Invalid event spool file')
            raw=bytearray()
            while len(raw)<=_LIMIT+512:
                chunk=os.read(fd,min(65536,_LIMIT+513-len(raw)))
                if not chunk: break
                raw.extend(chunk)
            if len(raw)>_LIMIT+512: raise ValueError('Event spool exceeds limit')
            return self._validate(_json(bytes(raw)))
        finally:
            os.close(fd)

    def save(self, pending, last_ack):
        value={'pending':pending,'last_ack':last_ack}
        self._validate(value)
        raw=json.dumps(value,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()
        if len(raw)>_LIMIT+512: raise ValueError('Event spool exceeds limit')
        # A fixed scratch name bounds remnants after an uncatchable process
        # death. The worker service holds its socket lease for this operation.
        name='.pending-next'
        fd=os.open(name,os.O_WRONLY | os.O_CREAT | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
                   0o600,dir_fd=self.fd)
        try:
            info=os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode & 0o077
                    or info.st_nlink!=1):
                raise ValueError('Invalid event spool scratch file')
            os.ftruncate(fd,0)
            with os.fdopen(fd,'wb',closefd=False) as stream:
                stream.write(raw); stream.flush(); os.fsync(stream.fileno())
            os.replace(name,'pending.json',src_dir_fd=self.fd,dst_dir_fd=self.fd)
            os.fsync(self.fd)
        finally:
            os.close(fd)
        self.pending,self.last_ack=pending,last_ack

    def close(self):
        os.close(self.fd)
