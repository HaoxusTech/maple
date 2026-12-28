"""Publish authenticated rules evidence to a protected CheckBox mount.

The host owns the directory and Git object store, enforces role isolation and
stops consumers after an audit failure. This does not ensure permanent audit,
automatic refresh, source freshness after publication, or deployment security.
"""

import asyncio
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import uuid

from .audit_latch import AuditLatch
from .checkbox_rules import _LIMIT
from .rules_reader import GiteaRulesReader


class RulesPublisher:
    """Single owner of one group-readable evidence file in a protected directory."""

    def __init__(self, reader, audit, directory, *, checkbox_gid):
        path = Path(directory)
        if (not path.is_absolute() or '..' in path.parts or not isinstance(reader, GiteaRulesReader)
                or not isinstance(audit, AuditLatch) or reader.audit is not audit
                or type(checkbox_gid) is not int or checkbox_gid < 0):
            raise ValueError('Authenticated reader, shared audit and protected destination are required')
        self.reader, self.audit, self.directory = reader, audit, path
        self.checkbox_gid, self.lock = checkbox_gid, asyncio.Lock()
        self.dirfd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        self.owner = None
        try:
            info = os.fstat(self.dirfd)
            if (info.st_uid != os.getuid() or info.st_gid != checkbox_gid or not info.st_mode & stat.S_ISGID
                    or info.st_mode & 0o027 or info.st_mode & 0o750 != 0o750):
                raise ValueError('Rules evidence directory has unsafe ownership or permissions')
            self.owner = os.open('.publisher.lock', os.O_CREAT | os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
                                 0o600, dir_fd=self.dirfd)
            info = os.fstat(self.owner)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_nlink != 1 or info.st_mode & 0o077):
                raise ValueError('Rules publisher lock is unsafe')
            fcntl.flock(self.owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BaseException:
            if self.owner is not None: os.close(self.owner)
            os.close(self.dirfd)
            raise

    def _existing(self):
        try:
            descriptor = os.open('evidence.json', os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
                                 dir_fd=self.dirfd)
        except FileNotFoundError:
            return
        try:
            info = os.fstat(descriptor)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_gid != self.checkbox_gid
                    or info.st_nlink != 1 or info.st_mode & 0o027 or not info.st_mode & 0o040):
                raise ValueError('Existing rules evidence has unsafe ownership or permissions')
        finally:
            os.close(descriptor)

    async def publish(self):
        """Revalidate remote evidence and atomically replace the protected snapshot."""
        async with self.lock:
            if self.owner is None: raise ValueError('Rules publisher is closed')
            try:
                publication = await self.reader.load_evidence()
                raw, snapshot = publication.evidence, publication.snapshot
                if len(raw) > _LIMIT: raise ValueError('Rules evidence exceeds the CheckBox limit')
            except BaseException as error:
                await self.audit.record('rules_publication_failure', json.dumps({'revision':None,
                    'type':type(error).__name__, 'outcome':'not_published'}).encode())
                raise
            digest = hashlib.sha256(raw).hexdigest()
            record = {'revision':snapshot.revision, 'evidence_sha256':digest,
                      'evidence_base64':base64.b64encode(raw).decode('ascii')}
            await self.audit.record('rules_publication_intent', json.dumps(record, separators=(',', ':')).encode())
            attempted = False
            try:
                self._existing()
                name = '.evidence-' + uuid.uuid4().hex
                descriptor = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                                     0o640, dir_fd=self.dirfd)
                with os.fdopen(descriptor, 'wb') as output:
                    os.fchmod(output.fileno(), 0o640)
                    info = os.fstat(output.fileno())
                    if info.st_gid != self.checkbox_gid: raise ValueError('Rules evidence group differs')
                    if output.write(raw) != len(raw): raise OSError('Rules evidence write was incomplete')
                    output.flush(); os.fsync(output.fileno())
                attempted = True
                os.replace(name, 'evidence.json', src_dir_fd=self.dirfd, dst_dir_fd=self.dirfd)
                os.fsync(self.dirfd)
                await self.audit.record('rules_publication_outcome', json.dumps({
                    'revision':snapshot.revision, 'evidence_sha256':digest}, separators=(',', ':')).encode())
                return snapshot
            except BaseException as error:
                await self.audit.record('rules_publication_failure', json.dumps({'revision':snapshot.revision,
                    'type':type(error).__name__, 'outcome':'uncertain' if attempted else 'not_published'}).encode())
                raise

    async def close(self):
        async with self.lock:
            if self.owner is not None:
                os.close(self.owner); self.owner = None
                os.close(self.dirfd)
