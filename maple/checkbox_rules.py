"""Load protected local rules evidence inside the CheckBox boundary.

The host must authenticate and update the complete evidence, protect its file
and Git object store, establish freshness, and isolate both from the Sandbox.
This component does not itself fetch evidence or establish human approval.
"""

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess

from .audit_latch import AuditLatch
from .rules_evidence import validate_review
from .rules_snapshot import RulesUnavailable, _ENV, capture_rules
from .worker_transport import _json


_LIMIT = 4 * 1024 * 1024
_COMMIT_LIMIT = 1024 * 1024


def _commit(repository, revision):
    def git(*args):
        return subprocess.run(['/usr/bin/git','--no-replace-objects','-c','safe.directory='+str(repository),
                               '-C',str(repository),*args],
                              stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=_ENV,timeout=30,check=True).stdout
    raw = git('cat-file','-s',revision).strip()
    if not raw.isdigit() or int(raw) > _COMMIT_LIMIT: raise ValueError('Rules commit exceeds its limit')
    content = git('cat-file','commit',revision)
    if len(content) != int(raw): raise ValueError('Rules commit changed during capture')
    return content


def _validate_commit(content, revision, parents):
    algorithm = 'sha1' if len(revision) == 40 else 'sha256'
    obj = b'commit ' + str(len(content)).encode() + b'\0' + content
    if hashlib.new(algorithm,obj).hexdigest() != revision: raise ValueError('Rules commit hash differs')
    actual = [line[7:].decode('ascii') for line in content.split(b'\n\n',1)[0].split(b'\n')
              if line.startswith(b'parent ')]
    if actual != parents: raise ValueError('Rules commit parents differ from review evidence')


class CheckBoxRules:
    """Revalidate one protected evidence snapshot and capture its Git blob."""

    def __init__(self, evidence_path, repository, audit, *, owner_uid, repository_id, branch, human_reviewers):
        paths = [Path(evidence_path), Path(repository)]
        if (any(not path.is_absolute() or '..' in path.parts for path in paths)
                or not isinstance(audit, AuditLatch) or type(owner_uid) is not int or owner_uid < 0
                or type(repository_id) is not int or repository_id <= 0 or not isinstance(branch, str) or not branch
                or not isinstance(human_reviewers, frozenset) or not human_reviewers
                or any(type(value) is not int or value <= 0 for value in human_reviewers)):
            raise ValueError('Protected paths, evidence owner, rules identity and audit are required')
        self.path, self.repository, self.audit = paths[0], paths[1], audit
        self.owner_uid, self.repository_id, self.branch, self.human_reviewers = (
            owner_uid, repository_id, branch, human_reviewers)
        self.lock = asyncio.Lock()

    async def _record(self, kind, raw):
        await self.audit.record(kind, json.dumps({'raw_base64':base64.b64encode(raw).decode('ascii')}).encode())

    async def load_current(self):
        async with self.lock:
            observed, captured = bytearray(), False
            try:
                descriptor = os.open(self.path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
                try:
                    before = os.fstat(descriptor)
                    if (not stat.S_ISREG(before.st_mode) or before.st_uid != self.owner_uid or before.st_mode & 0o022
                            or before.st_nlink != 1 or before.st_size > _LIMIT):
                        raise ValueError('Rules evidence is not a protected regular file')
                    while len(observed) <= _LIMIT:
                        chunk = os.read(descriptor, min(65536, _LIMIT + 1 - len(observed)))
                        if not chunk: break
                        observed.extend(chunk)
                    after = os.fstat(descriptor)
                    if (len(observed) > _LIMIT or len(observed) != before.st_size
                            or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                            != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
                        raise ValueError('Rules evidence changed during capture')
                finally:
                    os.close(descriptor)
                await self._record('checkbox_rules_evidence', bytes(observed))
                captured = True
                value = _json(observed)
                if (not isinstance(value, dict) or set(value) !=
                        {'branch_record','pull','merge_commit','reviews','reviews_complete'}):
                    raise ValueError('Rules evidence has unexpected fields')
                revision = value['branch_record']['commit']['id']
                reviewed = validate_review(repository_id=self.repository_id, branch=self.branch, revision=revision,
                    human_reviewers=self.human_reviewers, branch_record=value['branch_record'], pull=value['pull'],
                    merge_commit=value['merge_commit'], reviews=value['reviews'], reviews_complete=value['reviews_complete'])
                commit = await asyncio.to_thread(_commit, self.repository, revision)
                await self._record('checkbox_rules_commit', commit)
                _validate_commit(commit, revision, [parent['sha'] for parent in value['merge_commit']['parents']])
                snapshot = await asyncio.to_thread(capture_rules, self.repository, reviewed, trusted_foreign_owner=True)
                await self._record('checkbox_rules_content', snapshot.content)
                await self.audit.record('checkbox_rules_binding', json.dumps({'revision':snapshot.revision,
                    'blob':snapshot.blob,'sha256':snapshot.sha256,'reviewer_id':reviewed.reviewer_id,
                    'review_id':reviewed.review_id}, separators=(',', ':')).encode())
                return snapshot
            except asyncio.CancelledError:
                if observed and not captured: await self._record('checkbox_rules_evidence_partial', bytes(observed))
                await self.audit.record('checkbox_rules_failure', b'{"type":"CancelledError"}')
                raise
            except Exception as error:
                if observed and not captured and not self.audit.failed:
                    await self._record('checkbox_rules_evidence_partial', bytes(observed))
                await self.audit.record('checkbox_rules_failure', json.dumps({'type':type(error).__name__}).encode())
                raise RulesUnavailable('Protected rules evidence could not be confirmed') from None
