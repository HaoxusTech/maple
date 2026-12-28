"""Capture the entire verified requirements Git tree without a mutable checkout.

Adapted from the reference's immutable Git-object reading pattern. Approval
evidence and source authentication are separate trusted responsibilities.
Filesystem modes alone are not an isolation boundary: the caller must mount a
materialized snapshot read-only for a separately isolated governance agent.
"""

from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import time

from .governance_requirements_evidence import ACCOUNT_REVIEW, DELEGATED_REVIEW, ApprovedRequirements
from .local_requirements_identity import VerifiedLocalRequirements
from .private_storage import private_directory
from .rules_snapshot import RulesUnavailable, _ENV, _UNCONFIGURED


_SHA=re.compile(r'[0-9a-f]{40}\Z')
_MAX_OBJECT=8*1024*1024
_MAX_TOTAL=64*1024*1024
_MAX_FILES=10000
_MAX_DEPTH=32
_MAX_OBJECTS=20000
_DEADLINE=120.0


@dataclass(frozen=True)
class RequirementsFile:
    path: str
    mode: str
    content: bytes = field(repr=False)


@dataclass(frozen=True)
class RequirementsSnapshot:
    approval: ApprovedRequirements | VerifiedLocalRequirements
    manifest_sha256: str
    files: tuple[RequirementsFile,...] = field(repr=False)


def _manifest(approval):
    if isinstance(approval, VerifiedLocalRequirements):
        raw=json.dumps(approval.value(),ensure_ascii=True,allow_nan=False,sort_keys=True,separators=(',',':')).encode()
        return hashlib.sha256(b'maple-local-requirements-v1\0'+raw+b'\0')
    if (not isinstance(approval,ApprovedRequirements) or not isinstance(approval.revision,str)
            or not isinstance(approval.tree,str) or not isinstance(approval.reviewed_head,str)
            or not _SHA.fullmatch(approval.revision) or not _SHA.fullmatch(approval.tree)
            or not _SHA.fullmatch(approval.reviewed_head) or type(approval.repository_id) is not int
            or approval.repository_id<=0 or type(approval.pull_number) is not int or approval.pull_number<=0
            or not isinstance(approval.branch,str) or re.fullmatch(r'[A-Za-z0-9_.-]{1,100}',approval.branch) is None
            or not isinstance(approval.reviewers,tuple) or not approval.reviewers
            or any(type(value) is not int or value<=0 for value in approval.reviewers)
            or tuple(sorted(set(approval.reviewers)))!=approval.reviewers
            or approval.review_provenance not in (ACCOUNT_REVIEW,DELEGATED_REVIEW)):
        raise RulesUnavailable('Approved requirements identity is required')
    result=hashlib.sha256()
    domain='maple-requirements-delegated-bootstrap-v1\0' if approval.review_provenance==DELEGATED_REVIEW else 'maple-requirements-v1\0'
    result.update((domain+str(approval.repository_id)+'\0'+approval.branch+'\0'
        +approval.revision+'\0'+approval.tree+'\0'+approval.reviewed_head+'\0'+str(approval.pull_number)+'\0'
        +','.join(map(str,approval.reviewers))+'\0').encode('ascii'))
    return result


def capture(repository, approval, *, trusted_foreign_owner=False):
    """Read and hash every commit/tree/blob at the exact approved revision.

    Empty trees, the unconfigured seed, symlinks, submodules, unsafe names and
    oversized snapshots fail closed. The returned in-memory snapshot contains
    exact bytes and is not an independently authenticated approval by itself.
    """
    manifest=_manifest(approval)
    try: root=Path(repository)
    except (TypeError,ValueError): raise RulesUnavailable('Invalid requirements repository') from None
    if (not root.is_absolute() or '..' in root.parts or not root.is_dir()
            or type(trusted_foreign_owner) is not bool):
        raise RulesUnavailable('An absolute trusted requirements repository is required')

    deadline=time.monotonic()+_DEADLINE
    def git(*args):
        try:
            remaining=deadline-time.monotonic()
            if remaining<=0: raise RulesUnavailable('Requirements capture deadline exceeded')
            options=['-c','safe.directory='+str(root)] if trusted_foreign_owner else []
            return subprocess.run(['/usr/bin/git','--no-replace-objects',*options,'-C',str(root),'cat-file',*args],
                env=_ENV,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                timeout=min(30,remaining),check=True).stdout
        except (OSError,subprocess.SubprocessError):
            raise RulesUnavailable('Requirements Git object is unavailable') from None

    total=0; objects=0; files=[]
    def obj(kind,oid):
        nonlocal objects
        objects+=1
        if objects>_MAX_OBJECTS: raise RulesUnavailable('Requirements object limit exceeded')
        size_raw=git('-s',oid)
        if not re.fullmatch(rb'[0-9]+\n',size_raw): raise RulesUnavailable('Invalid Git object size')
        size=int(size_raw)
        if size>_MAX_OBJECT: raise RulesUnavailable('Requirements object exceeds the supported limit')
        value=git(kind,oid)
        digest=hashlib.sha1(kind.encode()+b' '+str(len(value)).encode()+b'\0'+value).hexdigest()
        if len(value)!=size or digest!=oid: raise RulesUnavailable('Requirements Git object hash differs')
        return value

    commit=obj('commit',approval.revision)
    line=commit.split(b'\n',1)[0]
    if line!=b'tree '+approval.tree.encode('ascii'):
        raise RulesUnavailable('Approved commit tree differs')
    head=obj('commit',approval.reviewed_head)
    if head.split(b'\n',1)[0]!=line:
        raise RulesUnavailable('Reviewed head tree differs')

    def visit(tree,prefix,depth):
        nonlocal total
        if depth>_MAX_DEPTH: raise RulesUnavailable('Requirements tree is too deep')
        data=obj('tree',tree); at=0; names=set()
        if not data: raise RulesUnavailable('Empty requirements directories are unsupported')
        while at<len(data):
            end=data.find(b'\0',at)
            if end<0 or end+21>len(data): raise RulesUnavailable('Requirements tree is malformed')
            try:
                mode,name=data[at:end].split(b' ',1)
                decoded=name.decode('utf-8')
            except (ValueError,UnicodeError): raise RulesUnavailable('Requirements path is invalid') from None
            oid=data[end+1:end+21].hex(); at=end+21
            if (not name or len(name)>255 or decoded in ('.','..') or decoded.casefold()=='.git'
                    or '/' in decoded or '\\' in decoded or any(ord(c)<32 or ord(c)==127 for c in decoded)
                    or decoded.casefold() in names):
                raise RulesUnavailable('Requirements path is unsafe or ambiguous')
            names.add(decoded.casefold()); path=prefix+decoded
            if len(path.encode('utf-8'))>1024: raise RulesUnavailable('Requirements path is too long')
            if mode==b'40000':
                visit(oid,path+'/',depth+1)
            elif mode in (b'100644',b'100755'):
                content=obj('blob',oid); total+=len(content)
                if total>_MAX_TOTAL or len(files)>=_MAX_FILES:
                    raise RulesUnavailable('Requirements tree exceeds supported limits')
                if _UNCONFIGURED in content: raise RulesUnavailable('Requirements remain unconfigured')
                entry=RequirementsFile(path,mode.decode('ascii'),content); files.append(entry)
                encoded=path.encode('utf-8')
                manifest.update(len(encoded).to_bytes(4,'big')+encoded+mode+bytes.fromhex(oid)
                                +hashlib.sha256(content).digest())
            else:
                raise RulesUnavailable('Requirements tree contains an unsupported link or object')
        if at!=len(data): raise RulesUnavailable('Requirements tree is malformed')

    visit(approval.tree,'',0)
    if time.monotonic()>deadline: raise RulesUnavailable('Requirements capture deadline exceeded')
    if not files: raise RulesUnavailable('Requirements tree is empty')
    return RequirementsSnapshot(approval,manifest.hexdigest(),tuple(files))


def _snapshot_manifest(snapshot):
    """Validate snapshot entries and calculate their approval-bound manifest."""
    if not isinstance(snapshot,RequirementsSnapshot) or not snapshot.files:
        raise RulesUnavailable('A captured requirements snapshot is required')
    return _files_manifest(snapshot.files, _manifest(snapshot.approval))


def _files_manifest(files, manifest):
    if not isinstance(files,tuple) or not files:
        raise RulesUnavailable('Captured requirements entries must be immutable')
    paths=set(); directories={}; total=0
    for entry in files:
        if (not isinstance(entry,RequirementsFile) or not isinstance(entry.path,str)
                or not isinstance(entry.content,bytes) or entry.mode not in ('100644','100755')):
            raise RulesUnavailable('Captured requirements entry is invalid')
        try: encoded=entry.path.encode('utf-8')
        except UnicodeError: raise RulesUnavailable('Captured requirements path is invalid') from None
        parts=entry.path.split('/')
        if (len(encoded)>1024 or len(parts)>_MAX_DEPTH+1 or any(not part or part in ('.','..')
                or part.casefold()=='.git' or '\\' in part or len(part.encode('utf-8'))>255
                or any(ord(c)<32 or ord(c)==127 for c in part) for part in parts)
                or entry.path.casefold() in paths or entry.path.casefold() in directories
                or len(entry.content)>_MAX_OBJECT
                or _UNCONFIGURED in entry.content):
            raise RulesUnavailable('Captured requirements path or content is invalid')
        parents=['/'.join(parts[:index]) for index in range(1,len(parts))]
        if any(parent.casefold() in paths or
               (parent.casefold() in directories and directories[parent.casefold()]!=parent)
               for parent in parents):
            raise RulesUnavailable('Captured requirements paths conflict')
        directories.update((parent.casefold(),parent) for parent in parents)
        paths.add(entry.path.casefold()); total+=len(entry.content)
        if total>_MAX_TOTAL or len(paths)>_MAX_FILES:
            raise RulesUnavailable('Captured requirements tree exceeds supported limits')
        oid=hashlib.sha1(b'blob '+str(len(entry.content)).encode()+b'\0'+entry.content).digest()
        manifest.update(len(encoded).to_bytes(4,'big')+encoded+entry.mode.encode('ascii')+oid
                        +hashlib.sha256(entry.content).digest())
    return manifest.hexdigest()


def validate_snapshot(snapshot):
    """Check the captured entries match the declared immutable manifest.

    This does not authenticate the Git source or the approval independently.
    """
    if _snapshot_manifest(snapshot)!=snapshot.manifest_sha256:
        raise RulesUnavailable('Captured requirements manifest differs')


def materialize(snapshot, parent):
    """Write a fresh read-only-mode snapshot beneath trusted private storage.

    The parent must be operator-owned and inaccessible to untrusted writers.
    The returned path needs a separate read-only mount and role isolation before
    it can be used as a governance agent workspace.
    """
    validate_snapshot(snapshot)
    return _write_snapshot_files(snapshot.files, parent)


def materialize_combined_files(files, parent):
    """Materialize a derived view of files from already verified snapshots."""
    _files_manifest(files, hashlib.sha256())
    return _write_snapshot_files(files, parent)


def _write_snapshot_files(files, parent):
    try: parent=private_directory(parent,require_absolute=True)
    except (OSError,ValueError): raise RulesUnavailable('Trusted snapshot storage is unavailable') from None
    root=Path(tempfile.mkdtemp(prefix='requirements-',dir=parent)); directories={root}
    try:
        for entry in files:
            path=root
            for part in entry.path.split('/')[:-1]:
                path=path/part
                if path not in directories:
                    path.mkdir(mode=0o700); directories.add(path)
            target=path/entry.path.split('/')[-1]
            descriptor=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
            try:
                with os.fdopen(descriptor,'wb',closefd=False) as output:
                    output.write(entry.content); output.flush(); os.fsync(output.fileno())
                os.fchmod(descriptor,0o555 if entry.mode=='100755' else 0o444)
            finally: os.close(descriptor)
        for directory in sorted(directories,key=lambda p:len(p.parts),reverse=True):
            descriptor=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
            try: os.fsync(descriptor); os.fchmod(descriptor,0o555)
            finally: os.close(descriptor)
        return root
    except BaseException:
        for directory in directories:
            try: os.chmod(directory,0o700,follow_symlinks=False)
            except OSError: pass
        shutil.rmtree(root,ignore_errors=True)
        raise
