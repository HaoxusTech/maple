"""Prepare shared-main and per-session worktrees in one local workspace PVC.

Adapted from maple-ref's fixed worktree helper. Repository provisioning and
remote synchronization are separate governed operations.
"""

import fcntl
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

from .slack_ingress import verified_email


_SESSION=re.compile(r'[0-9a-f]{32}\Z')
_SHA=re.compile(r'[0-9a-f]{40}\Z')
_SHARED_REF='refs/maple/workspace-main'


class WorkspaceUnavailable(RuntimeError):
    """A workspace could not be prepared without preserving existing work."""


class WorkspaceBusy(WorkspaceUnavailable):
    """Another cooperating worker is preparing a workspace."""


def principal_worktree_id(email):
    """Derive a stable workspace ID from an already-verified email."""
    principal=verified_email(email).casefold()
    if len(principal)>256:
        raise ValueError('Verified workspace principal is too long')
    return hashlib.sha256(b'maple-worktree\x00'+principal.encode('ascii')).hexdigest()[:32]


def _git(directory,*args,allowed=(0,),raw=False):
    env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C.UTF-8',
         'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null',
         'GIT_NO_REPLACE_OBJECTS':'1','GIT_NO_LAZY_FETCH':'1','GIT_TERMINAL_PROMPT':'0'}
    try:
        result=subprocess.run(['/usr/bin/git','-c','core.hooksPath=/dev/null','-c','core.fsmonitor=false',
            '-C',str(directory),*args],env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,timeout=30,check=False)
    except (OSError,subprocess.TimeoutExpired):
        raise WorkspaceUnavailable('Local Git could not prepare the workspace') from None
    if result.returncode not in allowed or len(result.stdout)>1024*1024:
        raise WorkspaceUnavailable('Local Git could not prepare the workspace; preserve and reconcile existing work')
    try:
        data = result.stdout.decode('utf-8')
        return result.returncode, data if raw or '-z' in args else data.strip()
    except UnicodeError: raise WorkspaceUnavailable('Local Git returned invalid workspace metadata') from None


def _canonical_directory(path):
    try:
        if path.is_symlink() or not path.is_dir() or path.resolve(strict=True)!=path:
            raise WorkspaceUnavailable('Workspace paths must be existing canonical directories')
        return path
    except OSError:
        raise WorkspaceUnavailable('Workspace paths are unavailable') from None


def prepare_private_workspace(home):
    """Initialize a new private Git repo. Existing user work stays in place."""
    home = _canonical_directory(Path(home))
    path = home / 'private-workspace'
    if os.path.lexists(path):
        return _canonical_directory(path)
    template = Path(__file__).resolve().parents[1] / 'templates' / 'private-workspace' / 'README.md'
    with tempfile.TemporaryDirectory(prefix='.maple-private-', dir=home) as scratch:
        staged = Path(scratch) / 'workspace'
        staged.mkdir(mode=0o700)
        (staged / 'README.md').write_bytes(template.read_bytes())
        (staged / 'USER.md').touch()
        _git(staged, 'init', '--initial-branch=main')
        _git(staged, 'add', '--', 'README.md', 'USER.md')
        _git(staged, 'config', 'user.name', 'Maple')
        _git(staged, 'config', 'user.email', 'maple@localhost')
        _git(staged, 'commit', '-m', 'Document the private Maple workspace')
        if not os.path.lexists(path):
            staged.rename(path)
    return _canonical_directory(path)


def _repo(root):
    repository=_canonical_directory(root/'deployment.git')
    if _git(repository,'rev-parse','--is-bare-repository')[1]!='true':
        raise WorkspaceUnavailable('A pre-provisioned bare deployment repository is required')
    common=_git(repository,'rev-parse','--path-format=absolute','--git-common-dir')[1]
    if common!=str(repository): raise WorkspaceUnavailable('Deployment Git metadata is not canonical')
    revision=_git(repository,'rev-parse','--verify','refs/heads/main^{commit}')[1]
    if not _SHA.fullmatch(revision): raise WorkspaceUnavailable('Deployment main is unavailable')
    return repository,revision


def _verify_worktree(path,repository,branch):
    _canonical_directory(path)
    actual=_git(path,'rev-parse','--path-format=absolute','--show-toplevel')[1]
    common=_git(path,'rev-parse','--path-format=absolute','--git-common-dir')[1]
    current=_git(path,'symbolic-ref','--quiet','--short','HEAD')[1]
    if actual!=str(path) or common!=str(repository) or current!=branch:
        raise WorkspaceUnavailable('An existing worktree belongs to a different repository or branch')
    revision=_git(path,'rev-parse','--verify','HEAD^{commit}')[1]
    if not _SHA.fullmatch(revision): raise WorkspaceUnavailable('A worktree revision is unavailable')
    return revision


def _new_session_base(repository,main_revision):
    """Use retained shared objects when they extend local main, without moving it.

    This Sandbox-writable ref is a convenience, not proof of remote authority.
    Publication must independently verify its remote base through InkBox.
    """
    try: symbolic=_git(repository,'symbolic-ref','-q',_SHARED_REF,allowed=(0,1))[0]
    except WorkspaceUnavailable:
        raise WorkspaceUnavailable('The retained workspace reference is invalid or unavailable') from None
    if symbolic==0: raise WorkspaceUnavailable('The retained workspace reference is symbolic')
    code,revision=_git(repository,'show-ref','--verify','--hash',_SHARED_REF,allowed=(0,1,128))
    if code in (1,128) and not revision:
        if os.path.lexists(repository/'refs'/'maple'/'workspace-main'):
            raise WorkspaceUnavailable('The retained workspace reference is invalid')
        return main_revision
    if code!=0 or not _SHA.fullmatch(revision) or _git(repository,'cat-file','-t',revision)[1]!='commit':
        raise WorkspaceUnavailable('The retained workspace revision is unavailable')
    if _git(repository,'merge-base','--is-ancestor',main_revision,revision,allowed=(0,1))[0]==0:
        return revision
    if _git(repository,'merge-base','--is-ancestor',revision,main_revision,allowed=(0,1))[0]==0:
        return main_revision
    raise WorkspaceUnavailable('Retained workspace and local main have diverged; reconcile them first')


def prepare(root,session_id,*,main_worktree=None):
    """Create missing worktrees without resetting, cleaning or moving existing work.

    The caller must bind the opaque session ID to a verified principal. Existing
    worktrees are never synchronized automatically; a stale or dirty session
    remains intact. A checked-out `main`, an occupied path or an incomplete Git
    operation must be reconciled rather than forced.
    """
    if not isinstance(session_id,str) or not _SESSION.fullmatch(session_id):
        raise WorkspaceUnavailable('A lowercase 32-character session ID is required')
    try:
        root=Path(root)
        if not root.is_absolute() or '..' in root.parts or root==Path('/'):
            raise WorkspaceUnavailable('An absolute workspace root is required')
        _canonical_directory(root)
        info=root.stat()
        if info.st_uid!=os.getuid(): raise WorkspaceUnavailable('Workspace root must be owned by the Sandbox user')
        lock=os.open(root/'.worktree-helper.lock',os.O_CREAT|os.O_RDWR|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    except (OSError,TypeError,ValueError):
        raise WorkspaceUnavailable('Workspace root or lock is unavailable') from None
    try:
        info=os.fstat(lock)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_nlink!=1 or info.st_mode&0o077):
            raise WorkspaceUnavailable('Workspace lock is unsafe')
        try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: raise WorkspaceBusy('Another workspace preparation is in progress') from None
        repository,main_revision=_repo(root)
        sessions=root/'sessions'
        if os.path.lexists(sessions):
            _canonical_directory(sessions)
            if sessions.stat().st_uid!=os.getuid(): raise WorkspaceUnavailable('Session directory has a different owner')
        main=root/'main' if main_worktree is None else Path(main_worktree)
        if not main.is_absolute() or '..' in main.parts or root not in main.parents:
            raise WorkspaceUnavailable('Shared main must be a worktree within the workspace root')
        if main_worktree is not None and not os.path.lexists(main):
            raise WorkspaceUnavailable('Configured shared main worktree is unavailable')
        if not os.path.lexists(main):
            try: _git(repository,'worktree','add',str(main),'main')
            except WorkspaceUnavailable:
                raise WorkspaceUnavailable('Cannot create shared main; preserve and reconcile any existing main checkout') from None
        main_revision=_verify_worktree(main,repository,'main')
        if not os.path.lexists(sessions): sessions.mkdir(mode=0o700)
        _canonical_directory(sessions)
        if sessions.stat().st_uid!=os.getuid(): raise WorkspaceUnavailable('Session directory has a different owner')
        session=sessions/session_id; branch='sessions/'+session_id
        if not os.path.lexists(session):
            exists=_git(repository,'show-ref','--verify','--quiet','refs/heads/'+branch,allowed=(0,1))[0]==0
            if exists: _git(repository,'worktree','add',str(session),branch)
            else: _git(repository,'worktree','add','-b',branch,str(session),
                       _new_session_base(repository,main_revision))
        session_revision=_verify_worktree(session,repository,branch)
        if _git(repository,'rev-parse','--verify','refs/heads/main^{commit}')[1]!=main_revision:
            raise WorkspaceUnavailable('Deployment main moved during preparation; preserve work and retry')
        return {'main_worktree':str(main),'session_worktree':str(session),'session_branch':branch,
                'main_revision':main_revision,'session_revision':session_revision}
    except OSError:
        raise WorkspaceUnavailable('Workspace preparation could not be confirmed') from None
    finally: os.close(lock)
