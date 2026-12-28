"""Import shared Git objects without changing the session checkout.

The caller must establish the target's authority separately. This module does
not fetch from the network or authenticate the source.
"""

import fcntl
import hashlib
import os
from pathlib import Path
import re
import signal
import subprocess
from time import monotonic

from .agent import ControlRefused, UncertainDelivery

_SHA = re.compile(r'[0-9a-f]{40}\Z')
_DIGEST = re.compile(r'[0-9a-f]{64}\Z')
MAX_BUNDLE_BYTES = 128 * 1024 * 1024
SHARED_MAIN_REF = 'refs/maple/workspace-main'
_READ_ONLY_GIT_ENV = {'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C.UTF-8',
    'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null','GIT_TERMINAL_PROMPT':'0',
    'GIT_NO_REPLACE_OBJECTS':'1','GIT_NO_LAZY_FETCH':'1','GIT_OPTIONAL_LOCKS':'0'}


def _private_git_directories(home, excluded, deadline):
    default = home / 'private-workspace'
    excluded = {Path(path).resolve() for path in excluded}
    if default not in excluded:
        yield default / '.git'
    for root, dirs, files in os.walk(home, followlinks=False):
        if monotonic() >= deadline:
            raise TimeoutError('Private repository search timed out')
        root = Path(root)
        checkout = '.git' in dirs or '.git' in files
        dirs[:] = [name for name in dirs if name != '.git' and root / name not in excluded]
        if checkout:
            if root != default:
                yield root / '.git'
        elif root != home and 'HEAD' in files and 'objects' in dirs and 'refs' in dirs:
            yield root
            dirs.clear()


def _read_git(location, deadline, *args, capture_output=False):
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise TimeoutError('Workspace repository check timed out')
    return subprocess.run(
        ['/usr/bin/git', '-c', 'core.fsmonitor=false', *location, *args], env=_READ_ONLY_GIT_ENV,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE if capture_output else subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, timeout=remaining, check=False,
    )


def _private_git_command(git_dir, deadline, *args, capture_output=False):
    if git_dir.resolve() != git_dir or not git_dir.is_dir():
        return None
    if ((git_dir / 'commondir').exists() or (git_dir / 'objects/info/alternates').exists()
            or any((git_dir / name).is_symlink() for name in ('HEAD', 'objects', 'refs'))):
        return None
    return _read_git(('--git-dir', str(git_dir)), deadline, *args, capture_output=capture_output)


def _private_git_check(git_dir, deadline, *args, expected_output=None):
    result = _private_git_command(git_dir, deadline, *args, capture_output=expected_output is not None)
    return (result is not None and result.returncode == 0
            and (expected_output is None or result.stdout == expected_output))


def _private_record_repository(home, filename, excluded, deadline):
    matches = set()
    for git_dir in _private_git_directories(home, excluded, deadline):
        if _private_git_check(git_dir, deadline, 'cat-file', '-e', f'HEAD:{filename}'):
            matches.add(git_dir)
            if len(matches) > 1:
                return None
    return next(iter(matches), None)


def locate_private_record_checkout(home, filename, *, excluded=()):
    """Find a unique home checkout containing the named, tracked record."""
    try:
        git_dir = _private_record_repository(Path(home).resolve(), filename, excluded, monotonic() + 3)
        return git_dir.parent if git_dir is not None and git_dir.name == '.git' else None
    except (OSError, RuntimeError, subprocess.TimeoutExpired):
        return None


def private_checkout_has_edits(checkout):
    """Check for tracked edits without refreshing or changing the Git index."""
    try:
        result = subprocess.run(
            ['git', '-C', str(checkout), 'status', '--porcelain', '--untracked-files=no'],
            env=_READ_ONLY_GIT_ENV, stdin=subprocess.DEVNULL, capture_output=True, timeout=3, check=False,
        )
        return result.returncode != 0 or bool(result.stdout)
    except (OSError, subprocess.TimeoutExpired):
        return True


def has_private_workspace_revision(home, revision, *, excluded=(), filename=None):
    """Check a commit in the named record's repository or an existing private Git store."""
    if not isinstance(revision, str) or re.fullmatch(r'[0-9a-f]{7,64}', revision) is None:
        return False
    deadline = monotonic() + 3

    try:
        home = Path(home).resolve()
        if filename is not None:
            git_dir = _private_record_repository(home, filename, excluded, deadline)
            return (git_dir is not None
                    and _private_git_check(git_dir, deadline, 'merge-base', '--is-ancestor', revision, 'HEAD')
                    and _private_git_check(git_dir, deadline, 'diff-tree', '--no-commit-id', '--name-only',
                                           '--root', '-r', '-z', revision, expected_output=os.fsencode(filename) + b'\0'))
        return any(_private_git_check(git_dir, deadline, 'merge-base', '--is-ancestor', revision, 'HEAD')
                   for git_dir in _private_git_directories(home, excluded, deadline))
    except (OSError, RuntimeError, subprocess.TimeoutExpired):
        return False


def valid_revision(value):
    return isinstance(value, str) and _SHA.fullmatch(value) is not None


def observe_object_base(worktree):
    """Choose a locally available base without changing the active session."""
    root=Path(worktree)
    try: available=root.is_absolute() and root.resolve(strict=True)==root and root.is_dir()
    except (OSError,RuntimeError): available=False
    if not available or any(c in str(root) for c in ('\n','\r','\0')):
        raise ControlRefused('The session worktree is unavailable.')
    env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C.UTF-8',
         'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null','GIT_TERMINAL_PROMPT':'0',
         'GIT_NO_REPLACE_OBJECTS':'1','GIT_NO_LAZY_FETCH':'1','GIT_OPTIONAL_LOCKS':'0'}
    def git(*args):
        return subprocess.run(['/usr/bin/git','-c','core.hooksPath=/dev/null','-c','core.fsmonitor=false',
            '-C',str(root),*args],env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,timeout=15,check=False)
    try:
        top=git('rev-parse','--show-toplevel')
        if top.returncode or os.fsdecode(top.stdout).strip()!=str(root):
            raise ValueError('Invalid workspace')
        symbolic=git('symbolic-ref','-q',SHARED_MAIN_REF)
        if symbolic.returncode!=1: raise ValueError('Invalid shared workspace reference')
        revision=git('show-ref','--verify','--hash',SHARED_MAIN_REF)
        if revision.returncode in (1,128) and not revision.stdout:
            revision=git('rev-parse','--verify','refs/heads/main^{commit}')
        value=revision.stdout.decode('ascii').strip()
        if revision.returncode or not valid_revision(value): raise ValueError('Invalid workspace base')
        commit=git('cat-file','-t',value)
        if commit.returncode or commit.stdout!=b'commit\n': raise ValueError('Workspace base is not a commit')
        return value
    except (OSError,UnicodeError,ValueError,subprocess.SubprocessError):
        raise ControlRefused('The shared workspace base is unavailable.') from None


def has_workspace_shared_revision(worktree, revision):
    """Check that the shared revision is present and retained by its Git ref."""
    if not valid_revision(revision): raise ValueError('A full commit ID is required')
    root=Path(worktree)
    try: available=root.is_absolute() and root.resolve(strict=True)==root and root.is_dir()
    except (OSError,RuntimeError): available=False
    if not available: raise ControlRefused('The session worktree is unavailable.')
    env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C.UTF-8',
         'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null','GIT_TERMINAL_PROMPT':'0',
         'GIT_NO_REPLACE_OBJECTS':'1','GIT_NO_LAZY_FETCH':'1','GIT_OPTIONAL_LOCKS':'0'}
    try:
        command=['/usr/bin/git','-c','core.hooksPath=/dev/null','-c','core.fsmonitor=false','-C',str(root)]
        top=subprocess.run(command+['rev-parse','--show-toplevel'],env=env,stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=15,check=False)
        if top.returncode or os.fsdecode(top.stdout).strip()!=str(root):
            raise ValueError('Unexpected workspace')
        symbolic=subprocess.run(command+['symbolic-ref','-q',SHARED_MAIN_REF],env=env,stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=15,check=False)
        if symbolic.returncode==0: return False
        if symbolic.returncode!=1: raise ValueError('Unexpected shared reference')
        ref=subprocess.run(command+['show-ref','--verify','--hash',SHARED_MAIN_REF],env=env,stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=15,check=False)
        if ref.returncode or ref.stdout.strip()!=revision.encode('ascii'): return False
        result=subprocess.run(command+['cat-file','-t',revision],env=env,stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=15,check=False)
        if result.returncode: return False
        if result.stdout!=b'commit\n': raise ValueError('Unexpected Git object type')
        return True
    except (OSError,UnicodeError,ValueError,subprocess.SubprocessError):
        raise ControlRefused('The workspace object could not be checked.') from None


def import_workspace_objects(worktree, base, target, content, digest, *, bundle_ref='refs/maple/export'):
    """Retain a verified revision without changing the worktree or session branch."""
    if (not valid_revision(base) or not valid_revision(target) or not isinstance(content,bytes)
            or len(content)>MAX_BUNDLE_BYTES or (not content and base!=target)
            or not isinstance(bundle_ref,str) or not bundle_ref.isascii() or len(bundle_ref)>256
            or (bundle_ref!='refs/maple/export' and not bundle_ref.startswith('refs/heads/proposals/'))
            or not isinstance(digest,str)
            or _DIGEST.fullmatch(digest) is None or hashlib.sha256(content).hexdigest()!=digest):
        raise ValueError('A bounded, hash-matching bundle and full commit IDs are required')
    root=Path(worktree)
    try: available=root.is_absolute() and root.resolve(strict=True)==root and root.is_dir()
    except (OSError,RuntimeError): available=False
    if not available: raise ControlRefused('The session worktree is unavailable.')
    env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C.UTF-8',
         'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null','GIT_TERMINAL_PROMPT':'0',
         'GIT_NO_REPLACE_OBJECTS':'1','GIT_NO_LAZY_FETCH':'1','GIT_ALLOW_PROTOCOL':'file'}

    def git(*args,fd=None):
        command=['/usr/bin/git','-c','core.hooksPath=/dev/null','-c','core.fsmonitor=false',
                 '-c','submodule.recurse=false','-c','fetch.fsckObjects=true',
                 '-c','transfer.fsckObjects=true','-c','maintenance.auto=false','-c','gc.auto=0',
                 '-C',str(root),*args]
        process=subprocess.Popen(command,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL,start_new_session=True,
                                 pass_fds=() if fd is None else (fd,))
        try:
            stdout,_=process.communicate(timeout=15)
        except BaseException:
            try: os.killpg(process.pid,signal.SIGKILL)
            except ProcessLookupError: pass
            process.wait()
            raise
        if len(stdout)>1024*1024: raise ValueError('Git response exceeds the limit')
        return process.returncode,stdout

    def retain_shared_revision():
        # A compare-and-swap makes competing per-user refreshes safe in the
        # shared Git directory. Never move a newer or divergent cached ref back.
        for _ in range(3):
            symbolic=git('symbolic-ref','-q',SHARED_MAIN_REF)
            if symbolic[0]==0: raise ControlRefused('The shared workspace reference is symbolic; reconcile it first.')
            if symbolic[0]!=1: raise UncertainDelivery('The shared workspace reference could not be checked.')
            previous=git('show-ref','--verify','--hash',SHARED_MAIN_REF)
            if previous[0]==0:
                old=previous[1].decode('ascii').strip()
                if not valid_revision(old): raise ControlRefused('The shared workspace reference is invalid.')
                if old==target: return
                ancestry=git('merge-base','--is-ancestor',old,target)
                if ancestry[0]==1: raise ControlRefused('The shared workspace reference is newer or divergent; refresh again.')
                if ancestry[0]!=0: raise UncertainDelivery('Shared workspace ancestry could not be checked.')
            elif previous[0] in (1,128) and not previous[1]:
                old='0'*40
            else: raise UncertainDelivery('The shared workspace reference could not be checked.')
            if git('update-ref','--no-deref',SHARED_MAIN_REF,target,old)[0]==0:
                if git('cat-file','-t',target)!=(0,b'commit\n'):
                    raise UncertainDelivery('The retained shared revision is unavailable; refresh again.')
                return
        raise UncertainDelivery('The shared workspace reference changed during import; refresh again.')

    try:
        top=git('rev-parse','--show-toplevel'); head=git('rev-parse','--verify','HEAD^{commit}')
        if top[0] or head[0] or os.fsdecode(top[1]).strip()!=str(root):
            raise ControlRefused('The session worktree could not be verified.')
        if not valid_revision(head[1].decode('ascii').strip()):
            raise ControlRefused('The session worktree could not be verified.')
        if git('check-ref-format',bundle_ref)[0]:
            raise ControlRefused('The workspace bundle reference is invalid.')
        base_object=git('cat-file','-t',base)
        if base_object[0] or base_object[1]!=b'commit\n':
            raise ControlRefused('The workspace bundle base is not available locally.')
        descriptor=(os.memfd_create('maple-workspace-bundle',os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
                    if content else None)
    except (OSError,UnicodeError,ValueError,subprocess.SubprocessError):
        raise ControlRefused('The session or sealed bundle could not be verified.') from None
    if not content:
        try:
            retain_shared_revision()
        except (OSError,UnicodeError,ValueError,subprocess.SubprocessError):
            raise UncertainDelivery('The shared workspace reference could not be confirmed.') from None
        return 'Shared workspace revision is retained.'
    try:
        try:
            written=0
            while written<len(content):
                count=os.write(descriptor,content[written:written+1024*1024])
                if count<=0: raise OSError('Incomplete bundle write')
                written+=count
            fcntl.fcntl(descriptor,fcntl.F_ADD_SEALS,
                        fcntl.F_SEAL_WRITE|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_SEAL)
            path='/proc/self/fd/'+str(descriptor)
            heads=git('bundle','list-heads',path,fd=descriptor)
            if heads[0] or heads[1].decode('ascii').strip()!=target+' '+bundle_ref:
                raise ControlRefused('The bundle does not identify the requested workspace revision.')
            if git('bundle','verify',path,fd=descriptor)[0]:
                raise ControlRefused('The bundle prerequisites could not be verified.')
        except (OSError,UnicodeError,ValueError,subprocess.SubprocessError):
            raise ControlRefused('The workspace bundle could not be verified.') from None
        try:
            if git('fetch','--quiet','--no-tags','--no-write-fetch-head','--no-recurse-submodules',
                   '--',path,bundle_ref,fd=descriptor)[0]:
                raise UncertainDelivery('Workspace objects may have been imported; inspect before retrying.')
            kind=git('cat-file','-t',target)
            if kind[0] or kind[1]!=b'commit\n':
                raise UncertainDelivery('Workspace object import could not be confirmed.')
            if git('merge-base','--is-ancestor',base,target)[0]:
                raise UncertainDelivery('Workspace ancestry after object import could not be confirmed.')
        except (OSError,UnicodeError,ValueError,subprocess.SubprocessError):
            raise UncertainDelivery('Workspace object import is uncertain; inspect before retrying.') from None
        try:
            retain_shared_revision()
        except ControlRefused as error:
            raise UncertainDelivery('Workspace objects were imported, but their shared revision was not retained.') from error
        except (OSError,UnicodeError,ValueError,subprocess.SubprocessError):
            raise UncertainDelivery('The shared workspace reference could not be confirmed.') from None
        return 'Shared workspace revision is retained.'
    finally:
        os.close(descriptor)
