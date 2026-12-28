"""Run ordinary Git against one trusted, owner-controlled bare repository."""

import os
from pathlib import Path
import selectors
import signal
import stat
import subprocess
import tempfile
import time


GIT_ENV = {'PATH': '/usr/bin:/bin', 'HOME': '/nonexistent', 'LANG': 'C.UTF-8',
           'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null',
           'GIT_NO_REPLACE_OBJECTS': '1', 'GIT_NO_LAZY_FETCH': '1', 'GIT_TERMINAL_PROMPT': '0'}


class TrustedGitRepository:
    """A bare repository inaccessible to the Sandbox and other writers."""

    def __init__(self, repository):
        self.repository = Path(repository)
        if not self.repository.is_absolute() or '..' in self.repository.parts:
            raise ValueError('An absolute trusted Git repository is required')
        self._repository()

    def _repository(self):
        try:
            info = self.repository.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_mode & 0o027 or self.repository.resolve(strict=True) != self.repository):
                raise ValueError
            if self._git('rev-parse', '--is-bare-repository')[1] != b'true\n':
                raise ValueError
            common = self._git('rev-parse', '--path-format=absolute', '--git-common-dir')[1].decode().strip()
            if common != str(self.repository):
                raise ValueError
        except (OSError, ValueError, UnicodeError, subprocess.SubprocessError):
            raise ValueError('Trusted bare Git repository is unavailable') from None

    def _git(self, *arguments, input=None, allowed=(0,), limit=4096):
        command = ['/usr/bin/git', '--no-replace-objects', '-c', 'core.hooksPath=/dev/null',
                   '-c', 'core.fsmonitor=false', '-C', str(self.repository), *arguments]
        # A pipe reader must stop Git as soon as the output limit is exceeded;
        # subprocess.run would first buffer all of an untrusted tree or diff.
        with tempfile.TemporaryFile() as stdin:
            if input is not None:
                stdin.write(input)
                stdin.seek(0)
            process = subprocess.Popen(command, stdin=stdin if input is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=GIT_ENV, start_new_session=True)
            completed = False
            deadline = time.monotonic() + 30
            try:
                output = bytearray()
                with selectors.DefaultSelector() as selector:
                    selector.register(process.stdout, selectors.EVENT_READ)
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0 or not selector.select(remaining):
                            raise subprocess.TimeoutExpired(command, 30)
                        chunk = os.read(process.stdout.fileno(), min(65536, limit + 1 - len(output)))
                        if not chunk:
                            break
                        output.extend(chunk)
                        if len(output) > limit:
                            raise ValueError('Local Git operation could not be confirmed')
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(command, 30)
                returncode = process.wait(timeout=remaining)
                if returncode not in allowed:
                    raise ValueError('Local Git operation could not be confirmed')
                completed = True
                return returncode, bytes(output)
            finally:
                if not completed:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                process.stdout.close()
                process.wait()


class ReadOnlyGitRepository(TrustedGitRepository):
    """Read a trusted owner's bare repository through a read-only mount."""

    def __init__(self, repository, *, owner_uid):
        if type(owner_uid) is not int or owner_uid < 0:
            raise ValueError('A trusted Git owner UID is required')
        self.owner_uid = owner_uid
        super().__init__(repository)

    def _repository(self):
        try:
            info = self.repository.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != self.owner_uid or info.st_mode & 0o027
                    or self.repository.resolve(strict=True) != self.repository
                    or not hasattr(os, 'ST_RDONLY') or not os.statvfs(self.repository).f_flag & os.ST_RDONLY):
                raise ValueError
            if self._git('rev-parse', '--is-bare-repository')[1] != b'true\n':
                raise ValueError
            common = self._git('rev-parse', '--path-format=absolute', '--git-common-dir')[1].decode().strip()
            if common != str(self.repository):
                raise ValueError
        except (OSError, ValueError, UnicodeError, subprocess.SubprocessError):
            raise ValueError('Read-only trusted bare Git repository is unavailable') from None

    def _git(self, *arguments, input=None, allowed=(0,), limit=4096):
        if (not arguments or arguments[0] not in ('symbolic-ref', 'rev-parse', 'cat-file', 'rev-list', 'ls-tree', 'diff',
                                                  'for-each-ref', 'merge-base')
                or input is not None):
            raise ValueError('Only read-only requirements Git operations are supported')
        return super()._git('-c', 'safe.directory=' + str(self.repository), *arguments, allowed=allowed, limit=limit)
