"""Private profile and memory in the user's existing Sandbox checkout."""

from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import subprocess
import tempfile

from .workspace_worktrees import prepare_private_workspace


FILES = {"USER.md": 4096, "MEMORY.md": 65536}


class PrivateNotes:
    def __init__(self, home):
        self.repo = prepare_private_workspace(Path(home))
        git = self.repo / ".git"
        if git.is_symlink() or not git.is_dir():
            raise ValueError("Expected a private Git checkout")

    def git(self, *args):
        return subprocess.run(
            ["/usr/bin/git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
             "-c", "commit.gpgsign=false", "-C", str(self.repo), *args],
            env={"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                 "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"},
            stdin=subprocess.DEVNULL, capture_output=True, timeout=15, check=True,
        ).stdout.decode()

    @contextmanager
    def locked(self):
        fd = os.open(self.repo / ".git" / "maple-notes.lock",
                     os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def read(self, name):
        limit = FILES[name]
        if not self.git("ls-tree", "HEAD", "--", name):
            return ""
        if int(self.git("cat-file", "-s", "HEAD:" + name)) > limit:
            raise ValueError("Private note exceeds its context limit")
        return self.git("show", "HEAD:" + name)

    def snapshot(self):
        with self.locked():
            return {name: self.read(name) for name in FILES}

    def save(self, name, content, previous):
        if (content != "" and not content.strip()) or len(content.encode()) > FILES[name]:
            raise ValueError("Provide a note within its size limit or an empty string to clear it")
        path = self.repo / name
        with self.locked():
            current = self.read(name)
            if path.is_symlink() or self.git("status", "--porcelain", "--", name):
                raise ValueError("There are unpublished edits to this file")
            if current == content:
                return {"saved": True, "changed": False}
            if current != previous:
                return {"saved": False, "conflict": True, "current": current}
            if (path.exists() and (not path.is_file() or path.read_text() != current)
                    or not path.exists() and current):
                raise ValueError("The private checkout changed")
            with tempfile.NamedTemporaryFile(dir=self.repo, delete=False) as temp:
                temp.write(content.encode())
            os.replace(temp.name, path)
            # Only stage a new file. --only leaves any unrelated staged work alone.
            if not self.git("ls-files", "--", name):
                self.git("add", "--", name)
            self.git("commit", "--only", "-m", "Update private notes", "--", name)
            if self.read(name) != content:
                raise RuntimeError("Private save could not be verified")
            return {"saved": True, "changed": True}
