"""First-party checks of private Sandbox file capture on Linux."""

import errno
import hashlib
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock

from maple.inkbox_files import capture_file


class FileSnapshotTest(unittest.TestCase):
    def setUp(self):
        self.temporary = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root = self.temporary / "sandbox"
        self.root.mkdir()
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        self.private = self.temporary / "private"
        self.private.mkdir(mode=0o700)

    def test_review_and_use_read_the_same_private_snapshot_after_mutation(self):
        original = b"uncommitted data\0" * 65536
        source = self.workspace / "input.bin"
        source.write_bytes(original)
        with capture_file(self.root, "/workspace/input.bin", self.private) as snapshot:
            def replace_source():
                source.write_bytes(b"changed while snapshot is in use")

            worker = threading.Thread(target=replace_source)
            worker.start()
            reviewed = snapshot.stream.read()
            worker.join()
            snapshot.stream.seek(0)
            used = snapshot.stream.read()
            self.assertEqual(reviewed, original)
            self.assertEqual(used, reviewed)
            self.assertEqual(snapshot.sha256, hashlib.sha256(used).hexdigest())
            self.assertEqual(snapshot.size, len(used))
            with self.assertRaises(OSError) as error:
                os.write(snapshot.stream.fileno(), b"modify")
            self.assertEqual(error.exception.errno, errno.EBADF)
            self.assertEqual(list(self.private.iterdir()), [])
        self.assertEqual(source.read_bytes(), b"changed while snapshot is in use")

    def test_symlinks_resolve_within_sandbox_root(self):
        (self.workspace / "target").write_text("inside")
        (self.workspace / "relative").symlink_to("target")
        (self.workspace / "absolute").symlink_to("/workspace/target")
        for name in ("relative", "absolute"):
            with self.subTest(name=name), capture_file(self.root, f"/workspace/{name}", self.private) as snapshot:
                self.assertEqual(snapshot.stream.read(), b"inside")

    def test_outside_links_and_non_regular_files_are_refused(self):
        outside = self.temporary / "outside"
        outside.write_text("private")
        (self.workspace / "escape").symlink_to(outside)
        os.mkfifo(self.workspace / "pipe")
        with self.assertRaises(OSError):
            capture_file(self.root, "/workspace/escape", self.private)
        with self.assertRaisesRegex(ValueError, "regular"):
            capture_file(self.root, "/workspace/pipe", self.private)
        with self.assertRaisesRegex(ValueError, "absolute path"):
            capture_file(self.root, "workspace/relative", self.private)

    def test_private_snapshot_directory_must_not_be_shared(self):
        (self.workspace / "target").write_text("inside")
        self.private.chmod(0o755)
        with self.assertRaises(PermissionError):
            capture_file(self.root, "/workspace/target", self.private)

    def test_fallback_unlinks_empty_private_file_before_copying(self):
        (self.workspace / "target").write_bytes(b"sensitive test data")
        original_open = os.open
        original_unlink = os.unlink
        observed = []

        def open_without_tmpfile(path, flags, *args, **kwargs):
            if flags & os.O_TMPFILE == os.O_TMPFILE:
                raise OSError(errno.EOPNOTSUPP, "temporary files unsupported")
            return original_open(path, flags, *args, **kwargs)

        def inspect_before_unlink(path, *, dir_fd):
            info = os.stat(path, dir_fd=dir_fd, follow_symlinks=False)
            observed.append((info.st_size, info.st_mode & 0o777))
            return original_unlink(path, dir_fd=dir_fd)

        with mock.patch("maple.inkbox_files.os.open", side_effect=open_without_tmpfile), \
             mock.patch("maple.inkbox_files.os.unlink", side_effect=inspect_before_unlink):
            with capture_file(self.root, "/workspace/target", self.private) as snapshot:
                self.assertEqual(snapshot.stream.read(), b"sensitive test data")
        self.assertEqual(observed, [(0, 0o600)])
        self.assertEqual(list(self.private.iterdir()), [])

    def test_fallback_does_not_copy_if_unlink_fails(self):
        (self.workspace / "target").write_bytes(b"sensitive test data")
        original_open = os.open

        def open_without_tmpfile(path, flags, *args, **kwargs):
            if flags & os.O_TMPFILE == os.O_TMPFILE:
                raise OSError(errno.EOPNOTSUPP, "temporary files unsupported")
            return original_open(path, flags, *args, **kwargs)

        with mock.patch("maple.inkbox_files.os.open", side_effect=open_without_tmpfile), \
             mock.patch("maple.inkbox_files.os.unlink", side_effect=PermissionError("unlink denied")):
            with self.assertRaisesRegex(PermissionError, "unlink denied"):
                capture_file(self.root, "/workspace/target", self.private)
        leftovers = list(self.private.iterdir())
        self.assertEqual(len(leftovers), 1)
        self.assertEqual(leftovers[0].stat().st_size, 0)


if __name__ == "__main__":
    unittest.main()
