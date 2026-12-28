"""The fixture lock normalizer must not overwrite unrelated source files."""

from pathlib import Path
import tempfile
import unittest

from scripts.normalize_composer_lock import normalize


class NormalizeComposerLockTest(unittest.TestCase):
    def test_unrecognized_lockfile_is_left_unchanged(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); (root/'codex-rs').mkdir(); lock=root/'codex-rs'/'Cargo.lock'
            lock.write_bytes(b'unrelated project data')
            with self.assertRaises(ValueError): normalize(root)
            self.assertEqual(lock.read_bytes(),b'unrelated project data')

    def test_symlinked_lockfile_is_not_replaced(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); (root/'codex-rs').mkdir(); target=root/'other'
            target.write_bytes(b'unchanged'); lock=root/'codex-rs'/'Cargo.lock'; lock.symlink_to(target)
            with self.assertRaises(ValueError): normalize(root)
            self.assertTrue(lock.is_symlink())
            self.assertEqual(target.read_bytes(),b'unchanged')


if __name__=='__main__': unittest.main()
