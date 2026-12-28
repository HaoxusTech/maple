"""Checks for unambiguous request and captured-file identity binding."""

from dataclasses import replace
import hashlib
from pathlib import Path
import tempfile
import unittest

from maple.inkbox_files import capture_file
from maple.request_binding import BoundRequest, FileIdentity


class RequestBindingTest(unittest.TestCase):
    def setUp(self):
        self.file = FileIdentity("/workspace/private.txt", hashlib.sha256(b"data").hexdigest(), 4)
        self.other = FileIdentity("/workspace/other", hashlib.sha256(b"other").hexdigest(), 5)
        self.bound = BoundRequest(b"secret request\n", b"private reason", "person@example.org", "a" * 40,
                                  (self.file, self.other))

    def test_each_field_and_file_order_affects_the_digest(self):
        original = self.bound.digest()
        self.assertEqual(original, replace(self.bound).digest())
        variants = (
            replace(self.bound, request=b"other"),
            replace(self.bound, justification=b"other"),
            replace(self.bound, principal="other@example.org"),
            replace(self.bound, rules_revision="b" * 40),
            replace(self.bound, files=(replace(self.file, path="/workspace/new"), self.other)),
            replace(self.bound, files=(replace(self.file, sha256="b" * 64), self.other)),
            replace(self.bound, files=(replace(self.file, size=5), self.other)),
            replace(self.bound, files=(self.other, self.file)),
            replace(self.bound, files=(self.file,)),
        )
        for variant in variants:
            with self.subTest(variant=variant):
                self.assertNotEqual(original, variant.digest())
        self.assertNotEqual(replace(self.bound, request=b"a", justification=b"bc").digest(),
                            replace(self.bound, request=b"ab", justification=b"c").digest())
        for private in ("secret request", "private reason", "person@example.org", "/workspace/private.txt"):
            self.assertNotIn(private, repr(self.bound))
        self.assertNotIn("/workspace/private.txt", repr(self.file))

    def test_invalid_fields_are_rejected(self):
        invalid_requests = (
            {"request": "text"}, {"justification": bytearray(b"data")},
            {"principal": ""}, {"principal": "bad\0name"}, {"principal": "\ud800"},
            {"rules_revision": "a" * 39}, {"rules_revision": "A" * 40},
            {"rules_revision": "g" * 40}, {"files": [self.file]}, {"files": ("file",)},
        )
        for fields in invalid_requests:
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                replace(self.bound, **fields)
        invalid_files = (
            {"path": "relative"}, {"path": "/bad\0path"}, {"path": "/\ud800"},
            {"sha256": "A" * 64}, {"sha256": "g" * 64}, {"size": True},
            {"size": -1}, {"size": 2**64},
        )
        for fields in invalid_files:
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                replace(self.file, **fields)

    def test_identity_can_describe_private_snapshot_even_if_source_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "sandbox"
            private = Path(directory) / "private"
            root.mkdir()
            private.mkdir(mode=0o700)
            source = root / "file"
            source.write_bytes(b"captured")
            with capture_file(root, "/file", private) as snapshot:
                identity = FileIdentity("/file", snapshot.sha256, snapshot.size)
                bound = replace(self.bound, files=(identity,))
                source.write_bytes(b"changed")
                data = snapshot.stream.read()
                self.assertEqual(identity.sha256, hashlib.sha256(data).hexdigest())
                self.assertEqual(identity.size, len(data))
                self.assertEqual(bound.digest(), replace(self.bound, files=(identity,)).digest())
                self.assertEqual(data, b"captured")


if __name__ == "__main__":
    unittest.main()
