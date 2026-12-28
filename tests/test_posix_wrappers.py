"""Check executable wrappers survive checkout on a Windows development host."""

from pathlib import Path
import unittest


class PosixWrapperTest(unittest.TestCase):
    def test_wrappers_have_unix_shebang_and_line_endings(self):
        wrappers = sorted((Path(__file__).resolve().parents[1] / 'scripts').glob('maple-*'))
        self.assertTrue(wrappers)
        for path in wrappers:
            with self.subTest(wrapper=path.name):
                raw = path.read_bytes()
                self.assertTrue(raw.startswith(b'#!/bin/sh\n'))
                self.assertNotIn(b'\r\n', raw)


if __name__ == '__main__':
    unittest.main()
