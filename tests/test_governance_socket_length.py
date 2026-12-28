"""Reject governance state paths that cannot hold per-review Unix sockets."""

import os
from pathlib import Path
import tempfile
import unittest

from maple.governance_docker_factory import _check_socket_paths


class GovernanceSocketLengthTest(unittest.TestCase):
    def test_longest_socket_uses_encoded_bytes_and_linux_limit(self):
        with tempfile.TemporaryDirectory(prefix='maple-socket-') as temporary:
            base=Path(temporary)
            suffix='/channels/'+'a'*32+'/events.sock'
            space=107-len(os.fsencode(base))-1-len(os.fsencode(suffix))
            self.assertGreater(space,2)
            valid=base/('a'*space)
            self.assertEqual(len(os.fsencode(str(valid)+suffix)),107)
            _check_socket_paths(valid)
            with self.assertRaisesRegex(ValueError,'too long'):
                _check_socket_paths(base/('a'*(space+1)))
            with self.assertRaisesRegex(ValueError,'too long'):
                _check_socket_paths(base/('a'*(space-1)+'é'))

    def test_requires_absolute_non_parent_path(self):
        for value in ('relative/path','/tmp/../other',None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                _check_socket_paths(value)


if __name__=='__main__': unittest.main()
