"""Per-user subordinate identities remain stable, private and non-overlapping."""

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import tempfile
import unittest

from maple.mapped_root_ids import reserve


class MappedRootIdsTest(unittest.TestCase):
    def setUp(self):
        self.temp=self.enterContext(tempfile.TemporaryDirectory())
        self.path=Path(self.temp)/'identities'

    def test_collision_probing_and_restart_are_stable(self):
        first='12345678'+'a'*24; second='12345678'+'b'*24
        first_base=reserve(self.path,first); second_base=reserve(self.path,second)
        self.assertGreaterEqual(abs(first_base-second_base),65536)
        self.assertEqual(reserve(self.path,first),first_base)
        self.assertEqual(reserve(self.path,second),second_base)

    def test_concurrent_allocations_do_not_share_ranges(self):
        keys=[f'{number:032x}' for number in range(24)]
        with ThreadPoolExecutor(max_workers=8) as pool:
            values=list(pool.map(lambda key:reserve(self.path,key),keys))
        self.assertEqual(len(set(values)),len(keys))
        self.assertEqual([reserve(self.path,key) for key in keys],values)

    def test_corrupt_or_unsafe_state_is_refused(self):
        reserve(self.path,'a'*32)
        path=self.path/'ranges.json'
        path.write_text(json.dumps({'a'*32:1,'b'*32:1}),encoding='ascii')
        with self.assertRaises(ValueError): reserve(self.path,'c'*32)
        path.write_text('{}',encoding='ascii'); path.chmod(0o644)
        with self.assertRaises(ValueError): reserve(self.path,'c'*32)
