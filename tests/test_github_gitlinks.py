"""Exercise validation of workspace gitlink evidence."""

import json
from pathlib import Path
import tempfile
import unittest

from maple.github_gitlinks import _modules, gitlinks


class GitlinkValidationTest(unittest.IsolatedAsyncioTestCase):
    def test_malformed_or_ambiguous_tree_changes_are_refused(self):
        good={'path':'.agents/skills','mode':'160000','type':'commit','sha':'a'*40}
        for entries in ([{**good,'sha':None}], [{**good,'content':'opaque'}],
                        [{**good,'path':'../skills'}], [good,good],
                        [good,{'path':'.gitmodules','mode':'100644','type':'blob','content':'changed'}],
                        [{**good,'path':f'skill-{index}'} for index in range(129)]):
            with self.subTest(entries=entries[:2]), self.assertRaises(ValueError):
                gitlinks(json.dumps({'base_tree':'b'*40,'tree':entries}).encode())

    async def test_gitmodules_rejects_duplicates_and_does_not_follow_includes(self):
        with tempfile.TemporaryDirectory() as temporary:
            external=Path(temporary)/'external'
            external.write_text('[submodule "hidden"]\n path = other\n url = https://example.org/other.git\n')
            raw=('[include]\n path = '+str(external)+'\n[submodule "skills"]\n'
                 ' path = .agents/skills\n url = https://github.com/owner/skills.git\n active\n').encode()
            self.assertEqual(await _modules(raw),{'skills':{'path':'.agents/skills',
                'url':'https://github.com/owner/skills.git'}})
            with self.assertRaises(ValueError):
                await _modules(raw+b' url = https://github.com/owner/other.git\n')


if __name__=='__main__': unittest.main()
