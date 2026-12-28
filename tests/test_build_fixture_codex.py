"""Exercise fixture package integrity and no-overwrite behavior."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from scripts.build_fixture_codex import (assemble, digest, fixture_pin, inventory, outside_repository,
                                         prepare, verify_prepared)


class FixtureBuildTest(unittest.TestCase):
    def setUp(self):
        self.temporary=self.enterContext(tempfile.TemporaryDirectory()); self.root=Path(self.temporary)

    def test_repository_cannot_hold_build_artifacts(self):
        with self.assertRaisesRegex(ValueError,'outside Git checkouts'):
            outside_repository(Path(__file__).resolve().parents[1]/'fixture-output')
        another=self.root/'another-repository'; (another/'.git').mkdir(parents=True)
        with self.assertRaisesRegex(ValueError,'outside Git checkouts'):
            outside_repository(another/'fixture-output')

    def test_output_only_selects_exactly_the_pinned_patch_without_mutating_the_pin(self):
        path='patches/codex-unified-output-bootstrap.patch'
        pin={'fixture_runtime':{'patches':[{'path':'composer.patch'},{'path':path,'sha256':'a'*64}]}}
        selected=fixture_pin(pin,output_only=True)
        self.assertEqual(selected['fixture_runtime']['patches'],[{'path':path,'sha256':'a'*64}])
        self.assertEqual(len(pin['fixture_runtime']['patches']),2)
        for patches in ([],[{'path':path},{'path':path}]):
            with self.assertRaisesRegex(ValueError,'exactly once'):
                fixture_pin({'fixture_runtime':{'patches':patches}},output_only=True)

    def test_approved_skill_policy_is_explicit_and_hash_pinned(self):
        output='patches/codex-unified-output-bootstrap.patch'
        policy='patches/codex-approved-skills-root.patch'
        pin={'fixture_runtime':{'patches':[{'path':output,'sha256':'a'*64}]},
             'approved_skills':{'patch':policy,'patch_sha256':'b'*64}}
        self.assertEqual(len(fixture_pin(pin,output_only=True)['fixture_runtime']['patches']),1)
        selected=fixture_pin(pin,output_only=True,approved_skills=True)
        self.assertEqual(selected['fixture_runtime']['patches'][-1],
                         {'path':policy,'sha256':'b'*64,'unidiff_zero':False})
        self.assertEqual(len(pin['fixture_runtime']['patches']),1)
        for invalid in ({},{'patch':policy,'patch_sha256':'unknown'},
                        {'patch':'other.patch','patch_sha256':'b'*64}):
            with self.subTest(invalid=invalid),self.assertRaises(ValueError):
                fixture_pin({**pin,'approved_skills':invalid},approved_skills=True)

    def test_bad_archive_is_rejected_before_creating_a_build(self):
        source=self.root/'source'; source.mkdir(); archive=self.root/'archive'; archive.write_bytes(b'not a release')
        pin={'fixture_runtime':{'platform':'Linux-x86_64'},'platforms':{'Linux-x86_64':{'sha256':'0'*64}}}
        build=self.root/'build'
        with self.assertRaisesRegex(ValueError,'checksum mismatch'): prepare(source,archive,build,pin)
        self.assertFalse(build.exists())

    def test_resume_rejects_changed_source_and_helpers(self):
        build=self.root/'build'; source=build/'source'; package=build/'package'
        source.mkdir(parents=True); package.mkdir()
        subprocess.run(['git','init','-q',str(source)],check=True)
        tracked=source/'tracked'; tracked.write_text('original')
        subprocess.run(['git','-C',str(source),'add','tracked'],check=True)
        tree=subprocess.check_output(['git','-C',str(source),'write-tree'],text=True).strip()
        helper=package/'helper'; helper.write_text('official')
        pin={'fixture_runtime':{'patches':[]}}
        (build/'prepared.json').write_text(json.dumps({'pin':pin,'source_tree':tree,'official_files':inventory(package)}))
        verify_prepared(build,pin)
        with self.assertRaisesRegex(ValueError,'different pin'):
            verify_prepared(build,{'fixture_runtime':{'patches':[{'path':'different.patch'}]}})
        tracked.write_text('changed')
        with self.assertRaises(subprocess.CalledProcessError): verify_prepared(build,pin)
        tracked.write_text('original'); helper.write_text('changed')
        with self.assertRaisesRegex(ValueError,'helper package changed'): verify_prepared(build,pin)

    def test_assembly_creates_complete_inventory_and_never_overwrites(self):
        build=self.root/'build'; package=build/'package'; (package/'bin').mkdir(parents=True)
        (package/'bin'/'codex').write_text('official')
        (package/'codex-package.json').write_text('{}')
        target=self.root/'target'; (target/'x86_64-unknown-linux-gnu'/'dev-small').mkdir(parents=True)
        binary=target/'x86_64-unknown-linux-gnu'/'dev-small'/'codex'
        binary.write_text('#!/bin/sh\nprintf "codex-cli 0.163.0\\n"\n')
        binary.chmod(0o755)
        pin={'version':'0.163.0','source_revision':'a'*40,'fixture_runtime':{'profile':'dev-small',
             'target':'x86_64-unknown-linux-gnu',
             'patches':[],'toolchain':'1.95.0'}}
        prepared={'source_tree':'b'*40,'archive_sha256':'c'*64,'official_files':inventory(package)}
        destination=self.root/'result'
        manifest=assemble(build,destination,target,pin,prepared,['fixture-build'],'rustc 1.95.0 fixture')
        self.assertEqual(manifest['binary_sha256'],digest(binary))
        self.assertEqual(digest(destination/'bin'/'codex'),digest(binary))
        self.assertFalse((destination/'MAPLE_BUILD_INCOMPLETE').exists())
        sentinel=destination/'sentinel'; sentinel.write_text('keep')
        with self.assertRaises(FileExistsError):
            assemble(build,destination,target,pin,prepared,['fixture-build'],'rustc 1.95.0 fixture')
        self.assertEqual(sentinel.read_text(),'keep')

    def test_assembly_keeps_incomplete_marker_if_helpers_changed(self):
        build=self.root/'build'; package=build/'package'; (package/'bin').mkdir(parents=True)
        (package/'bin'/'codex').write_text('official'); (package/'codex-package.json').write_text('{}')
        helper=package/'helper'; helper.write_text('verified')
        prepared={'source_tree':'b'*40,'archive_sha256':'c'*64,'official_files':inventory(package)}
        helper.write_text('changed')
        target=self.root/'target'; (target/'x86_64-unknown-linux-gnu'/'dev-small').mkdir(parents=True)
        binary=target/'x86_64-unknown-linux-gnu'/'dev-small'/'codex'
        binary.write_text('#!/bin/sh\nprintf "codex-cli 0.163.0\\n"\n'); binary.chmod(0o755)
        pin={'version':'0.163.0','source_revision':'a'*40,'fixture_runtime':{'profile':'dev-small',
             'target':'x86_64-unknown-linux-gnu','patches':[],'toolchain':'1.95.0'}}
        destination=self.root/'result'
        with self.assertRaisesRegex(ValueError,'helpers differ'):
            assemble(build,destination,target,pin,prepared,['fixture-build'],'rustc 1.95.0 fixture')
        self.assertTrue((destination/'MAPLE_BUILD_INCOMPLETE').is_file())
        self.assertFalse((destination/'maple-fixture-build.json').exists())


if __name__=='__main__': unittest.main()
