"""Approved snapshots preserve drafts and reject unreviewed links/objects."""

import asyncio
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import AsyncMock, patch
from dataclasses import replace

from maple.approved_skills import MANIFEST, module_inventory, prepare, prepare_current, verify_process_boundary, verify_runtime
from maple.governance_requirements_evidence import ApprovedRequirements, DELEGATED_REVIEW
from maple.rules_snapshot import RulesUnavailable


def git(root,*args):
    return subprocess.check_output(['/usr/bin/git','-C',str(root),*args],stderr=subprocess.DEVNULL).decode().strip()


class ApprovedSkillsTest(unittest.TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.repo=self.root/'repo'; self.repo.mkdir()
        git(self.repo,'init','--quiet')
        git(self.repo,'config','user.name','Fixture')
        git(self.repo,'config','user.email','fixture@example.invalid')
        self.skill=self.repo/'skills/example/SKILL.md'; self.skill.parent.mkdir(parents=True)
        self.original=b'---\nname: example\ndescription: Approved synthetic skill\n---\n\nApproved body.\n'
        self.skill.write_bytes(self.original)
        self.commit()

    def commit(self):
        git(self.repo,'add','-A'); git(self.repo,'commit','--quiet','-m','synthetic fixture')
        revision=git(self.repo,'rev-parse','HEAD')
        self.approval=ApprovedRequirements(42,'main',revision,git(self.repo,'rev-parse','HEAD^{tree}'),
                                           revision,7,(100,))

    def test_snapshot_uses_exact_commit_while_draft_and_untracked_work_remain(self):
        self.skill.write_text('unreviewed draft\n')
        extra=self.repo/'skills/new-draft/SKILL.md'; extra.parent.mkdir()
        extra.write_text('untracked draft\n')
        before=git(self.repo,'status','--porcelain')
        result=prepare(self.repo,self.approval,self.root/'snapshots')
        self.assertEqual((result.directory/'skills/example/SKILL.md').read_bytes(),self.original)
        self.assertFalse((result.directory/'skills/new-draft').exists())
        self.assertEqual(git(self.repo,'status','--porcelain'),before)
        self.assertEqual(self.skill.read_text(),'unreviewed draft\n')
        self.assertEqual(extra.read_text(),'untracked draft\n')
        metadata=json.loads((result.directory/MANIFEST).read_bytes())
        self.assertEqual(metadata['approval']['revision'],self.approval.revision)
        self.assertEqual(result.revision,self.approval.revision)

    def test_approved_refresh_creates_a_new_snapshot_without_overwriting_old_or_draft(self):
        first=prepare(self.repo,self.approval,self.root/'snapshots')
        second_bytes=self.original+b'Approved improvement.\n'
        self.skill.write_bytes(second_bytes); self.commit()
        self.skill.write_text('new working draft\n')
        second=prepare(self.repo,self.approval,self.root/'snapshots')
        self.assertNotEqual(first.directory,second.directory)
        self.assertNotEqual(first.manifest_sha256,second.manifest_sha256)
        self.assertEqual((first.directory/'skills/example/SKILL.md').read_bytes(),self.original)
        self.assertEqual((second.directory/'skills/example/SKILL.md').read_bytes(),second_bytes)
        self.assertEqual(self.skill.read_text(),'new working draft\n')

    def test_selected_module_adds_only_pinned_skills_to_a_new_view(self):
        base=self.approval
        self.skill.unlink()
        extra=self.repo/'skills/pirate/SKILL.md'; extra.parent.mkdir()
        extra.write_text('Pinned pirate skill')
        (self.repo/'unrelated.txt').write_text('Not part of native discovery')
        self.commit()
        module=self.approval
        extra.write_text('Unreviewed local change')
        parent=self.root/'snapshots'
        enabled=prepare(self.repo,base,parent,modules={'pirate':(self.repo,module)})
        disabled=prepare(self.repo,base,parent)
        self.assertEqual((enabled.directory/'skills/pirate/SKILL.md').read_text(),'Pinned pirate skill')
        self.assertEqual((enabled.directory/'skills/example/SKILL.md').read_bytes(),self.original)
        self.assertFalse((enabled.directory/'unrelated.txt').exists())
        self.assertFalse((disabled.directory/'skills/pirate').exists())
        self.assertEqual((disabled.directory/'skills/example/SKILL.md').read_bytes(),self.original)
        manifest=json.loads((enabled.directory/MANIFEST).read_bytes())
        self.assertEqual(manifest['version'],2)
        self.assertEqual(manifest['modules']['pirate']['approval']['revision'],module.revision)
        base_skill={'path':str(enabled.directory/'skills/example/SKILL.md'),'enabled':True}
        module_skill={'path':str(enabled.directory/'skills/pirate/SKILL.md'),'enabled':True}
        catalog={'data':[{'errors':[],'skills':[base_skill,module_skill]}]}
        self.assertEqual(module_inventory(enabled.directory,catalog),{'pirate':module.revision})
        for disabled_skill in (base_skill,module_skill):
            with self.subTest(path=disabled_skill['path']):
                disabled_skill['enabled']=False
                with self.assertRaisesRegex(ValueError,'did not enable'):
                    module_inventory(enabled.directory,catalog)
                disabled_skill['enabled']=True
        with self.assertRaisesRegex(ValueError,'cannot share'):
            prepare(self.repo,base,parent,modules={'duplicate':(self.repo,base)})

    def test_syrup_has_one_catalog_entry_across_installation_states(self):
        from maple.plugin_manifest import load_plugin_manifest, plugin_inventory
        catalog = load_plugin_manifest(Path(__file__).resolve().parents[1]/"config/plugin-manifest.json")
        for installed, enabled in ((False, False), (True, False), (True, True), (True, None), (None, None)):
            selected = {"maple-syrup"} if enabled else (None if enabled is None else set())
            inventory = plugin_inventory(catalog, {"maple-syrup"} if installed else set(), selected)
            syrup, = [item for item in inventory if item["add_on"] == "Maple-Syrup"]
            self.assertEqual(syrup["id"], "maple-syrup")
            self.assertTrue(syrup["description"])
            self.assertEqual((syrup["installed"], syrup["enabled"]), (installed, enabled))

    def test_one_role_per_enabled_plugin_regardless_of_skill_count(self):
        from maple.approved_skills import verified_chat_profile
        from maple.conversation import Responses

        base = Responses(None, "model", None).instructions
        plugin = {"skills": ["skills/a/SKILL.md", "skills/b/SKILL.md"], "soul": "Research role"}
        for selected in ({}, {"research": plugin}):
            with patch("maple.approved_skills._verified_modules", return_value=selected):
                enabled, roles = verified_chat_profile(self.root, "digest", 0)
            self.assertEqual(enabled, {name: tuple(entry["skills"]) for name, entry in selected.items()})
            model = Responses(None, "model", None, roles=roles)
            self.assertEqual(model.instructions.count("Research role"), len(selected))
            if not selected:
                self.assertEqual(model.instructions, base)
        self.assertEqual(Responses(None, "model", None).instructions, base)

    def test_a_committed_link_to_a_draft_cannot_become_an_approved_snapshot(self):
        self.skill.unlink()
        draft=self.root/'draft.md'; draft.write_text('unreviewed external file')
        self.skill.symlink_to(draft); self.commit()
        with self.assertRaises(RulesUnavailable): prepare(self.repo,self.approval,self.root/'snapshots')
        self.assertTrue(self.skill.is_symlink())
        self.assertEqual(draft.read_text(),'unreviewed external file')

    def test_catalog_rejects_incomplete_legacy_pins_before_switch(self):
        from maple.approved_skills import verified_profile_catalog
        entry = {"approval": {"revision": "a"*40}}
        with patch("maple.approved_skills._verified_modules", return_value={"example": entry}):
            for invalid in (None, 0, True, "42"):
                with self.subTest(repository=invalid), self.assertRaisesRegex(ValueError, "repository ID"):
                    if invalid is not None:
                        entry["approval"]["repository_id"] = invalid
                    verified_profile_catalog("profile", "digest", 1)
            entry["approval"]["repository_id"] = 42
            catalog = verified_profile_catalog("profile", "digest", 1)
            self.assertEqual(catalog["example"]["repository"], 42)

    def test_shared_repository_only_exposes_the_selected_package_from_its_approved_tree(self):
        for name in ('pirate','holdings','wrong-name'):
            package=self.repo/'modules'/name
            descriptor=package/'.codex-plugin/plugin.json'; descriptor.parent.mkdir(parents=True)
            descriptor.write_text(json.dumps({'name':name if name!='wrong-name' else 'other'}))
            skill=package/'skills'/name/'SKILL.md'; skill.parent.mkdir(parents=True)
            skill.write_text(f'Approved {name}')
            (package/'internal.txt').write_text('Host material')
            (package/'SOUL.md').write_text(f'Role for {name}')
        self.commit()
        (self.repo/'modules/pirate/skills/pirate/SKILL.md').write_text('Unreviewed draft')
        parent=self.root/'snapshots'
        enabled=prepare(self.repo,self.approval,parent,modules={'pirate':(self.repo,self.approval)})
        base=prepare(self.repo,self.approval,parent)
        self.assertEqual((enabled.directory/'skills/pirate/SKILL.md').read_text(),'Approved pirate')
        self.assertEqual((enabled.directory/'skills/example/SKILL.md').read_bytes(),self.original)
        selected = json.loads((enabled.directory/MANIFEST).read_bytes())['modules']
        self.assertEqual(selected['pirate']['soul'], 'Role for pirate')
        self.assertNotIn('holdings', selected)
        for profile in (base,enabled):
            self.assertFalse((profile.directory/'modules').exists())
            self.assertFalse((profile.directory/'skills/holdings').exists())
            self.assertFalse((profile.directory/'internal.txt').exists())
        self.assertFalse((base.directory/'skills/pirate').exists())
        for invalid in ('absent','wrong-name'):
            with self.subTest(invalid=invalid),self.assertRaisesRegex(ValueError,'matching package'):
                prepare(self.repo,self.approval,parent,modules={invalid:(self.repo,self.approval)})

    def test_a_linked_skill_directory_is_refused(self):
        external=self.root/'outside'; external.mkdir()
        (external/'SKILL.md').write_text('draft')
        (self.repo/'skills/linked').symlink_to(external,target_is_directory=True); self.commit()
        with self.assertRaises(RulesUnavailable): prepare(self.repo,self.approval,self.root/'snapshots')
        self.assertTrue((self.repo/'skills/linked').is_symlink())

    def test_unapproved_or_mismatched_tree_does_not_create_a_snapshot(self):
        with self.assertRaises(ValueError):
            prepare(self.repo,replace(self.approval,review_provenance=DELEGATED_REVIEW),self.root/'snapshots')
        with self.assertRaises(RulesUnavailable):
            prepare(self.repo,replace(self.approval,tree='a'*40),self.root/'snapshots')
        self.assertFalse((self.root/'snapshots').exists())

    def test_repository_cannot_replace_generated_provenance(self):
        (self.repo/MANIFEST).write_text('untrusted manifest'); self.commit()
        with self.assertRaises(ValueError): prepare(self.repo,self.approval,self.root/'snapshots')
        self.assertFalse((self.root/'snapshots').exists())

    def test_native_package_without_the_policy_cannot_be_selected(self):
        package=self.root/'package'; (package/'bin').mkdir(parents=True)
        binary=package/'bin/codex'; binary.write_text('must never execute')
        (package/'maple-fixture-build.json').write_text(json.dumps({'kind':'maple-fixture-runtime','patches':[]}))
        pin=json.loads((Path(__file__).resolve().parents[1]/'config/codex.lock.json').read_text())
        with self.assertRaises(ValueError): verify_runtime(binary,pin)

    def test_authenticated_reader_must_match_workspace_pin_before_preparation(self):
        from maple.governance_requirements_reader import GitHubRequirementsReader
        class Audit:
            def __init__(self): self.rows=[]
            async def record(self,kind,raw): self.rows.append((kind,json.loads(raw)))
        class Source:
            async def get(self,path): raise AssertionError('Pinned reader result is used in this orchestration test')
        audit=Audit()
        reader=GitHubRequirementsReader(Source(),audit,repository_id=42,branch='main',human_reviewers=frozenset({100}))
        with patch.object(reader,'load_current',new=AsyncMock(return_value=self.approval)):
            with self.assertRaisesRegex(ValueError,'workspace pin'):
                asyncio.run(prepare_current(reader,self.repo,'a'*40,self.root/'snapshots',audit))
            with self.assertRaisesRegex(ValueError,'workspace pin'):
                asyncio.run(prepare_current(reader,self.repo,self.approval.revision,self.root/'snapshots',audit,
                                            modules={'pirate':(reader,self.repo,'a'*40)}))
            self.assertFalse((self.root/'snapshots').exists())
            result=asyncio.run(prepare_current(reader,self.repo,self.approval.revision,self.root/'snapshots',audit))
        self.assertEqual(result.revision,self.approval.revision)
        self.assertEqual([kind for kind,_ in audit.rows],['approved_skills_prepare_requested','approved_skills_prepared'])
        self.assertEqual(audit.rows[-1][1]['manifest_sha256'],result.manifest_sha256)
        self.assertEqual((result.directory/'skills/example/SKILL.md').read_bytes(),self.original)

    def test_missing_process_protection_refuses_startup(self):
        safe='NoNewPrivs: 1\n'+''.join(name+': 0\n' for name in ('CapEff','CapPrm','CapInh','CapAmb','CapBnd'))
        for status,scope in ((safe,'0'),(safe,''),(safe.replace('CapBnd: 0','CapBnd: 200000'),'1'),
                             (safe.replace('NoNewPrivs: 1','NoNewPrivs: 0'),'1')):
            with self.subTest(scope=scope,status=status),patch.object(Path,'read_text',side_effect=[status,scope]):
                with self.assertRaises(ValueError): verify_process_boundary()
