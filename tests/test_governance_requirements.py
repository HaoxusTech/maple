"""Whole-tree approval evidence and immutable-snapshot capture checks."""

import copy
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest

from maple.governance_requirements_evidence import (ACCOUNT_REVIEW, DELEGATED_BOOTSTRAP_MARKER, DELEGATED_REVIEW,
                                                     ApprovedRequirements, DelegatedBootstrap, verify)
from maple.governance_requirements_reader import GitHubRequirementsReader
from maple.governance_requirements_reference import RequirementsReference
from maple.governance_requirements_snapshot import RequirementsFile, RequirementsSnapshot, _manifest, capture, materialize
from maple.local_requirements_identity import TrustedRulesBootstrap, VerifiedLocalRequirements
from maple.rules_snapshot import RulesUnavailable
from github_rules_fixtures import fixture


def evidence():
    data=fixture()
    protection={'enforce_admins':{'enabled':True},'allow_force_pushes':{'enabled':False},
                'allow_deletions':{'enabled':False},'required_pull_request_reviews':{
                    'dismiss_stale_reviews':True,'require_last_push_approval':True,'required_approving_review_count':1}}
    return {'repository_id':42,'branch':'main','human_reviewers':frozenset({100}),
        'protection':protection,'protection_after':copy.deepcopy(protection),
        'branch_record':data['branch'],'branch_after':copy.deepcopy(data['branch']),
        'associated':[copy.deepcopy(data['pull'])], 'pull':data['pull'],'commit':data['commit'],
        'head_commit':data['head_commit'],'reviews':data['reviews']}


class EvidenceTest(unittest.TestCase):
    def test_exact_whole_tree_and_independent_human_approval(self):
        values=evidence(); result=verify(**values)
        self.assertEqual(result.tree,values['commit']['tree']['sha'])
        self.assertEqual(result.reviewers,(100,))
        self.assertEqual(result.repository_id,42)

    def test_changed_tree_stale_review_or_unprotected_branch_fail_closed(self):
        changes=(
            lambda d:d['head_commit']['tree'].update(sha='9'*40),
            lambda d:d['branch_after']['commit'].update(sha='9'*40),
            lambda d:d['reviews'][0].update(commit_id='9'*40),
            lambda d:d['reviews'][0]['user'].update(type='Bot'),
            lambda d:d['pull']['user'].update(id=100),
            lambda d:d['protection_after']['enforce_admins'].update(enabled=False),
            lambda d:d['associated'].append(copy.deepcopy(d['associated'][0])),
            lambda d:d['commit']['parents'][1].update(sha='9'*40),
            lambda d:d['reviews'].append({**d['reviews'][0],'id':9,'state':'CHANGES_REQUESTED',
                                          'submitted_at':'2026-01-01T12:00:00Z'}),
        )
        for change in changes:
            values=evidence(); change(values)
            with self.subTest(change=change),self.assertRaises(RulesUnavailable): verify(**values)

    def test_exact_head_human_review_does_not_need_last_pusher_restriction(self):
        values=evidence()
        values['protection']['required_pull_request_reviews']['require_last_push_approval']=False
        values['protection_after']=copy.deepcopy(values['protection'])
        self.assertEqual(verify(**values).reviewers,(100,))
        for mutation in ('stale','author','missing'):
            changed=copy.deepcopy(values)
            if mutation=='stale': changed['reviews'][0]['commit_id']='9'*40
            elif mutation=='author': changed['pull']['user']['id']=100
            else: changed['reviews']=[]
            with self.subTest(mutation=mutation),self.assertRaises(RulesUnavailable): verify(**changed)
        values['protection']['required_pull_request_reviews']['require_last_push_approval']='false'
        values['protection_after']=copy.deepcopy(values['protection'])
        with self.assertRaises(RulesUnavailable): verify(**values)

    def test_squash_merge_is_accepted_only_when_entire_tree_matches(self):
        values=evidence(); values['commit']['parents']=values['commit']['parents'][:1]
        self.assertEqual(verify(**values).tree,values['commit']['tree']['sha'])
        values['head_commit']['tree']['sha']='8'*40
        with self.assertRaises(RulesUnavailable): verify(**values)

    def test_configured_multiple_reviews_are_all_required(self):
        values=evidence(); values['protection']['required_pull_request_reviews']['required_approving_review_count']=2
        values['protection_after']=copy.deepcopy(values['protection'])
        with self.assertRaises(RulesUnavailable): verify(**values)
        second=copy.deepcopy(values['reviews'][0]); second['id']=9; second['user']['id']=101
        values['reviews'].append(second); values['human_reviewers']=frozenset({100,101})
        self.assertEqual(verify(**values).reviewers,(100,101))

    def test_delegated_review_requires_exact_trusted_bootstrap_pin(self):
        values=evidence(); values['reviews'][0]['body']=DELEGATED_BOOTSTRAP_MARKER
        pin=DelegatedBootstrap(42,'main',values['pull']['number'],values['pull']['head']['sha'],
                               values['commit']['tree']['sha'],100)
        with self.assertRaises(RulesUnavailable): verify(**values)
        approved=verify(**values,delegated_bootstrap=pin)
        self.assertEqual(approved.review_provenance,DELEGATED_REVIEW)
        for other in (DelegatedBootstrap(43,'main',pin.pull_number,pin.reviewed_head,pin.tree,100),
                      DelegatedBootstrap(42,'main',pin.pull_number+1,pin.reviewed_head,pin.tree,100),
                      DelegatedBootstrap(42,'main',pin.pull_number,'9'*40,pin.tree,100),
                      DelegatedBootstrap(42,'main',pin.pull_number,pin.reviewed_head,'9'*40,100),
                      DelegatedBootstrap(42,'main',pin.pull_number,pin.reviewed_head,pin.tree,101)):
            with self.subTest(pin=other),self.assertRaises(RulesUnavailable):
                verify(**values,delegated_bootstrap=other)
        values['reviews'][0]['body']='ordinary approval'
        with self.assertRaises(RulesUnavailable): verify(**values,delegated_bootstrap=pin)
        # A stale exception cannot classify or authorize a different policy revision.
        stale=DelegatedBootstrap(42,'main',pin.pull_number+1,pin.reviewed_head,pin.tree,100)
        self.assertEqual(verify(**values,delegated_bootstrap=stale).review_provenance,ACCOUNT_REVIEW)

    def test_invalid_bootstrap_identity_is_rejected(self):
        for args in ((True,'main',7,'a'*40,'b'*40,100),
                     (42,'../main',7,'a'*40,'b'*40,100),
                     (42,'main',0,'a'*40,'b'*40,100),
                     (42,'main',7,'invalid','b'*40,100),
                     (42,'main',7,'a'*40,'b'*40,False)):
            with self.subTest(args=args),self.assertRaises(ValueError): DelegatedBootstrap(*args)

    def test_provenance_is_part_of_the_reviewed_reference(self):
        values=evidence(); normal=verify(**values)
        values['reviews'][0]['body']=DELEGATED_BOOTSTRAP_MARKER
        pin=DelegatedBootstrap(42,'main',normal.pull_number,normal.reviewed_head,normal.tree,100)
        delegated=verify(**values,delegated_bootstrap=pin)
        original=RequirementsReference(normal,'f'*64)
        reference=RequirementsReference(delegated,'f'*64)
        self.assertNotEqual(reference.digest(),original.digest())
        self.assertNotEqual(_manifest(delegated).digest(),_manifest(normal).digest())
        self.assertEqual(RequirementsReference.from_value(reference.value()),reference)
        self.assertEqual(RequirementsReference.from_value(original.value()),original)
        self.assertNotIn('review_provenance',original.value())
        self.assertEqual(reference.value()['review_provenance'],DELEGATED_REVIEW)


class ReaderTest(unittest.IsolatedAsyncioTestCase):
    async def test_gateway_reads_complete_revision_identity_without_a_single_file(self):
        data=fixture(); values=evidence()
        responses={'branches/main/protection':values['protection'],'branches/main':data['branch'],
            'commits/'+data['revision']+'/pulls?per_page=100&page=1':[data['pull']],
            'pulls/7':data['pull'],'pulls/7/reviews?per_page=100&page=1':data['reviews'],
            'git/commits/'+data['revision']:data['commit'],'git/commits/'+data['head']:data['head_commit']}
        class Source:
            def __init__(self): self.paths=[]
            async def get(self,path): self.paths.append(path); return json.dumps(responses[path]).encode()
        class Audit:
            def __init__(self): self.rows=[]
            async def record(self,kind,raw): self.rows.append((kind,json.loads(raw)))
        source=Source(); audit=Audit()
        reader=GitHubRequirementsReader(source,audit,repository_id=42,branch='main',human_reviewers=frozenset({100}))
        approved=await reader.load_current()
        self.assertEqual((approved.revision,approved.tree),(data['revision'],data['tree']))
        self.assertEqual(source.paths.count('branches/main'),2)
        self.assertFalse(any('blob' in path or 'trees/' in path for path in source.paths))
        self.assertEqual(audit.rows[-1][0],'governance_requirements_binding')
        self.assertEqual(audit.rows[-1][1]['review_provenance'],ACCOUNT_REVIEW)

    async def test_delegated_bootstrap_is_bound_and_recorded_in_audit(self):
        data=fixture(); values=evidence(); values['reviews'][0]['body']=DELEGATED_BOOTSTRAP_MARKER
        pin=DelegatedBootstrap(42,'main',7,data['head'],data['tree'],100)
        responses={'branches/main/protection':values['protection'],'branches/main':data['branch'],
            'commits/'+data['revision']+'/pulls?per_page=100&page=1':[data['pull']],
            'pulls/7':data['pull'],'pulls/7/reviews?per_page=100&page=1':values['reviews'],
            'git/commits/'+data['revision']:data['commit'],'git/commits/'+data['head']:data['head_commit']}
        class Source:
            async def get(self,path): return json.dumps(responses[path]).encode()
        class Audit:
            def __init__(self): self.rows=[]
            async def record(self,kind,raw): self.rows.append((kind,json.loads(raw)))
        audit=Audit()
        reader=GitHubRequirementsReader(Source(),audit,repository_id=42,branch='main',
                                       human_reviewers=frozenset({100}),delegated_bootstrap=pin)
        approved=await reader.load_current()
        self.assertEqual(approved.review_provenance,DELEGATED_REVIEW)
        self.assertEqual(audit.rows[-1][1]['review_provenance'],DELEGATED_REVIEW)

    async def test_branch_change_during_capture_is_not_accepted(self):
        data=fixture(); values=evidence()
        responses={'branches/main/protection':values['protection'],'branches/main':data['branch'],
            'commits/'+data['revision']+'/pulls?per_page=100&page=1':[data['pull']],
            'pulls/7':data['pull'],'pulls/7/reviews?per_page=100&page=1':data['reviews'],
            'git/commits/'+data['revision']:data['commit'],'git/commits/'+data['head']:data['head_commit']}
        class Source:
            def __init__(self): self.branches=0
            async def get(self,path):
                if path=='branches/main':
                    self.branches+=1
                    if self.branches==2: return json.dumps({'name':'main','commit':{'sha':'9'*40}}).encode()
                return json.dumps(responses[path]).encode()
        class Audit:
            async def record(self,kind,raw): pass
        with self.assertRaises(RulesUnavailable):
            await GitHubRequirementsReader(Source(),Audit(),repository_id=42,branch='main',
                                           human_reviewers=frozenset({100})).load_current()


class SnapshotTest(unittest.TestCase):
    def setUp(self):
        self.temporary=self.enterContext(tempfile.TemporaryDirectory()); self.root=Path(self.temporary)
        self.repo=self.root/'repo'; self.repo.mkdir(); self.git('init','-q')
        self.addCleanup(self.thaw)

    def thaw(self):
        for directory,dirs,_ in os.walk(self.root,topdown=True):
            try: os.chmod(directory,0o700)
            except OSError: pass

    def git(self,*args):
        env={'PATH':'/usr/bin:/bin','HOME':str(self.root),'LANG':'C.UTF-8',
             'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null'}
        return subprocess.check_output(['/usr/bin/git','-C',str(self.repo),'-c','user.name=Fixture',
            '-c','user.email=fixture@example.org','-c','commit.gpgsign=false',*args],
            env=env,stderr=subprocess.PIPE).decode().strip()

    def commit(self):
        self.git('add','--all'); self.git('commit','-q','-m','fixture')
        revision=self.git('rev-parse','HEAD'); tree=self.git('rev-parse','HEAD^{tree}')
        # Fabricated evidence exercises capture mechanics, not human approval.
        return ApprovedRequirements(42,'main',revision,tree,revision,7,(100,))

    def test_local_requirements_snapshot_binds_complete_tree_and_approval_identity(self):
        (self.repo/'rules.md').write_text('Base rules.\n')
        original=self.commit()
        bootstrap=TrustedRulesBootstrap('maple-governance',original.revision,original.tree,'a'*64)
        baseline=VerifiedLocalRequirements('maple-governance',original.revision,original.tree,None,None,bootstrap)
        base_snapshot=capture(self.repo,baseline)
        (self.repo/'rules.md').write_text('Updated rules.\n')
        (self.repo/'AGENTS.md').write_text('Review the rules.\n')
        revised=self.commit()
        # Identity fixtures exercise snapshot binding; they do not establish human approval.
        approved=VerifiedLocalRequirements('maple-governance',revised.revision,revised.tree,42,
                                            '12e45678-e89b-12d3-a456-426614174000',bootstrap)
        snapshot=capture(self.repo,approved)
        self.assertEqual({entry.path for entry in snapshot.files},{'AGENTS.md','rules.md'})
        self.assertNotEqual(snapshot.manifest_sha256,base_snapshot.manifest_sha256)
        reference=RequirementsReference.from_snapshot(snapshot)
        self.assertEqual(RequirementsReference.from_value(reference.value()),reference)
        self.assertEqual(reference.revision,revised.revision)
        parent=self.root/'private'; parent.mkdir(mode=0o700)
        workspace=materialize(snapshot,parent)
        self.assertEqual((workspace/'rules.md').read_text(),'Updated rules.\n')
        changed=copy.deepcopy(reference.value()); changed['approval_sequence']=43
        rebound=RequirementsReference.from_value(changed)
        self.assertNotEqual(rebound.digest(),reference.digest())
        with self.assertRaises(RulesUnavailable):
            materialize(RequirementsSnapshot(rebound.approval,snapshot.manifest_sha256,snapshot.files),parent)
        for change in (lambda v:v.update(approval_sequence=None), lambda v:v.update(extra='unexpected'),
                       lambda v:v['bootstrap'].update(repository='elsewhere'),
                       lambda v:v['bootstrap'].update(provenance_sha256='bad')):
            value=copy.deepcopy(reference.value()); change(value)
            with self.subTest(value=value),self.assertRaises(ValueError): RequirementsReference.from_value(value)

    def test_entire_multifile_snapshot_ignores_dirty_checkout_and_replace_refs(self):
        (self.repo/'AGENTS.md').write_text('Read all requirements.\n')
        (self.repo/'policies').mkdir(); (self.repo/'policies'/'large.md').write_bytes(b'a'*(1024*1024+1))
        (self.repo/'policies'/'other.md').write_text('Approved text\n')
        approved=self.commit()
        (self.repo/'policies'/'other.md').write_text('Later committed text\n'); newer=self.commit()
        self.git('replace',approved.revision,newer.revision)
        (self.repo/'policies'/'other.md').write_text('Uncommitted text\n')
        (self.repo/'untracked.md').write_text('not approved\n')
        snapshot=capture(self.repo,approved)
        self.assertEqual({item.path for item in snapshot.files},
                         {'AGENTS.md','policies/large.md','policies/other.md'})
        self.assertEqual(next(item.content for item in snapshot.files if item.path.endswith('other.md')),b'Approved text\n')
        self.assertNotIn('Approved text',repr(snapshot))
        parent=self.root/'private'; parent.mkdir(mode=0o700)
        workspace=materialize(snapshot,parent)
        self.assertEqual((workspace/'policies'/'other.md').read_bytes(),b'Approved text\n')
        self.assertEqual(stat.S_IMODE(workspace.stat().st_mode),0o555)
        self.assertEqual(stat.S_IMODE((workspace/'policies'/'other.md').stat().st_mode),0o444)
        self.assertFalse((workspace/'untracked.md').exists())
        other=ApprovedRequirements(43,'main',approved.revision,approved.tree,approved.reviewed_head,7,(100,))
        rebound=RequirementsSnapshot(other,snapshot.manifest_sha256,snapshot.files)
        with self.assertRaises(RulesUnavailable): materialize(rebound,parent)

    def test_development_template_remains_bound_to_its_approved_revision(self):
        template=Path(__file__).resolve().parents[1]/'templates'/'development-governance'
        for name in ('AGENTS.md','README.md','rules.md'):
            (self.repo/name).write_bytes((template/name).read_bytes())
        approved=self.commit()  # Synthetic evidence checks binding, not human approval.
        original=capture(self.repo,approved)
        (self.repo/'rules.md').write_text('Replacement deployment policy.\n')
        replacement=self.commit()
        updated=capture(self.repo,replacement)
        self.assertNotEqual(original.manifest_sha256,updated.manifest_sha256)
        parent=self.root/'private'; parent.mkdir(mode=0o700)
        workspace=materialize(original,parent)
        self.assertEqual((workspace/'rules.md').read_bytes(),(template/'rules.md').read_bytes())
        self.assertEqual(next(item.content for item in updated.files if item.path=='rules.md'),
                         b'Replacement deployment policy.\n')

    def test_tampered_revision_symlinks_and_unconfigured_seed_fail_closed(self):
        (self.repo/'req.md').write_text('Approved\n'); approved=self.commit()
        wrong=ApprovedRequirements(42,'main',approved.revision,'9'*40,approved.reviewed_head,7,(100,))
        with self.assertRaises(RulesUnavailable): capture(self.repo,wrong)
        os.symlink('/outside',self.repo/'link'); linked=self.commit()
        with self.assertRaises(RulesUnavailable): capture(self.repo,linked)
        (self.repo/'link').unlink(); (self.repo/'req.md').write_bytes(
            b'This file is an unconfigured seed, not an approved policy.')
        seed=self.commit()
        with self.assertRaises(RulesUnavailable): capture(self.repo,seed)

    def test_materialization_rejects_forged_paths_and_manifest(self):
        approved=ApprovedRequirements(42,'main','1'*40,'2'*40,'3'*40,7,(100,))
        parent=self.root/'private'; parent.mkdir(mode=0o700)
        for path in ('../escape','/absolute','.git/config','safe/../../escape'):
            forged=RequirementsSnapshot(approved,'0'*64,(RequirementsFile(path,'100644',b'data'),))
            with self.subTest(path=path),self.assertRaises(RulesUnavailable): materialize(forged,parent)
        forged=RequirementsSnapshot(approved,'0'*64,(RequirementsFile('safe','100644',b'data'),))
        with self.assertRaises(RulesUnavailable): materialize(forged,parent)
        for files in ((RequirementsFile('Rule','100644',b'a'),RequirementsFile('rule/nested','100644',b'b')),
                      (RequirementsFile('rule/nested','100644',b'b'),RequirementsFile('Rule','100644',b'a')),
                      (RequirementsFile('Rules/a','100644',b'a'),RequirementsFile('rules/b','100644',b'b'))):
            with self.subTest(files=files),self.assertRaises(RulesUnavailable):
                materialize(RequirementsSnapshot(approved,'0'*64,files),parent)
        self.assertEqual(list(parent.iterdir()),[])


class ReaderSnapshotJourneyTest(unittest.IsolatedAsyncioTestCase):
    async def test_reviewed_multifile_tree_from_gateway_to_workspace(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); repo=root/'repo'; repo.mkdir()
            env={'PATH':'/usr/bin:/bin','HOME':str(root),'LANG':'C.UTF-8',
                 'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null'}
            def git(*args):
                return subprocess.check_output(['/usr/bin/git','-C',str(repo),'-c','user.name=Fixture',
                    '-c','user.email=fixture@example.org','-c','commit.gpgsign=false',*args],
                    env=env,stderr=subprocess.PIPE).decode().strip()
            git('init','-q'); (repo/'AGENTS.md').write_text('Review the complete requirements.\n')
            git('add','--all'); git('commit','-q','-m','base'); parent=git('rev-parse','HEAD')
            (repo/'requirements').mkdir(); (repo/'requirements'/'safety.md').write_text('Deny unsafe writes.\n')
            git('add','--all'); git('commit','-q','-m','reviewed head')
            head=git('rev-parse','HEAD'); tree=git('rev-parse','HEAD^{tree}')
            revision=git('commit-tree',tree,'-p',parent,'-m','merged requirements')
            data=fixture(); protection=evidence()['protection']
            branch={'name':'main','commit':{'sha':revision}}
            pull=copy.deepcopy(data['pull']); pull['merge_commit_sha']=revision; pull['head']['sha']=head
            review=copy.deepcopy(data['reviews'][0]); review['commit_id']=head
            commit={'sha':revision,'tree':{'sha':tree},'parents':[{'sha':parent}]}
            head_commit={'sha':head,'tree':{'sha':tree}}
            responses={'branches/main/protection':protection,'branches/main':branch,
                'commits/'+revision+'/pulls?per_page=100&page=1':[pull], 'pulls/7':pull,
                'pulls/7/reviews?per_page=100&page=1':[review],
                'git/commits/'+revision:commit,'git/commits/'+head:head_commit}
            class Source:
                async def get(self,path): return json.dumps(responses[path]).encode()
            class Audit:
                async def record(self,kind,raw): pass
            approved=await GitHubRequirementsReader(Source(),Audit(),repository_id=42,branch='main',
                                                       human_reviewers=frozenset({100})).load_current()
            snapshot=capture(repo,approved); parent_dir=root/'private'; parent_dir.mkdir(mode=0o700)
            workspace=materialize(snapshot,parent_dir)
            try:
                self.assertEqual((workspace/'requirements'/'safety.md').read_text(),'Deny unsafe writes.\n')
                self.assertEqual(approved.tree,tree)
            finally:
                for directory,_,_ in os.walk(workspace,topdown=True): os.chmod(directory,0o700)
