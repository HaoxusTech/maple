"""First-party checks for protected local human-review evidence."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from maple.audit_latch import AuditLatch
from maple.checkbox_model import CheckBoxModel
from maple.checkbox_rules import CheckBoxRules
from maple.checkbox_transport import CheckBoxClient, CheckBoxServer, CheckBoxTransportError
from maple.mediation import ReviewMaterial
from maple.request_binding import BoundRequest
from maple.rules_snapshot import RulesUnavailable
from test_rules_evidence import evidence


class Audit:
    def __init__(self): self.rows=[]
    async def record(self, kind, raw): self.rows.append((kind, raw))


class Gateway:
    async def complete(self, raw):
        return json.dumps({'choices':[{'finish_reason':'stop','message':{'role':'assistant',
            'content':'{"decision":true,"explaination":"fixture approval","mutating":true}'}}]}).encode()


class CheckBoxRulesTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.repo = self.root/'rules'; self.repo.mkdir()
        self.git('init','-qb','main')
        (self.repo/'rules.md').write_bytes(b'base rules')
        self.git('add','rules.md'); self.git('commit','-qm','base')
        self.git('checkout','-qb','proposal')
        self.original = 'reviewed rules Ω\n'.encode()
        (self.repo/'rules.md').write_bytes(self.original)
        self.git('add','rules.md'); self.git('commit','-qm','proposal')
        head = self.git('rev-parse','HEAD')
        self.git('checkout','-q','main')
        (self.repo/'other').write_text('different base')
        self.git('add','other'); self.git('commit','-qm','advance base')
        self.git('merge','--no-ff','-qm','merge','proposal')
        revision = self.git('rev-parse','HEAD'); base = self.git('rev-parse','HEAD^1')
        self.facts = evidence()
        self.facts['branch_record']['commit']['id'] = revision
        self.facts['pull']['merge_commit_sha'] = revision
        self.facts['pull']['head']['sha'] = head
        self.facts['merge_commit'] = {'sha':revision,'parents':[{'sha':base},{'sha':head}]}
        self.facts['reviews'][0]['commit_id'] = head
        self.path = self.root/'evidence.json'; self.write_facts()
        self.store = Audit(); self.audit = AuditLatch(self.store)
        self.loader = CheckBoxRules(self.path,self.repo,self.audit,owner_uid=os.getuid(),repository_id=10,
                                    branch='main',human_reviewers=frozenset({1}))

    def git(self, *args):
        return subprocess.check_output(['/usr/bin/git','-C',str(self.repo),'-c','user.name=Fixture','-c',
            'user.email=fixture@example.org','-c','commit.gpgsign=false',*args],stderr=subprocess.PIPE).decode().strip()

    def write_facts(self):
        fields = ('branch_record','pull','merge_commit','reviews','reviews_complete')
        self.path.write_text(json.dumps({key:self.facts[key] for key in fields})); self.path.chmod(0o600)

    async def test_reviewed_exact_revision_is_captured_and_audited(self):
        (self.repo/'rules.md').write_text('uncommitted change')
        snapshot = await self.loader.load_current()
        self.assertEqual(snapshot.revision,self.facts['branch_record']['commit']['id'])
        self.assertEqual(snapshot.content,self.original)
        self.assertEqual(snapshot.sha256,hashlib.sha256(self.original).hexdigest())
        self.assertEqual([kind for kind,_ in self.store.rows],
                         ['checkbox_rules_evidence','checkbox_rules_commit','checkbox_rules_content','checkbox_rules_binding'])

    async def test_review_metadata_must_match_actual_merge_parents(self):
        self.facts['merge_commit']['parents'][0]['sha'] = 'd'*40
        self.write_facts()
        with self.assertRaises(RulesUnavailable): await self.loader.load_current()
        self.assertIn('checkbox_rules_commit',[kind for kind,_ in self.store.rows])
        self.assertNotIn('checkbox_rules_content',[kind for kind,_ in self.store.rows])

    async def test_unapproved_or_unsafe_evidence_never_loads_rules(self):
        self.facts['reviews'][0]['state'] = 'REQUEST_CHANGES'; self.write_facts()
        with self.assertRaises(RulesUnavailable): await self.loader.load_current()
        self.assertNotIn('checkbox_rules_content',[kind for kind,_ in self.store.rows])
        self.facts['reviews'][0]['state'] = 'APPROVED'; self.write_facts(); self.path.chmod(0o666)
        with self.assertRaises(RulesUnavailable): await self.loader.load_current()
        self.path.chmod(0o600)
        self.loader.owner_uid = os.getuid()+1
        with self.assertRaises(RulesUnavailable): await self.loader.load_current()
        self.loader.owner_uid = os.getuid(); self.path.unlink(); self.path.symlink_to(self.root/'elsewhere')
        with self.assertRaises(RulesUnavailable): await self.loader.load_current()

    async def test_mutation_during_read_is_recorded_as_partial_and_refused(self):
        actual = os.read; changed = False
        def mutate(descriptor, size):
            nonlocal changed
            result = actual(descriptor,size)
            if not changed:
                changed = True
                with self.path.open('ab') as output: output.write(b' ')
            return result
        with patch('maple.checkbox_rules.os.read', side_effect=mutate):
            with self.assertRaises(RulesUnavailable): await self.loader.load_current()
        self.assertIn('checkbox_rules_evidence_partial',[kind for kind,_ in self.store.rows])

    async def test_fifo_is_rejected_promptly_and_audited(self):
        self.path.unlink(); os.mkfifo(self.path,0o600)
        code = '''
import asyncio, os, sys
from maple.audit_latch import AuditLatch
from maple.checkbox_rules import CheckBoxRules
from maple.rules_snapshot import RulesUnavailable
class Audit:
    def __init__(self): self.kinds=[]
    async def record(self,kind,raw): self.kinds.append(kind)
async def main():
    store=Audit()
    loader=CheckBoxRules(sys.argv[1],sys.argv[2],AuditLatch(store),owner_uid=os.getuid(),
                         repository_id=10,branch='main',human_reviewers=frozenset({1}))
    try: await loader.load_current()
    except RulesUnavailable:
        assert 'checkbox_rules_failure' in store.kinds
        print('rejected')
        return
    raise AssertionError('FIFO was accepted')
asyncio.run(main())
'''
        result = subprocess.run([sys.executable,'-c',code,str(self.path),str(self.repo)],
                                capture_output=True,text=True,timeout=3,check=True)
        self.assertEqual(result.stdout.strip(),'rejected')

    async def test_actual_checkbox_server_uses_local_reviewed_rules(self):
        snapshot = await self.loader.load_current()
        server = await CheckBoxServer(CheckBoxModel(Gateway(),self.audit,model='fixture'),
                                      self.loader,self.audit,peer_uid=os.getuid()).listen(self.root/'checkbox.sock')
        try:
            client = CheckBoxClient(self.root/'checkbox.sock',self.audit,peer_uid=os.getuid())
            bound = BoundRequest(b'request',b'agent reason','owner@example.org',snapshot.revision,())
            self.assertTrue(json.loads(await client.review(ReviewMaterial('fixture',bound,snapshot,())))['decision'])
            self.facts['reviews'][0]['state'] = 'REQUEST_CHANGES'; self.write_facts()
            with self.assertRaises(CheckBoxTransportError):
                await client.review(ReviewMaterial('fixture',bound,snapshot,()))
        finally:
            server.close(); await server.wait_closed()
