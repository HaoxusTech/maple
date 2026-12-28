"""Qualify trusted foreign-owned Git objects across distinct local UIDs.

Run in a network-disabled disposable Linux container as root. The test creates
its own synthetic Git repository; it does not access a real policy repository.
"""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from test_rules_evidence import evidence


@unittest.skipUnless(os.getuid() == 0 and hasattr(os, 'setuid'), 'root Linux fixture required')
class CrossUidRulesTest(unittest.TestCase):
    def test_checkbox_reads_explicitly_trusted_foreign_owned_git_repository(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); root.chmod(0o755)
            repo = root/'rules'; repo.mkdir(mode=0o755)
            def git(*args):
                return subprocess.check_output(['/usr/bin/git','-C',str(repo),'-c','user.name=Fixture',
                    '-c','user.email=fixture@example.org','-c','commit.gpgsign=false',*args],
                    stderr=subprocess.PIPE).decode().strip()
            git('init','-qb','main')
            (repo/'rules.md').write_text('base rules'); git('add','rules.md'); git('commit','-qm','base')
            git('checkout','-qb','proposal'); (repo/'rules.md').write_text('reviewed rules')
            git('add','rules.md'); git('commit','-qm','proposal'); head = git('rev-parse','HEAD')
            git('checkout','-q','main'); (repo/'other').write_text('base change'); git('add','other')
            git('commit','-qm','advance base'); git('merge','--no-ff','-qm','merge','proposal')
            revision = git('rev-parse','HEAD'); base = git('rev-parse','HEAD^1')
            facts = evidence(); facts['branch_record']['commit']['id'] = revision
            facts['pull']['merge_commit_sha'] = revision; facts['pull']['head']['sha'] = head
            facts['merge_commit'] = {'sha':revision,'parents':[{'sha':base},{'sha':head}]}
            facts['reviews'][0]['commit_id'] = head
            manifest = root/'evidence.json'
            fields = ('branch_record','pull','merge_commit','reviews','reviews_complete')
            manifest.write_text(json.dumps({key:facts[key] for key in fields})); manifest.chmod(0o644)
            code = '''
import asyncio, os, sys
from maple.audit_latch import AuditLatch
from maple.checkbox_rules import CheckBoxRules
from maple.rules_evidence import ReviewedRules
from maple.rules_snapshot import RulesUnavailable, capture_rules
class Audit:
    async def record(self,kind,raw): pass
async def main():
    assert os.getuid()==10002
    reviewed=ReviewedRules(sys.argv[3],5,sys.argv[4],1,20)
    try: capture_rules(sys.argv[2],reviewed)
    except RulesUnavailable: pass
    else: raise AssertionError('foreign-owned repo was trusted without explicit authorization')
    loader=CheckBoxRules(sys.argv[1],sys.argv[2],AuditLatch(Audit()),owner_uid=0,repository_id=10,
                         branch='main',human_reviewers=frozenset({1}))
    snapshot=await loader.load_current()
    assert snapshot.content==b'reviewed rules' and snapshot.revision==sys.argv[3]
    print('verified')
asyncio.run(main())
'''
            def identity():
                os.setgroups([]); os.setgid(10010); os.setuid(10002)
            result = subprocess.run([sys.executable,'-c',code,str(manifest),str(repo),revision,head],
                                    preexec_fn=identity,capture_output=True,text=True,timeout=15,check=True)
            self.assertEqual(result.stdout.strip(),'verified')
