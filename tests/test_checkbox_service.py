"""Exercise the configured CheckBox service with audited fixture peers."""

import asyncio
import base64
from contextlib import redirect_stderr
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from aiohttp import web

from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditServer
from maple.checkbox_audit import CheckBoxAuditClient, CheckBoxAuditUnavailable
from maple.checkbox_audit_outbox import CheckBoxAuditOutbox
from maple.checkbox_service import _save_marker, serve
from maple.checkbox_rules import CheckBoxRules
from maple.checkbox_transport import CheckBoxClient, CheckBoxTransportError
from maple.governor_gateway import GovernorGateway
from maple.github_rules_gateway import GitHubRulesGateway
from maple.github_rules_webhook import RulesSignal
from maple.mediation import ReviewMaterial
from maple.request_binding import BoundRequest
from maple.rules_snapshot import RulesUnavailable
from test_rules_evidence import evidence
from github_rules_fixtures import fixture as github_fixture, next_fixture


class MemoryAudit:
    async def record(self,kind,raw): pass


class CheckBoxEntryPointTest(unittest.IsolatedAsyncioTestCase):
    async def test_review_capture_setting_reaches_reviewer_and_isolated_factory(self):
        from scripts.run_checkbox_service import run
        class Args:
            requirements_git_socket='fixture-git-socket'
            human_reviewer_id=[]
            review_audit_capture='raw-v1'
            audit_outbox_postgres_secret_file='/fixture/outbox.uri'
            def __getattr__(self,name): return None
        captured=[]
        async def serve_fixture(**kwargs):
            captured.append(kwargs['review_audit_capture'])
            kwargs['governance_factory_builder']('fixture-audit')
        with patch('scripts.run_checkbox_service.serve',new=serve_fixture), \
             patch('scripts.run_checkbox_service.DockerGovernanceFactory') as factory:
            await run(Args())
        self.assertEqual(captured,['raw-v1'])
        self.assertEqual(factory.call_args.kwargs['review_audit_capture'],'raw-v1')

    async def test_local_rules_configuration_cannot_bypass_the_trusted_boundary(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            settings=dict(state_directory=root/'state',review_socket=root/'review.sock',audit_socket=root/'audit.sock',
                repository_id=None,branch=None,human_reviewers=frozenset(),inkbox_uid=os.getuid(),
                stop=asyncio.Event(),github_rules_socket=None,requirements_git_socket=None,
                requirements_repository=root/'rules.git',governance_session_factory=lambda _: None,
                local_rules_bootstrap_file=root/'bootstrap.json',local_rules_audit_secret_file=root/'reader',
                local_rules_owner_uid=os.getuid())
            with self.assertRaises(ValueError):
                await serve(**settings)
            with self.assertRaises(ValueError):
                await serve(**{**settings,'allow_insecure_loopback_fixture':True,'github_rules_socket':root/'github'})
            with self.assertRaises(ValueError):
                await serve(**{**settings,'allow_insecure_loopback_fixture':True,'local_rules_bootstrap_file':None})
            with self.assertRaises(ValueError):
                await serve(**{**settings,'development_allow_all':True})
            development={**settings,'governance_session_factory':None,'development_allow_all':True}
            with self.assertRaises(ValueError):
                await serve(**development)  # Same owner is allowed only in a fixture.
            with self.assertRaises(ValueError):
                await serve(**{**development,'allow_insecure_loopback_fixture':True,
                               'local_rules_bootstrap_file':None})
            with self.assertRaises(ValueError):
                await serve(**{**development,'allow_insecure_loopback_fixture':True,
                               'github_rules_socket':root/'github'})


class CheckBoxCommandLineTest(unittest.TestCase):
    def local_args(self):
        values={'state-directory':'/state','review-socket':'/review.sock','audit-socket':'/audit.sock',
                'audit-outbox-postgres-secret-file':'/protected/outbox.uri',
                'inkbox-uid':'1000','requirements-repository':'/rules.git','agent-state-directory':'/agent',
                'agent-image':'fixture','agent-binary-package':'/agent-package','agent-model-socket':'/model.sock',
                'agent-model':'fixture','agent-uid':'1001','agent-gid':'1001','agent-model-gid':'1002',
                'checkbox-gid':'1003','sandbox-uid':'1004','sandbox-gid':'1004',
                'local-rules-bootstrap-file':'/protected/bootstrap.json',
                'local-rules-audit-secret-file':'/protected/audit-secret','local-rules-owner-uid':'1000'}
        return ['run_checkbox_service',*[part for key,value in values.items() for part in ('--'+key,value)]]

    def test_local_rules_mode_needs_no_github_settings(self):
        from scripts.run_checkbox_service import main
        with patch.object(sys,'argv',self.local_args()),patch('scripts.run_checkbox_service.run',new=Mock()) as run, \
             patch('scripts.run_checkbox_service.asyncio.run'):
            self.assertEqual(main(),0)
        args=run.call_args.args[0]
        self.assertEqual(args.local_rules_owner_uid,1000)
        self.assertIsNone(args.github_rules_socket)
        self.assertIsNone(args.repository_id)

    def test_stage_one_can_track_local_rules_without_a_governance_agent(self):
        from scripts.run_checkbox_service import main
        values={'state-directory':'/state','review-socket':'/review.sock','audit-socket':'/audit.sock',
                'audit-outbox-postgres-secret-file':'/protected/outbox.uri',
                'inkbox-uid':'1000','requirements-repository':'/rules.git',
                'local-rules-bootstrap-file':'/protected/bootstrap.json',
                'local-rules-audit-secret-file':'/protected/audit-secret','local-rules-owner-uid':'1001'}
        args=['run_checkbox_service','--development-allow-all',
              *[part for key,value in values.items() for part in ('--'+key,value)]]
        with patch.object(sys,'argv',args),patch('scripts.run_checkbox_service.run',new=Mock()) as run, \
             patch('scripts.run_checkbox_service.asyncio.run'):
            self.assertEqual(main(),0)
        self.assertTrue(run.call_args.args[0].development_allow_all)
        for invalid in (args[:-2],args+['--github-rules-socket','/github.sock'],
                        args+['--agent-model','fixture']):
            with self.subTest(args=invalid),patch.object(sys,'argv',invalid),redirect_stderr(io.StringIO()), \
                 self.assertRaises(SystemExit) as error:
                main()
            self.assertEqual(error.exception.code,2)

    def test_incomplete_or_mixed_rules_configuration_is_refused(self):
        from scripts.run_checkbox_service import main
        complete=self.local_args()
        cases=(complete[:-2],complete+['--github-rules-socket','/github.sock'],
               complete+['--development-allow-all'])
        for args in cases:
            with self.subTest(args=args),patch.object(sys,'argv',args),redirect_stderr(io.StringIO()), \
                 self.assertRaises(SystemExit) as error:
                main()
            self.assertEqual(error.exception.code,2)

    def test_stage_one_can_track_human_reviewed_github_rules_without_an_agent(self):
        from scripts.run_checkbox_service import main
        values={'state-directory':'/state','review-socket':'/review.sock','audit-socket':'/audit.sock',
                'audit-outbox-postgres-secret-file':'/protected/outbox.uri',
                'inkbox-uid':'1000','requirements-repository':'/rules.git','repository-id':'7',
                'branch':'main','human-reviewer-id':'5','github-rules-socket':'/rules.sock',
                'requirements-git-socket':'/git.sock'}
        args=['run_checkbox_service','--development-allow-all',
              *[part for key,value in values.items() for part in ('--'+key,value)]]
        with patch.object(sys,'argv',args),patch('scripts.run_checkbox_service.run',new=Mock()) as run, \
             patch('scripts.run_checkbox_service.asyncio.run'):
            self.assertEqual(main(),0)
        self.assertTrue(run.call_args.args[0].development_allow_all)
        self.assertEqual(run.call_args.args[0].human_reviewer_id,[5])
        for invalid in (args[:-2],args+['--local-rules-bootstrap-file','/local.json'],
                        args+['--agent-model','fixture'],args+['--delegated-bootstrap-pull','1']):
            with self.subTest(args=invalid),patch.object(sys,'argv',invalid),redirect_stderr(io.StringIO()), \
                 self.assertRaises(SystemExit) as error:
                main()
            self.assertEqual(error.exception.code,2)


class Fixture:
    def __init__(self,root):
        self.root=root; self.repo=root/'rules'; self.repo.mkdir()
        self.git('init','-qb','main'); (self.repo/'rules.md').write_text('base')
        self.git('add','rules.md'); self.git('commit','-qm','base'); self.git('checkout','-qb','proposal')
        (self.repo/'rules.md').write_text('reviewed rules'); self.git('add','rules.md')
        self.git('commit','-qm','proposal'); head=self.git('rev-parse','HEAD')
        self.git('checkout','-q','main'); (self.repo/'other').write_text('base change')
        self.git('add','other'); self.git('commit','-qm','advance'); self.git('merge','--no-ff','-qm','merge','proposal')
        revision=self.git('rev-parse','HEAD'); base=self.git('rev-parse','HEAD^1')
        self.facts=evidence(); self.facts['branch_record']['commit']['id']=revision
        self.facts['pull']['merge_commit_sha']=revision; self.facts['pull']['head']['sha']=head
        self.facts['merge_commit']={'sha':revision,'parents':[{'sha':base},{'sha':head}]}
        self.facts['reviews'][0]['commit_id']=head
        self.path=root/'evidence.json'; self.write_facts()
        self.loader=CheckBoxRules(self.path,self.repo,AuditLatch(MemoryAudit()),owner_uid=os.getuid(),
                                  repository_id=10,branch='main',human_reviewers=frozenset({1}))

    def git(self,*args):
        return subprocess.check_output(['/usr/bin/git','-C',str(self.repo),'-c','user.name=Fixture','-c',
            'user.email=fixture@example.org','-c','commit.gpgsign=false',*args],stderr=subprocess.PIPE).decode().strip()

    def write_facts(self):
        fields=('branch_record','pull','merge_commit','reviews','reviews_complete')
        self.path.write_text(json.dumps({key:self.facts[key] for key in fields})); self.path.chmod(0o600)
