"""The trusted CheckBox entry point forwards only complete bootstrap pins."""

import argparse
from contextlib import redirect_stderr
import io
import sys
import unittest
from unittest.mock import Mock, AsyncMock, patch

from maple.governance_requirements_evidence import DelegatedBootstrap
from scripts.run_checkbox_service import run


class CheckBoxBootstrapCliTest(unittest.IsolatedAsyncioTestCase):
    def arguments(self):
        return argparse.Namespace(repository_id=42,branch='main',human_reviewer_id=[100],
            delegated_bootstrap_pull=7,delegated_bootstrap_head='a'*40,
            delegated_bootstrap_tree='b'*40,delegated_bootstrap_reviewer=100,
            evidence_file=None,rules_repository=None,evidence_owner_uid=None,
            state_directory='/fixture/state',review_socket='/fixture/review',audit_socket='/fixture/audit',
            audit_outbox_postgres_secret_file='/fixture/outbox.uri',
            gateway_socket='/fixture/gateway',inkbox_uid=10001,model='fixture',
            github_rules_socket='/fixture/rules',requirements_git_socket='/fixture/git',
            requirements_repository='/fixture/repository')

    def test_agent_cli_does_not_require_legacy_gateway_settings(self):
        from scripts.run_checkbox_service import main
        argv=['run_checkbox_service','--state-directory','/fixture/state','--review-socket','/fixture/review',
              '--audit-socket','/fixture/audit','--audit-outbox-postgres-secret-file','/fixture/outbox.uri','--inkbox-uid','10001','--branch','main','--repository-id','42',
              '--human-reviewer-id','100','--github-rules-socket','/fixture/rules',
              '--requirements-git-socket','/fixture/git','--requirements-repository','/fixture/repository',
              '--agent-state-directory','/fixture/agent','--agent-image','fixture-image',
              '--agent-binary-package','/fixture/package','--agent-model-socket','/fixture/model',
              '--agent-model','fixture','--agent-uid','10002','--agent-gid','10011',
              '--agent-model-gid','10012','--checkbox-gid','10011','--sandbox-uid','10000',
              '--sandbox-gid','10010']
        with patch.object(sys,'argv',argv), patch('scripts.run_checkbox_service.run',new_callable=Mock) as run, \
             patch('scripts.run_checkbox_service.asyncio.run'):
            self.assertEqual(main(),0)
        args=run.call_args.args[0]
        self.assertFalse(hasattr(args,'gateway_socket'))
        self.assertFalse(hasattr(args,'model'))
        self.assertEqual(args.agent_model,'fixture')

    def test_stage_one_cli_requires_an_explicit_unmixed_mode(self):
        from scripts.run_checkbox_service import main
        common=['run_checkbox_service','--state-directory','/fixture/state','--review-socket','/fixture/review',
                '--audit-socket','/fixture/audit','--audit-outbox-postgres-secret-file','/fixture/outbox.uri','--inkbox-uid','10001']
        with patch.object(sys,'argv',common+['--development-allow-all']), \
             patch('scripts.run_checkbox_service.run',new_callable=Mock) as run, \
             patch('scripts.run_checkbox_service.asyncio.run'):
            self.assertEqual(main(),0)
        self.assertTrue(run.call_args.args[0].development_allow_all)
        for argv in (common, common+['--development-allow-all','--branch','main']):
            with self.subTest(argv=argv), patch.object(sys,'argv',argv), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as error: main()
                self.assertEqual(error.exception.code,2)

    async def test_complete_pin_is_passed_to_the_service(self):
        with patch('scripts.run_checkbox_service.serve',new_callable=AsyncMock) as serve:
            await run(self.arguments())
        self.assertEqual(serve.await_args.kwargs['delegated_bootstrap'],
                         DelegatedBootstrap(42,'main',7,'a'*40,'b'*40,100))

    async def test_incomplete_pin_never_starts_the_service(self):
        args=self.arguments(); args.delegated_bootstrap_tree=None
        with patch('scripts.run_checkbox_service.serve',new_callable=AsyncMock) as serve:
            with self.assertRaisesRegex(ValueError,'incomplete'): await run(args)
        serve.assert_not_awaited()
