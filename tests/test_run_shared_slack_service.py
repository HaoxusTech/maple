"""Verify shutdown of the shared Slack service's supervised components."""

import asyncio
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from maple.audit_latch import AuditLatch
from scripts.run_shared_slack_service import (_github_configuration, _github_repositories, _local_git_configuration,
                                               _rules_gateway_configuration, _supervise, run)
from test_model_relay import Audit


class Component:
    def __init__(self,*,fail_cleanup=False):
        self.started=asyncio.Event(); self.closed=asyncio.Event(); self.fail_cleanup=fail_cleanup

    async def run(self):
        self.started.set()
        try: await asyncio.Event().wait()
        finally:
            self.closed.set()
            if self.fail_cleanup: raise OSError('synthetic cleanup failure')


class SharedSlackServiceTest(unittest.IsolatedAsyncioTestCase):
    def test_local_git_configuration_needs_all_trusted_components(self):
        self.assertIsNone(_local_git_configuration(SimpleNamespace()))
        args=SimpleNamespace(local_git_repository=['rules=/trusted/rules.git','skills=/trusted/skills.git'],
                             local_git_policy='/trusted/policy.json',local_git_quarantine='/quarantine')
        self.assertEqual(_local_git_configuration(args),({'rules':'/trusted/rules.git',
            'skills':'/trusted/skills.git'},'/trusted/policy.json','/quarantine'))
        for change in ({'local_git_policy':None},{'local_git_quarantine':None},
                       {'local_git_repository':['rules=/one','rules=/two']},
                       {'local_git_repository':['missing-separator']},
                       {'local_git_repository':['rules=relative']},
                       {'local_git_repository':['one=/same','two=/same']},
                       {'local_git_quarantine':'relative'}):
            with self.subTest(change=change),self.assertRaises(ValueError):
                _local_git_configuration(SimpleNamespace(**(vars(args)|change)))

    def test_rules_gateway_requires_complete_isolated_configuration(self):
        self.assertIsNone(_rules_gateway_configuration(SimpleNamespace(),fixture=False,github_gid=None))
        config=dict(github_rules_socket_directory='/rules',github_rules_socket_gid=10011,
            rules_read_token_file='/secret/read',rules_repository_id=42,rules_webhook_secret_file='/secret/hook',
            rules_webhook_port=8443,requirements_cache_directory='/cache',rules_owner='owner',rules_repository='rules',sandbox_gid=10000,
            socket_gid=10010,checkbox_uid=10002,sandbox_uid=10000)
        self.assertEqual(len(_rules_gateway_configuration(SimpleNamespace(**config),fixture=False,github_gid=10012)),7)
        for changes in ({'rules_read_token_file':None},{'requirements_cache_directory':None},{'rules_repository':None},
                        {'github_rules_socket_gid':10010},{'checkbox_uid':10000}):
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                _rules_gateway_configuration(SimpleNamespace(**(config|changes)),fixture=False,github_gid=10012)

    async def test_preservation_requires_notes_before_opening_services(self):
        args=SimpleNamespace(enable_session_preservation=True,enable_session_notes=False)
        with self.assertRaisesRegex(ValueError,'requires session notes'):
            await run(args,asyncio.Event())
        args=SimpleNamespace(enable_worker_history=True,enable_session_notes=False)
        with self.assertRaisesRegex(ValueError,'requires session notes'):
            await run(args,asyncio.Event())
        args=SimpleNamespace(thread_scoped_sessions=True,enable_session_notes=False)
        with self.assertRaisesRegex(ValueError,'requires session notes'):
            await run(args,asyncio.Event())

    def test_shared_github_auth_requires_complete_account_configuration(self):
        common=dict(github_owner='owner',github_repository='workspace',gh_binary='/usr/bin/gh',
                    gh_sha256='a'*64,gh_executor_uid=10003,gh_executor_gid=10012)
        self.assertEqual(_github_configuration(SimpleNamespace()),[None]*7)
        static={**common,'github_token_file':'/secret/token'}
        self.assertEqual(_github_configuration(SimpleNamespace(**static))[2],'/secret/token')
        for value in ({**common}, {**static,'github_repository':None},
                      {'github_token_file':'/secret/token'}):
            with self.assertRaises(ValueError): _github_configuration(SimpleNamespace(**value))

    def test_account_identity_is_shared_across_configured_repositories(self):
        with tempfile.TemporaryDirectory() as directory:
            token=Path(directory)/'github-token'; token.write_text('fixture-token'); token.chmod(0o600)
            audit=AuditLatch(Audit())
            class Policy:
                async def load_current(self): pass
                async def review(self,material): pass
            policy=Policy(); policy.audit=audit
            config=['owner','workspace',str(token),'/usr/bin/gh','a'*64,10003,10012]
            workspace,rules,skills,extra=_github_repositories(audit,policy,config,
                ['owner','rules'],['owner','skills'],origin='http://127.0.0.1:1234',fixture=True,
                additional_skills=[('owner','private-skills')])
            tokens=(workspace.token,rules.token,skills.token,extra[0].token)
            self.assertEqual(tokens,('fixture-token',)*4)
            self.assertEqual(workspace.approved_skills,(skills,extra[0]))
            self.assertNotIn(rules,workspace.approved_skills)
            mappings={name:'/trusted/'+name+'.git' for name in ('workspace','rules','skills','private-skills')}
            policy_path=Path(directory)/'policy.json'
            policy_path.write_text(json.dumps({'repositories':{name:{'kind':'workspace' if name=='workspace' else 'protected',
                                                                     'humans':{},'worker':[]}
                                                                  for name in mappings}}))
            policy_path.chmod(0o600)
            local_git=(mappings,str(policy_path),'/trusted/quarantine')
            workspace,rules,skills,extra=_github_repositories(audit,policy,config,
                ['owner','rules'],['owner','skills'],origin='http://127.0.0.1:1234',fixture=True,
                additional_skills=[('owner','private-skills')],local_git=local_git)
            self.assertTrue(all(repo.local_git_policy==policy_path
                                for repo in (workspace,rules,skills,*extra)))
            with self.assertRaisesRegex(ValueError,'same-named'):
                _github_repositories(audit,policy,config,['owner','rules'],['owner','missing'],
                    origin='http://127.0.0.1:1234',fixture=True,local_git=local_git)
            with self.assertRaisesRegex(ValueError,'distinct'):
                _github_repositories(audit,policy,config,['other','workspace'],['owner','skills'],
                    origin='http://127.0.0.1:1234',fixture=True,local_git=local_git)
            wrong_kind=json.loads(policy_path.read_text())
            wrong_kind['repositories']['rules']['kind']='workspace'
            policy_path.write_text(json.dumps(wrong_kind)); policy_path.chmod(0o600)
            with self.assertRaisesRegex(ValueError,'same-named'):
                _github_repositories(audit,policy,config,['owner','rules'],['owner','skills'],
                    origin='http://127.0.0.1:1234',fixture=True,local_git=local_git)

    async def test_failed_control_listener_stops_the_shared_components(self):
        first=Component(); stop=asyncio.Event(); failed=asyncio.Event()
        class Control:
            async def serve_forever(self):
                await failed.wait()
                raise OSError('fixture control listener failed')
            def close(self): pass
        task=asyncio.create_task(_supervise(first,SimpleNamespace(failed=False),stop,control=(Control(),set())))
        await asyncio.gather(first.started.wait())
        failed.set()
        with self.assertRaises(RuntimeError): await asyncio.wait_for(task,5)
        self.assertTrue(first.closed.is_set())

    async def test_failed_rules_listener_stops_the_shared_components(self):
        first=Component(); stop=asyncio.Event(); failed=asyncio.Event()
        class Listener:
            def __init__(self,fail=False): self.fail=fail; self.closed=False
            async def serve_forever(self):
                if self.fail:
                    await failed.wait()
                    raise OSError('fixture rules listener failed')
                await asyncio.Event().wait()
            def close(self): self.closed=True
        gateway=Listener(True); objects=Listener(); webhook=Listener()
        task=asyncio.create_task(_supervise(first,SimpleNamespace(failed=False),stop,
                                             rules=((gateway,set()),(objects,set()),(webhook,set()))))
        await asyncio.gather(first.started.wait()); failed.set()
        with self.assertRaises(RuntimeError): await asyncio.wait_for(task,5)
        self.assertTrue(first.closed.is_set())
        self.assertTrue(gateway.closed); self.assertTrue(objects.closed); self.assertTrue(webhook.closed)

    async def test_shutdown_cancels_control_handlers_before_waiting_for_components(self):
        stop=asyncio.Event(); started=asyncio.Event(); closed=asyncio.Event()
        class Coordinator(Component):
            async def run(self):
                self.started.set()
                try: await asyncio.Event().wait()
                finally:
                    await closed.wait()
                    self.closed.set()
        first=Coordinator()
        class Control:
            def close(self): pass
            async def serve_forever(self): await asyncio.Event().wait()
        async def handler():
            started.set()
            try: await asyncio.Event().wait()
            finally: closed.set()
        pending=asyncio.create_task(handler()); handlers={pending}
        task=asyncio.create_task(_supervise(first,SimpleNamespace(failed=False),stop,control=(Control(),handlers)))
        await asyncio.gather(first.started.wait(),started.wait())
        stop.set(); await asyncio.wait_for(task,5)
        self.assertTrue(closed.is_set()); self.assertTrue(pending.cancelled())

    async def test_stop_waits_for_coordinator(self):
        first=Component(); stop=asyncio.Event()
        task=asyncio.create_task(_supervise(first,SimpleNamespace(failed=False),stop))
        await asyncio.gather(first.started.wait())
        stop.set(); await asyncio.wait_for(task,5)
        self.assertTrue(first.closed.is_set())

    async def test_cleanup_failure_is_reported_after_coordinator_stop(self):
        first=Component(fail_cleanup=True); stop=asyncio.Event()
        task=asyncio.create_task(_supervise(first,SimpleNamespace(failed=False),stop))
        await asyncio.gather(first.started.wait())
        stop.set()
        with self.assertRaisesRegex(RuntimeError,'cleanup was unconfirmed'):
            await asyncio.wait_for(task,5)
        self.assertTrue(first.closed.is_set())
