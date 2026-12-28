"""Verify useful, non-sensitive diagnostics at the Sandbox entry point."""

import asyncio
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
import sys
import tempfile
import tomllib
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from scripts import run_sandbox_service


class SandboxServiceDiagnosticsTest(unittest.TestCase):
    def test_explicit_exception_chain_reports_types_without_private_messages(self):
        cause = asyncio.IncompleteReadError(partial=b'private bytes', expected=10)
        component = RuntimeError('private component detail')
        component.__cause__ = cause
        failure = RuntimeError('private runtime detail')
        failure.__cause__ = component
        output = StringIO()
        with patch.object(run_sandbox_service.argparse.ArgumentParser, 'parse_args', return_value=object()), \
             patch.object(run_sandbox_service, 'run', new=lambda _: object()), \
             patch.object(run_sandbox_service.asyncio, 'run', side_effect=failure), redirect_stderr(output):
            self.assertEqual(run_sandbox_service.main(), 1)
        self.assertEqual(output.getvalue(),
                         'Sandbox service stopped: RuntimeError -> RuntimeError -> IncompleteReadError\n')
        self.assertNotIn('private', output.getvalue())

    def test_fresh_model_bridge_config_is_preserved_and_mismatches_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); home=root/'home'; worktree=root/'worktree'
            run_sandbox_service.configure_model_bridge(home,worktree,18437,'maple-worker')
            path=home/'config.toml'; original=path.read_text()
            config=tomllib.loads(original)
            self.assertEqual(config['model_providers']['maple']['base_url'],'http://127.0.0.1:18437/v1')
            self.assertEqual(config['projects'][str(worktree)]['trust_level'],'trusted')
            self.assertEqual(path.stat().st_mode&0o777,0o600)
            path.write_text(original+'# retained setting\n'); path.chmod(0o600)
            run_sandbox_service.configure_model_bridge(home,worktree,18437,'maple-worker')
            self.assertEqual(path.read_text(),original+'# retained setting\n')
            with self.assertRaisesRegex(ValueError,'reconciliation'):
                run_sandbox_service.configure_model_bridge(home,worktree,18438,'maple-worker')
            self.assertEqual(path.read_text(),original+'# retained setting\n')

    def test_existing_symlink_is_never_replaced(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); home=root/'home'; home.mkdir(mode=0o700)
            target=root/'other'; target.write_text('preserve')
            (home/'config.toml').symlink_to(target)
            with self.assertRaisesRegex(ValueError,'not private'):
                run_sandbox_service.configure_model_bridge(home,root/'worktree',18437,'maple-worker')
            self.assertEqual(target.read_text(),'preserve')


class SandboxGitEnvironmentTest(unittest.IsolatedAsyncioTestCase):
    async def test_local_git_socket_is_in_the_native_worker_environment(self):
        args=SimpleNamespace(binary='/bin/true',worktree='/workspace',state_directory='/tmp/state',
            native_home='/tmp/native',home='/tmp/home',model_port=18437,inkbox_uid=10001,inkbox_gid=10010,
            collector_uid=10001,worker_socket='/worker/worker.sock',event_socket='/worker/events.sock',
            model_socket='/relay/model.sock',audit_health_socket='/relay/health.sock',
            local_git_socket='/local-git-relay/git.sock')
        with patch.object(run_sandbox_service,'acquire_configured',new=AsyncMock(return_value=(None,False))), \
             patch.object(run_sandbox_service,'NativeSession') as native, \
             patch.object(run_sandbox_service,'serve',new=AsyncMock()):
            await run_sandbox_service.run(args)
        environment=native.call_args.kwargs['environment']
        self.assertTrue(native.call_args.kwargs['coding_worker'])
        self.assertEqual(environment['PATH'],'/opt/maple/bin:/bin:/usr/bin:/bin')
        self.assertEqual(environment['MAPLE_LOCAL_GIT_SOCKET'],'/local-git-relay/git.sock')
        self.assertEqual(environment['MAPLE_INKBOX_UID'],'10001')

    async def test_timed_out_setup_stops_the_child_before_the_message_can_continue(self):
        with tempfile.TemporaryDirectory() as directory:
            late=Path(directory)/'late-write'
            spawn=asyncio.create_subprocess_exec
            async def slow_child(*_args,**kwargs):
                return await spawn(sys.executable,'-c',
                    'import pathlib,sys,time; time.sleep(.3); pathlib.Path(sys.argv[1]).write_text("late")',
                    str(late),**kwargs)
            with patch.object(run_sandbox_service,'_SUBMODULE_SETUP_TIMEOUT',.05), \
                 patch.object(run_sandbox_service.asyncio,'create_subprocess_exec',new=slow_child):
                result=await run_sandbox_service.ensure_local_submodules(Path(directory),{'rules':'repo'},'/socket',1)
            self.assertEqual(result,['rules'])
            await asyncio.sleep(.4)
            self.assertFalse(late.exists())


if __name__ == '__main__':
    unittest.main()
