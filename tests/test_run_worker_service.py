"""The standalone worker must expose the same package-command guidance."""

from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase
from unittest.mock import AsyncMock, patch

from scripts import run_worker_service


class WorkerEnvironmentTest(IsolatedAsyncioTestCase):
    async def test_package_command_guidance_is_on_the_native_worker_path(self):
        args=SimpleNamespace(binary='/bin/true',worktree='/workspace',state_directory='/tmp/state',
            native_home='/tmp/native',home='/tmp/home',worker_socket='/worker/worker.sock',
            event_socket='/worker/events.sock')
        with patch.object(run_worker_service,'acquire_configured',new=AsyncMock(return_value=(None,False))), \
             patch.object(run_worker_service,'NativeSession') as native, \
             patch.object(run_worker_service,'serve',new=AsyncMock()):
            await run_worker_service.run(args)
        self.assertEqual(native.call_args.kwargs['environment']['PATH'],
                         '/opt/maple/bin:/bin:/usr/bin:/bin')
