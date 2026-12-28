"""The worker entry point passes the explicit native-question setting."""

import types
import unittest
from unittest.mock import AsyncMock, patch

from scripts.run_worker_service import run


class NativeQuestionConfigurationTest(unittest.IsolatedAsyncioTestCase):
    async def test_worker_entry_point_passes_the_opt_in_setting(self):
        args=types.SimpleNamespace(binary='/codex/bin/codex',worktree='/workspace',state_directory='/state',
            native_home='/native',home='/home/maple',worker_socket='/worker/input',event_socket='/worker/events',
            enable_native_questions=True,native_model='maple-worker',native_reasoning_effort='low')
        fake=object()
        with patch('scripts.run_worker_service.NativeSession',return_value=fake) as native, \
             patch('scripts.run_worker_service.serve',new_callable=AsyncMock):
            await run(args)
        self.assertIs(native.call_args.kwargs['native_questions'],True)
        self.assertEqual((native.call_args.kwargs['model'],native.call_args.kwargs['reasoning_effort']),
                         ('maple-worker','low'))
