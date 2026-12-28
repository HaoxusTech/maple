"""Verify that the CheckBox launcher rejects a missing audit outbox before startup."""

import asyncio
from pathlib import Path
import sys
import tempfile
import unittest


class StageOneCheckBoxServiceTest(unittest.IsolatedAsyncioTestCase):
    async def test_cli_requires_postgres_before_opening_any_local_state(self):
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        process=await asyncio.create_subprocess_exec(
            sys.executable,'-m','scripts.run_checkbox_service',
            '--state-directory',str(root/'state'),'--review-socket',str(root/'review.sock'),
            '--audit-socket',str(root/'audit.sock'),'--inkbox-uid','10001','--development-allow-all',
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,
        )
        _,error=await asyncio.wait_for(process.communicate(),10)
        self.assertEqual(process.returncode,2)
        self.assertIn(b'--audit-outbox-postgres-secret-file',error)
        self.assertEqual(list(root.iterdir()),[])
