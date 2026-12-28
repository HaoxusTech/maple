"""Exercise supervised executor socket ownership and fail-closed startup."""

import asyncio
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from maple.gh_api import GhApiRunner
from maple.gh_executor_service import serve


@unittest.skipUnless(os.geteuid() == 0, 'root is required for the socket-group fixture')
class GhExecutorServiceTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.runner = object.__new__(GhApiRunner)
        self.args = dict(binary='/fixture/gh', binary_sha256='a'*64,
            relay_socket=self.root/'relay.sock', command_socket=self.root/'command.sock',
            state_directory=self.root/'state', inkbox_uid=10001, socket_gid=10011,
            owner='owner', repository='workspace')
        self.enterContext(patch('maple.gh_executor_service.GhApiRunner', return_value=self.runner))

    async def start(self):
        stop, ready = asyncio.Event(), asyncio.Event()
        task = asyncio.create_task(serve(**self.args, stop=stop, ready=ready))
        ready_task = asyncio.create_task(ready.wait())
        done, _ = await asyncio.wait((task, ready_task), timeout=5, return_when=asyncio.FIRST_COMPLETED)
        if task in done:
            await task
        self.assertTrue(ready.is_set())
        await ready_task
        return stop, task

    async def test_owned_socket_is_removed_and_can_be_restarted(self):
        for _ in range(2):
            stop, task = await self.start()
            info = self.args['command_socket'].stat()
            self.assertTrue(self.args['command_socket'].is_socket())
            self.assertEqual((info.st_gid, info.st_mode & 0o777), (10011, 0o660))
            stop.set()
            await asyncio.wait_for(task, 5)
            self.assertFalse(self.args['command_socket'].exists())

    async def test_existing_unowned_path_is_not_removed(self):
        path = self.args['command_socket']
        path.write_text('preserve')
        with self.assertRaises(ValueError):
            await serve(**self.args, stop=asyncio.Event())
        self.assertEqual(path.read_text(), 'preserve')

    async def test_concurrent_owner_is_refused_without_disrupting_listener(self):
        stop, task = await self.start()
        try:
            with self.assertRaises(OSError):
                await serve(**self.args, stop=asyncio.Event())
            self.assertTrue(self.args['command_socket'].is_socket())
        finally:
            stop.set()
            await asyncio.wait_for(task, 5)

    async def test_invalid_isolation_validation_preserves_socket_path(self):
        path = self.args['command_socket']
        path.write_text('preserve')
        with patch('maple.gh_executor_service.GhApiRunner', side_effect=ValueError('fixture isolation failure')):
            with self.assertRaises(ValueError):
                await serve(**self.args, stop=asyncio.Event())
        self.assertEqual(path.read_text(), 'preserve')


if __name__ == '__main__':
    unittest.main()
