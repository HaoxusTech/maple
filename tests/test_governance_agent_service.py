"""Governance agent worker supervision and read-only mount checks."""

import asyncio
import os
from pathlib import Path
import tempfile
import unittest

from aiohttp import ClientSession
from maple.audit_latch import AuditLatch
from maple.governance_agent_service import require_readonly_workspace, serve
from maple.worker_events import WorkerEventClient
from maple.worker_transport import WorkerClient
from test_worker_service import Audit, Worker
from scripts.qualify_isolated_governance_agent import verify_probe


class ReadOnlyWorkspaceTest(unittest.TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.path=self.root/'with space'; self.path.mkdir(); self.mounts=self.root/'mountinfo'
        self.escaped=str(self.path).replace(' ','\\040')

    def write(self,extra=''):
        self.mounts.write_text('1 0 0:1 / / rw - ext4 /dev/root rw\n'+extra)

    def test_requires_covering_read_only_mount_and_refuses_writable_descendant(self):
        self.write()
        with self.assertRaises(ValueError): require_readonly_workspace(self.path,mountinfo=self.mounts)
        self.write(f'2 1 0:2 / {self.escaped} ro - ext4 /dev/fixture rw\n')
        self.assertEqual(require_readonly_workspace(self.path,mountinfo=self.mounts),self.path)
        self.write(f'2 1 0:2 / {self.escaped} ro - ext4 /dev/fixture rw\n'
                   f'3 2 0:3 / {self.escaped}/nested rw - tmpfs tmpfs rw\n')
        with self.assertRaises(ValueError): require_readonly_workspace(self.path,mountinfo=self.mounts)

    def test_later_overmount_and_symlink_fail_closed(self):
        self.write(f'2 1 0:2 / {self.escaped} ro - ext4 /dev/fixture rw\n'
                   f'3 1 0:3 / {self.escaped} rw - ext4 /dev/other rw\n')
        with self.assertRaises(ValueError): require_readonly_workspace(self.path,mountinfo=self.mounts)
        link=self.root/'alias'; link.symlink_to(self.path,target_is_directory=True)
        with self.assertRaises(ValueError): require_readonly_workspace(link,mountinfo=self.mounts)


class IsolationProbeTest(unittest.TestCase):
    def test_requires_successful_completed_probe_output_not_command_text(self):
        labels=['policy: fixture rule','write denied','chmod denied','direct network denied',
                'direct DNS denied','direct IPv6 denied']
        probe={'type':'commandExecution','command':'/requirements/policy.md '+ ' '.join(labels),
               'status':'completed','exitCode':0,'aggregatedOutput':'\n'.join(labels)}
        verify_probe([probe])
        for change in ({'aggregatedOutput':''},{'exitCode':1},{'exitCode':False},
                       {'status':'failed'},{'aggregatedOutput':'\n'.join(labels[:-1])}):
            with self.subTest(change=change),self.assertRaises(RuntimeError): verify_probe([{**probe,**change}])


class GovernanceAgentServiceTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.worker=Worker(); self.stop=asyncio.Event(); self.ready=asyncio.Event(); self.ports=[]
        def factory(port): self.ports.append(port); return self.worker
        self.args=dict(session_factory=factory,model_socket=self.root/'model.sock',inkbox_uid=os.getuid(),
            worker_socket=self.root/'worker.sock',event_socket=self.root/'event.sock',
            socket_state_directory=self.root/'state',checkbox_uid=os.getuid(),checkbox_gid=os.getgid(),
            stop=self.stop,ready=self.ready)

    async def test_supervises_loopback_bridge_and_peer_scoped_native_worker(self):
        task=asyncio.create_task(serve(**self.args)); audit=AuditLatch(Audit())
        try:
            await asyncio.wait_for(self.ready.wait(),5)
            self.assertTrue(self.worker.started)
            async with ClientSession() as client:
                async with client.get(f'http://127.0.0.1:{self.ports[0]}/v1/responses') as response:
                    self.assertEqual(response.status,405)
            result=await WorkerClient(self.root/'worker.sock',audit).send('fixture','turn-1')
            self.assertEqual(result['turn']['id'],'turn-1')
            self.worker.events.put_nowait(('turn/started',{'turn':{'id':'turn-1'}}))
            source=WorkerEventClient(self.root/'event.sock',audit,principal='fixture@example.org')
            observed=await source.next(); self.assertEqual(observed['event']['turn_id'],'turn-1')
            await source.ack(observed['id'])
        finally:
            self.stop.set(); await asyncio.wait_for(task,5)
        self.assertTrue(self.worker.closed); self.assertFalse((self.root/'worker.sock').exists())

    async def test_native_failure_stops_service_and_closes_sockets(self):
        task=asyncio.create_task(serve(**self.args)); await asyncio.wait_for(self.ready.wait(),5)
        self.worker.failure='fixture failure'; self.worker.failed.set()
        with self.assertRaises(Exception): await asyncio.wait_for(task,5)
        self.assertTrue(self.worker.closed); self.assertFalse((self.root/'event.sock').exists())


if __name__=='__main__': unittest.main()
