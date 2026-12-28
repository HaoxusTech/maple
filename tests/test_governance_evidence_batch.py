"""Exercise the bounded, combined requirements and request inspection."""

import asyncio
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import shlex
import sys
import tempfile
import unittest

from maple.audit_latch import AuditLatch
from maple.governance_agent_reviewer import _BATCH_OUTPUT_LIMIT, _small_evidence_batch
from maple.governance_evidence_tool import GovernanceEvidenceServer, ReviewEvidence
from maple.governance_requirements_evidence import ApprovedRequirements
from maple.governance_requirements_reference import RequirementsReference
from maple.governance_requirements_snapshot import RequirementsFile, RequirementsSnapshot, _snapshot_manifest
from maple.mediation import ReviewMaterial
from maple.request_binding import BoundRequest
from test_model_relay import Audit


def evidence_for(files, request=b'perform the synthetic operation'):
    approval=ApprovedRequirements(42,'main','a'*40,'b'*40,'c'*40,7,(100,))
    snapshot=RequirementsSnapshot(approval,'d'*64,tuple(files))
    snapshot=replace(snapshot,manifest_sha256=_snapshot_manifest(snapshot))
    reference=RequirementsReference.from_snapshot(snapshot)
    bound=BoundRequest(request,b'','fixture@example.org',reference.revision,(),reference.digest())
    return ReviewEvidence(ReviewMaterial('fixture',bound,snapshot,()))


@unittest.skipUnless(hasattr(asyncio,'start_unix_server') and os.name=='posix','Unix sockets required')
class GovernanceEvidenceBatchTest(unittest.IsolatedAsyncioTestCase):
    async def test_batch_uses_bound_commands_and_delivers_exact_small_evidence(self):
        files=[RequirementsFile('AGENTS.md','100644',b'Inspect the policy.\n'),
               RequirementsFile('rules.md','100644','A test r\u00e8gle.\n'.encode())]
        request='effectuer l’opération synthétique 😀'.encode(); evidence=evidence_for(files,request)
        writer=Audit(); audit=AuditLatch(writer)
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'evidence.sock'
            server=await GovernanceEvidenceServer(evidence,audit,peer_uid=os.getuid()).listen(path)
            try:
                command=(f'{shlex.quote(sys.executable)} -m scripts.governance_evidence '
                         f'--socket {shlex.quote(str(path))} --peer-uid {os.getuid()} '
                         f'--binding {evidence.digest} --review-binding {evidence.review_binding}')
                batch=_small_evidence_batch(evidence,request,command)
                self.assertIsNotNone(batch); self.assertTrue(batch[1])
                process=await asyncio.create_subprocess_exec('/bin/bash','-c',batch[0],
                    stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
                output,error=await asyncio.wait_for(process.communicate(),15)
                self.assertEqual(process.returncode,0,error.decode())
                self.assertLessEqual(len(output),_BATCH_OUTPUT_LIMIT)
                lines=output.splitlines(); self.assertEqual(len(lines),len(files)+2)
                listing=json.loads(lines[0])
                self.assertEqual([item['path'] for item in listing['items']],[item.path for item in files])
                for line,item in zip(lines[1:-1],files):
                    page=json.loads(line)
                    self.assertEqual(page['path'],item.path)
                    self.assertEqual(page['text'].encode(),item.content)
                    self.assertEqual(page['sha256'],hashlib.sha256(item.content).hexdigest())
                    self.assertEqual(page['request_digest'],evidence.digest)
                    self.assertNotIn('data_base64',page)
                self.assertEqual(lines[-1],request)
                self.assertTrue(evidence.request_delivered())
                self.assertTrue(evidence.requirements_delivered())
                kinds=[kind for kind,_ in writer.rows]
                self.assertEqual(kinds.count('governance_requirements_page_ack'),len(files))
                self.assertEqual(kinds.count('governance_evidence_page_ack'),1)
            finally:
                server.close(); await server.wait_closed()

    async def test_large_or_binary_request_keeps_separate_request_pages(self):
        files=[RequirementsFile('rules.md','100644',b'policy')]
        for request in (b'x'*8193,b'contains\0binary'):
            with self.subTest(request_length=len(request)):
                batch=_small_evidence_batch(evidence_for(files,request),request,'fixture-command')
                self.assertIsNotNone(batch); self.assertFalse(batch[1])
                self.assertNotIn('window --offset 0',batch[0])

    async def test_unsafe_paths_large_files_and_large_listings_use_existing_flow(self):
        cases=[
            [RequirementsFile('rules/$(touch-pwned).md','100644',b'policy')],
            [RequirementsFile('rules.md','100644',b'x'*2049)],
            [RequirementsFile('rules.md','100644',b'binary\0policy')],
            [RequirementsFile(f'{index}.md','100644',b'policy') for index in range(9)],
            [RequirementsFile(f'{index}.md','100644',b'x'*1500) for index in range(6)],
        ]
        for files in cases:
            with self.subTest(paths=[item.path for item in files]):
                self.assertIsNone(_small_evidence_batch(evidence_for(files),b'request','fixture-command'))


if __name__=='__main__': unittest.main()
