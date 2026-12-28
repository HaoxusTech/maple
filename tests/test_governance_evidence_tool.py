"""Exercise scoped evidence retrieval, integrity, peer identity and audit."""

import asyncio
import base64
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

from maple.audit_latch import AuditLatch
from maple.governance_evidence_tool import (GovernanceEvidenceClient, GovernanceEvidenceServer, ReviewEvidence,
                                            _MAX_MODEL_REQUEST)
from maple.governance_evidence_scope import read_scope, write_scope
from maple.governance_requirements_evidence import ApprovedRequirements
from maple.governance_requirements_reference import RequirementsReference
from maple.governance_requirements_snapshot import RequirementsFile, RequirementsSnapshot, _snapshot_manifest
from maple.mediation import CapturedFile, ReviewMaterial
from maple.model_relay import _encode, _parse, _read, _write
from maple.request_binding import BoundRequest
from test_model_relay import Audit


@unittest.skipUnless(hasattr(asyncio, 'start_unix_server'), 'Unix sockets required')
class GovernanceEvidenceToolTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        approval = ApprovedRequirements(42, 'main', 'a' * 40, 'b' * 40, 'c' * 40, 7, (100,))
        rules = RequirementsSnapshot(approval, 'd' * 64, (RequirementsFile('policy.md', '100644', b'policy'),))
        rules = replace(rules, manifest_sha256=_snapshot_manifest(rules))
        reference = RequirementsReference.from_snapshot(rules)
        files = (CapturedFile('/workspace/untrusted-name', b'\x00file\xff'),)
        request = b'exact request\0' + b'large synthetic payload' * 3000
        bound = BoundRequest(request, b'', 'owner@example.org', reference.revision,
                             tuple(item.identity() for item in files), reference.digest())
        self.material = ReviewMaterial('request-1', bound, rules, files)
        self.writer = Audit(); self.audit = AuditLatch(self.writer)
        self.evidence = ReviewEvidence(self.material)
        self.service = GovernanceEvidenceServer(self.evidence, self.audit, peer_uid=os.getuid())
        self.path = self.root / 'evidence.sock'; self.server = await self.service.listen(self.path)
        self.client = GovernanceEvidenceClient(self.path, peer_uid=os.getuid())

    async def asyncTearDown(self):
        self.server.close(); await self.server.wait_closed()

    async def test_exact_request_and_attachment_are_scoped_and_audited(self):
        manifest = await self.client.call({'operation': 'manifest'})
        self.assertEqual(manifest['request_digest'], self.material.bound.digest())
        self.assertEqual(manifest['items'][0]['sha256'], hashlib.sha256(self.material.bound.request).hexdigest())
        self.assertEqual(await self.client.read_all('request', binding=self.material.bound.digest()),
                         self.material.bound.request)
        self.assertEqual(await self.client.read_all('file:0', binding=self.material.bound.digest()), b'\x00file\xff')
        self.assertEqual(await self.client.read_all('justification', binding=self.material.bound.digest()), b'')
        kinds = [kind for kind, _ in self.writer.rows]
        self.assertGreaterEqual(kinds.count('governance_evidence_send_intent'), 7)
        self.assertEqual(kinds.count('governance_evidence_send_intent'), kinds.count('governance_evidence_request'))

    async def test_scope_file_is_immutable_owner_bound_and_review_specific(self):
        path=self.root/'scope.json'
        identity=write_scope(path,self.evidence)
        self.assertEqual(identity,(path.stat().st_dev,path.stat().st_ino))
        scope=read_scope(path,owner_uid=os.getuid())
        self.assertEqual(scope['request_id'],self.material.request_id)
        self.assertEqual(scope['request_digest'],self.material.bound.digest())
        self.assertEqual(scope['review_binding'],self.evidence.review_binding)
        with self.assertRaises(ValueError): read_scope(path,owner_uid=os.getuid()+1)
        with self.assertRaises(FileExistsError): write_scope(path,self.evidence)
        link=self.root/'link'; link.symlink_to(path)
        with self.assertRaises(OSError): read_scope(link,owner_uid=os.getuid())
        path.chmod(0o644)
        with self.assertRaises(ValueError): read_scope(path,owner_uid=os.getuid())
        path.write_text(json.dumps({**scope,'request_id':'different-review'}))
        path.chmod(0o444)
        with self.assertRaises(ValueError): read_scope(path,owner_uid=os.getuid())

    async def test_larger_evidence_bound_applies_only_to_model_requests(self):
        large=b'x'*(1024*1024+1)
        bound=replace(self.material.bound,request=large)
        with self.assertRaisesRegex(ValueError,'exceeds'):
            ReviewEvidence(replace(self.material,bound=bound))
        model=replace(self.material,bound=bound,model_context=True)
        self.assertEqual(ReviewEvidence(model).manifest()['items'][0]['size'],len(large))
        too_large=replace(model,bound=replace(bound,request=b'x'*(_MAX_MODEL_REQUEST+1)))
        with self.assertRaisesRegex(ValueError,'exceeds'):
            ReviewEvidence(too_large)
        attachment=CapturedFile('/workspace/too-large',large)
        with self.assertRaisesRegex(ValueError,'exceeds'):
            ReviewEvidence(replace(model,files=(attachment,),
                bound=replace(bound,files=(attachment.identity(),))))
        with self.assertRaises(ValueError):
            ReviewEvidence(replace(model,model_context=1))

    async def test_command_scope_file_refuses_another_review(self):
        path=self.root/'scope.json'; write_scope(path,self.evidence)
        async def command(scope,*arguments):
            process=await asyncio.create_subprocess_exec(sys.executable,'-m','scripts.governance_evidence',
                '--socket',str(self.path),'--peer-uid',str(os.getuid()),'--scope-file',str(scope),
                *arguments,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
            output,error=await asyncio.wait_for(process.communicate(),5)
            return process.returncode,output,error
        code,output,error=await command(path,'requirements-page','--path','policy.md')
        self.assertEqual(code,0,error.decode())
        self.assertEqual(json.loads(output)['text'],'policy')
        other=ReviewEvidence(replace(self.material,request_id='other-review'))
        other_path=self.root/'other.json'; write_scope(other_path,other)
        code,output,_=await command(other_path,'requirements-page','--path','policy.md')
        self.assertEqual((code,output),(2,b''))
    async def test_requirements_pages_are_bound_to_the_snapshot_and_audited(self):
        binding=self.material.bound.digest()
        listing=await self.client.requirements_list(0,binding=binding,review_binding=self.evidence.review_binding)
        self.assertEqual(listing['requirements_identity'],self.evidence.requirements_identity)
        self.assertEqual(listing['total_files'],1)
        self.assertEqual(listing['items'],[{'path':'policy.md','mode':'100644','size':6,
                                           'sha256':hashlib.sha256(b'policy').hexdigest()}])
        self.assertIsNone(listing['next_cursor'])
        self.assertFalse(self.evidence.requirements_delivered())
        page=await self.client.requirements_page('policy.md',0,binding=binding,review_binding=self.evidence.review_binding)
        self.assertEqual(base64.b64decode(page['data_base64'],validate=True),b'policy')
        self.assertEqual(page['text'],'policy')
        self.assertEqual(page['file_sha256'],hashlib.sha256(b'policy').hexdigest())
        self.assertTrue(self.evidence.requirements_delivered())
        recorded=[row for kind,row in self.writer.rows if kind=='governance_evidence_send_intent'
                  and 'response_base64' in row]
        self.assertEqual(len(recorded),2)
        responses=[_parse(base64.b64decode(row['response_base64'],validate=True))['result'] for row in recorded]
        self.assertEqual(responses,[listing,page])
        self.assertTrue(all(row['requirements_identity']==self.evidence.requirements_identity for row in recorded))
        self.assertIn('governance_requirements_page_ack',[kind for kind,_ in self.writer.rows])

    async def test_requirements_scope_rejects_other_paths_bindings_and_changed_snapshot(self):
        binding=self.material.bound.digest()
        for path,offset in (('../policy.md',0),('/policy.md',0),('missing',0),('policy.md',True),('policy.md',7)):
            with self.subTest(path=path,offset=offset),self.assertRaises((OSError,ValueError)):
                await self.client.requirements_page(path,offset,binding=binding,review_binding=self.evidence.review_binding)
        with self.assertRaises(OSError):
            await self.client.requirements_page('policy.md',0,binding='e'*64,review_binding=self.evidence.review_binding)
        with self.assertRaises(OSError):
            await self.client.requirements_list(0,binding='e'*64,review_binding=self.evidence.review_binding)
        with self.assertRaises(ValueError):
            await self.client.requirements_list(True,binding=binding,review_binding=self.evidence.review_binding)
        with self.assertRaises(OSError):
            await self.client.requirements_list(2,binding=binding,review_binding=self.evidence.review_binding)
        other=ReviewEvidence(replace(self.material,request_id='other-review'))
        self.assertEqual(other.digest,self.evidence.digest)
        self.assertNotEqual(other.review_binding,self.evidence.review_binding)
        with self.assertRaises(OSError):
            await self.client.requirements_page('policy.md',0,binding=binding,review_binding=other.review_binding)
        with self.assertRaises(OSError):
            await self.client.requirements_list(0,binding=binding,review_binding=other.review_binding)
        self.assertFalse(self.evidence.requirements_delivered())
        changed=replace(self.material.rules,files=(RequirementsFile('policy.md','100644',b'changed'),))
        with self.assertRaises(ValueError): ReviewEvidence(replace(self.material,rules=changed))

    async def test_requirements_listing_is_paginated_without_losing_long_unicode_paths(self):
        entries=tuple(RequirementsFile(f'nested/{index:04d}-'+('é'*110)+'.md','100644','règle'.encode())
                      for index in range(80))
        rules=replace(self.material.rules,files=entries)
        rules=replace(rules,manifest_sha256=_snapshot_manifest(rules))
        reference=RequirementsReference.from_snapshot(rules)
        material=replace(self.material,rules=rules,bound=replace(self.material.bound,rules_identity=reference.digest()))
        evidence=ReviewEvidence(material); path=self.root/'requirements-pages.sock'
        listener=GovernanceEvidenceServer(evidence,self.audit,peer_uid=os.getuid()); server=await listener.listen(path)
        try:
            client=GovernanceEvidenceClient(path,peer_uid=os.getuid()); cursor=0; seen=[]; pages=0
            while True:
                page=await client.requirements_list(cursor,binding=material.bound.digest(),
                                                    review_binding=evidence.review_binding); pages+=1
                self.assertLessEqual(len(_encode(page)),8192)
                seen.extend(item['path'] for item in page['items'])
                if page['next_cursor'] is None: break
                self.assertGreater(page['next_cursor'],cursor); cursor=page['next_cursor']
            self.assertGreater(pages,1); self.assertEqual(seen,[entry.path for entry in entries])
            page=await client.requirements_page(entries[-1].path,0,binding=material.bound.digest(),
                                                review_binding=evidence.review_binding)
            self.assertEqual(page['text'],'règle')
            self.assertEqual(base64.b64decode(page['data_base64'],validate=True),'règle'.encode())
        finally:
            server.close(); await server.wait_closed()

    async def test_requirements_page_is_not_marked_delivered_when_audit_fails(self):
        self.writer.fail='governance_evidence_send_intent'
        with self.assertRaises(OSError):
            await self.client.requirements_page('policy.md',0,binding=self.material.bound.digest(),
                                                review_binding=self.evidence.review_binding)
        self.assertFalse(self.evidence.requirements_delivered())

    async def test_unconfirmed_or_wrong_acknowledgement_does_not_mark_delivery(self):
        request={'operation':'requirements_page','path':'policy.md','offset':0,
                 'binding':self.material.bound.digest(),'review_binding':self.evidence.review_binding,
                 'requirements_identity':self.evidence.requirements_identity}
        reader,writer=await asyncio.open_unix_connection(self.path)
        await _write(writer,_encode(request)); response=await _read(reader)
        await _write(writer,_encode({'operation':'ack','binding':self.material.bound.digest(),
                                     'review_binding':self.evidence.review_binding,
                                     'requirements_identity':self.evidence.requirements_identity,
                                     'response_sha256':'0'*64}))
        self.assertEqual(_parse(await _read(reader))['type'],'error')
        writer.close(); await writer.wait_closed()
        self.assertFalse(self.evidence.requirements_delivered())
        reader,writer=await asyncio.open_unix_connection(self.path)
        await _write(writer,_encode(request)); await _read(reader)
        writer.close(); await writer.wait_closed()
        async with asyncio.timeout(2):
            while sum(kind=='governance_evidence_failure' for kind,_ in self.writer.rows)<2:
                await asyncio.sleep(.01)
        self.assertFalse(self.evidence.requirements_delivered())

    async def test_request_bytes_need_valid_acknowledgement_before_delivery_is_counted(self):
        raw=b'brief request'
        material=replace(self.material,bound=replace(self.material.bound,request=raw))
        evidence=ReviewEvidence(material); path=self.root/'request-ack.sock'
        listener=GovernanceEvidenceServer(evidence,self.audit,peer_uid=os.getuid())
        server=await listener.listen(path)
        request={'operation':'read','key':'request','offset':0,'length':len(raw)}
        try:
            reader,writer=await asyncio.open_unix_connection(path)
            await _write(writer,_encode(request)); await _read(reader)
            self.assertFalse(evidence.request_delivered())
            await _write(writer,_encode({'operation':'ack','response_sha256':'0'*64}))
            self.assertEqual(_parse(await _read(reader))['type'],'error')
            writer.close(); await writer.wait_closed()
            self.assertFalse(evidence.request_delivered())
            reader,writer=await asyncio.open_unix_connection(path)
            await _write(writer,_encode(request)); await _read(reader)
            writer.close(); await writer.wait_closed()
            async with asyncio.timeout(2):
                while sum(kind=='governance_evidence_failure' for kind,_ in self.writer.rows)<2:
                    await asyncio.sleep(.01)
            self.assertFalse(evidence.request_delivered())
            client=GovernanceEvidenceClient(path,peer_uid=os.getuid())
            self.assertEqual(await client.read_all('request',binding=material.bound.digest()),raw)
            self.assertTrue(evidence.request_delivered())
            ack=next(row for kind,row in self.writer.rows if kind=='governance_evidence_page_ack')
            self.assertEqual((ack['request_id'],ack['review_binding'],ack['requirements_identity']),
                             (material.request_id,evidence.review_binding,evidence.requirements_identity))
            self.assertEqual((ack['key'],ack['offset'],ack['size']),('request',0,len(raw)))
        finally:
            server.close(); await server.wait_closed()

    async def test_failed_request_ack_audit_does_not_mark_delivery(self):
        self.writer.fail='governance_evidence_page_ack'
        with self.assertRaises(OSError):
            await self.client.read_page('request',0,binding=self.material.bound.digest())
        self.assertTrue(self.audit.failed)
        self.assertFalse(self.evidence.request_delivered())

    async def test_ack_from_another_review_cannot_confirm_identical_request_bytes(self):
        raw=b'brief request'
        material=replace(self.material,bound=replace(self.material.bound,request=raw))
        first=ReviewEvidence(material); second=ReviewEvidence(replace(material,request_id='other-review'))
        paths=[self.root/'first-review.sock',self.root/'second-review.sock']; servers=[]
        try:
            for evidence,path in zip((first,second),paths):
                servers.append(await GovernanceEvidenceServer(evidence,self.audit,peer_uid=os.getuid()).listen(path))
            request={'operation':'read','key':'request','offset':0,'length':len(raw)}
            reader,writer=await asyncio.open_unix_connection(paths[0])
            await _write(writer,_encode(request)); first_response=await _read(reader)
            writer.close(); await writer.wait_closed()
            reader,writer=await asyncio.open_unix_connection(paths[1])
            await _write(writer,_encode(request)); second_response=await _read(reader)
            self.assertNotEqual(hashlib.sha256(first_response).digest(),hashlib.sha256(second_response).digest())
            await _write(writer,_encode({'operation':'ack','response_sha256':hashlib.sha256(first_response).hexdigest()}))
            self.assertEqual(_parse(await _read(reader))['type'],'error')
            writer.close(); await writer.wait_closed()
            self.assertFalse(first.request_delivered()); self.assertFalse(second.request_delivered())
        finally:
            for server in servers: server.close(); await server.wait_closed()

    async def test_overlapping_confirmed_pages_cover_only_their_exact_ranges(self):
        raw=b'abcdefghijklm'
        material=replace(self.material,bound=replace(self.material.bound,request=raw))
        evidence=ReviewEvidence(material); path=self.root/'overlap.sock'
        server=await GovernanceEvidenceServer(evidence,self.audit,peer_uid=os.getuid()).listen(path)
        try:
            client=GovernanceEvidenceClient(path,peer_uid=os.getuid())
            request=lambda offset: {'operation':'read','key':'request','offset':offset,'length':8}
            await asyncio.gather(client.call(request(0),binding=material.bound.digest()),
                                 client.call(request(0),binding=material.bound.digest()))
            self.assertFalse(evidence.request_delivered())
            await client.call(request(5),binding=material.bound.digest())
            self.assertTrue(evidence.request_delivered())
        finally:
            server.close(); await server.wait_closed()

    async def test_client_does_not_acknowledge_corrupted_evidence(self):
        path=self.root/'corrupt.sock'; observed=[]
        async def handler(reader,writer):
            try:
                await _read(reader)
                await _write(writer,_encode({'type':'result','result':{'key':'request','offset':0,
                    'size':3,'sha256':'0'*64,'data_base64':base64.b64encode(b'bad').decode()},
                    'scope':{'request_id':self.evidence.request_id,'request_digest':self.evidence.digest,
                             'review_binding':self.evidence.review_binding,
                             'requirements_identity':self.evidence.requirements_identity}}))
                observed.append(await reader.read(1))
            finally:
                writer.close(); await writer.wait_closed()
        server=await asyncio.start_unix_server(handler,path=str(path))
        try:
            client=GovernanceEvidenceClient(path,peer_uid=os.getuid())
            with self.assertRaises(OSError):
                await client.call({'operation':'read','key':'request','offset':0,'length':3})
            async with asyncio.timeout(2):
                while not observed: await asyncio.sleep(.01)
            self.assertEqual(observed,[b''])
        finally:
            server.close(); await server.wait_closed()

    async def test_client_does_not_acknowledge_control_bytes_in_a_window(self):
        path=self.root/'bad-window.sock'; observed=[]; raw=b'line\n\x1b[31m'
        scope={key:self.evidence.manifest()[key] for key in
               ('request_id','request_digest','review_binding','requirements_identity')}
        async def handler(reader,writer):
            try:
                await _read(reader)
                await _write(writer,_encode({'type':'result','result':{'key':'request','offset':0,
                    'size':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),
                    'data_base64':base64.b64encode(raw).decode()},'scope':scope}))
                observed.append(await reader.read(1))
            finally:
                writer.close(); await writer.wait_closed()
        server=await asyncio.start_unix_server(handler,path=str(path))
        try:
            client=GovernanceEvidenceClient(path,peer_uid=os.getuid())
            with self.assertRaises(OSError):
                await client.call({'operation':'window','offset':0},binding=self.evidence.digest)
            async with asyncio.timeout(2):
                while not observed: await asyncio.sleep(.01)
            self.assertEqual(observed,[b''])
        finally:
            server.close(); await server.wait_closed()

    async def test_client_refuses_a_different_review_even_with_identical_request(self):
        path=self.root/'wrong-review.sock'; observed=[]
        other=ReviewEvidence(replace(self.material,request_id='other-review'))
        expected={key:self.evidence.manifest()[key] for key in
                  ('request_id','request_digest','review_binding','requirements_identity')}
        scope={key:other.manifest()[key] for key in expected}
        async def handler(reader,writer):
            try:
                await _read(reader); raw=b'abc'
                await _write(writer,_encode({'type':'result','result':{'key':'request','offset':0,
                    'size':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),
                    'data_base64':base64.b64encode(raw).decode()},'scope':scope}))
                observed.append(await reader.read(1))
            finally:
                writer.close(); await writer.wait_closed()
        server=await asyncio.start_unix_server(handler,path=str(path))
        try:
            client=GovernanceEvidenceClient(path,peer_uid=os.getuid())
            with self.assertRaises(OSError):
                await client.call({'operation':'read','key':'request','offset':0,'length':3},
                                  binding=self.material.bound.digest(),expected_scope=expected)
            async with asyncio.timeout(2):
                while not observed: await asyncio.sleep(.01)
            self.assertEqual(observed,[b''])
        finally:
            server.close(); await server.wait_closed()

    async def test_read_methods_pin_scope_against_socket_substitution(self):
        other=ReviewEvidence(replace(self.material,request_id='other-review'))
        expected={key:self.evidence.manifest()[key] for key in
                  ('request_id','request_digest','review_binding','requirements_identity')}
        path=self.root/'substituted.sock'
        server=await GovernanceEvidenceServer(other,self.audit,peer_uid=os.getuid()).listen(path)
        try:
            client=GovernanceEvidenceClient(path,peer_uid=os.getuid())
            self.assertEqual(other.digest,self.evidence.digest)
            for operation in (
                lambda: client.read_all('request',binding=other.digest,expected_scope=expected),
                lambda: client.read_page('request',0,binding=other.digest,expected_scope=expected),
                lambda: client.read_ascii_window(0,binding=other.digest,expected_scope=expected)):
                with self.assertRaises(OSError): await operation()
            self.assertFalse(other.request_delivered())
            self.assertNotIn('governance_evidence_page_ack',[kind for kind,_ in self.writer.rows])
        finally:
            server.close(); await server.wait_closed()

    async def test_failed_acknowledgement_audit_does_not_mark_delivery(self):
        self.writer.fail='governance_requirements_page_ack'
        with self.assertRaises(OSError):
            await self.client.requirements_page('policy.md',0,binding=self.material.bound.digest(),
                                                review_binding=self.evidence.review_binding)
        self.assertTrue(self.audit.failed)
        self.assertFalse(self.evidence.requirements_delivered())

    async def test_binary_requirements_keep_exact_bytes_without_a_text_claim(self):
        raw=b'\x00\xffbinary'
        rules=replace(self.material.rules,files=(RequirementsFile('binary.dat','100644',raw),))
        rules=replace(rules,manifest_sha256=_snapshot_manifest(rules))
        reference=RequirementsReference.from_snapshot(rules)
        material=replace(self.material,rules=rules,bound=replace(self.material.bound,rules_identity=reference.digest()))
        evidence=ReviewEvidence(material); path=self.root/'requirements-binary.sock'
        listener=GovernanceEvidenceServer(evidence,self.audit,peer_uid=os.getuid()); server=await listener.listen(path)
        try:
            client=GovernanceEvidenceClient(path,peer_uid=os.getuid())
            empty=await client.requirements_page('binary.dat',len(raw),binding=material.bound.digest(),
                                                 review_binding=evidence.review_binding)
            self.assertEqual(empty['size'],0); self.assertFalse(evidence.requirements_delivered())
            page=await client.requirements_page('binary.dat',0,binding=material.bound.digest(),
                                                review_binding=evidence.review_binding)
            self.assertNotIn('text',page)
            self.assertEqual(base64.b64decode(page['data_base64'],validate=True),raw)
            self.assertTrue(evidence.requirements_delivered())
        finally:
            server.close(); await server.wait_closed()

    async def test_large_requirement_supports_bounded_random_access(self):
        raw=b'a'*(1024*1024)+b'last page'
        rules=replace(self.material.rules,files=(RequirementsFile('large.md','100644',raw),))
        rules=replace(rules,manifest_sha256=_snapshot_manifest(rules))
        reference=RequirementsReference.from_snapshot(rules)
        material=replace(self.material,rules=rules,bound=replace(self.material.bound,rules_identity=reference.digest()))
        evidence=ReviewEvidence(material); path=self.root/'requirements-large.sock'
        listener=GovernanceEvidenceServer(evidence,self.audit,peer_uid=os.getuid()); server=await listener.listen(path)
        try:
            client=GovernanceEvidenceClient(path,peer_uid=os.getuid())
            page=await client.requirements_page('large.md',1024*1024,binding=material.bound.digest(),
                                                review_binding=evidence.review_binding)
            self.assertEqual(page['total_size'],len(raw)); self.assertEqual(page['text'],'last page')
            self.assertEqual(page['file_sha256'],hashlib.sha256(raw).hexdigest())
            self.assertTrue(evidence.requirements_delivered())
        finally:
            server.close(); await server.wait_closed()

    async def test_client_refuses_tampered_requirements_metadata_and_bytes(self):
        original=self.client.call
        async def tampered(request):
            result=await original(request)
            if request['operation']=='requirements_page': result['sha256']='0'*64
            if request['operation']=='requirements_list': result['total_files']+=1
            return result
        self.client.call=tampered
        with self.assertRaises(OSError):
            await self.client.requirements_page('policy.md',0,binding=self.material.bound.digest(),
                                                review_binding=self.evidence.review_binding)
        with self.assertRaises(OSError):
            await self.client.requirements_list(0,binding=self.material.bound.digest(),
                                                review_binding=self.evidence.review_binding)

    async def test_client_does_not_ack_a_corrupted_page(self):
        original=self.evidence.requirements_page
        def corrupt(path,offset):
            return {**original(path,offset),'sha256':'0'*64}
        self.evidence.requirements_page=corrupt
        with self.assertRaises(OSError):
            await self.client.requirements_page('policy.md',0,binding=self.material.bound.digest(),
                                                review_binding=self.evidence.review_binding)
        async with asyncio.timeout(2):
            while not any(kind=='governance_evidence_failure' for kind,_ in self.writer.rows):
                await asyncio.sleep(.01)
        self.assertFalse(self.evidence.requirements_delivered())

    async def test_client_does_not_ack_a_page_from_another_requirements_identity(self):
        original=self.evidence.requirements_page
        def corrupt(path,offset):
            return {**original(path,offset),'requirements_identity':'0'*64}
        self.evidence.requirements_page=corrupt
        with self.assertRaises(OSError):
            await self.client.requirements_page('policy.md',0,binding=self.material.bound.digest(),
                                                review_binding=self.evidence.review_binding)
        async with asyncio.timeout(2):
            while not any(kind=='governance_evidence_failure' for kind,_ in self.writer.rows):
                await asyncio.sleep(.01)
        self.assertFalse(self.evidence.requirements_delivered())
        self.assertNotIn('governance_requirements_page_ack',[kind for kind,_ in self.writer.rows])

    async def test_invalid_selection_and_binding_do_not_return_bytes(self):
        for request in (
            {'operation': 'read', 'key': 'file:1', 'offset': 0, 'length': 1},
            {'operation': 'read', 'key': '../other', 'offset': 0, 'length': 1},
            {'operation': 'read', 'key': 'request', 'offset': True, 'length': 1},
            {'operation': 'read', 'key': 'request', 'offset': 0, 'length': 32769},
            {'operation': 'window', 'key': 'file:0', 'offset': 0},
            {'operation': 'window', 'offset': True},
            {'operation': 'manifest', 'principal': 'other@example.org'},
        ):
            with self.subTest(request=request), self.assertRaises(OSError):
                await self.client.call(request)
        with self.assertRaises(OSError):
            await self.client.read_all('request', binding='e' * 64)
        with self.assertRaises(OSError):
            await self.client.read_page('request', 0, binding='e' * 64)
        with self.assertRaises(OSError):
            await self.client.read_ascii_window(0, binding='e' * 64)
        for offset in (-1, True, len(self.material.bound.request)+1):
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                await self.client.read_page('request', offset, binding=self.material.bound.digest())
            with self.subTest(window_offset=offset), self.assertRaises(ValueError):
                await self.client.read_ascii_window(offset, binding=self.material.bound.digest())
        with self.assertRaises(ValueError):
            ReviewEvidence(replace(self.material, files=(CapturedFile('/workspace/untrusted-name', b'changed'),)))
        with self.assertRaises(ValueError):
            ReviewEvidence(replace(self.material, bound=replace(self.material.bound, rules_identity='e' * 64)))

    async def test_wrong_peers_and_failed_audit_do_not_release_evidence(self):
        self.service.peer_uid = os.getuid() + 1
        with self.assertRaises(OSError):
            await self.client.call({'operation': 'manifest'})
        with self.assertRaises(OSError):
            await self.client.requirements_page('policy.md',0,binding=self.material.bound.digest(),
                                                review_binding=self.evidence.review_binding)
        self.assertFalse(self.evidence.requirements_delivered())
        self.assertIn('governance_evidence_peer_refused', [kind for kind, _ in self.writer.rows])
        self.service.peer_uid = os.getuid()
        with self.assertRaises(OSError):
            await GovernanceEvidenceClient(self.path, peer_uid=os.getuid() + 1).call({'operation': 'manifest'})
        self.writer.fail = 'governance_evidence_send_intent'
        with self.assertRaises(OSError):
            await self.client.read_all('request', binding=self.material.bound.digest())
        self.assertTrue(self.audit.failed)

    async def test_client_verifies_every_chunk_before_returning_it(self):
        original = self.client.call
        async def tampered(request,**kwargs):
            result = await original(request,**kwargs)
            if request.get('operation') in ('read','window'):
                result['sha256'] = '0' * 64
            return result
        self.client.call = tampered
        with self.assertRaises(OSError):
            await self.client.read_all('request', binding=self.material.bound.digest())
        with self.assertRaises(OSError):
            await self.client.read_page('request', 0, binding=self.material.bound.digest())
        with self.assertRaises(OSError):
            await self.client.read_ascii_window(0, binding=self.material.bound.digest())

    async def test_small_pages_reconstruct_exact_bound_request(self):
        original=self.material.bound.request; pages=[]
        for offset in range(0,len(original),2048):
            page=await self.client.read_page('request',offset,binding=self.material.bound.digest())
            self.assertLessEqual(len(page),2048); pages.append(page)
            if offset==0: self.assertFalse(self.evidence.request_delivered())
        self.assertEqual(b''.join(pages),original)
        self.assertTrue(self.evidence.request_delivered())
        self.assertEqual(await self.client.read_page('request',len(original),
                                                   binding=self.material.bound.digest()),b'')

    async def test_ascii_windows_preserve_exact_request_and_refuse_binary(self):
        with self.assertRaises(OSError):
            await self.client.read_ascii_window(0, binding=self.material.bound.digest())
        for index,bad in enumerate((b'\0',b'line\n\x1b[31m',b'\x7f',b'\xff','\u0085'.encode())):
            bad_material=replace(self.material,bound=replace(self.material.bound,request=bad))
            bad_evidence=ReviewEvidence(bad_material)
            bad_listener=GovernanceEvidenceServer(bad_evidence,self.audit,peer_uid=os.getuid())
            bad_path=self.root/f'binary-{index}.sock'; bad_server=await bad_listener.listen(bad_path)
            try:
                bad_client=GovernanceEvidenceClient(bad_path,peer_uid=os.getuid())
                with self.assertRaises(OSError):
                    await bad_client.read_ascii_window(0,binding=bad_material.bound.digest())
                self.assertFalse(bad_evidence.request_delivered())
            finally:
                bad_server.close(); await bad_server.wait_closed()
        prefix=b'heading\tvalue\r\n'
        raw=prefix+b'x'*(8191-len(prefix))+b'\r\n'+bytes(range(32,127))*170+b'\n'
        material=replace(self.material,bound=replace(self.material.bound,request=raw))
        evidence=ReviewEvidence(material)
        listener=GovernanceEvidenceServer(evidence,self.audit,peer_uid=os.getuid())
        path=self.root/'ascii.sock'; server=await listener.listen(path)
        client=GovernanceEvidenceClient(path,peer_uid=os.getuid())
        try:
            windows=[]
            for offset in range(0,len(raw),8192):
                window=await client.read_ascii_window(offset,binding=material.bound.digest())
                self.assertLessEqual(len(window),8192); windows.append(window)
            self.assertEqual(b''.join(windows),raw)
            self.assertTrue(evidence.request_delivered())
            self.assertEqual(await client.read_ascii_window(len(raw),binding=material.bound.digest()),b'')
            process=await asyncio.create_subprocess_exec(sys.executable,'-m','scripts.governance_evidence',
                '--socket',str(path),'--peer-uid',str(os.getuid()),'--binding',material.bound.digest(),
                'window',stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
            output,error=await asyncio.wait_for(process.communicate(),5)
            self.assertEqual(process.returncode,0,error.decode()); self.assertEqual(output,raw[:8192])
        finally:
            server.close(); await server.wait_closed()

    async def test_utf8_windows_keep_multibyte_characters_and_exact_acknowledged_bytes(self):
        raw=(b'x'*8191+'😀Bonjour, règlement et sécurité\n'.encode()+b'y'*8189+'é終'.encode())
        material=replace(self.material,bound=replace(self.material.bound,request=raw))
        evidence=ReviewEvidence(material)
        listener=GovernanceEvidenceServer(evidence,self.audit,peer_uid=os.getuid())
        path=self.root/'utf8.sock'; server=await listener.listen(path)
        client=GovernanceEvidenceClient(path,peer_uid=os.getuid())
        try:
            windows=[]; offset=0
            while offset<len(raw):
                chunk=await client.read_text_window(offset,binding=material.bound.digest())
                self.assertTrue(chunk); self.assertLessEqual(len(chunk),8192)
                chunk.decode('utf-8')
                windows.append(chunk); offset+=len(chunk)
                if offset<len(raw): self.assertFalse(evidence.request_delivered())
            self.assertEqual(b''.join(windows),raw)
            self.assertTrue(evidence.request_delivered())
            with self.assertRaises(OSError):
                await client.read_text_window(8192,binding=material.bound.digest())
        finally:
            server.close(); await server.wait_closed()

    async def test_midstream_audit_failure_never_returns_a_partial_item(self):
        original = self.writer.record; sends = 0
        async def fail_after_first_chunk(kind, raw):
            nonlocal sends
            if kind == 'governance_evidence_send_intent':
                sends += 1
                if sends == 3: raise OSError('fixture audit failure')
            return await original(kind, raw)
        self.writer.record = fail_after_first_chunk
        with self.assertRaises(OSError):
            await self.client.read_all('request', binding=self.material.bound.digest())
        self.assertTrue(self.audit.failed)
        self.assertFalse(self.evidence.request_delivered())

    async def test_command_reads_exact_bytes_and_rejects_wrong_binding(self):
        async def command(binding,*arguments):
            process = await asyncio.create_subprocess_exec(sys.executable, '-m', 'scripts.governance_evidence',
                '--socket', str(self.path), '--peer-uid', str(os.getuid()), '--binding', binding,
                '--review-binding',self.evidence.review_binding,
                *arguments, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            output, error = await asyncio.wait_for(process.communicate(), 5)
            return process.returncode, output, error
        code, output, error = await command(self.material.bound.digest(),'read','--key','request')
        self.assertEqual(code, 0, error.decode()); self.assertEqual(output, self.material.bound.request)
        code, output, error = await command(self.material.bound.digest(),'page','--key','request','--offset','2048')
        self.assertEqual(code,0,error.decode()); self.assertEqual(output,self.material.bound.request[2048:4096])
        code, output, error = await command(self.material.bound.digest(),'page','--key','request')
        self.assertEqual(code,0,error.decode()); self.assertEqual(output,self.material.bound.request[:2048])
        code, output, error = await command(self.material.bound.digest(),'page','--key','request',
                                            '--offset','0','--format','base64-json')
        self.assertEqual(code,0,error.decode())
        page=json.loads(output)
        self.assertEqual(page['request_digest'],self.material.bound.digest())
        self.assertEqual(page['key'],'request'); self.assertEqual(page['offset'],0)
        self.assertEqual(page['size'],2048)
        self.assertEqual(base64.b64decode(page['data_base64'],validate=True),self.material.bound.request[:2048])
        self.assertEqual(page['sha256'],hashlib.sha256(self.material.bound.request[:2048]).hexdigest())
        code, output, error = await command(self.material.bound.digest(),'page','--key','file:0',
                                            '--format','base64-json')
        self.assertEqual(code,0,error.decode())
        page=json.loads(output)
        self.assertEqual(base64.b64decode(page['data_base64'],validate=True),b'\x00file\xff')
        code,output,error=await command(self.material.bound.digest(),'requirements-list')
        self.assertEqual(code,0,error.decode()); self.assertEqual(json.loads(output)['items'][0]['path'],'policy.md')
        code,output,error=await command(self.material.bound.digest(),'requirements-page','--path','policy.md')
        self.assertEqual(code,0,error.decode())
        self.assertEqual(base64.b64decode(json.loads(output)['data_base64'],validate=True),b'policy')
        code, output, _ = await command('e' * 64,'page','--key','request','--offset','0')
        self.assertEqual(code, 2); self.assertEqual(output, b'')
        code,output,_=await command('e'*64,'requirements-page','--path','policy.md')
        self.assertEqual(code,2); self.assertEqual(output,b'')
        code, output, _ = await command(self.material.bound.digest(),'window')
        self.assertEqual(code, 2); self.assertEqual(output, b'')


if __name__ == '__main__':
    unittest.main()
