"""Governed GitHub repository adapter checks against a local HTTP peer."""

import base64
import gzip
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from aiohttp import web

from maple.audit_latch import AuditLatch
from maple.checkbox_model import CheckBoxModel
from maple.checkbox_transport import CheckBoxClient, CheckBoxServer
from maple.github_repository import GitHubRepository, REPOSITORY_ROOT, _retry_not_before
from maple.github_rules_proposals import GitHubRulesProposals
from maple.gh_pr_queries import PULL_REQUEST_BY_NUMBER
from maple.mediation import EffectUncertain
from test_mediation import CheckBox, Loader
from test_model_relay import Audit


class GitHubRepositoryTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.raw=Audit(); self.audit=AuditLatch(self.raw); self.gate=CheckBox(); self.calls=[]
        self.status=200; self.body=b'{"sha":"fixture"}'; self.extra_headers={}
        async def endpoint(request):
            self.calls.append({'method':request.method,'path':request.raw_path,'body':await request.read(),
                               'auth':request.headers.get('Authorization'),
                               'version':request.headers.get('X-GitHub-Api-Version')})
            return web.Response(status=self.status,body=self.body,headers=self.extra_headers)
        app=web.Application(); app.router.add_route('*','/{path:.*}',endpoint)
        self.runner=web.AppRunner(app); await self.runner.setup()
        site=web.TCPSite(self.runner,'127.0.0.1',0); await site.start()
        port=site._server.sockets[0].getsockname()[1]
        self.repo=GitHubRepository(self.audit,Loader(self.audit),self.gate,owner='owner',repository='workspace',
            token='fixture-secret',origin=f'http://127.0.0.1:{port}',allow_loopback_fixture=True)

    async def asyncTearDown(self): await self.runner.cleanup()

    async def request(self,**overrides):
        args={'principal':'owner@example.org','method':'PUT','path':'contents/report.md?ref=main',
              'body':b'{"message":"update","content":"eA=="}', 'justification':b'agent reason'}
        return await self.repo.request(**(args|overrides))

    async def test_configured_local_policy_covers_reads_writes_and_revocation(self):
        with tempfile.TemporaryDirectory() as directory:
            policy=Path(directory)/'policy.json'
            def grants(human,worker):
                policy.write_text(json.dumps({'repositories':{'workspace':{
                    'kind':'workspace','humans':{'owner@example.org':human},'worker':worker}}}))
                policy.chmod(0o600)
            self.repo=GitHubRepository(self.audit,Loader(self.audit),self.gate,owner='owner',repository='workspace',
                token='fixture-secret',origin=self.repo.origin,allow_loopback_fixture=True,local_git_policy=policy)
            grants(['read'],['read','write'])
            read=await self.request(method='GET',path=REPOSITORY_ROOT,body=b'')
            self.assertTrue(read['decision'])
            denied=await self.request(method='POST',path='issues',body=b'{"title":"fixture"}')
            self.assertFalse(denied['decision']); self.assertEqual(len(self.calls),1)
            grants(['read','write'],['read'])
            self.assertFalse((await self.request(method='POST',path='issues',body=b'{"title":"fixture"}'))['decision'])
            self.assertFalse((await self.request(principal='other@example.org',method='GET',
                                                  path=REPOSITORY_ROOT,body=b''))['decision'])
            grants(['read','write'],['read','write'])
            self.assertTrue((await self.request(method='POST',path='issues',body=b'{"title":"fixture"}'))['decision'])
            self.assertEqual(len(self.calls),2)
            review=self.gate.review
            async def revoke(material):
                result=await review(material)
                grants(['read'],['read'])
                return result
            self.gate.review=revoke
            denied=await self.request(method='POST',path='issues',body=b'{"title":"fixture"}')
            self.assertFalse(denied['decision'])
            self.assertIn('changed',denied['reason']); self.assertEqual(len(self.calls),2)
            self.assertIn('effect_not_applied',[kind for kind,_ in self.raw.rows])
            self.assertNotIn('effect_uncertain',[kind for kind,_ in self.raw.rows])
            policy.write_text(json.dumps({'repositories':{'workspace':{'kind':'protected',
                'humans':{'owner@example.org':['read','write']},'worker':['read','write']}}})); policy.chmod(0o600)
            self.assertFalse((await self.request(method='POST',path='issues',body=b'{"title":"fixture"}'))['decision'])
            self.assertEqual(len(self.calls),2)
            policy.write_text('{invalid')
            self.assertFalse((await self.request(method='GET',path=REPOSITORY_ROOT,body=b''))['decision'])
            self.assertEqual(len(self.calls),2)

    async def test_graphql_lookup_uses_read_not_write_permission(self):
        with tempfile.TemporaryDirectory() as directory:
            policy=Path(directory)/'policy.json'
            policy.write_text(json.dumps({'repositories':{'workspace':{'kind':'workspace',
                'humans':{'owner@example.org':['read']},'worker':['read']}}})); policy.chmod(0o600)
            self.repo=GitHubRepository(self.audit,Loader(self.audit),self.gate,owner='owner',repository='workspace',
                token='fixture-secret',origin=self.repo.origin,allow_loopback_fixture=True,local_git_policy=policy)
            body=json.dumps({'query':PULL_REQUEST_BY_NUMBER,
                'variables':{'owner':'owner','repo':'workspace','pr_number':7}}).encode()
            self.body=b'{"data":{"repository":{"pullRequest":{"id":"PR_fixture","number":7}}}}'
            self.assertTrue((await self.request(method='POST',path='graphql',body=body))['decision'])

    async def test_workspace_main_requires_publish_grant_even_after_review(self):
        with tempfile.TemporaryDirectory() as directory:
            policy=Path(directory)/'policy.json'
            def grants(publish):
                worker=['read','write']+(['publish'] if publish else [])
                policy.write_text(json.dumps({'repositories':{'workspace':{'kind':'workspace',
                    'humans':{'owner@example.org':['read','write']},'worker':worker}}})); policy.chmod(0o600)
            self.repo=GitHubRepository(self.audit,Loader(self.audit),self.gate,owner='owner',repository='workspace',
                token='fixture-secret',origin=self.repo.origin,allow_loopback_fixture=True,local_git_policy=policy)
            body=b'{"message":"update","content":"eA=="}'
            grants(False)
            self.assertFalse((await self.request(method='PUT',path='contents/report.md',body=body))['decision'])
            for branch in ('main','HEAD',''):
                explicit=json.dumps({'message':'update','content':'eA==','branch':branch}).encode()
                self.assertFalse((await self.request(method='PUT',path='contents/report.md',body=explicit))['decision'])
            self.assertFalse((await self.request(method='PATCH',path='git/refs/heads/main',
                body=json.dumps({'sha':'a'*40}).encode()))['decision'])
            self.assertFalse((await self.request(method='POST',path='git/refs',
                body=json.dumps({'ref':'refs/heads/main','sha':'a'*40}).encode()))['decision'])
            for method,path in (('POST','branches/main/rename'),('POST','pulls/1/update-branch'),
                                ('POST','issues/1/transfer'),('DELETE','issues/1'),
                                ('DELETE','pulls/1/reviews'),('POST','git/refs/heads/feature')):
                self.assertFalse((await self.request(method=method,path=path,body=b'{}'))['decision'])
            branch=b'{"message":"update","content":"eA==","branch":"feature"}'
            self.assertTrue((await self.request(method='PUT',path='contents/report.md',body=branch))['decision'])
            self.assertEqual(len(self.calls),1)
            grants(True)
            self.assertTrue((await self.request(method='PUT',path='contents/report.md',body=body))['decision'])
            review=self.gate.review
            async def revoke(material):
                result=await review(material)
                grants(False)
                return result
            self.gate.review=revoke
            denied=await self.request(method='PUT',path='contents/report.md',body=body)
            self.assertFalse(denied['decision']); self.assertIn('changed',denied['reason'])
            self.assertEqual(len(self.calls),2)
            self.assertIn('effect_not_applied',[kind for kind,_ in self.raw.rows])

    async def test_protected_proposals_obey_iam_and_still_refuse_main_updates(self):
        with tempfile.TemporaryDirectory() as directory:
            policy=Path(directory)/'policy.json'
            def grants(actions):
                policy.write_text(json.dumps({'repositories':{'rules':{
                    'humans':{'owner@example.org':actions},'worker':['read','write']}}})); policy.chmod(0o600)
            self.repo=GitHubRulesProposals(self.audit,Loader(self.audit),self.gate,owner='owner',repository='rules',
                token='fixture-secret',origin=self.repo.origin,allow_loopback_fixture=True,local_git_policy=policy)
            proposal=b'{"base":"main","head":"maple/proposal","title":"fixture"}'
            grants(['read'])
            self.assertFalse((await self.request(method='POST',path='pulls',body=proposal))['decision'])
            self.assertEqual(self.calls,[])
            grants(['read','write'])
            self.assertTrue((await self.request(method='POST',path='pulls',body=proposal))['decision'])
            self.assertFalse((await self.request(method='PATCH',path='git/refs/heads/main',
                body=json.dumps({'sha':'a'*40}).encode()))['decision'])
            self.assertEqual(len(self.calls),1)

    async def test_repository_requires_a_configured_account_credential(self):
        for token in (None,object(),'','not a single token'):
            with self.subTest(token=token),self.assertRaises(ValueError):
                GitHubRepository(self.audit,Loader(self.audit),self.gate,owner='owner',repository='workspace',
                                 token=token,origin=self.repo.origin,allow_loopback_fixture=True)
        self.assertEqual(self.calls,[])

    async def test_pr_graphql_lookup_is_reviewed_and_bound_before_execution(self):
        body=json.dumps({'query':PULL_REQUEST_BY_NUMBER,
                         'variables':{'owner':'owner','repo':'workspace','pr_number':7}}).encode()
        self.body=b'{"data":{"repository":{"pullRequest":{"id":"PR_fixture","number":7}}}}'
        result=await self.request(method='POST',path='graphql',body=body,justification=b'')
        self.assertTrue(result['decision'])
        self.assertEqual(self.calls[-1]['path'],'/graphql')
        self.assertEqual(self.calls[-1]['body'],body)
        operation=json.loads(self.gate.material[-1].bound.request)
        self.assertTrue(operation['destination'].endswith('/graphql'))
        self.assertEqual(base64.b64decode(operation['body_base64']),body)
        self.assertLess([kind for kind,_ in self.raw.rows].index('checkbox_decision'),
                        [kind for kind,_ in self.raw.rows].index('github_http_request'))

    async def test_repository_root_is_reviewed_and_strictly_read_only(self):
        result=await self.request(method='GET',path=REPOSITORY_ROOT,body=b'')
        self.assertTrue(result['decision'])
        self.assertEqual(self.calls[-1]['path'],'/repos/owner/workspace')
        operation=json.loads(self.gate.material[-1].bound.request)
        self.assertTrue(operation['destination'].endswith('/repos/owner/workspace'))
        for method,body in (('DELETE',b''),('POST',b'{}'),('GET',b'unexpected')):
            with self.subTest(method=method,body=body):
                self.assertFalse((await self.request(method=method,path=REPOSITORY_ROOT,body=body))['decision'])
        self.assertEqual(len(self.calls),1)

    async def test_pr_graphql_invalid_or_denied_never_reaches_peer(self):
        body=json.dumps({'query':PULL_REQUEST_BY_NUMBER,
                         'variables':{'owner':'other','repo':'workspace','pr_number':7}}).encode()
        self.assertFalse((await self.request(method='POST',path='graphql',body=body))['decision'])
        self.assertFalse((await self.request(method='GET',path='graphql',body=body))['decision'])
        mutation=b'{"query":"mutation { deleteRepository(input: {}) { clientMutationId } }","variables":{}}'
        self.assertFalse((await self.request(method='POST',path='graphql',body=mutation))['decision'])
        self.assertEqual(self.calls,[])
        self.assertEqual(self.gate.material,[])
        self.gate.raw=b'{"decision":false,"explaination":"fixture denial","mutating":true}'
        valid=json.dumps({'query':PULL_REQUEST_BY_NUMBER,
                          'variables':{'owner':'owner','repo':'workspace','pr_number':7}}).encode()
        self.assertFalse((await self.request(method='POST',path='graphql',body=valid))['decision'])
        self.assertEqual(self.calls,[])
        self.assertEqual(len(self.gate.material),1)

    async def test_exact_reviewed_request_and_response_are_captured_without_token(self):
        result=await self.request()
        self.assertTrue(result['decision']); self.assertEqual(result['response']['status'],200)
        self.assertEqual(base64.b64decode(result['response']['body_base64']),self.body)
        self.assertEqual(self.calls,[{'method':'PUT','path':'/repos/owner/workspace/contents/report.md?ref=main',
            'body':b'{"message":"update","content":"eA=="}', 'auth':'Bearer fixture-secret',
            'version':'2026-03-10'}])
        bound=self.gate.material[0].bound
        operation=json.loads(bound.request)
        self.assertEqual(operation['method'],'PUT'); self.assertTrue(operation['destination'].endswith(self.calls[0]['path']))
        self.assertEqual(base64.b64decode(operation['body_base64']),self.calls[0]['body'])
        self.assertEqual(bound.justification,b'agent reason')
        evidence={item.path:item.content for item in self.gate.material[0].files}
        self.assertEqual(evidence['/github/request-body'],self.calls[0]['body'])
        self.assertEqual(evidence['/github/decoded-content'],b'x')
        self.assertNotIn('fixture-secret',repr(self.raw.rows)); self.assertNotIn('fixture-secret',repr(result))
        kinds=[kind for kind,_ in self.raw.rows]
        self.assertLess(kinds.index('checkbox_decision'),kinds.index('github_http_request'))

    async def test_text_model_receives_decoded_file_and_can_deny_before_network(self):
        seen=[]
        class Gateway:
            async def complete(self,raw):
                payload=json.loads(raw); seen.append(payload)
                evidence=json.loads(payload['messages'][1]['content'])
                denied=any('sensitive fixture value' in item['content'] for item in evidence['files'])
                decision=json.dumps({'decision':not denied,'explaination':'fixture content review','mutating':True})
                return json.dumps({'choices':[{'finish_reason':'stop','message':{
                    'role':'assistant','content':decision}}]}).encode()
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'checkbox.sock'
            reviewer=CheckBoxModel(Gateway(),self.audit,model='fixture-model')
            server=await CheckBoxServer(reviewer,Loader(self.audit),self.audit,peer_uid=os.getuid()).listen(path)
            try:
                self.repo.checkbox=CheckBoxClient(path,self.audit,peer_uid=os.getuid())
                content=b'sensitive fixture value'
                body=json.dumps({'message':'update','content':base64.b64encode(content).decode()}).encode()
                result=await self.request(body=body,path='contents/report.md?ref=secret%20branch')
                self.assertFalse(result['decision']); self.assertEqual(self.calls,[])
                evidence=json.loads(seen[0]['messages'][1]['content'])
                files={item['path']:item['content'] for item in evidence['files']}
                self.assertEqual(files['/github/request-body'],body.decode())
                self.assertEqual(files['/github/decoded-content'],content.decode())
                self.assertEqual(json.loads(evidence['request'])['decoded_query'],'ref=secret branch')
            finally:
                server.close(); await server.wait_closed()

    async def test_json_escaped_content_is_readable_to_reviewer(self):
        body=b'{"body":"\\u0073ensitive fixture value"}'
        self.assertTrue((await self.request(method='POST',path='issues',body=body))['decision'])
        material=self.gate.material[-1]
        files={item.path:item.content for item in material.files}
        self.assertEqual(files['/github/request-body'],body)
        self.assertIn(b'sensitive fixture value',files['/github/decoded-json'])
        self.assertEqual(self.calls[-1]['body'],body)

    async def test_inline_tree_content_reaches_the_real_checkbox_model(self):
        seen=[]
        class Gateway:
            async def complete(self,raw):
                seen.append(json.loads(raw))
                decision=json.dumps({'decision':False,'explaination':'fixture denial','mutating':True})
                return json.dumps({'choices':[{'finish_reason':'stop','message':{
                    'role':'assistant','content':decision}}]}).encode()
        self.repo.checkbox=CheckBoxModel(Gateway(),self.audit,model='fixture-model')
        body=json.dumps({'base_tree':'a'*40,'tree':[{'path':'app.py','mode':'100644','type':'blob',
                                                   'content':'line one\n\u03a9'}]}).encode()
        result=await self.request(method='POST',path='git/trees',body=body)
        self.assertFalse(result['decision']); self.assertEqual(self.calls,[])
        evidence=json.loads(seen[0]['messages'][1]['content'])
        files={item['path']:item['content'] for item in evidence['files']}
        self.assertEqual(files['/github/tree-entry/0'],'line one\n\u03a9')
        self.assertEqual(files['/github/request-body'],body.decode())

    async def test_git_blob_content_is_bound_after_decoding(self):
        for encoding,content,expected in (('base64','dGV4dCDOqQ==','text Ω'.encode()),
                                           ('utf-8','text Ω','text Ω'.encode())):
            body=json.dumps({'content':content,'encoding':encoding}).encode()
            self.assertTrue((await self.request(method='POST',path='git/blobs',body=body))['decision'])
            material=self.gate.material[-1]
            decoded=next(item for item in material.files if item.path=='/github/decoded-content')
            self.assertEqual(decoded.content,expected)
            self.assertIn(decoded.identity(),material.bound.files)
        self.assertEqual([call['body'] for call in self.calls],[
            json.dumps({'content':'dGV4dCDOqQ==','encoding':'base64'}).encode(),
            json.dumps({'content':'text Ω','encoding':'utf-8'}).encode()])

    async def test_ambiguous_or_unsupported_file_encoding_never_executes(self):
        for body in (b'{"content":"eA==","content":"eQ=="}',b'{"content":"!!"}',
                     b'{"content":true}'):
            self.assertFalse((await self.request(body=body))['decision'])
        self.assertFalse((await self.request(method='POST',path='git/blobs',
                    body=b'{"content":"anything","encoding":"unknown"}'))['decision'])
        self.assertFalse((await self.request(path='issues?label=%FF',body=b''))['decision'])
        self.assertEqual(self.calls,[]); self.assertEqual(self.gate.material,[])

    async def test_binary_file_is_refused_by_current_text_only_model(self):
        calls=[]
        class Gateway:
            async def complete(self,raw): calls.append(raw); raise AssertionError('must not reach model')
        self.repo.checkbox=CheckBoxModel(Gateway(),self.audit,model='fixture-model')
        result=await self.request(body=b'{"message":"binary","content":"/w=="}')
        self.assertFalse(result['decision']); self.assertEqual(calls,[]); self.assertEqual(self.calls,[])

    async def test_binary_uploads_are_refused_even_if_checkbox_would_allow(self):
        binary=b'\x00binary\xff'
        for method,path,body in (
            ('PUT','contents/image.png',json.dumps({'message':'image','content':base64.b64encode(binary).decode()}).encode()),
            ('POST','git/blobs',json.dumps({'encoding':'base64','content':base64.b64encode(binary).decode()}).encode()),
            ('POST','git/trees',b'{"tree":[{"path":"image","mode":"100644","type":"blob","content":"a\\u0000b"}]}'),
            ('POST','git/trees',b'{"tree":[{"path":"image","mode":"100644","type":"blob","sha":"ffffffffffffffffffffffffffffffffffffffff"}]}'),
        ):
            with self.subTest(path=path):
                result=await self.request(method=method,path=path,body=body)
                self.assertFalse(result['decision'])
                self.assertIn('PVC',result['reason'])
        self.assertEqual(self.calls,[]); self.assertEqual(self.gate.material,[])

    async def test_utf8_control_binary_is_refused_at_all_file_write_entry_points(self):
        binary=b'\x01\x02\x03'
        encoded=base64.b64encode(binary).decode()
        for method,path,body in (
            ('PUT','contents/artifact.bin',json.dumps({'content':encoded}).encode()),
            ('POST','git/blobs',json.dumps({'encoding':'base64','content':encoded}).encode()),
            ('POST','git/trees',json.dumps({'tree':[{'path':'artifact','mode':'100644',
                'type':'blob','content':'\u0001\u0002\u0003'}]}).encode()),
        ):
            with self.subTest(path=path):
                result=await self.request(method=method,path=path,body=body)
                self.assertFalse(result['decision']); self.assertIn('PVC',result['reason'])
        self.assertEqual(self.calls,[]); self.assertEqual(self.gate.material,[])

    async def test_unicode_and_text_whitespace_are_accepted_for_file_uploads(self):
        content='heading\tΩ\r\nline\vpage\f'.encode('utf-8')
        result=await self.request(body=json.dumps({'content':base64.b64encode(content).decode()}).encode())
        self.assertTrue(result['decision'])
        self.assertEqual(base64.b64decode(json.loads(self.calls[0]['body'])['content']),content)

    async def test_printable_pdf_cannot_reach_github_through_any_upload_path(self):
        from publication_fixtures import printable_pdf
        content=printable_pdf(); encoded=base64.b64encode(content).decode()
        for method,path,body in (
            ('PUT','contents/report',json.dumps({'content':encoded}).encode()),
            ('POST','git/blobs',json.dumps({'encoding':'base64','content':encoded}).encode()),
            ('POST','git/blobs',json.dumps({'encoding':'utf-8','content':content.decode()}).encode()),
            ('POST','git/trees',json.dumps({'tree':[{'path':'report','mode':'100644',
                'type':'blob','content':content.decode()}]}).encode()),
        ):
            with self.subTest(path=path):
                result=await self.request(method=method,path=path,body=body)
                self.assertFalse(result['decision']); self.assertIn('PVC',result['reason'])
        self.assertEqual(self.calls,[]); self.assertEqual(self.gate.material,[])

    async def test_text_chart_sources_can_still_be_published(self):
        for content in ('graph TD\n  A --> B\n', '{"mark":"bar","data":{"values":[1,2]}}'):
            body=json.dumps({'encoding':'utf-8','content':content}).encode()
            result=await self.request(method='POST',path='git/blobs',body=body)
            self.assertTrue(result['decision'])
        self.assertEqual(len(self.calls),2)

    async def test_source_mentioning_both_pdf_markers_can_reach_github(self):
        source=(Path(__file__).resolve().parents[1]/'maple'/'publication_text.py').read_text()
        body=json.dumps({'encoding':'utf-8','content':source}).encode()
        result=await self.request(method='POST',path='git/blobs',body=body)
        self.assertTrue(result['decision']); self.assertEqual(len(self.calls),1)

    async def test_binary_reads_and_text_uploads_are_unaffected(self):
        self.body=b'\xff\x00file bytes'
        result=await self.request(method='GET',path='contents/image.png',body=b'')
        self.assertEqual(base64.b64decode(result['response']['body_base64']),self.body)
        self.body=b'{"sha":"fixture"}'
        for method,path,body in (
            ('PUT','contents/readme.md',b'{"message":"text","content":"aGVsbG8K"}'),
            ('POST','git/blobs',b'{"encoding":"utf-8","content":"text"}'),
            ('POST','git/trees',b'{"tree":[{"path":"a","mode":"100644","type":"blob","content":"text"},{"path":"old","mode":"100644","type":"blob","sha":null}]}'),
        ):
            with self.subTest(path=path):
                self.assertTrue((await self.request(method=method,path=path,body=body))['decision'])

    async def test_opaque_object_publication_is_refused_even_when_checkbox_allows(self):
        for method,path in (('POST','git/commits'),('POST','git/refs'),
                            ('PATCH','git/refs/heads/main'),('PATCH','git/refs/tags/release'),
                            ('PATCH','git/refs/heads/main?unused=1'),('PUT','pulls/7/merge'),
                            ('POST','pulls/7/merge-async'),('POST','pulls/7/merge-async?x=1')):
            with self.subTest(method=method,path=path):
                result=await self.request(method=method,path=path,body=b'{"sha":"opaque"}')
                self.assertFalse(result['decision'])
                self.assertIn('evidence',result['reason'])
        self.assertEqual(self.calls,[]); self.assertEqual(self.gate.material,[])

    async def test_denial_and_invalid_paths_have_no_effect(self):
        self.gate.raw=b'{"decision":false,"explaination":"fixture denial","mutating":true}'
        self.assertEqual(await self.request(),{'decision':False,'reason':'fixture denial'})
        for path in ('../other','contents/../private','contents/%2e%2e/private','//evil.example/path',
                     'actions/secrets','contents/a#fragment','contents/a?', 'contents/a?x=%zz'):
            self.assertFalse((await self.request(path=path))['decision'],path)
        self.assertFalse((await self.request(method='CONNECT'))['decision'])
        self.assertEqual(self.calls,[]); self.assertEqual(len(self.gate.material),1)

    async def test_redirect_is_observed_but_never_followed(self):
        self.status=302; self.body=b'redirected'; self.extra_headers={'Location':'http://127.0.0.1:1/secret',
                                                                     'Set-Cookie':'private-cookie=secret'}
        result=await self.request(method='GET',body=b'')
        self.assertEqual(result['response']['status'],302); self.assertEqual(len(self.calls),1)
        self.assertFalse(any(name.lower() in ('location','set-cookie') for name,_ in result['response']['headers']))
        self.assertEqual(base64.b64decode(result['response']['body_base64']),b'redirected')

    async def test_returned_service_or_clone_credentials_are_not_exposed(self):
        for body in (b'{"echo":"fixture-secret"}',b'{"echo":"\\u0066ixture-secret"}',
                     b'{"head":{"repo":{"temp_clone_token":"temporary"}}}',
                     b'{"temp_clone_token":"temporary","temp_clone_token":null}',
                     json.dumps({'encoding':'base64','content':base64.b64encode(
                         b'prefix fixture-secret suffix').decode()}).encode()):
            self.body=body
            with self.assertRaises(EffectUncertain): await self.request(method='GET',body=b'')
        self.assertEqual(len(self.calls),5)

    async def test_missing_justification_is_reviewed_and_failed_audit_prevents_network(self):
        self.gate.raw=b'{"decision":true,"explaination":"","mutating":true}'
        self.assertTrue((await self.request(justification=b''))['decision'])
        self.assertEqual(self.gate.material[0].bound.justification,b'')
        self.calls.clear()
        self.raw.fail='github_http_request'
        with self.assertRaises(EffectUncertain): await self.request()
        self.assertEqual(self.calls,[])

    async def test_encoded_response_is_captured_but_not_released(self):
        self.body=gzip.compress(b'fixture-secret')
        self.extra_headers={'Content-Encoding':'gzip'}
        with self.assertRaises(EffectUncertain): await self.request(method='GET',body=b'')
        response=next(row for kind,row in self.raw.rows if kind=='github_http_response')
        self.assertEqual(base64.b64decode(response['body_base64']),self.body)

    async def test_timeout_and_server_error_responses_are_uncertain_and_audited(self):
        for status in (408,500,503,504):
            self.status=status; self.body=b'{"message":"fixture error"}'
            with self.assertRaises(EffectUncertain): await self.request()
        observations=[row for kind,row in self.raw.rows if kind=='github_http_unconfirmed']
        self.assertEqual([row['status'] for row in observations],[408,500,503,504])
        self.assertEqual(len(self.calls),4)

    async def test_retry_after_supports_seconds_dates_and_invalid_values(self):
        now=1_700_000_000_000_000_000
        with patch('maple.github_repository.time.time_ns',return_value=now):
            self.assertEqual(_retry_not_before([]),0)
            self.assertEqual(_retry_not_before([(b'Retry-After',b'5')]),now+5_000_000_000)
            self.assertEqual(_retry_not_before([(b'Retry-After',b'invalid')]),now+60_000_000_000)
            self.assertEqual(_retry_not_before([(b'Retry-After',b'2'),(b'retry-after',b'5')]),now+5_000_000_000)
            self.assertEqual(_retry_not_before([(b'Retry-After',b'Tue, 14 Nov 2023 22:13:25 GMT')]),
                             now+5_000_000_000)


if __name__=='__main__': unittest.main()
