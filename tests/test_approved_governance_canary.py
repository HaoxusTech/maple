"""Check that the approved-policy canary cannot accept ambiguous evidence or live stores."""

import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from maple.governance_docker_factory import _DOCKER, _ENV
from scripts.qualify_approved_governance_canary import (cleanup_fixture, failure_diagnostics, one, records,
                                                        rejected_history, rejected_mismatch, require_read_only, require_unused_image,
                                                        validate_fixture, verify_model_context, verify_session_context,
                                                        verify_session_sources, verify_prepared_decision)


class ApprovedGovernanceCanaryTest(unittest.TestCase):
    def test_context_requires_exact_ordered_bytes_and_the_expected_session(self):
        principal='alice@example.org'; session='00000000-0000-4000-8000-000000000001'
        notes=[json.dumps({'kind':'decision_note','action':'inspect','reason':f'note {i}','evidence':[]}).encode()
               for i in range(1,6)]
        chats=[b'hello',b'continue']
        def entry(content):
            return {'bytes':len(content),'sha256':hashlib.sha256(content).hexdigest(),
                    'content_base64':base64.b64encode(content).decode()}
        raw=json.dumps({'principal':principal,'session_id':session,'watermark':9,
                        'notes':[entry(item) for item in notes],
                        'chat':[entry(item) for item in chats]}).encode()
        digest=hashlib.sha256(raw).hexdigest(); request='fixture-request'; capture='a'*32
        bound={'request_id':request,'capture_id':capture,'principal':principal,'session_id':session,
               'watermark':9,'original_digest':'b'*64,'review_digest':'c'*64,
               'context_sha256':digest,'context_bytes':len(raw)}
        chunks=[]
        for offset in range(0,len(raw),128):
            chunks.append((10+len(chunks),'checkbox_session_context_chunk',{
                'request_id':request,'capture_id':capture,'principal':principal,'session_id':session,
                'watermark':9,'context_sha256':digest,'total_bytes':len(raw),'offset':offset,
                'data_base64':base64.b64encode(raw[offset:offset+128]).decode()}))
        events=chunks+[(10+len(chunks),'checkbox_session_context_bound',bound)]
        context,sequence,sequences=verify_session_context(events,request,principal,session,notes,chats,'b'*64)
        self.assertEqual(context['watermark'],9)
        self.assertEqual(sequence,10+len(chunks)); self.assertEqual(len(sequences),len(chunks))
        for changed in (events[:-2]+events[-1:],events[:-1]+[(events[-1][0],events[-1][1],{**bound,'session_id':'other'})],
                        events[:-1]+[(events[-1][0],events[-1][1],{**bound,'context_sha256':'0'*64})]):
            with self.subTest(changed=changed[-1][2].get('session_id')), self.assertRaises(ValueError):
                verify_session_context(changed,request,principal,session,notes,chats,'b'*64)

    def test_model_context_must_reach_a_captured_input_for_the_same_session(self):
        context={'principal':'alice@example.org','session_id':'session-a',
                 'notes':[{'content_text':'decision note'}],'chat':[{'content_text':'hello'}]}
        prompt='Review.\n\nEvidence JSON:\n'+json.dumps({'session_context':context})
        b64=lambda raw:base64.b64encode(raw).decode()
        events=[(1,'governance_review_request',{'request_id':'request-a','prompt_base64':b64(prompt.encode())}),
                (2,'governance_agent_model_request',{'content':'raw','request_base64':b64(json.dumps({
                    'input':[{'type':'message','content':[{'type':'input_text','text':prompt}]}]}).encode())})]
        self.assertEqual(verify_model_context(events,'request-a','alice@example.org','session-a',
                                              [b'decision note'],[b'hello']),2)
        for bad in (events[:1],[(1,'governance_review_request',{'request_id':'request-a',
                     'prompt_base64':b64(prompt.replace('hello','other').encode())}),events[1]]):
            with self.subTest(events=len(bad)), self.assertRaises(ValueError):
                verify_model_context(bad,'request-a','alice@example.org','session-a',[b'decision note'],[b'hello'])

    def test_context_sources_are_verified_against_the_authoritative_events(self):
        principal='alice@example.org'; session='session-a'
        note=b'{"kind":"decision_note","action":"inspect","reason":"fixture","evidence":[]}'; chat=b'hello'
        b64=lambda raw:base64.b64encode(raw).decode()
        note_id='a'*32
        note_event={'version':1,'source':'sandbox_process','principal':principal,'session_id':session,
                    'note_id':note_id,'kind':'decision_note','recorded_ns':1,'sha256':hashlib.sha256(note).hexdigest(),
                    'note_base64':b64(note),'review_request_id':'fixture-review'}
        chat_event={'version':1,'source':'trusted_ingress','principal':principal,'session_id':session,
                    'message_id':'Ev1','role':'user','recorded_ns':2,'text_base64':b64(chat)}
        events=[(10,'agent_session_note',note_event),(11,'session_chat_message',chat_event)]
        context={'notes':[{'sequence':10,'event_id':note_id,'sha256':hashlib.sha256(note).hexdigest()}],
                 'chat':[{'sequence':11,'event_id':'Ev1','sha256':hashlib.sha256(chat).hexdigest()}]}
        self.assertEqual(verify_session_sources(events,context,principal,session,[note],[chat]),{10,11})
        with self.assertRaises(ValueError):
            verify_session_sources(events,context,'bob@example.org',session,[note],[chat])
        with self.assertRaises(ValueError):
            verify_session_sources(events[:-1],context,principal,session,[note],[chat])

    def test_prepared_decision_must_link_the_context_and_exact_response(self):
        principal='alice@example.org'; session='session-a'; response=b'{"decision":true}'
        binding={'review_digest':'a'*64,'context_sha256':'b'*64,'watermark':10}
        detail={'type':'checkbox_prepared_decision','request_id':'request-a','reviewer_mode':'governance_agent',
                'delivery':'unconfirmed','review_digest':binding['review_digest'],
                'context_sha256':binding['context_sha256'],'context_watermark':10,'rules_revision':'c'*40,
                'requirements_identity':'d'*64,'decision':True,'mutating':True,'response_bytes':len(response),
                'response_sha256':hashlib.sha256(response).hexdigest(),'response_sequence':11}
        b64=lambda raw:base64.b64encode(raw).decode()
        event={'principal':principal,'session_id':session,'source':'trusted_observer','category':'governance',
               'raw_base64':b64(json.dumps(detail).encode())}
        events=[(11,'checkbox_server_response',{'raw_base64':b64(response)}),(12,'session_activity',event)]
        self.assertEqual(verify_prepared_decision(events,'request-a',principal,session,binding,'c'*40,'d'*64,response),
                         (12,11))
        with self.assertRaises(ValueError):
            verify_prepared_decision(events,'request-a',principal,'other',binding,'c'*40,'d'*64,response)
        with self.assertRaises(ValueError):
            verify_prepared_decision(events[:-1], 'request-a',principal,session,binding,'c'*40,'d'*64,response)

    def test_audit_records_reject_other_producers_and_ambiguous_requests(self):
        raw=json.dumps({'request_id':'fixture','decision':True}).encode()
        envelope={'id':'a'*32,'uid':os.getuid(),'kind':'governance_review_decision',
                  'raw_base64':base64.b64encode(raw).decode()}
        rows=[{'sequence':7,'kind':'checkbox_observation','raw':json.dumps(envelope).encode()}]
        decoded=records(rows)
        self.assertEqual(one(decoded,'governance_review_decision','fixture'),
                         (7,{'request_id':'fixture','decision':True}))
        with self.assertRaises(ValueError): one(decoded,'governance_review_decision','other')
        with self.assertRaises(ValueError): one(decoded+decoded,'governance_review_decision','fixture')
        envelope['uid']=os.getuid()+1
        with self.assertRaises(ValueError):
            records([{'sequence':7,'kind':'checkbox_observation','raw':json.dumps(envelope).encode()}])

    def test_fixture_secrets_must_name_the_expected_local_roles(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            def secret(name, uri):
                path=root/name; path.write_text(uri); path.chmod(0o600); return path
            def connection(role, database, *, host='127.0.0.1', port=5432, query='sslmode=disable'):
                return f'postgresql://maple_fixture_{role}:synthetic@{host}:{port}/maple_fixture_{database}?{query}'
            writer=secret('writer',connection('audit_writer','audit'))
            reader=secret('reader',connection('audit_reader','audit'))
            outbox=secret('outbox',connection('review','review'))
            inkbox=secret('inkbox',connection('inkbox','inkbox'))
            scope=secret('scope',connection('scope_reader','inkbox'))
            paths=((writer,'audit_writer','audit'),(reader,'audit_reader','audit'),(outbox,'review','review'),
                   (inkbox,'inkbox','inkbox'),(scope,'scope_reader','inkbox'))
            validate_fixture('fixture',paths)
            for invalid in (connection('audit_writer','audit',host='example.org'),
                            connection('audit_writer','audit',port=5433),
                            connection('audit_reader','audit'),
                            connection('audit_writer','other'),
                            connection('audit_writer','audit',query='sslmode=verify-full')):
                writer.write_text(invalid); writer.chmod(0o600)
                with self.subTest(uri=invalid), self.assertRaises(ValueError):
                    validate_fixture('fixture',paths)

    def test_candidate_image_must_be_exact_and_unused(self):
        image='sha256:'+'a'*64
        with patch.dict(os.environ,{'DOCKER_HOST':'tcp://elsewhere:2375','DOCKER_CONTEXT':'elsewhere'}), \
             patch('scripts.qualify_approved_governance_canary.subprocess.check_output',
                   side_effect=[image+'\n','']) as run:
            require_unused_image(image)
            self.assertEqual(run.call_args_list[0].args[0],[*_DOCKER,'image','inspect',image,'--format','{{.Id}}'])
            self.assertEqual(run.call_args_list[1].args[0],[*_DOCKER,'ps','-a','--filter','ancestor='+image,'--quiet'])
            self.assertTrue(all(call.kwargs['env']==_ENV for call in run.call_args_list))
        with patch('scripts.qualify_approved_governance_canary.subprocess.check_output',
                   side_effect=[image+'\n','container-id\n']):
            with self.assertRaises(ValueError): require_unused_image(image)
        with self.assertRaises(ValueError): require_unused_image('latest')

    def test_cleanup_preserves_state_if_daemon_has_container_or_cannot_be_checked(self):
        image='sha256:'+'a'*64
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)/'state'; root.mkdir()
            for result in ('container-id\n',subprocess.CalledProcessError(1,'docker')):
                with self.subTest(result=result), \
                     patch('scripts.qualify_approved_governance_canary.subprocess.check_output',side_effect=[result]) as run:
                    with self.assertRaises((RuntimeError,subprocess.CalledProcessError)):
                        cleanup_fixture(root,image)
                    self.assertTrue(root.is_dir())
                    self.assertEqual(run.call_args.args[0],[*_DOCKER,'ps','-a','--filter','ancestor='+image,'--quiet'])
                    self.assertEqual(run.call_args.kwargs['env'],_ENV)
            with patch('scripts.qualify_approved_governance_canary.subprocess.check_output',return_value=''):
                cleanup_fixture(root,image)
            self.assertFalse(root.exists())

    def test_mismatch_requires_server_receipt_and_explicit_refusal(self):
        payload=b'{"request_id":"bad"}'
        b64=lambda value: base64.b64encode(value).decode()
        events=[(1,'checkbox_transport_request',{'request_id':'bad','bytes':len(payload),
                                                'sha256':hashlib.sha256(payload).hexdigest()}),
                (2,'checkbox_server_request',{'raw_base64':b64(payload)}),
                (3,'checkbox_server_failure',{'type':'ValueError'}),
                (4,'checkbox_transport_response',{'request_id':'bad','raw_base64':b64(b'\x00')}),
                (5,'checkbox_transport_failure',{'request_id':'bad','type':'CheckBoxTransportError'})]
        self.assertEqual(rejected_mismatch(events,'bad',payload),{1,2,3,4,5})
        for invalid in (events[:1]+events[2:], events[:3]+events[4:],
                        events+[(6,'governance_review_request',{'request_id':'bad'})],
                        events[:3]+[(4,'checkbox_transport_response',
                                     {'request_id':'bad','raw_base64':b64(b'\x01')})]+events[4:]):
            with self.subTest(events=invalid), self.assertRaises(ValueError):
                rejected_mismatch(invalid,'bad',payload)

    def test_cross_session_history_requires_the_server_failure_response(self):
        query={'operation':'query','categories':['chat'],'before':None,'limit':20}
        payload=json.dumps({'operation':'session_history','request_id':'bad','principal':'alice@example.org',
                            'native_thread':'bob-thread','query':query},separators=(',',':')).encode()
        b64=lambda value:base64.b64encode(value).decode()
        events=[(1,'checkbox_history_request',{'request_id':'bad','raw_base64':b64(payload)}),
                (2,'checkbox_server_request',{'raw_base64':b64(payload)}),
                (3,'checkbox_server_failure',{'type':'ValueError'}),
                (4,'checkbox_history_response',{'request_id':'bad','raw_base64':b64(b'\x00')})]
        self.assertEqual(rejected_history(events,'alice@example.org','bob-thread',query),{1,2,3,4})
        for invalid in (events[:1],events[:1]+events[2:],events[:2]+events[3:],
                        events[:3]+[(4,'checkbox_history_response',{'request_id':'bad','raw_base64':b64(b'\x03')})],
                        events[:3]+[(4,'checkbox_server_request',{'raw_base64':b64(b'{}')}),
                                     (5,'checkbox_history_response',events[3][2])]):
            with self.subTest(events=invalid),self.assertRaises(ValueError):
                rejected_history(invalid,'alice@example.org','bob-thread',query)


class AuditReaderPermissionsTest(unittest.IsolatedAsyncioTestCase):
    async def test_column_insert_and_ownership_are_not_read_only(self):
        role={'schema_usage':True,'can_select':True,**{key:False for key in
            ('schema_create','can_insert','can_update','can_update_column','can_delete','can_truncate',
             'can_trigger','owns_table','superuser','bypass_rls')}}
        extra={key:False for key in ('insert_column','owns_schema','owns_database','database_create',
                                      'rolcreaterole','rolcreatedb','rolreplication')}
        class Reader:
            def __init__(self, first, second): self.results=iter((first,second))
            async def fetchrow(self, query): return next(self.results)
        await require_read_only(Reader(role,extra))
        for key in ('insert_column','owns_schema','owns_database','rolcreaterole'):
            with self.subTest(permission=key), self.assertRaises(ValueError):
                await require_read_only(Reader(role,{**extra,key:True}))
        with self.assertRaises(ValueError):
            await require_read_only(Reader({**role,'can_update_column':True},extra))

    async def test_failure_diagnostics_keep_codes_but_not_tool_text(self):
        def envelope(sequence,kind,value):
            raw=json.dumps(value).encode()
            return {'sequence':sequence,'kind':'checkbox_observation','raw':json.dumps({
                'id':'a'*32,'uid':os.getuid(),'kind':kind,'raw_base64':base64.b64encode(raw).decode()}).encode()}
        rows=[envelope(10,'governance_review_event',{'tool_status':'failed','exit_code':127,
                                                       'command':'private tool text'}),
              envelope(11,'governance_review_failure',{'reason_code':'tool_failed','message':'private detail'})]
        class Reader:
            async def fetch(self, query): return rows
        self.assertEqual(await failure_diagnostics(Reader()),[
            {'sequence':10,'kind':'governance_review_event','tool_status':'failed','exit_code':127},
            {'sequence':11,'kind':'governance_review_failure','reason_code':'tool_failed'}])


if __name__ == '__main__':
    unittest.main()
