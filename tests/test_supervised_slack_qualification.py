"""Reject unsafe fixture backends before touching disposable PostgreSQL."""

import base64
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts.fixture_slack_completion import (completed, message_from_request, reply_state, reviewed_replies,
                                               steering_completed)
from maple.gh_pr_queries import PULL_REQUEST_CREATE
from maple.checkbox_transport import _payload
from maple.governance_requirements_evidence import ApprovedRequirements
from maple.governance_requirements_reference import RequirementsReference
from maple.mediation import ReviewMaterial
from maple.request_binding import BoundRequest
from scripts.qualify_local_codex_roles import plan_route, qualify
from scripts.qualify_supervised_slack_postgres import (NATURAL_GH_REQUEST, WEB_REQUEST, approved_tree_evidence, coding_event_summary, completed_web_operations, fixture_progress_diagnostics,
                                                        _fixture_model_request, governance_decision_diagnostics,
                                                        governance_diagnostics, governance_model_visibility,
                                                        governance_stream_diagnostics, separate_fixture_model_aliases, run)


class SupervisedSlackQualificationTest(unittest.IsolatedAsyncioTestCase):
    def test_relay_totals_are_not_counted_twice_on_failure(self):
        rows=[('governance_agent_model_request',{'call_id':'call','correlation':'relay'}),
              ('model_relay_failure',{'relay_id':'relay','type':'OSError','chunks_written':3,'bytes_written':40}),
              ('model_relay_send_intent',{'relay_id':'relay','type':'error','chunks_written':3,'bytes_written':40})]
        result,=governance_stream_diagnostics([
            {'kind':kind,'raw_base64':base64.b64encode(json.dumps(value).encode()).decode()}
            for kind,value in rows])
        self.assertEqual((result['chunks_written'],result['bytes_written']),(3,40))

    def test_stream_diagnostics_link_failure_without_exposing_content(self):
        def record(kind,value):
            return {'kind':kind,'raw_base64':base64.b64encode(json.dumps(value).encode()).decode()}
        rows=[record('governance_agent_model_request',{'call_id':'private-call','correlation':'private-relay',
                                                       'request_base64':'private-request'}),
              record('model_http_response_start',{'request_id':'private-call','status':200}),
              record('model_relay_send_intent',{'relay_id':'private-relay','raw_base64':
                  base64.b64encode(b'{"type":"start","content_type":"private"}').decode()}),
              record('model_relay_send_outcome',{'relay_id':'private-relay','outcome':'written_to_transport'}),
              record('model_http_response_chunk',{'request_id':'private-call','bytes':7}),
              record('model_relay_send_intent',{'relay_id':'private-relay','type':'chunk','bytes':7}),
              record('governance_agent_model_failure',{'call_id':'private-call','type':'ConnectionResetError'}),
              record('model_relay_failure',{'relay_id':'private-relay','type':'ConnectionResetError'}),
              record('model_relay_send_intent',{'relay_id':'private-relay','raw_base64':
                  base64.b64encode(b'{"type":"error","reason":"private"}').decode()})]
        result=governance_stream_diagnostics(rows)
        self.assertEqual(result,[{'response_status':200,'response_chunks':1,'response_end':False,
            'relay_nonterminal_intents':2,'relay_write_outcomes':1,
            'model_failure':'ConnectionResetError','relay_failure':'ConnectionResetError'}])
        self.assertNotIn('private',repr(result))
        self.assertEqual(governance_stream_diagnostics(rows+[rows[0]]),result)
        duplicate=record('governance_agent_model_request',{'call_id':'other','correlation':'private-relay'})
        with self.assertRaisesRegex(ValueError,'Ambiguous'):
            governance_stream_diagnostics(rows+[duplicate])

    def test_stream_diagnostics_keep_success_separate_from_other_calls(self):
        def record(kind,value):
            return {'kind':kind,'raw_base64':base64.b64encode(json.dumps(value).encode()).decode()}
        rows=[record('governance_agent_model_request',{'call_id':'call-a','correlation':'relay-a'}),
              record('governance_agent_model_request',{'call_id':'call-b','correlation':'relay-b'}),
              record('model_http_response_start',{'request_id':'call-a','status':200}),
              record('model_http_response_chunk',{'request_id':'call-a','bytes':2}),
              record('model_http_response_end',{'request_id':'call-a'}),
              record('model_relay_send_intent',{'relay_id':'relay-b','type':'chunk','bytes':1}),
              record('model_relay_send_outcome',{'relay_id':'relay-b','outcome':'written_to_transport'}),
              record('model_relay_failure',{'relay_id':'relay-b','type':'BrokenPipeError'}),
              record('model_http_response_end',{'request_id':'unrelated'})]
        failure,success=governance_stream_diagnostics(rows)
        self.assertEqual(failure['relay_failure'],'BrokenPipeError')
        self.assertEqual(failure['relay_nonterminal_intents'],1)
        self.assertFalse(failure['response_end'])
        self.assertEqual(success['response_status'],200)
        self.assertEqual(success['response_chunks'],1)
        self.assertTrue(success['response_end'])
        self.assertEqual(success['relay_nonterminal_intents'],0)

    def test_stream_diagnostics_prioritize_model_failure_with_many_relay_failures(self):
        def record(kind,value):
            return {'kind':kind,'raw_base64':base64.b64encode(json.dumps(value).encode()).decode()}
        rows=[]
        for index in range(35):
            rows.extend([record('governance_agent_model_request',{'call_id':str(index),'correlation':'r'+str(index)}),
                         record('model_relay_failure',{'relay_id':'r'+str(index),'type':'ConnectionResetError'})])
        rows.extend([record('governance_agent_model_request',{'call_id':'last','correlation':'r-last'}),
                     record('governance_agent_model_failure',{'call_id':'last','type':'ConnectionResetError'})])
        result=governance_stream_diagnostics(rows)
        self.assertEqual(len(result),30)
        self.assertEqual(result[0]['model_failure'],'ConnectionResetError')

    def test_governance_diagnostics_count_failures_without_exposing_content(self):
        def decision(value):
            return base64.b64encode(json.dumps(value).encode()).decode()
        values=[
            {'request_id':'one','request_delivery_confirmed':True,
             'raw_base64':decision({'decision':True,'explaination':'','mutating':True})},
            {'request_id':'two','request_delivery_confirmed':False,
             'raw_base64':decision({'decision':False,'explaination':'synthetic private reason','mutating':False})},
            {'request_id':'three','request_delivery_confirmed':True,'raw_base64':'invalid'},
        ]
        counts=governance_decision_diagnostics(values,{'one','three'})
        self.assertEqual(counts,{'reviews':3,'delivered':2,'policy_observed':2,
                                 'approved':1,'denied':1,'invalid':1,
                                 'outcomes':['approved','denied','invalid']})
        self.assertNotIn('synthetic private reason',repr(counts))

    def test_model_visibility_reconstructs_exact_bound_synthetic_chunks(self):
        def b64(raw): return base64.b64encode(raw).decode()
        def record(kind,value,uid=10001):
            return {'kind':kind,'uid':uid,'raw_base64':b64(json.dumps(value,separators=(',',':')).encode())}
        raw=b'{"method":"POST","body":"synthetic request"}'
        reference=RequirementsReference(ApprovedRequirements(42,'main','a'*40,'b'*40,'c'*40,7,(100,)),'d'*64)
        bound=BoundRequest(raw,b'','fixture@example.org',reference.revision,(),reference.digest())
        request_id='model-1'; digest=hashlib.sha256(raw).hexdigest()
        payload=_payload(ReviewMaterial(request_id,bound,reference,(),model_context=True))
        header={'request_id':request_id,'principal':bound.principal,'request_class':'model',
                'capture_policy':'raw-v1','request_content':'chunked_pending','request_bytes':len(raw),
                'request_sha256':digest,'ingress_id':'ingress-1','justification_base64':'','files':[]}
        chunks=[{'request_id':request_id,'offset':offset,'data_base64':b64(raw[offset:offset+20])}
                for offset in range(0,len(raw),20)]
        complete={'request_id':request_id,'ingress_id':'ingress-1','capture_policy':'raw-v1',
                  'bytes':len(raw),'sha256':digest,'chunks':len(chunks)}
        review={'request_id':request_id,'digest':bound.digest(),'rules_revision':reference.revision,
                'requirements_reference':reference.value(),'requirements_identity':reference.digest()}
        server={'request_id':request_id,'request_class':'model','content':'omitted',
                'bytes':len(payload),'sha256':hashlib.sha256(payload).hexdigest()}
        records=[record('agent_request',header),*[record('model_disclosure_chunk',item) for item in chunks],
                 record('model_disclosure_complete',complete),record('checkbox_request',review),
                 record('checkbox_server_request',server,uid=10002)]
        server_index=len(records)-1
        self.assertEqual(_fixture_model_request(records,server_index,server),(raw,bound.digest()))
        prompt='synthetic governance review prompt'
        model_input={'input':[{'type':'message','content':prompt},
            {'type':'function_call','name':'exec_command','call_id':'call-1',
             'arguments':json.dumps({'cmd':'maple-review-evidence window --offset 0'})},
            {'type':'function_call_output','call_id':'call-1','output':'Process exited 0\nOutput:\n'+raw.decode()}]}
        records.extend([record('governance_review_request',{'request_id':request_id,'content':'raw',
                                                          'prompt_base64':b64(prompt.encode())},uid=10002),
                        record('governance_agent_model_request',{'content':'raw',
                                                               'request_base64':b64(json.dumps(model_input).encode())}),
                        record('governance_review_decision',{'request_id':request_id},uid=10002)])
        self.assertEqual(governance_model_visibility(records),[{'expected_bytes':len(raw),'visible_bytes':len(raw)}])
        def model_record(value):
            return record('governance_agent_model_request',{'content':'raw',
                'request_base64':b64(json.dumps(value).encode())})
        marker='FIXTURE_GOV_POLICY'
        expected={'expected_bytes':len(raw),'visible_bytes':len(raw),'policy_visible_with_request':False}
        self.assertEqual(governance_model_visibility(records,required_policy_marker=marker),[expected])
        marked=copy.deepcopy(model_input)
        marked['input'][-1]['output']='Process exited 0\nOutput:\n'+marker+'\n'+raw.decode()
        together=copy.deepcopy(records); together[-2]=model_record(marked)
        self.assertEqual(governance_model_visibility(together,required_policy_marker=marker),
                         [{**expected,'policy_visible_with_request':True}])
        partial=copy.deepcopy(marked); partial['input'][-1]['output']=marker+'\n'+raw[:-1].decode()
        separately=copy.deepcopy(records); separately.insert(-1,model_record(partial))
        self.assertEqual(governance_model_visibility(separately,required_policy_marker=marker),[expected])
        truncated=copy.deepcopy(marked)
        truncated['input'][-1]['output']='Warning: truncated output\n'+truncated['input'][-1]['output']
        separately=copy.deepcopy(records); separately.insert(-1,model_record(truncated))
        self.assertEqual(governance_model_visibility(separately,required_policy_marker=marker),[expected])
        prompt_only=copy.deepcopy(model_input); prompt_only['input'][0]['content']+=' '+marker
        separately=copy.deepcopy(records); separately[-2]=model_record(prompt_only)
        self.assertEqual(governance_model_visibility(separately,required_policy_marker=marker),[expected])
        model_input['input'][-1]['output']='Process exited 0\nOutput:\n'+raw[:-1].decode()
        records[-2]=record('governance_agent_model_request',{'content':'raw',
                                                           'request_base64':b64(json.dumps(model_input).encode())})
        self.assertEqual(governance_model_visibility(records),[{'expected_bytes':len(raw),'visible_bytes':0}])

        for mutation in ('missing_chunk','reordered_chunks','different_producer','changed_chunk','changed_transport'):
            altered=copy.deepcopy(records[:server_index+1])
            if mutation=='missing_chunk': del altered[1]
            elif mutation=='reordered_chunks': altered[1],altered[2]=altered[2],altered[1]
            elif mutation=='different_producer': altered[1]['uid']=999
            elif mutation=='changed_chunk':
                value=json.loads(base64.b64decode(altered[1]['raw_base64'])); value['data_base64']=b64(b'tampered')
                altered[1]=record('model_disclosure_chunk',value)
            else:
                value={**server,'sha256':'0'*64}; altered[-1]=record('checkbox_server_request',value,uid=10002)
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                value=json.loads(base64.b64decode(altered[-1]['raw_base64']))
                _fixture_model_request(altered,len(altered)-1,value)

    def test_plan_route_requires_private_credential_and_loopback(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory=Path(temporary); directory.chmod(0o700)
            key=directory/'key'; key.write_text('fixture-key'); key.chmod(0o600)
            args=('http://127.0.0.1:1234/v1',str(key),'gpt-6.1-sol')
            self.assertEqual(plan_route(*args,native_no_truncate=False,governance_agent=False),args)
            self.assertEqual(plan_route(*args,native_no_truncate=False,governance_agent=True),args)
            for gateway in ('http://example.org:1234/v1','http://127.0.0.1:1234/v1?x=1'):
                with self.assertRaises(ValueError):
                    plan_route(gateway,str(key),args[2],native_no_truncate=False,governance_agent=False)
            for options in ({'native_no_truncate':True,'governance_agent':False},
                            {'native_no_truncate':True,'governance_agent':True},
                            {'native_no_truncate':False,'governance_agent':'true'}):
                with self.assertRaises(ValueError): plan_route(*args,**options)
            key.chmod(0o644)
            with self.assertRaises(ValueError): plan_route(*args,native_no_truncate=False,governance_agent=False)

    def test_plan_governance_fixture_requires_an_immutable_isolated_image(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory=Path(temporary); directory.chmod(0o700)
            key=directory/'key'; key.write_text('fixture-key'); key.chmod(0o600)
            with patch('scripts.qualify_local_codex_roles.require_local_fixture_docker') as docker, \
                 patch('scripts.qualify_local_codex_roles.urllib.request.build_opener') as opener, \
                 self.assertRaisesRegex(ValueError,'immutable image'):
                qualify('mutable:latest',Path('/tmp/codex'),checkbox_code='fixture',audit_code='fixture',
                        plan_gateway='http://127.0.0.1:1234/v1',plan_key_file=str(key),
                        plan_model='gpt-6.1-sol',governance_agent=True)
            docker.assert_not_called(); opener.assert_not_called()

    def test_separate_governance_model_requires_a_valid_agent_plan_route(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory=Path(temporary); directory.chmod(0o700)
            key=directory/'key'; key.write_text('fixture-key'); key.chmod(0o600)
            plan={'plan_gateway':'http://127.0.0.1:1234/v1','plan_key_file':str(key),
                  'plan_model':'gpt-6-luna'}
            for options in ({'governance_plan_model':'gpt-6.1-sol'},
                            {**plan,'governance_agent':False,'governance_plan_model':'gpt-6.1-sol'},
                            {**plan,'governance_agent':True,'governance_plan_model':'../invalid'}):
                with self.subTest(options=options), \
                     patch('scripts.qualify_local_codex_roles.require_local_fixture_docker') as docker, \
                     self.assertRaises(ValueError):
                    qualify('sha256:'+'a'*64,Path('/tmp/codex'),checkbox_code='fixture',
                            audit_code='fixture',**options)
                docker.assert_not_called()

    def test_separate_model_aliases_require_both_observed_paths(self):
        def encoded(value): return base64.b64encode(json.dumps(value).encode()).decode()
        worker={'kind':'checkbox_server_request','raw_base64':encoded({'request_class':'model','content':'omitted'})}
        governance={'kind':'governance_agent_model_request','raw_base64':encoded({
            'request_base64':encoded({'model':'governance-fixture'})})}
        with patch('scripts.qualify_supervised_slack_postgres._fixture_model_request',
                   return_value=(json.dumps({'body':json.dumps({'model':'local-qwen'})}).encode(),'digest')):
            self.assertEqual(separate_fixture_model_aliases([worker,governance]),(1,1))
            for records in ([worker],[governance],
                            [worker,{'kind':governance['kind'],'raw_base64':encoded({
                                'request_base64':encoded({'model':'local-qwen'})})}]):
                with self.subTest(records=records), self.assertRaises(ValueError):
                    separate_fixture_model_aliases(records)

    def test_natural_request_does_not_supply_the_publication_commands_or_id(self):
        for detail in ('maple-github-publish','gh pr create','--run-id','MAPLE_GH_PUBLICATION_ID'):
            self.assertNotIn(detail,NATURAL_GH_REQUEST)
        self.assertIn('pull request',NATURAL_GH_REQUEST)

    def test_web_request_does_not_supply_a_tool_command_or_answer(self):
        self.assertIn('status',WEB_REQUEST)
        for detail in ('maple-web','search','Teal','fixture-article'):
            self.assertNotIn(detail,WEB_REQUEST)

    def test_web_evidence_requires_successful_matching_completions(self):
        def request(call_id,operation):
            return {'call_id':call_id,'approval':'web_read_exception','request_base64':base64.b64encode(
                json.dumps({'operation':operation}).encode()).decode()}
        requests=[request('one','search'),request('two','fetch')]
        self.assertEqual(completed_web_operations(requests,[{'call_id':'one','status':200},
            {'call_id':'unrelated','status':200}]),{'search'})
        self.assertEqual(completed_web_operations(requests,[{'call_id':'one','status':200},
            {'call_id':'two','status':403}]),{'search'})
        self.assertEqual(completed_web_operations(requests,[{'call_id':'one','status':200},
            {'call_id':'two','status':200}]),{'search','fetch'})
        requests[1]['approval']='other'
        self.assertEqual(completed_web_operations(requests,[{'call_id':'one','status':200},
            {'call_id':'two','status':200}]),{'search'})

    def test_native_gh_fixture_rejects_an_unpinned_binary_before_network(self):
        with tempfile.TemporaryDirectory() as temporary:
            fake=Path(temporary)/'gh'; fake.write_bytes(b'not pinned gh')
            with patch('urllib.request.build_opener') as opener, self.assertRaisesRegex(ValueError,'pinned gh'):
                qualify('image',Path('/tmp/codex'),checkbox_code='fixture',audit_code='fixture',gh_binary=fake)
            opener.assert_not_called()

    def test_tree_evidence_requires_exact_bytes_and_approval_for_same_request(self):
        def b64(raw): return base64.b64encode(raw).decode()
        def encoded(value): return b64(json.dumps(value).encode())
        def record(kind,value): return {'kind':kind,'raw_base64':encoded(value)}
        request={'request_id':'tree-1','request_base64':encoded({'destination':'https://fixture/git/trees'}),
                 'files':[{'path':'/github/tree-entry/0','content_base64':b64(b'exact source')}]}
        control=record('checkbox_server_request',{'raw_base64':encoded({'operation':'load_rules'})})
        review=record('checkbox_server_request',{'raw_base64':encoded(request)})
        decision=record('checkbox_decision',{'request_id':'tree-1','decision':True})
        self.assertTrue(approved_tree_evidence([control,review,decision],b'exact source'))
        self.assertFalse(approved_tree_evidence([control,review,decision],b'different source'))
        self.assertFalse(approved_tree_evidence([review,record('checkbox_decision',
            {'request_id':'other','decision':True})],b'exact source'))
        self.assertFalse(approved_tree_evidence([review,record('checkbox_decision',
            {'request_id':'tree-1','decision':False})],b'exact source'))
        operation={'destination':'https://fixture/graphql','body_base64':encoded({'query':PULL_REQUEST_CREATE})}
        gh_request={**request,'request_base64':encoded(operation)}
        gh_review=record('checkbox_server_request',{'raw_base64':encoded(gh_request)})
        self.assertTrue(approved_tree_evidence([gh_review,decision],b'exact source',native_gh=True))
        self.assertFalse(approved_tree_evidence([gh_review,decision],b'different source',native_gh=True))
        self.assertFalse(approved_tree_evidence([review,decision],b'exact source',native_gh=True))
        omitted=record('checkbox_server_request',{'request_class':'model','content':'omitted',
                                                  'request_id':'model-1'})
        self.assertTrue(approved_tree_evidence([omitted,review,decision],b'exact source'))
        with self.assertRaisesRegex(ValueError,'not retained'):
            governance_model_visibility([omitted])

    def test_publication_summary_requires_a_completed_successful_command(self):
        def event(status,code):
            return ({'event':{'type':'tool_activity','method':status,'params':{'item':{
                'type':'commandExecution','command':'maple-github-publish --path fixture_app.py',
                'exitCode':code}}}},True)
        self.assertFalse(coding_event_summary([event('item/started',0)])['publication_command_passed'])
        self.assertFalse(coding_event_summary([event('item/completed',1)])['publication_command_passed'])
        self.assertTrue(coding_event_summary([event('item/completed',0)])['publication_command_passed'])

    def test_coding_summary_does_not_treat_zero_tests_as_a_pass(self):
        def event(command,output,exit_code=0):
            return ({'event':{'type':'tool_activity','method':'item/completed','params':{'item':{
                'type':'commandExecution','id':'test','command':command,'exitCode':exit_code,
                'aggregatedOutput':output}}}},True)
        self.assertFalse(coding_event_summary([event('python3 ./test_fixture_app.py','')])['passing_test_command'])
        self.assertFalse(coding_event_summary([event('python3 -m unittest discover -v','Ran 0 tests\nOK')])['passing_test_command'])
        self.assertFalse(coding_event_summary([event('python3 -m unittest discover -v','Ran 2 tests\nOK',1)])['passing_test_command'])
        self.assertTrue(coding_event_summary([event('python3 -m unittest discover -v','Ran 2 tests\nOK')])['passing_test_command'])

    def test_fixture_waits_for_the_final_turn_and_every_staged_reply(self):
        def event(identifier,kind,*,text=None,turn='turn-1',processed=True):
            native={'type':kind,'turn_id':turn}
            if text is not None: native['text']=text
            if kind=='turn/completed': native['status']='completed'
            return ({'id':identifier,'event':native},processed)
        progress=event('progress','progress',text='Working')
        final=event('final','final_answer',text='MAPLE_READY')
        done=event('done','turn/completed')
        self.assertFalse(completed([progress],[('progress','delivered')]))
        self.assertFalse(completed([progress,final],[('progress','delivered'),('final','delivered')]))
        self.assertFalse(completed([progress,final,event('other','turn/completed',turn='other')],
                                   [('progress','delivered'),('final','delivered')]))
        self.assertFalse(completed([progress,final,done],[('progress','delivered'),('final','pending')]))
        self.assertFalse(completed([progress,final,done],[('progress','delivered')]))
        self.assertFalse(completed([progress,final,event('done','turn/completed',processed=False)],
                                   [('progress','delivered'),('final','delivered')]))
        self.assertTrue(completed([progress,final,done],[('progress','delivered'),('final','delivered')]))
        self.assertTrue(completed([progress,final,done],[('progress','superseded'),('final','delivered')]))
        self.assertFalse(completed([progress,final,done],[('progress','superseded'),('final','superseded')]))
        self.assertFalse(completed([progress,final,done],[('progress','uncertain'),('final','delivered')]))
        with self.assertRaises(ValueError):
            completed([progress,final,done],[('unknown','delivered')])
        with self.assertRaises(ValueError):
            completed([progress,final,done],[('progress','denied'),('final','delivered')])

    def test_steering_qualification_requires_correct_confirmed_thread_answers(self):
        def row(worker,thread,event,text,*,fidelity='exact',state='delivered'):
            return {'worker_event_id':worker,'state':state,'effect_uncertain':False,'superseded':False,
                'payload':json.dumps({'thread_ts':thread,'event_ids':[event],'text':text,
                                      'stream':{'kind':'final'}}).encode(),
                'outcome':json.dumps({'thread':'confirmed','fidelity':fidelity}).encode()}
        events=[({'id':'final','event':{'type':'final_answer','turn_id':'turn-1','text':'both answers'}},True),
                ({'id':'done','event':{'type':'turn/completed','turn_id':'turn-1','status':'completed'}},True)]
        replies=[row('final','123.45','event:one','25'),row('final','123.46','event:two','156')]
        visible=[{'thread_ts':'123.45','text':'25'},{'thread_ts':'123.46','text':'156'}]
        marks={'123.45':1,'123.46':2}
        self.assertEqual(steering_completed(events,replies,visible,marks,set()),
                         {'123.45':'25','123.46':'156'})
        self.assertIsNone(steering_completed(events,replies,visible,{'123.45':1},set()))
        self.assertIsNone(steering_completed(events,replies,visible[:1],marks,set()))
        self.assertIsNone(steering_completed(events,replies,visible,{'123.45':0,'123.46':2},set()))
        self.assertIsNone(steering_completed(events,[{**replies[0],'effect_uncertain':True},replies[1]],
                                              visible,marks,set()))
        self.assertIsNone(steering_completed(events,[replies[0],row('final','123.46','event:two','25')],
                                              visible,marks,set()))
        for wrong in ('-25','+25','25.0','25.1','17 + 8 = -25','17 + 8 = 25.5',
                      'not 25','25 is incorrect','125','25\n156'):
            with self.subTest(wrong=wrong):
                self.assertIsNone(steering_completed(events,[row('final','123.45','event:one',wrong),replies[1]],
                    [{'thread_ts':'123.45','text':wrong},visible[1]],marks,set()))
        for wrong in ('-156','156.5','13 × 12 = 156.5','not 156'):
            with self.subTest(wrong=wrong):
                self.assertIsNone(steering_completed(events,[replies[0],row('final','123.46','event:two',wrong)],
                    [visible[0],{'thread_ts':'123.46','text':wrong}],marks,set()))
        self.assertIsNone(steering_completed(events,[replies[0],row('final','123.46','event:two','156',
                                                                    fidelity='changed')],visible,marks,set()))
        self.assertIsNone(steering_completed(events,[replies[0],row('final','123.46','event:one','156')],
                                              visible,marks,set()))
        extra=({'id':'progress','event':{'type':'progress','turn_id':'turn-1'}},True)
        pending=row('progress','123.45','event:one','working',state='pending')
        self.assertIsNone(steering_completed(events+[extra],replies+[pending],visible,marks,set()))
        uncertain={**pending,'superseded':True,'effect_uncertain':True}
        self.assertIsNone(steering_completed(events+[extra],replies+[uncertain],visible,marks,set()))
        self.assertIsNone(steering_completed(events+[(extra[0],False)],replies,visible,marks,set()))
        self.assertIsNone(steering_completed(events[:1],replies,visible,marks,set()))
        with self.assertRaisesRegex(ValueError,'denied'):
            steering_completed(events+[extra],replies+[{**pending,'state':'denied'}],visible,marks,set())
        with self.assertRaisesRegex(ValueError,'preceded'):
            steering_completed(events,replies,visible,marks,{'123.45'})

    def test_superseded_retries_do_not_hide_uncertain_effects(self):
        self.assertEqual(reply_state('inflight',superseded=True,effect_uncertain=False),'superseded')
        self.assertEqual(reply_state('inflight',superseded=True,effect_uncertain=True),'uncertain')
        self.assertEqual(reply_state('delivered',superseded=False,effect_uncertain=True),'uncertain')
        self.assertEqual(reply_state('delivered',superseded=False,effect_uncertain=False),'delivered')

    def test_fixture_returns_accessible_text_for_block_only_progress(self):
        blocks=[{'type':'rich_text','elements':[
            {'type':'rich_text_section','elements':[{'type':'text','text':'Thinking:'}]},
            {'type':'rich_text_quote','elements':[{'type':'text','text':'first\nsecond'}]}]}]
        body={'channel':'D1','ts':'123.45','blocks':blocks}
        self.assertEqual(message_from_request(body,'123.40'),{'thread_ts':'123.40',
                         'text':'Thinking:\n> first\n> second','blocks':blocks})
        self.assertNotIn('text',body)
        self.assertEqual(message_from_request({'text':'Done'},'123.40'),
                         {'thread_ts':'123.40','text':'Done'})

    def test_review_checks_accept_retries_but_require_bound_provenance(self):
        request={'destination':'https://slack.test/api/chat.postMessage',
                 'provenance':{'event_ids':['event:one'],'worker_event_id':'worker-1'}}
        self.assertTrue(reviewed_replies([request,request]))
        self.assertFalse(reviewed_replies([]))
        self.assertFalse(reviewed_replies([{**request,'provenance':{'event_ids':['other'],
                                                                    'worker_event_id':'worker-1'}}]))
        recovered={**request,'provenance':{'event_ids':['event:history-fixture'],'worker_event_id':'worker-1'}}
        self.assertTrue(reviewed_replies([recovered],expected_event_id='event:history-fixture'))
        self.assertFalse(reviewed_replies([recovered]))

    async def test_invalid_or_unpinned_backend_never_connects_to_postgres(self):
        cases=(
            {'backend':'remote-cloud:latest','backend_digest':'a'*64},
            {'backend':'local','backend_digest':'not-a-digest'},
            {'backend':'local','backend_digest':'a'*64,'native_no_truncate':'yes'},
            {'backend':'local','backend_digest':'a'*64,'native_no_truncate':False,'governance_agent':True},
            {'backend':'local','backend_digest':'a'*64,'native_no_truncate':True,'governance_agent':True},
            {'plan_gateway':'http://127.0.0.1:1234/v1'},
            {'plan_gateway':'http://example.org:1234/v1','plan_key_file':'/not-used','plan_model':'gpt-6.1-sol'},
            {'scenario':'coding-native-gh'},
            {'scenario':'coding-natural-gh'},
            {'scenario':'steering'},
            {'scenario':'steering','stage_one_service':True,'terminal_attachment':True},
            {'scenario':'web','governance_agent':True},
            {'scenario':'chat','gh_binary':'/not-a-fixture-binary'},
        )
        with patch('asyncpg.connect') as connect:
            for options in cases:
                with self.subTest(options=options), self.assertRaises(ValueError):
                    await run('image','codex',**options)
            connect.assert_not_called()

    async def test_failure_diagnostics_only_expose_structural_fixture_information(self):
        def encoded(value): return base64.b64encode(json.dumps(value).encode()).decode()
        request={'request_id':'private-id','request_base64':encoded(
            {'destination':'https://example.test/v1/responses','body':'private-fixture-content'})}
        values=[('checkbox_server_request',{'raw_base64':encoded(request)},1_000_000_000),
                ('governance_review_request',{'request_id':'private-id'},2_000_000_000),
                ('governance_review_failure',{'request_id':'private-id','type':'private-detail'},5_000_000_000)]
        rows=[{'observed_ns':time,'raw':json.dumps({'kind':kind,'raw_base64':encoded(value)}).encode()}
              for kind,value,time in values]
        class Connection:
            async def fetch(self,query): return rows
        result=await governance_diagnostics(Connection())
        self.assertEqual(result['reviews'],[{'category':'model','outcome':'failure','offset_seconds':1.0,
                                            'seconds':3.0,'model_body':{'bytes':23,'group':1},'type':'other',
                                            'reason_code':'unclassified'}])
        self.assertNotIn('private',repr(result))

    async def test_failure_diagnostics_include_linked_stream_observations(self):
        def encoded(value): return base64.b64encode(json.dumps(value).encode()).decode()
        events=[('governance_agent_model_request',{'call_id':'private-call','correlation':'private-relay',
                                                   'request_base64':encoded({'input':[]})}),
                ('model_http_response_start',{'request_id':'private-call','status':200}),
                ('model_relay_send_intent',{'relay_id':'private-relay','type':'chunk','bytes':3}),
                ('governance_agent_model_failure',{'call_id':'private-call','type':'ConnectionResetError'})]
        rows=[{'observed_ns':index+1,'raw':json.dumps({'kind':kind,'raw_base64':encoded(value)}).encode()}
              for index,(kind,value) in enumerate(events)]
        class Connection:
            async def fetch(self,query): return rows
        result=await governance_diagnostics(Connection())
        self.assertEqual(result['governance_model_streams'][0]['model_failure'],'ConnectionResetError')
        self.assertEqual(result['governance_model_streams'][0]['relay_nonterminal_intents'],1)
        self.assertFalse(result['governance_model_streams'][0]['response_end'])
        self.assertNotIn('private',repr(result))

    async def test_progress_diagnostics_do_not_expose_event_or_reply_content(self):
        native={'id':'private-id','event':{'type':'final_answer','text':'MAPLE_READY private-worker-text'}}
        class Connection:
            async def fetch(self,query):
                if 'worker_events' in query:
                    return [{'payload':json.dumps(native).encode(),'processed':True}]
                return [{'worker_event_id':'private-id','state':'delivered','superseded':False,'effect_uncertain':False,
                         'payload':json.dumps({'text':'private-reply-text'}).encode()}]
        result=await fixture_progress_diagnostics(Connection())
        self.assertEqual(result['replies'],[{'event_type':'final_answer','state':'delivered',
                                            'worker_has_fixture_answer':True,'reply_has_fixture_answer':False}])
        self.assertNotIn('private',repr(result))

    async def test_diagnostics_distinguish_decision_and_repeated_model_body(self):
        def encoded(value): return base64.b64encode(json.dumps(value).encode()).decode()
        body=json.dumps({'tools':[{'name':'private-tool'}],'input':'private-text'})
        def request(identifier):
            return {'raw_base64':encoded({'request_id':identifier,'request_base64':encoded(
                {'destination':'https://example.test/v1/responses','body':body})})}
        values=[('checkbox_server_request',request('private-1'),1),
                ('governance_review_request',{'request_id':'private-1'},2),
                ('governance_review_decision',{'request_id':'private-1','raw_base64':encoded(
                    {'decision':False,'explaination':'private-reason','mutating':True})},3),
                ('checkbox_server_request',request('private-2'),4),
                ('governance_review_request',{'request_id':'private-2'},5),
                ('governance_review_decision',{'request_id':'private-2','raw_base64':encoded(
                    {'decision':True,'explaination':'','mutating':True})},6),
                ('model_http_response_start',{'request_id':'private-2','status':200},7)]
        rows=[{'observed_ns':time*1_000_000_000,'raw':json.dumps(
            {'kind':kind,'raw_base64':encoded(value)}).encode()} for kind,value,time in values]
        class Connection:
            async def fetch(self,query): return rows
        result=await governance_diagnostics(Connection())
        self.assertEqual([entry['allowed'] for entry in result['reviews']],[False,True])
        self.assertEqual([entry['model_body']['group'] for entry in result['reviews']],[1,1])
        self.assertEqual(result['reviews'][1]['model_status'],200)
        self.assertEqual(result['reviews'][0]['model_body']['tools'],1)
        self.assertNotIn('private',repr(result))

    async def test_diagnostics_count_repeated_truncated_tool_output_once(self):
        def encoded(value): return base64.b64encode(json.dumps(value).encode()).decode()
        output='Output:\nWarning: truncated output (original token count: 4)\nprivate-content'
        call={'request_base64':encoded({'input':[{'type':'function_call_output','output':output}]})}
        row={'observed_ns':1,'raw':json.dumps({'kind':'governance_agent_model_request',
                                              'raw_base64':encoded(call)}).encode()}
        class Connection:
            async def fetch(self,query): return [row,row]
        result=await governance_diagnostics(Connection())
        self.assertEqual(result['governance_model_requests'],2)
        self.assertEqual(result['tool_outputs'],1)
        self.assertEqual(result['truncated_tool_outputs'],1)
        self.assertNotIn('private',repr(result))


if __name__ == '__main__':
    unittest.main()
