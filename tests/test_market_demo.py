import base64
import asyncio
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import AsyncMock, patch
from types import SimpleNamespace

from scripts import qualify_market_slack as market
from scripts import qualification_slack as slack
from scripts.market_web_audit import decode_records
from scripts import market_web_audit as web
from scripts import market_demo_evidence as evidence
from scripts.market_demo_evidence import issue_request_matches, linked_warning
from maple.session_event import event_text
from maple.slack_presentation import FULL_FILE_NOTICE, TRUNCATED_REPLY_NOTICE


class MarketCaptureTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root/'transcript.json'
        self.config = {'team':'T1','channel':'D1','maple_user':'UM','run_id':'market-test',
                       'target_repo':'example/demo-fixture'}
        self.scope = {'principal':'fixture@example.org','thread_id':'native-1','session_id':'audit-1','watermark':42}
        self.snapshot = self.enterContext(patch.object(market,'audit_snapshot',new=AsyncMock(return_value=self.scope)))

    def capture(self):
        return market.capture(self.config,object(),'U1','human-fixture','bot-fixture',self.path,60)

    def test_records_one_thread_and_never_claims_a_scheduled_alert_pass(self):
        posts = []
        def send(_token, method, payload):
            self.assertEqual(method,'chat.postMessage')
            posts.append(dict(payload))
            return {'ts':f'{len(posts)}.1'}
        replies = [{'ts':'9.1','text':'preview'+FULL_FILE_NOTICE,'file_ids':['F1']}]
        with patch.object(slack,'slack',side_effect=send), patch.object(slack,'wait_reply',return_value=replies), \
                patch.object(market,'wait_background',return_value={'ts':'10.1','text':'Demo warning: MSFT quote'}), \
                patch.object(slack,'read_attachment',return_value={'id':'F1','text':'full answer'}):
            self.assertEqual(self.capture(),2)
        result = json.loads(self.path.read_text(encoding='utf-8'))
        self.assertEqual([turn['id'] for turn in result['turns']],['A1','A2','B','C','D','WATCH','DEMO','STOP','ERROR','E'])
        self.assertNotIn('thread_ts',posts[0])
        self.assertTrue(all(post['thread_ts']=='1.1' for post in posts[1:]))
        self.assertEqual(result['turns'][0]['maple'][0]['attachment']['text'],'full answer')
        self.assertIn('not an A–E pass',result['qualification'])
        self.assertEqual(result['scheduled']['state'],'observed, not independently verified')
        self.assertIn('example/demo-fixture',result['turns'][2]['human'])
        self.assertIn('market-test',result['turns'][2]['human'])
        self.assertIn('incomplete',result['status'])

    def test_missing_background_message_is_recorded_and_cleanup_still_runs(self):
        with patch.object(slack,'slack',side_effect=lambda *args:{'ts':'1.1'}) as send, \
                patch.object(slack,'wait_reply',return_value=[{'ts':'2.1','text':'complete'}]), \
                patch.object(market,'wait_background',side_effect=TimeoutError('no event')):
            self.assertEqual(self.capture(),2)
        result=json.loads(self.path.read_text(encoding='utf-8'))
        self.assertEqual([turn['id'] for turn in result['turns']][-3:],['STOP','ERROR','E'])
        self.assertEqual(result['scheduled']['state'],'not observed before the deadline')
        self.assertEqual(send.call_count,10)

    def test_failed_background_lookup_is_recorded_and_cleanup_still_runs(self):
        with patch.object(slack,'slack',return_value={'ts':'1.1'}) as send, \
                patch.object(slack,'wait_reply',return_value=[{'ts':'2.1','text':'complete'}]), \
                patch.object(market,'wait_background',side_effect=OSError('fixture')):
            self.assertEqual(self.capture(),2)
        result=json.loads(self.path.read_text(encoding='utf-8'))
        self.assertEqual(result['scheduled']['state'],'background lookup failed')
        self.assertEqual(result['scheduled']['error_type'],'OSError')
        self.assertEqual([turn['id'] for turn in result['turns']][-3:],['STOP','ERROR','E'])
        self.assertEqual(send.call_count,10)

    def test_uncertain_post_is_never_retried(self):
        with patch.object(slack,'slack',side_effect=OSError('fixture')) as send:
            self.assertEqual(self.capture(),2)
        result = json.loads(self.path.read_text(encoding='utf-8'))
        self.assertEqual(send.call_count,1)
        self.assertEqual(result['turns'][0]['state'],'unconfirmed')
        self.assertIn('do not replay',result['status'])

    def test_preflight_rejects_a_reused_issue_without_sending_messages(self):
        repo=SimpleNamespace(_git=lambda *args,**kwargs:(0,b''))
        checker=SimpleNamespace(workspace_git='/fixture/repo.git',repository_owner_uid=0)
        title='Market demo market-test: review MSFT watch'
        with patch.object(market,'ReadOnlyGitRepository',return_value=repo), \
                patch.object(market,'_main',return_value='a'*40), \
                patch.object(slack,'github',return_value=[{'title':title}]), \
                patch.object(slack,'slack') as send:
            with self.assertRaisesRegex(ValueError,'already contains this demo issue'):
                market.assert_unused(self.config,checker)
        send.assert_not_called()

    def test_background_wait_skips_a_late_unrelated_answer(self):
        page={'messages':[{'ts':'3.1','user':'UM','text':'Earlier proposal finished'},
                          {'ts':'4.1','user':'UM','text':'Matching observation'}]}
        accepted=[]
        def accept(item):
            accepted.append(item['ts']);return item['ts']=='4.1'
        with patch.object(slack,'slack',return_value=page):
            result=market.wait_background('bot','D1','1.1','UM','2.1',5,accept=accept)
        self.assertEqual(result['ts'],'4.1')
        self.assertEqual(accepted,['3.1','4.1'])

    def test_background_link_uses_the_visible_text_and_retains_notification(self):
        text='WARNING: MSFT 450 > 225; source https://example.org/?a=1&b=2'
        message={'ts':'3.1','user':'UM','text':text.replace('&','&amp;'),
            'blocks':[{'type':'rich_text','elements':[{'type':'rich_text_section',
                'elements':[{'type':'text','text':text}]}]}]}
        with patch.object(slack,'slack',return_value={'messages':[{'ts':'1.2','user':'UM','text':'Partial [Some characters are omitted from this notification.]'},{'ts':'2.2','user':'OTHER','text':'Partial [Some characters are omitted from this notification.]'},message]}):
            result=market.wait_background('bot','D1','1.1','UM','2.1',5,
                accept=lambda candidate:candidate['text']==text)
        self.assertEqual(result['text'],text)
        self.assertEqual(result['notification_text'],message['text'])
        self.assertEqual(result['blocks'],message['blocks'])

    def test_provider_canonical_source_text_and_original_submission_are_both_retained(self):
        original=dict(market.PROMPTS)['ERROR']
        canonical=original.replace('https://example.invalid/quote','<https://example.invalid/quote>')
        with patch.object(market,'PROMPTS',[('ERROR',original)]), \
                patch.object(slack,'slack',return_value={'ts':'1.1','message':{'text':canonical}}), \
                patch.object(slack,'wait_reply',return_value=[{'ts':'2.1','text':'Failure reported'}]):
            self.capture()
        entry=json.loads(self.path.read_text())['turns'][0]
        self.assertEqual(entry['human'],canonical)
        self.assertEqual(entry['submitted_human'],original)

    def test_background_candidate_requires_a_same_scope_confirmed_link(self):
        transcript={'scope':self.scope,'scheduled':{'state':'waiting'}}
        message={'ts':'3.1','text':'Observation'}
        report={'watch':{'agent_to_slack':{'status':'met','slack_ts':'3.1'}}}
        with patch.object(evidence,'check',new=AsyncMock(return_value=report)) as check:
            self.assertTrue(market.background_evidence(self.config,'U1',object(),transcript,message))
            probe=check.call_args.args[0]
            self.assertEqual(probe['scheduled']['audit_watermark'],42)
            self.assertEqual(transcript['scheduled'],{'state':'waiting'})
            report['watch']['agent_to_slack']['slack_ts']='another'
            self.assertFalse(market.background_evidence(self.config,'U1',object(),transcript,message))
            self.snapshot.return_value={**self.scope,'thread_id':'another'}
            with self.assertRaisesRegex(RuntimeError,'session changed'):
                market.background_evidence(self.config,'U1',object(),transcript,message)

    def test_governance_request_covers_alert_context_and_human_review(self):
        prompt=dict(market.PROMPTS)['C'].casefold()
        for detail in ('symbol','source','utc','condition','observed value','stale','unavailable','human review'):
            self.assertIn(detail,prompt)
        self.assertIn("don't activate",prompt)

    def test_research_and_accelerated_watch_request_verifiable_sources(self):
        prompts=dict(market.PROMPTS)
        research=prompts['A1'].casefold(); watch=prompts['DEMO'].casefold()
        for detail in ('operating income','free cash flow','debt','material risks','original company or sec'):
            self.assertIn(detail,research)
        for detail in ('current verified source price','well below','well above','not an invented quote'):
            self.assertIn(detail,watch)

    def test_research_publication_and_retrospective_gate_precede_issue_request(self):
        posts=[]
        def send(_token,_method,payload):
            posts.append(dict(payload)); return {'ts':f'{len(posts)}.1'}
        def retro(*args):
            self.assertEqual(len(posts),2)
            return {'passed':True,'sequence':12}
        with patch.object(slack,'slack',side_effect=send), \
                patch.object(slack,'wait_reply',return_value=[{'ts':'50.1','text':'complete'}]), \
                patch.object(slack,'wait_for_workspace',return_value={'passed':True,'head':'b'*40,'path':'docs/market/market-test.md'}), \
                patch.object(market,'wait_for_retrospective',side_effect=retro), \
                patch.object(market,'wait_background',return_value={'ts':'51.1','text':'test warning'}):
            result=market.capture(self.config,object(),'U1','human-fixture','bot-fixture',self.path,60,
                                  workspace_base='a'*40)
        self.assertEqual(result,2)
        transcript=json.loads(self.path.read_text(encoding='utf-8'))
        self.assertEqual(transcript['retrospective']['sequence'],12)
        self.assertEqual(transcript['workspace_base'],'a'*40)

    def test_retrospective_requires_a_reason_and_evidence(self):
        valid={'stages':{'A':{'retrospective':{'status':'complete','sequence':7,
                 'decisions':[{'reason':'source checked','evidence':['record-1']}],
                 'revision':'b'*40,'request_id':'request-1','request_sequence':3,
                 'decision_sequence':4,'outcome_sequence':5,'resolved_references':['record-1']}}}}
        invalid={'stages':{'A':{'retrospective':{'status':'complete','sequence':7,
                   'decisions':[{'reason':'','evidence':[]}]}}}}
        unresolved={'stages':{'A':{'retrospective':{**valid['stages']['A']['retrospective'],
                                                       'resolved_references':[]}}}}
        transcript={'workspace':{'head':'b'*40}}
        with patch.object(evidence,'check',new=AsyncMock(side_effect=[valid,invalid,unresolved])):
            self.assertTrue(market.retrospective_evidence(transcript,object())['passed'])
            self.assertFalse(market.retrospective_evidence(transcript,object())['passed'])
            self.assertFalse(market.retrospective_evidence(transcript,object())['passed'])

    def test_unresolved_retrospective_stops_before_creating_issue(self):
        posts=[]
        def send(_token,_method,payload):
            posts.append(payload); return {'ts':f'{len(posts)}.1'}
        with patch.object(slack,'slack',side_effect=send), \
                patch.object(slack,'wait_reply',return_value=[{'ts':'50.1','text':'complete'}]), \
                patch.object(slack,'wait_for_workspace',return_value={'passed':True,'head':'b'*40,
                                                                       'path':'docs/market/market-test.md'}), \
                patch.object(market,'wait_for_retrospective',side_effect=RuntimeError('unresolved evidence')):
            result=market.capture(self.config,object(),'U1','human-fixture','bot-fixture',self.path,60,
                                  workspace_base='a'*40)
        self.assertEqual(result,2)
        self.assertEqual(len(posts),2)
        self.assertEqual([turn['id'] for turn in json.loads(self.path.read_text())['turns']],['A1','A2'])

    def test_truncated_reply_stops_before_next_request(self):
        with patch.object(slack,'slack',return_value={'ts':'1.1'}) as send, \
                patch.object(slack,'wait_reply',return_value=[{'ts':'2.1','text':'partial'+TRUNCATED_REPLY_NOTICE}]):
            self.assertEqual(self.capture(),2)
        self.assertEqual(send.call_count,1)
        result = json.loads(self.path.read_text(encoding='utf-8'))
        self.assertEqual(result['turns'][0]['state'],'incomplete')

    def test_changed_native_session_stops_before_next_request(self):
        self.snapshot.side_effect = [self.scope, {**self.scope,'thread_id':'another-session'}]
        with patch.object(slack,'slack',return_value={'ts':'1.1'}) as send, \
                patch.object(slack,'wait_reply',return_value=[{'ts':'2.1','text':'complete'}]):
            self.assertEqual(self.capture(),2)
        self.assertEqual(send.call_count,1)
        self.assertIn('binding changed',json.loads(self.path.read_text())['status'])

    def test_display_length_option_preserves_a_complete_long_slack_reply(self):
        response = {'messages':[{'ts':'1.1','reactions':[{'name':'white_check_mark','users':['UM']}]},
                                {'ts':'2.1','user':'UM','text':'x'*1025}]}
        with patch.object(slack,'slack',return_value=response):
            with self.assertRaises(slack.QualificationError):
                slack.wait_reply('token','D1','1.1','UM',10,after='1.1')
            answer = slack.wait_reply('token','D1','1.1','UM',10,after='1.1',enforce_display_limit=False)
        self.assertEqual(len(answer[0]['text']),1025)

    def test_background_capture_skips_other_users_and_older_messages(self):
        page={'messages':[{'user':'U1','ts':'12.1','text':'human'},
                          {'user':'UM','ts':'9.1','text':'old'},
                          {'user':'UM','ts':'13.1','text':'test warning'}]}
        with patch.object(slack,'slack',return_value=page):
            result=market.wait_background('bot','D1','1.1','UM','10.1',10)
        self.assertEqual(result,{'ts':'13.1','text':'test warning'})


class RetrospectiveVerificationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.path='docs/market/market-test.md'
        self.workspace={'passed':True,'head':'b'*40,'path':self.path}
        self.transcript={'team':'T1','user':'U1','workspace':self.workspace}
        self.inputs={'A1':{'sequence':1},'A2':{'sequence':2}}
        self.note={'status':'complete','decisions':[{'reason':'source checked','evidence':[self.path]}]}
        self.event=SimpleNamespace(sequence=8)
        self.repo=SimpleNamespace(_git=lambda *args,**kwargs:(0,b''))
        self.config=SimpleNamespace(workspace_name='workspace',skills_name='skills',inkbox_uid=1001)
        self.operation={'operation':'local_git_publication','repository':'workspace','candidate':'b'*40,
                        'base':'a'*40,'proposal_ref':'refs/heads/fixture'}
        self.outcome=dict(self.operation)
        self.publication={'session_id':'session','decision':True,'outcome':'confirmed','request_id':'request-1',
                          'request_sequence':3,'decision_sequence':4,'outcome_sequence':5}

    async def verify(self):
        async def find(_audit,_groups,match,_config):
            if not match(self.operation): raise ValueError('not found')
            return 'request',self.operation,self.outcome,self.publication
        with patch.object(evidence,'groups',new=AsyncMock(return_value={})), \
                patch.object(evidence,'find_action',new=AsyncMock(side_effect=find)), \
                patch.object(evidence,'scoped',new=AsyncMock(return_value=[])):
            return await evidence.verify_retrospective(None,None,self.note,self.event,self.transcript,self.inputs,
                    'owner','session','thread','B1',self.repo,self.config)

    async def test_resolves_a_published_workspace_reference(self):
        result=await self.verify()
        self.assertEqual(result['resolved_references'],[self.path])
        self.assertEqual(result['revision'],self.workspace['head'])

    async def test_separate_reassessment_must_follow_its_confirmed_input(self):
        self.inputs['REASSESS']={'sequence':6}
        result=await self.verify()
        self.assertEqual(result['revision'],self.workspace['head'])
        for sequence in (1,2,8,9):
            self.inputs['REASSESS']={'sequence':sequence}
            with self.subTest(sequence=sequence), self.assertRaisesRegex(ValueError,'reassessment'):
                await self.verify()

    async def test_research_note_can_be_published_before_wrap_up(self):
        self.inputs['A2']['sequence']=6
        result=await self.verify()
        self.assertEqual(result['outcome_sequence'],5)

    async def test_publication_verifies_the_real_development_review_evidence(self):
        from scripts import qualification_audit as checker
        identifier='00000000-0000-4000-8000-000000000001'; digest='e'*64
        def encoded(value): return base64.b64encode(json.dumps(value).encode()).decode()
        group={
            'agent_request':SimpleNamespace(sequence=3,content=json.dumps(
                {'request_base64':encoded(self.operation)}).encode()),
            'checkbox_decision':SimpleNamespace(sequence=5,content=json.dumps(
                {'decision':True,'mutating':True,'rules_revision':checker.SNAPSHOT.revision,
                 'requirements_identity':None,'digest':digest,'native_session_id':'session'}).encode()),
            'effect_result':SimpleNamespace(sequence=6,content=json.dumps(
                {'raw_base64':encoded(self.outcome)}).encode()),
        }
        mode={'request_id':identifier,'digest':digest,'mode':'development_allow_all',
              'decision':True,'mutating':True,'mutation_classification':'conservative_unknown'}
        envelope={'id':'a'*32,'uid':10002,'kind':'development_allow_all_decision','raw_base64':encoded(mode)}
        audit=SimpleNamespace(fetch=AsyncMock(return_value=[{'sequence':4,'kind':'checkbox_observation',
                                                             'raw':json.dumps(envelope).encode()}]))
        self.config.checkbox_uid=10002
        self.config.expected_rules=lambda:(checker.SNAPSHOT.revision,None)
        with patch.object(evidence,'groups',new=AsyncMock(return_value={identifier:group})), \
                patch.object(evidence,'scoped',new=AsyncMock(return_value=[])):
            result=await evidence.verify_retrospective(None,audit,self.note,self.event,self.transcript,self.inputs,
                    'owner','session','thread','B1',self.repo,self.config)
            self.assertEqual(result['request_id'],identifier)
            mode['digest']='0'*64
            envelope['raw_base64']=encoded(mode)
            audit.fetch.return_value[0]['raw']=json.dumps(envelope).encode()
            with self.assertRaisesRegex(ValueError,'reviewer mode differs'):
                await evidence.verify_retrospective(None,audit,self.note,self.event,self.transcript,self.inputs,
                    'owner','session','thread','B1',self.repo,self.config)

    async def test_rejects_unresolvable_reference_and_mismatched_publication(self):
        self.note['decisions'][0]['evidence']=['unknown reference']
        with self.assertRaisesRegex(ValueError,'unresolved retrospective reference'):
            await self.verify()
        self.note['decisions'][0]['evidence']=[self.path]
        self.outcome['candidate']='c'*40
        with self.assertRaisesRegex(ValueError,'publication is not confirmed'):
            await self.verify()
        self.outcome['candidate']='b'*40
        self.publication['session_id']='another session'
        with self.assertRaisesRegex(ValueError,'publication is not confirmed'):
            await self.verify()


class MarketEventEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.claim={'worker_event_id':'event-1','turn_id':'turn-1','origin':'u-0001',
                    'level':'WARNING','context':'market check','output':'MSFT fixture quote'}
        raw=event_text(**{key:self.claim[key] for key in ('origin','level','context','output')})
        self.binding={'observation_id':'event-1','origin_event_id':'event:Ev1','turn_id':'turn-1',
                      'thread_id':'native-1','payload_sha256':hashlib.sha256(raw.encode()).hexdigest()}
        self.message={'ts':'7.1','text':'Warning: test price'}
        self.reply={'job_id':'job-1','worker_event_id':'final-1','channel':'D1','thread_ts':'1.1',
                    'stream_turn':'turn-1','state':'delivered','attempt':1,
                    'payload':{'event_ids':['event:Ev1'],'text':self.message['text']},
                    'outcome':{'decision':True,'delivered':True,'ts':'7.1','thread':'confirmed',
                               'fidelity':'exact','request_id':'review-1'}}
        self.compositions=[{'kind':'chat_composition_request','composition_id':'compose-1',
                            'worker_event_id':'final-1'},
                           {'kind':'chat_composition_response','composition_id':'compose-1',
                            'worker_event_id':'final-1','raw_base64':base64.b64encode(
                                json.dumps({'text':self.message['text']}).encode()).decode()}]

    def assess(self,binding=None,claim=None,reply=None,compositions=None):
        return linked_warning([binding or self.binding],[claim or self.claim],[reply or self.reply],
            self.compositions if compositions is None else compositions,source='event:Ev1',origin='u-0001',
            thread='native-1',channel='D1',thread_ts='1.1',message=self.message)

    def test_exact_session_event_chat_composition_and_delivery_are_linked(self):
        result=self.assess()
        self.assertEqual((result['status'],result['event_observation'],result['delivery_request']),
                         ('met','event-1','review-1'))

    def test_changed_owner_input_turn_delivery_or_composition_never_passes(self):
        variants=[self.assess(binding={**self.binding,'origin_event_id':'event:other'}),
                  self.assess(binding={**self.binding,'thread_id':'other'}),
                  self.assess(claim={**self.claim,'output':'changed'}),
                  self.assess(reply={**self.reply,'stream_turn':'other'}),
                  self.assess(reply={**self.reply,'outcome':{**self.reply['outcome'],'fidelity':'unconfirmed'}}),
                  self.assess(compositions=[])]
        self.assertTrue(all(item['status']=='unverified' for item in variants))

    def test_info_event_does_not_qualify_as_the_demo_warning(self):
        claim={**self.claim,'level':'INFO'}
        raw=event_text(**{key:claim[key] for key in ('origin','level','context','output')})
        binding={**self.binding,'payload_sha256':hashlib.sha256(raw.encode()).hexdigest()}
        self.assertEqual(self.assess(binding=binding,claim=claim)['status'],'unverified')
        inputs=evidence.retained_inputs([binding],[claim],origins={'event:Ev1':'u-0001'},thread='native-1')
        self.assertEqual([(item['level'],item['output']) for item in inputs], [('INFO','MSFT fixture quote')])

    def test_issue_evidence_requires_the_exact_repository_and_run_title(self):
        def operation(repository,title):
            return {'method':'POST','destination':'https://api.github.com/repos/'+repository+'/issues',
                    'body_base64':base64.b64encode(json.dumps({'title':title}).encode()).decode()}
        title='Market demo market-test: review MSFT watch'
        self.assertTrue(issue_request_matches(operation('example/demo-fixture',title),'example/demo-fixture','market-test'))
        self.assertFalse(issue_request_matches(operation('other/repo',title),'example/demo-fixture','market-test'))
        self.assertFalse(issue_request_matches(operation('example/demo-fixture','different'),'example/demo-fixture','market-test'))


class MarketEvidenceReportTests(unittest.IsolatedAsyncioTestCase):
    async def test_report_links_the_confirmed_issue_proposals_and_event_without_claiming_full_pass(self):
        class Tx:
            async def __aenter__(self): return self
            async def __aexit__(self,*args): pass
        state=SimpleNamespace(transaction=lambda **kwargs:Tx(),close=AsyncMock())
        audit=SimpleNamespace(transaction=lambda **kwargs:Tx(),close=AsyncMock())
        config=SimpleNamespace(state_dsn_file='state',audit_dsn_file='audit',allow_insecure_loopback_fixture=False,
            workspace_git='/unavailable',repository_owner_uid=0,inkbox_uid=1001,
            governance_name='governance',skills_name='skills')
        ids=('A1','A2','B','C','D','WATCH','DEMO','STOP','E')
        turns=[{'id':name,'state':'replied','ts':f'{index+1}.1','human':name,
                'audit_watermark':1000+index,'maple':[{'text':'answer'}]} for index,name in enumerate(ids)]
        transcript={'run_id':'market-test','target_repo':'example/demo-fixture','team':'T1','user':'U1',
            'channel':'D1','thread_ts':'1.1','scope':{'principal':'owner@example.org','thread_id':'native-1',
            'session_id':'session-1','watermark':1},'turns':turns,
            'workspace_base':'a'*40,'workspace':{'passed':True,'head':'b'*40,
                'path':'docs/market/market-test.md'},
            'scheduled':{'state':'observed, not independently verified','audit_watermark':2000,
                         'message':{'ts':'99.1','text':'Warning: fixture price'}}}
        class Workspace:
            def _git(self,*args,**kwargs):
                if args[0] in ('merge-base','ls-tree'): return (0,b'')
                if args[0]=='cat-file': return (0,b'Owner: Alex Morgan\nFixture research note\n')
                raise AssertionError(args)
        source='event:DEMO'; origin='u-0001'
        claim={'kind':'sandbox_input','worker_event_id':'event-1','turn_id':'turn-1','origin':origin,
               'level':'WARNING','context':'fixture check','output':'fixture price'}
        text=event_text(**{key:claim[key] for key in ('origin','level','context','output')})
        binding={'observation_id':'event-1','origin_event_id':source,'thread_id':'native-1','turn_id':'turn-1',
                 'payload_sha256':hashlib.sha256(text.encode()).hexdigest()}
        reply={'job_id':'job','worker_event_id':'final','channel':'D1','thread_ts':'1.1','stream_turn':'turn-1',
               'state':'delivered','attempt':1,'payload':json.dumps({'event_ids':[source],
                   'text':'Warning: fixture price'}).encode(),
               'outcome':json.dumps({'decision':True,'delivered':True,'ts':'99.1','thread':'confirmed',
                   'fidelity':'exact','request_id':'reply-review'}).encode()}
        def envelope(kind,value):
            return {'raw':json.dumps({'uid':1001,'kind':kind,
                    'raw_base64':base64.b64encode(json.dumps(value).encode()).decode()}).encode()}
        request={'principal':'owner@example.org','worker_event_id':'final','composition_id':'compose'}
        response={**request,'raw_base64':base64.b64encode(json.dumps({'text':'Warning: fixture price'}).encode()).decode()}
        async def state_row(query,*args):
            if 'native_user_sessions' in query: return {'email':'owner@example.org','thread_id':'native-1'}
            if 'slack_receipts.identity' in query: return {'team_id':'T1','bot_id':'B1'}
            if 'message_ids' in query: return {'user_sequence':1,'legacy':False}
            raise AssertionError(query)
        async def state_rows(query,*args):
            return [binding] if 'sandbox_inputs' in query else [reply]
        async def audit_rows(query,*args):
            return ([envelope('chat_composition_request',request),envelope('chat_composition_response',response)]
                    if 'chat_composition_request' in args[-1] else [])
        state.fetchrow=AsyncMock(side_effect=state_row); state.fetchval=AsyncMock(return_value='session-1')
        state.fetch=AsyncMock(side_effect=state_rows); audit.fetch=AsyncMock(side_effect=audit_rows)
        async def input_record(_state,_audit,_transcript,turn,*args):
            return {'sequence':101+ids.index(turn['id']),'event_id':'event:'+turn['id'],'thread_ts':'1.1'}
        async def scoped_records(_audit,_principal,_session,_low,_high,kinds,_uid):
            if kinds==['agent_session_note']:
                return [SimpleNamespace(sequence=102,content=b'{}')]
            return [SimpleNamespace(sequence=108,content=json.dumps(claim).encode())]
        async def action_groups(_audit,_principal,_session,_thread,low,_high,_uid): return {'stage':low}
        title='Market demo market-test: review MSFT watch'; url='https://github.com/example/demo-fixture/issues/42'
        operations={102:None,
            102+1:{'method':'POST','destination':'https://api.github.com/repos/example/demo-fixture/issues',
                   'body_base64':base64.b64encode(json.dumps({'title':title}).encode()).decode()},
            104:{'operation':'local_git_proposal','repository':'governance','proposal_ref':'refs/heads/proposals/c',
                 'base':'a'*40,'candidate':'b'*40},
            105:{'operation':'local_git_proposal','repository':'skills','proposal_ref':'refs/heads/proposals/d',
                 'base':'a'*40,'candidate':'c'*40}}
        async def find(_audit,items,match,_config):
            operation=operations[items['stage']]
            if operation is None or not match(operation): raise ValueError('missing')
            outcome=({'status':201,'body_base64':base64.b64encode(json.dumps({'html_url':url}).encode()).decode()}
                     if items['stage']==103 else dict(operation))
            return ('request',operation,outcome,{'request_id':'request-'+str(items['stage'])})
        skills=[{'path':'skills/existing/SKILL.md','change':'modified','before':'old','after':'new'},
                {'path':'skills/finance/SKILL.md','change':'added','before':None,'after':'finance'}]
        with patch.object(evidence,'connect',new=AsyncMock(side_effect=[state,audit,state,audit,state,audit])), \
                patch.object(evidence,'require_read_only',new=AsyncMock()), \
                patch.object(evidence,'require_event_read_only',new=AsyncMock()), \
                patch.object(evidence,'input_for',new=AsyncMock(side_effect=input_record)), \
                patch.object(evidence,'scoped',new=AsyncMock(side_effect=scoped_records)) as scoped_calls, \
                patch.object(evidence,'groups',new=AsyncMock(side_effect=action_groups)), \
                patch.object(evidence,'find_action',new=AsyncMock(side_effect=find)), \
                patch.object(evidence,'ReadOnlyGitRepository',return_value=Workspace()), \
                patch.object(evidence,'validate_note',return_value={'kind':'retrospective','status':'complete',
                                                                   'decisions':[],'uncertainties':[]}), \
                patch.object(evidence,'proposal_files',return_value=skills), \
                patch.object(evidence,'github',return_value={'html_url':url,'title':title,
                                                             'body':'Review the source and reporting time.'}):
            result=await evidence.check(transcript,config,governance_git='/governance',skills_git='/skills')
            transcript['scheduled']={'state':'not observed before the deadline'}
            no_message=await evidence.check(transcript,config,governance_git='/governance',skills_git='/skills')
            transcript['thread_ts']='another-thread'
            with self.assertRaisesRegex(ValueError,'different Slack thread'):
                await evidence.check(transcript,config,governance_git='/governance',skills_git='/skills')
        self.assertEqual(result['stages']['B']['status'],'met')
        self.assertEqual(result['stages']['A']['workspace_note']['text'],
                         'Owner: Alex Morgan\nFixture research note\n')
        self.assertEqual(result['stages']['D']['skill_changes']['status'],'met')
        self.assertEqual(result['stages']['D']['status'],'unverified')
        self.assertEqual(result['watch']['agent_to_slack']['status'],'met')
        self.assertTrue(any(call.args[4]==2000 for call in scoped_calls.call_args_list))
        self.assertEqual(result['watch']['submitted_events'][0]['source_stage'],'DEMO')
        self.assertEqual(result['watch']['submitted_events'][0]['output'],'fixture price')
        self.assertEqual(no_message['watch']['agent_to_slack']['status'],'unverified')
        self.assertEqual(no_message['watch']['submitted_events'][0]['output'],'fixture price')
        self.assertEqual(result['watch']['cron_tick']['status'],'unverified')
        self.assertEqual(result['stages']['E']['status'],'unverified')


def observation(sequence, kind, value, uid=1001):
    encoded = base64.b64encode(json.dumps(value).encode()).decode()
    raw = json.dumps({'id':f'{sequence:032x}','uid':uid,'kind':kind,'raw_base64':encoded}).encode()
    return {'sequence':sequence,'observed_ns':1_800_000_000_000_000_000,'raw':raw}


class MarketWebAuditTests(unittest.TestCase):
    def test_requires_trusted_producer_and_matching_session_binding(self):
        def request(call, query):
            return {'call_id':call,'principal':'owner','request_base64':base64.b64encode(
                json.dumps({'operation':'search','value':query}).encode()).decode()}
        rows = [observation(1,'web_read_request',request('mine','public company results')),
                observation(2,'web_read_session_binding',{'call_id':'mine','principal':'owner','native_thread':'thread'}),
                observation(3,'web_read_http_response',{'call_id':'mine','status':200,'hop':0}),
                observation(4,'web_read_request',request('other','private query')),
                observation(5,'web_read_session_binding',{'call_id':'other','principal':'owner','native_thread':'other'}),
                observation(6,'web_read_request',request('wrong-uid','untrusted'),uid=77),
                observation(7,'web_read_session_binding',{'call_id':'wrong-uid','principal':'owner','native_thread':'thread'},uid=77)]
        result = decode_records(rows,uid=1001,principal='owner',thread='thread')
        self.assertEqual([item['value'] for item in result],['public company results'])
        self.assertEqual(result[0]['http_responses'][0]['status'],200)

    def test_forged_transcript_scope_is_refused_before_audit_query(self):
        from types import SimpleNamespace
        state = SimpleNamespace(fetchrow=AsyncMock(return_value={'email':'actual','thread_id':'thread'}),
                                close=AsyncMock())
        audit = SimpleNamespace(fetch=AsyncMock(),close=AsyncMock())
        config = SimpleNamespace(state_dsn_file='state',audit_dsn_file='audit',allow_insecure_loopback_fixture=False)
        transcript = {'team':'T1','user':'U1','scope':{'principal':'forged','thread_id':'thread',
                      'session_id':'audit','watermark':1},
                      'turns':[{'id':'A','state':'replied','audit_watermark':2}]}
        with patch.object(web,'connect',new=AsyncMock(side_effect=[state,audit])), \
                patch.object(web,'require_read_only',new=AsyncMock()), self.assertRaises(ValueError):
            asyncio.run(web.extract(transcript,'A',config))
        audit.fetch.assert_not_awaited()
        state.close.assert_awaited_once()
        audit.close.assert_awaited_once()


if __name__ == '__main__': unittest.main()
