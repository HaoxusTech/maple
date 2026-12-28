"""Slack modal answers must match a confirmed view, actor and native question."""

import json
import unittest

from maple.slack_ingress import InvalidIngress
from maple.slack_question import question_content, question_view_digest
from maple.slack_question_submission import QuestionRejected, resolve_question_submission
from test_slack_question_action import ActionTest


class SubmissionTest(ActionTest):
    async def make_submission(self,*,user='U1',view_id='V1',value='chosen answer'):
        row=self.retain(); attempt=self.receipts.begin_interaction(row[1])
        view=question_content(self.event['event'],'prompt-1')['view']
        self.receipts.confirm_interaction_view(row[1],attempt,view_id='V1',worker_event_id='prompt-1',
            principal='owner@example.org',user_id='U1',team_id='T1',bot_id='B1',channel='D1',
            thread_ts='123.45',message_ts='456.78',request_id='review-1',view_sha256=question_view_digest(view))
        submitted=json.loads(json.dumps(view)); submitted.update(id=view_id,team_id='T1',state={'values':{
            '0':{'answer':{'type':'plain_text_input','value':value}}}})
        frame={'type':'interactive','envelope_id':'E3','payload':{'type':'view_submission',
            'team':{'id':'T1'},'user':{'id':user},'view':submitted}}
        self.receipts.ingest(json.dumps(frame).encode(),team_id='T1',bot_id='B1')
        return self.receipts.pending_interactions()[0]

    async def resolve_submission(self,row):
        return await resolve_question_submission(row,self.receipts,self.inbox,self.outbox,self.verify,self.audit,
                                                 principal='owner@example.org',team_id='T1',bot_id='B1')

    async def test_verified_submission_maps_to_the_exact_native_answer(self):
        result=await self.resolve_submission(await self.make_submission())
        self.assertEqual(result.answers,{'answers':{'q1':{'answers':['chosen answer']}}})
        self.assertEqual(result.token,'a'*32)
        self.assertNotIn('chosen answer',repr(result)); self.assertNotIn('a'*32,repr(result))
        self.assertEqual(self.raw_audit.rows[-1][0],'slack_question_submission_resolved')

    async def test_submission_can_arrive_before_its_view_binding(self):
        click=self.retain(); attempt=self.receipts.begin_interaction(click[1])
        view=question_content(self.event['event'],'prompt-1')['view']
        submitted=json.loads(json.dumps(view)); submitted.update(id='V1',team_id='T1',state={'values':{
            '0':{'answer':{'type':'plain_text_input','value':'chosen answer'}}}})
        frame={'type':'interactive','envelope_id':'E3','payload':{'type':'view_submission',
            'team':{'id':'T1'},'user':{'id':'U1'},'view':submitted}}
        self.receipts.ingest(json.dumps(frame).encode(),team_id='T1',bot_id='B1')
        row=self.receipts.pending_interactions()[0]
        with self.assertRaises(ValueError) as missing: await self.resolve_submission(row)
        self.assertNotIsInstance(missing.exception,QuestionRejected)
        self.receipts.confirm_interaction_view(click[1],attempt,view_id='V1',worker_event_id='prompt-1',
            principal='owner@example.org',user_id='U1',team_id='T1',bot_id='B1',channel='D1',
            thread_ts='123.45',message_ts='456.78',request_id='review-1',view_sha256=question_view_digest(view))
        result=await self.resolve_submission(row)
        self.assertEqual(result.answers['answers']['q1']['answers'],['chosen answer'])

    async def test_invalid_binding_lookup_remains_retryable(self):
        row=await self.make_submission()
        self.receipts.question_view=lambda view_id: {}
        with self.assertRaises(ValueError) as invalid: await self.resolve_submission(row)
        self.assertNotIsInstance(invalid.exception,QuestionRejected)

    async def test_wrong_actor_and_expired_or_unconfirmed_question_are_refused(self):
        row=await self.make_submission()
        self.verify.actor='other@example.org'
        with self.assertRaises(InvalidIngress): await self.resolve_submission(row)
        self.verify.actor='owner@example.org'; self.inbox.complete=None
        with self.assertRaises(ValueError): await self.resolve_submission(row)
        self.inbox.complete=True
        with self.assertRaises(QuestionRejected): await self.resolve_submission(row)
        self.inbox.complete=False; self.outbox.allowed=False
        with self.assertRaises(ValueError): await self.resolve_submission(row)

    async def test_wrong_view_actor_is_refused(self):
        row=await self.make_submission(user='U2')
        with self.assertRaises(QuestionRejected): await self.resolve_submission(row)

    async def test_blank_answer_is_refused(self):
        row=await self.make_submission(value='')
        with self.assertRaises(QuestionRejected): await self.resolve_submission(row)

    async def test_changed_formatter_output_does_not_accept_an_old_view(self):
        row=await self.make_submission()
        self.event['event']['prompt']['params']['questions'][0]['question']='changed later'
        with self.assertRaises(ValueError): await self.resolve_submission(row)

    async def test_changed_submitted_view_is_not_mapped_to_the_original_question(self):
        row=await self.make_submission()
        frame=json.loads(row[4]); frame['payload']['view']['blocks'][0]['text']['text']='different question'
        self.receipts.close(); self.receipts=type(self.receipts)(self.root/'altered-receipts')
        request=self.receipts.ingest(self.raw,team_id='T1',bot_id='B1')
        attempt=self.receipts.begin(request.event_id)
        self.receipts.confirm_bound(request.event_id,attempt,principal='owner@example.org',
                                    correlation='fixture',result={'turnId':'turn-1'})
        click=self.retain(); attempt=self.receipts.begin_interaction(click[1])
        view=question_content(self.event['event'],'prompt-1')['view']
        self.receipts.confirm_interaction_view(click[1],attempt,view_id='V1',worker_event_id='prompt-1',
            principal='owner@example.org',user_id='U1',team_id='T1',bot_id='B1',channel='D1',
            thread_ts='123.45',message_ts='456.78',request_id='review-1',view_sha256=question_view_digest(view))
        self.receipts.ingest(json.dumps(frame).encode(),team_id='T1',bot_id='B1')
        with self.assertRaises(QuestionRejected): await self.resolve_submission(self.receipts.pending_interactions()[0])

    async def test_changed_later_modal_section_is_rejected(self):
        self.event['event']['prompt']['params']['questions'][0]['question']='x'*2000+'\n'+'y'*2000
        row=await self.make_submission()
        frame=json.loads(row[4]); frame['payload']['view']['blocks'][1]['text']['text']='omitted'
        self.receipts.close(); self.receipts=type(self.receipts)(self.root/'altered-long-receipts')
        request=self.receipts.ingest(self.raw,team_id='T1',bot_id='B1')
        attempt=self.receipts.begin(request.event_id)
        self.receipts.confirm_bound(request.event_id,attempt,principal='owner@example.org',
                                    correlation='fixture',result={'turnId':'turn-1'})
        click=self.retain(); attempt=self.receipts.begin_interaction(click[1])
        view=question_content(self.event['event'],'prompt-1')['view']
        self.receipts.confirm_interaction_view(click[1],attempt,view_id='V1',worker_event_id='prompt-1',
            principal='owner@example.org',user_id='U1',team_id='T1',bot_id='B1',channel='D1',
            thread_ts='123.45',message_ts='456.78',request_id='review-1',view_sha256=question_view_digest(view))
        self.receipts.ingest(json.dumps(frame).encode(),team_id='T1',bot_id='B1')
        with self.assertRaises(QuestionRejected): await self.resolve_submission(self.receipts.pending_interactions()[0])

    async def test_submission_cannot_be_resolved_after_claim(self):
        row=await self.make_submission(); self.receipts.begin_interaction(row[1])
        with self.assertRaises(ValueError): await self.resolve_submission(row)

    async def test_before_effect_deferral_can_be_resolved_again(self):
        row=await self.make_submission(); attempt=self.receipts.begin_interaction(row[1])
        self.receipts.defer_interaction(row[1],attempt)
        retried=self.receipts.pending_interactions()[0]
        self.assertEqual(retried[3],1)
        result=await self.resolve_submission(retried)
        self.assertEqual(result.answers['answers']['q1']['answers'],['chosen answer'])
