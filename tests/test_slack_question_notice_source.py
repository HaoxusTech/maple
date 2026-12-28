"""Question notices resolve only to the original verified Slack thread."""

import json

from maple.slack_ingress import InvalidIngress
from maple.slack_question import question_content, question_view_digest
from maple.slack_question_notice_source import resolve_question_notice
from test_slack_question_submission import SubmissionTest


class NoticeSourceTest(SubmissionTest):
    async def resolve_notice(self):
        row=self.receipts.pending_question_notices()[0]
        return await resolve_question_notice(row,self.receipts,self.inbox,self.outbox,self.verify,self.audit,
                                              principal='owner@example.org',team_id='T1',bot_id='B1')

    async def test_expired_click_notice_resolves_to_confirmed_original_thread(self):
        row=self.retain(); attempt=self.receipts.begin_interaction(row[1])
        self.receipts.finish_question_outcome(row[1],attempt,status='expired',reason='detailed trigger failure')
        notice=await self.resolve_notice()
        self.assertEqual((notice.status,notice.reason,notice.worker_event_id),('expired','detailed trigger failure','prompt-1'))
        self.assertEqual((notice.request.channel_id,notice.request.thread_ts),('D1','123.45'))
        self.assertEqual(notice.event_ids,('event:one',)); self.assertNotIn('detailed trigger failure',repr(notice))

    async def test_rejected_submission_notice_uses_confirmed_view_binding(self):
        row=await self.make_submission(); attempt=self.receipts.begin_interaction(row[1])
        self.receipts.finish_question_outcome(row[1],attempt,status='rejected',reason='invalid answer')
        notice=await self.resolve_notice()
        self.assertEqual((notice.status,notice.request.user_id,notice.request.thread_ts),('rejected','U1','123.45'))

    async def test_altered_modal_metadata_cannot_redirect_a_rejection_notice(self):
        click=self.retain(); attempt=self.receipts.begin_interaction(click[1])
        view=question_content(self.event['event'],'prompt-1')['view']
        self.receipts.confirm_interaction_view(click[1],attempt,view_id='V1',worker_event_id='prompt-1',
            principal='owner@example.org',user_id='U1',team_id='T1',bot_id='B1',channel='D1',
            thread_ts='123.45',message_ts='456.78',request_id='review-1',view_sha256=question_view_digest(view))
        submitted=json.loads(json.dumps(view)); submitted.update(id='V1',team_id='T1',private_metadata='other-event',
            state={'values':{'0':{'answer':{'type':'plain_text_input','value':'A'}}}})
        frame={'type':'interactive','envelope_id':'E3','payload':{'type':'view_submission',
            'team':{'id':'T1'},'user':{'id':'U1'},'view':submitted}}
        self.receipts.ingest(json.dumps(frame).encode(),team_id='T1',bot_id='B1')
        row=self.receipts.pending_interactions()[0]; attempt=self.receipts.begin_interaction(row[1])
        self.receipts.finish_question_outcome(row[1],attempt,status='rejected',reason='incorrect metadata')
        notice=await self.resolve_notice()
        self.assertEqual((notice.worker_event_id,notice.request.thread_ts),('prompt-1','123.45'))

    async def test_notice_does_not_target_an_unconfirmed_post_or_wrong_actor(self):
        row=self.retain(); attempt=self.receipts.begin_interaction(row[1])
        self.receipts.finish_question_outcome(row[1],attempt,status='expired',reason='expired')
        self.outbox.allowed=False
        with self.assertRaises(ValueError): await self.resolve_notice()
        self.outbox.allowed=True; self.verify.actor='other@example.org'
        with self.assertRaises(InvalidIngress): await self.resolve_notice()

    async def test_claimed_notice_cannot_be_resolved_as_pending(self):
        row=self.retain(); attempt=self.receipts.begin_interaction(row[1])
        self.receipts.finish_question_outcome(row[1],attempt,status='expired',reason='expired')
        pending=self.receipts.pending_question_notices()[0]
        self.receipts.begin_question_notice(row[1])
        with self.assertRaises(ValueError):
            await resolve_question_notice(pending,self.receipts,self.inbox,self.outbox,self.verify,self.audit,
                                          principal='owner@example.org',team_id='T1',bot_id='B1')
