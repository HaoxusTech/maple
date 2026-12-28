"""Question interactions recover without replaying expired or uncertain effects."""

import asyncio
from copy import copy
import json
import time
import unittest

from maple.slack_question_supervision import SlackQuestionSupervisor, trigger_deadline
from maple.slack_question_submission import QuestionRejected
from test_slack_question_click import ClickTest


class SupervisorTest(ClickTest):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        outer=self
        class Answer:
            audit=outer.audit; receipts=outer.receipts; principal='owner@example.org'; team_id='T1'; bot_id='B1'
            calls=0
            async def submit(_,row):
                _.calls+=1
                if _.calls==1: raise ValueError('view binding not yet available')
                attempt=outer.receipts.begin_interaction(row[1])
                outer.receipts.finish_interaction(row[1],attempt,confirmed=True)
                return {'status':'confirmed'}
        self.answer=Answer()
        self.answer.verify=self.verify
        self.supervisor=SlackQuestionSupervisor(self.receipts,self.click,self.answer,self.audit,
            principal='owner@example.org',team_id='T1',bot_id='B1',retry_delay=.01)

    async def test_expired_click_is_retired_without_opening_or_replaying(self):
        row=self.retain()
        await self.supervisor.scan(); await self.supervisor.scan()
        self.assertEqual(self.calls,[]); self.assertEqual(self.receipts.pending_interactions(),[])
        self.assertEqual(self.receipts.question_outcome(row[1])['status'],'expired')
        self.assertTrue(any(kind=='slack_question_trigger_expired' for kind,_ in self.raw_audit.rows))

    async def test_another_users_expired_click_stays_available_to_its_owner(self):
        self.verify.actor='other@example.org'
        row=self.retain(user='U2')
        await self.supervisor.scan()
        self.assertEqual(self.receipts.pending_interactions()[0][1],row[1])
        self.assertIsNone(self.receipts.question_outcome(row[1]))
        identity=copy(self.verify); identity.principal=identity.actor='other@example.org'
        click=copy(self.click); click.principal='other@example.org'; click.verify=identity
        answer=copy(self.answer); answer.principal='other@example.org'; answer.verify=identity
        owner=SlackQuestionSupervisor(self.receipts,click,answer,self.audit,
            principal='other@example.org',team_id='T1',bot_id='B1',retry_delay=.01)
        await owner.scan()
        self.assertEqual(self.receipts.pending_interactions(),[])
        self.assertEqual(self.receipts.question_outcome(row[1])['status'],'expired')

    async def test_another_users_rejected_submission_stays_available_to_its_owner(self):
        async def reject(row): raise QuestionRejected('Submitted view differs from the confirmed question')
        self.answer.submit=reject; self.verify.actor='other@example.org'
        frame={'type':'interactive','envelope_id':'E3','payload':{'type':'view_submission',
            'team':{'id':'T1'},'user':{'id':'U2'},'view':{'id':'V2','callback_id':'native_answers'}}}
        self.receipts.ingest(json.dumps(frame).encode(),team_id='T1',bot_id='B1')
        await self.supervisor.scan()
        self.assertEqual(self.receipts.pending_interactions()[0][1],'interaction:view:V2')
        self.assertIsNone(self.receipts.question_outcome('interaction:view:V2'))
        identity=copy(self.verify); identity.principal=identity.actor='other@example.org'
        click=copy(self.click); click.principal='other@example.org'; click.verify=identity
        answer=copy(self.answer); answer.principal='other@example.org'; answer.verify=identity
        owner=SlackQuestionSupervisor(self.receipts,click,answer,self.audit,
            principal='other@example.org',team_id='T1',bot_id='B1',retry_delay=.01)
        await owner.scan()
        self.assertEqual(self.receipts.question_outcome('interaction:view:V2')['status'],'rejected')

    async def test_identity_outage_leaves_expired_click_retryable(self):
        row=self.retain()
        async def unavailable(interaction): raise OSError('identity fixture unavailable')
        self.click.verify=self.answer.verify=unavailable
        await self.supervisor.scan()
        self.assertEqual(self.receipts.pending_interactions()[0][1],row[1])
        self.assertIsNone(self.receipts.question_outcome(row[1]))
        self.click.verify=self.answer.verify=self.verify
        await asyncio.sleep(.02); await self.supervisor.scan()
        self.assertEqual(self.receipts.question_outcome(row[1])['status'],'expired')

    async def test_submission_waits_for_binding_then_retries(self):
        frame={'type':'interactive','envelope_id':'E3','payload':{'type':'view_submission',
            'team':{'id':'T1'},'user':{'id':'U1'},'view':{'id':'V1','callback_id':'native_answers'}}}
        self.receipts.ingest(json.dumps(frame).encode(),team_id='T1',bot_id='B1')
        await self.supervisor.scan()
        self.assertEqual(self.answer.calls,1); self.assertEqual(self.receipts.pending_interactions()[0][2],'received')
        await asyncio.sleep(.02); await self.supervisor.scan()
        self.assertEqual(self.answer.calls,2); self.assertEqual(self.receipts.pending_interactions(),[])

    async def test_permanently_invalid_submission_is_audited_and_retired(self):
        frame={'type':'interactive','envelope_id':'E3','payload':{'type':'view_submission',
            'team':{'id':'T1'},'user':{'id':'U1'},'view':{'id':'V1','callback_id':'native_answers'}}}
        self.receipts.ingest(json.dumps(frame).encode(),team_id='T1',bot_id='B1')
        async def reject(row): raise QuestionRejected('Submitted view differs from the confirmed question')
        self.answer.submit=reject
        await self.supervisor.scan()
        self.assertEqual(self.receipts.pending_interactions(),[])
        self.assertEqual(self.receipts.question_outcome('interaction:view:V1')['status'],'rejected')
        decisions=[item for kind,item in self.raw_audit.rows if kind=='slack_question_submission_rejected']
        self.assertEqual(decisions[0]['reason'],'Submitted view differs from the confirmed question')

    async def test_uncertain_interaction_is_never_replayed(self):
        row=self.retain(); attempt=self.receipts.begin_interaction(row[1])
        self.receipts.finish_interaction(row[1],attempt,confirmed=False)
        await self.supervisor.scan()
        self.assertEqual(self.calls,[]); self.assertEqual(self.receipts.pending_interactions()[0][2],'uncertain')

    async def test_cancellation_during_retirement_cleanup_is_not_lost(self):
        row=self.retain(); entered=asyncio.Event()
        def fail(*args,**kwargs): raise OSError('fixture outcome unavailable')
        async def blocked(*args,**kwargs):
            entered.set()
            await asyncio.Event().wait()
        self.receipts.finish_question_outcome=fail
        self.receipts.finish_interaction=blocked
        task=asyncio.create_task(self.supervisor.retire(row,'slack_question_trigger_expired'))
        await asyncio.wait_for(entered.wait(),2)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError): await task
        self.receipts.close(); self.receipts=type(self.receipts)(self.root/'receipts')
        self.assertEqual(self.receipts.pending_interactions()[0][2:4],('uncertain',1))
        self.assertEqual(self.calls,[])

    async def test_blocked_answer_does_not_block_a_later_click(self):
        started=asyncio.Event()
        async def blocked(row):
            started.set()
            await asyncio.Event().wait()
        self.answer.submit=blocked
        frame={'type':'interactive','envelope_id':'E3','payload':{'type':'view_submission',
            'team':{'id':'T1'},'user':{'id':'U1'},'view':{'id':'V1','callback_id':'native_answers'}}}
        self.receipts.ingest(json.dumps(frame).encode(),team_id='T1',bot_id='B1')
        task=asyncio.create_task(self.supervisor.run())
        try:
            await asyncio.wait_for(started.wait(),2)
            click={'type':'interactive','envelope_id':'E2','payload':{'type':'block_actions',
                'team':{'id':'T1'},'user':{'id':'U1'},'trigger_id':'trigger.fixture',
                'channel':{'id':'D1'},'message':{'ts':'456.78','thread_ts':'123.45'},
                'actions':[{'type':'button','action_id':'native_question','value':'prompt-1',
                            'action_ts':str(time.time())}]}}
            self.receipts.ingest(json.dumps(click).encode(),team_id='T1',bot_id='B1')
            async with asyncio.timeout(2):
                while self.receipts.question_view('V1') is None:
                    if task.done(): await task
                    await asyncio.sleep(.01)
            self.assertEqual(len(self.calls),1)
        finally:
            task.cancel(); await asyncio.gather(task,return_exceptions=True)

    def test_trigger_deadline_bounds_and_rejects_invalid_timestamps(self):
        def raw(ts): return json.dumps({'payload':{'actions':[{'action_ts':ts}]}}).encode()
        now=time.time(); mono=time.monotonic()
        self.assertAlmostEqual(trigger_deadline(raw(str(now)),now_wall=now,now_mono=mono),mono+2.5,places=5)
        self.assertAlmostEqual(trigger_deadline(raw(str(now+100)),now_wall=now,now_mono=mono),mono+2.5,places=5)
        self.assertIsNone(trigger_deadline(raw(str(now-3)),now_wall=now,now_mono=mono))
        self.assertIsNone(trigger_deadline(raw('nan'),now_wall=now,now_mono=mono))


if __name__=='__main__': unittest.main()
