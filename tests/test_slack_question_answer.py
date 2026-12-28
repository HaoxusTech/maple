"""Native question answers are claimed once and uncertainty is fenced."""

import asyncio

from maple.agent import ControlRefused, InputDeferred, UncertainDelivery
from maple.slack_question_answer import SlackQuestionAnswer
from maple.slack_question_submission import QuestionRejected
from maple.worker_transport import WorkerClient, WorkerServer
from test_slack_question_submission import SubmissionTest


class AnswerTest(SubmissionTest):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        class Worker:
            audit=self.audit; mode='success'
            def __init__(_): _.calls=[]
            async def answer(_,token,answers,correlation):
                _.calls.append((token,answers,correlation))
                if _.mode=='defer': raise InputDeferred('Terminal is attached; input was not attempted.')
                if _.mode=='refuse': raise ControlRefused('Question is stale.')
                if _.mode=='uncertain': raise UncertainDelivery('Native answer resolution is uncertain.')
                if _.mode=='audit_failure': self.raw_audit.fail=True
                return 'Native question answered.'
        self.worker=Worker()
        self.sender=SlackQuestionAnswer(self.receipts,self.inbox,self.outbox,self.verify,self.worker,self.audit,
            principal='owner@example.org',team_id='T1',bot_id='B1')

    async def test_retired_git_review_answer_is_rejected_before_worker_input(self):
        row=await self.make_submission()
        self.event['event']['prompt']['params']['questions'][0]['id']='maple_local_git_review'
        with self.assertRaises(QuestionRejected):
            await self.sender.submit(row)
        self.assertEqual(self.worker.calls,[])

    async def test_verified_answer_is_submitted_once_and_confirmed(self):
        row=await self.make_submission()
        result=await self.sender.submit(row)
        self.assertEqual(result['status'],'confirmed')
        self.assertEqual(self.worker.calls[0][:2],('a'*32,{'answers':{'q1':{'answers':['chosen answer']}}}))
        self.assertEqual(self.receipts.pending_interactions(),[])
        with self.assertRaises(ValueError): await self.sender.submit(row)
        self.assertEqual(len(self.worker.calls),1)

    async def test_before_effect_deferral_can_retry_but_uncertainty_cannot(self):
        row=await self.make_submission(); self.worker.mode='defer'
        self.assertEqual((await self.sender.submit(row))['status'],'deferred')
        retry=self.receipts.pending_interactions()[0]
        self.assertEqual(retry[2:4],('received',1))
        self.worker.mode='uncertain'
        with self.assertRaises(UncertainDelivery): await self.sender.submit(retry)
        uncertain=self.receipts.pending_interactions()[0]
        self.assertEqual(uncertain[2:4],('uncertain',2))
        outcome=self.receipts.question_outcome(uncertain[1])
        self.assertEqual(outcome['status'],'uncertain')
        self.assertIn('before retrying',outcome['reason'])
        self.assertEqual(self.receipts.pending_question_notices()[0]['interaction_id'],uncertain[1])
        with self.assertRaises(ValueError): await self.sender.submit(uncertain)
        self.assertEqual(len(self.worker.calls),2)

    async def test_stale_question_refusal_is_terminal(self):
        row=await self.make_submission(); self.worker.mode='refuse'
        result=await self.sender.submit(row)
        self.assertEqual(result,{'status':'refused','reason':'Question is stale.'})
        self.assertEqual(self.receipts.pending_interactions(),[])
        self.assertEqual(self.receipts.question_outcome(row[1])['reason'],'Question is stale.')

    async def test_audit_failure_after_native_answer_leaves_uncertainty(self):
        row=await self.make_submission(); self.worker.mode='audit_failure'
        with self.assertRaises(OSError): await self.sender.submit(row)
        self.assertTrue(self.audit.failed)
        self.assertEqual(self.receipts.pending_interactions()[0][2:4],('uncertain',1))

    async def test_cancellation_during_uncertainty_cleanup_is_not_lost(self):
        row=await self.make_submission(); self.worker.mode='uncertain'
        entered=asyncio.Event()
        async def blocked(*args,**kwargs):
            entered.set()
            await asyncio.Event().wait()
        self.receipts.uncertain_question_outcome=blocked
        task=asyncio.create_task(self.sender.submit(row))
        await asyncio.wait_for(entered.wait(),2)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError): await task
        self.receipts.close(); self.receipts=type(self.receipts)(self.root/'receipts')
        self.assertEqual(self.receipts.pending_interactions()[0][2:4],('uncertain',1))
        self.assertEqual(len(self.worker.calls),1)

    async def test_cancellation_during_fallback_cleanup_is_not_lost(self):
        row=await self.make_submission(); self.worker.mode='uncertain'
        entered=asyncio.Event()
        async def unavailable(*args,**kwargs): raise OSError('fixture write unavailable')
        async def blocked(*args,**kwargs):
            entered.set()
            await asyncio.Event().wait()
        self.receipts.uncertain_question_outcome=unavailable
        self.receipts.finish_interaction=blocked
        task=asyncio.create_task(self.sender.submit(row))
        await asyncio.wait_for(entered.wait(),2)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError): await task
        self.receipts.close(); self.receipts=type(self.receipts)(self.root/'receipts')
        self.assertEqual(self.receipts.pending_interactions()[0][2:4],('uncertain',1))
        self.assertEqual(len(self.worker.calls),1)

    async def test_answer_crosses_the_real_audited_worker_transport(self):
        row=await self.make_submission()
        class Native:
            def __init__(_): _.answers=[]
            async def send(_,text,correlation): return {'turn':{'id':'turn-1'}}
            async def answer(_,token,answers):
                _.answers.append((token,answers))
                return 'Native question answered.'
        native=Native(); path=self.root/'worker.sock'; server=await WorkerServer(native).listen(path)
        try:
            self.sender.worker=WorkerClient(path,self.audit)
            self.assertEqual((await self.sender.submit(row))['status'],'confirmed')
            self.assertEqual(native.answers,[('a'*32,{'answers':{'q1':{'answers':['chosen answer']}}})])
            self.assertTrue(any(kind=='worker_transport_request' for kind,_ in self.raw_audit.rows))
        finally:
            server.close(); await server.wait_closed()
