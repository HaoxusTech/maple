"""Submit one verified Slack modal answer through the audited worker socket."""

import asyncio
import json
import uuid

from .agent import ControlRefused, InputDeferred
from .audit_latch import AuditLatch
from .receipt_storage import UNCERTAIN_ANSWER, receipt_call
from .slack_question_submission import resolve_question_submission


def _encode(value):
    return json.dumps(value,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()


class SlackQuestionAnswer:
    """Claim a verified submission once and retain any uncertain outcome."""

    def __init__(self,receipts,inbox,outbox,verify,worker,audit,*,principal,team_id,bot_id):
        if (not isinstance(audit,AuditLatch) or getattr(worker,'audit',None) is not audit
                or not callable(getattr(worker,'answer',None))
                or any(not callable(getattr(receipts,name,None)) for name in
                       ('begin_interaction','finish_interaction','finish_question_outcome',
                        'uncertain_question_outcome','defer_interaction'))):
            raise ValueError('Shared trusted question answer dependencies are required')
        self.receipts,self.inbox,self.outbox,self.verify,self.worker,self.audit=(
            receipts,inbox,outbox,verify,worker,audit)
        self.principal,self.team_id,self.bot_id=principal,team_id,bot_id
        self.lock=asyncio.Lock()

    async def submit(self,row):
        """Submit once; a pre-effect defer is retryable, uncertainty is not."""
        async with self.lock:
            submission=await resolve_question_submission(row,self.receipts,self.inbox,self.outbox,self.verify,self.audit,
                principal=self.principal,team_id=self.team_id,bot_id=self.bot_id)
            correlation=str(uuid.uuid4())
            await self.audit.record('slack_question_answer_intent',_encode({'interaction_id':submission.interaction_id,
                'view_id':submission.view_id,'worker_event_id':submission.worker_event_id,
                'principal':self.principal,'correlation':correlation}))
            attempt=await receipt_call(self.receipts.begin_interaction,submission.interaction_id)
            try:
                try:
                    result=await self.worker.answer(submission.token,submission.answers,correlation)
                    if not isinstance(result,str) or not result: raise ValueError('Native answer result is invalid')
                except InputDeferred as error:
                    await self.audit.record('slack_question_answer_deferred',_encode({
                        'interaction_id':submission.interaction_id,'attempt':attempt,'correlation':correlation,
                        'reason':str(error)}))
                    await receipt_call(self.receipts.defer_interaction,submission.interaction_id,attempt)
                    return {'status':'deferred','reason':str(error)}
                except ControlRefused as error:
                    await self.audit.record('slack_question_answer_refused',_encode({
                        'interaction_id':submission.interaction_id,'attempt':attempt,'correlation':correlation,
                        'reason':str(error)}))
                    await receipt_call(self.receipts.finish_question_outcome,submission.interaction_id,attempt,
                        status='refused',reason=str(error) or 'The native worker refused the answer.')
                    return {'status':'refused','reason':str(error)}
                await self.audit.record('slack_question_answer_result',_encode({'interaction_id':submission.interaction_id,
                    'attempt':attempt,'correlation':correlation,'result':result}))
                await receipt_call(self.receipts.finish_interaction,submission.interaction_id,attempt,confirmed=True)
                return {'status':'confirmed','result':result}
            except BaseException:
                try:
                    await receipt_call(self.receipts.uncertain_question_outcome,submission.interaction_id,attempt,
                        reason=UNCERTAIN_ANSWER)
                except Exception:  # Cancellation must reach the supervisor.
                    try: await receipt_call(self.receipts.finish_interaction,submission.interaction_id,attempt,confirmed=False)
                    except Exception: pass  # Reopen fences an interrupted attempt as uncertain.
                raise
