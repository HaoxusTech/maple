"""Claim and open one verified Slack question click."""

import asyncio
import json
import math
import time

from .audit_latch import AuditLatch
from .receipt_storage import UNCERTAIN_MODAL, receipt_call
from .slack_question_action import resolve_question_action


class SlackQuestionClick:
    """Open a reviewed modal once, and bind its confirmed view to the click."""

    def __init__(self,receipts,inbox,outbox,verify,modal,audit,*,principal,team_id,bot_id):
        if (not isinstance(audit,AuditLatch) or getattr(modal,'audit',None) is not audit
                or not callable(getattr(modal,'open',None))
                or any(not callable(getattr(receipts,name,None)) for name in
                       ('begin_interaction','finish_interaction','finish_question_outcome',
                        'uncertain_question_outcome','confirm_interaction_view'))):
            raise ValueError('Shared trusted question click dependencies are required')
        self.receipts,self.inbox,self.outbox,self.verify,self.modal,self.audit=(
            receipts,inbox,outbox,verify,modal,audit)
        self.principal,self.team_id,self.bot_id=principal,team_id,bot_id
        self.lock=asyncio.Lock()

    async def open(self,row,*,deadline):
        """The caller supplies the original trigger's conservative monotonic deadline."""
        now=time.monotonic()
        if type(deadline) not in (int,float) or not math.isfinite(deadline) or not now<deadline<=now+3:
            raise ValueError('An unexpired trigger deadline is required')
        async with self.lock:
            action=await resolve_question_action(row,self.receipts,self.inbox,self.outbox,self.verify,self.audit,
                principal=self.principal,team_id=self.team_id,bot_id=self.bot_id)
            await self.audit.record('slack_question_click_intent',json.dumps({
                'interaction_id':action.interaction_id,'worker_event_id':action.worker_event_id,
                'principal':self.principal},ensure_ascii=True,allow_nan=False).encode())
            attempt=await receipt_call(self.receipts.begin_interaction,action.interaction_id)
            try:
                if time.monotonic()>=deadline:
                    await self.audit.record('slack_question_click_expired',json.dumps({
                        'interaction_id':action.interaction_id,'attempt':attempt}).encode())
                    await receipt_call(self.receipts.finish_question_outcome,action.interaction_id,attempt,
                        status='expired',reason='The Slack question form expired before it could be opened.')
                    return {'status':'expired'}
                result=await self.modal.open(action,deadline=deadline)
                if result['decision'] is False:
                    await self.audit.record('slack_question_click_denied',json.dumps({
                        'interaction_id':action.interaction_id,'attempt':attempt,
                        'reason':result['reason']},ensure_ascii=True,allow_nan=False).encode())
                    await receipt_call(self.receipts.finish_question_outcome,action.interaction_id,attempt,
                        status='denied',reason=result['reason'] or 'The question form was not approved.')
                    return {'status':'denied','reason':result['reason']}
                if result['decision'] is not True: raise ValueError('Modal decision is invalid')
                await receipt_call(self.receipts.confirm_interaction_view,action.interaction_id,attempt,
                    view_id=result['view_id'],worker_event_id=action.worker_event_id,principal=action.principal,
                    user_id=action.user_id,team_id=self.team_id,bot_id=self.bot_id,channel=action.channel,
                    thread_ts=action.thread_ts,message_ts=action.message_ts,request_id=result['request_id'],
                    view_sha256=result['view_sha256'])
                return {'status':'confirmed','view_id':result['view_id']}
            except BaseException:
                try:
                    await receipt_call(self.receipts.uncertain_question_outcome,action.interaction_id,attempt,
                        reason=UNCERTAIN_MODAL)
                except Exception:  # Cancellation must reach the supervisor.
                    try: await receipt_call(self.receipts.finish_interaction,action.interaction_id,attempt,confirmed=False)
                    except Exception: pass  # An interrupted in-flight attempt is fenced on reopen.
                raise
