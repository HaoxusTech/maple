"""Deliver retained question-failure notices after revalidating their source."""

import asyncio
from collections import OrderedDict
import json
import math
import time

from .audit_latch import AuditLatch
from .receipt_storage import receipt_call
from .slack_question_notice_source import resolve_question_notice


class SlackQuestionNoticeSupervisor:
    """Review each notice attempt and retain uncertainty after interruption."""

    def __init__(self,receipts,inbox,outbox,verify,reply,audit,*,principal,team_id,bot_id,idle_delay=.2,retry_delay=5):
        if (not isinstance(audit,AuditLatch) or any(getattr(item,'audit',None) is not audit
                for item in (inbox,outbox,verify,reply)) or getattr(inbox,'principal',None)!=principal
                or getattr(outbox,'principal',None)!=principal or getattr(verify,'principal',None)!=principal
                or getattr(outbox,'team_id',None)!=team_id or getattr(outbox,'bot_id',None)!=bot_id
                or getattr(reply,'rate_limiter',None) is not outbox or not isinstance(getattr(outbox,'dispatch_lock',None),asyncio.Lock)
                or not callable(verify) or not callable(getattr(reply,'post_question_notice',None))
                or any(not callable(getattr(receipts,name,None)) for name in
                       ('pending_question_notices','begin_question_notice','finish_question_notice','uncertain_question_notice'))
                or any(type(value) not in (int,float) or not math.isfinite(value) or value<=0
                       for value in (idle_delay,retry_delay))):
            raise ValueError('Shared trusted question notice dependencies are required')
        self.receipts,self.inbox,self.outbox,self.verify,self.reply,self.audit=(receipts,inbox,outbox,verify,reply,audit)
        self.principal,self.team_id,self.bot_id=principal,team_id,bot_id
        self.idle_delay,self.retry_delay=idle_delay,retry_delay
        self.deferred=OrderedDict()

    async def deliver(self,row):
        async with self.outbox.dispatch_lock:
            notice=await resolve_question_notice(row,self.receipts,self.inbox,self.outbox,self.verify,self.audit,
                principal=self.principal,team_id=self.team_id,bot_id=self.bot_id)
            await self.audit.record('slack_question_notice_intent',json.dumps({
                'interaction_id':notice.interaction_id,'outcome_attempt':notice.attempt,'status':notice.status,
                'worker_event_id':notice.worker_event_id,'principal':self.principal},ensure_ascii=True).encode())
            attempt=await receipt_call(self.receipts.begin_question_notice,notice.interaction_id)
            try:
                result=await self.reply.post_question_notice(notice=notice,principal=self.principal)
                await self.audit.record('slack_question_notice_outcome',json.dumps({
                    'interaction_id':notice.interaction_id,'attempt':attempt,'result':result},
                    ensure_ascii=True,allow_nan=False).encode())
                await receipt_call(self.receipts.finish_question_notice,notice.interaction_id,attempt,result)
            except BaseException:
                try: await receipt_call(self.receipts.uncertain_question_notice,notice.interaction_id,attempt)
                except Exception: pass  # Recovery fences interrupted attempts; cancellation propagates.
                raise

    async def run(self):
        while True:
            if (self.audit.failed or getattr(self.receipts,'failed',False) or getattr(self.inbox,'failed',False)
                    or getattr(self.outbox,'rate_limit_failed',False)):
                raise OSError('Trusted question notice storage is unavailable')
            cursor=0
            while True:
                page=await receipt_call(self.receipts.pending_question_notices,after=cursor,limit=100)
                if not page: break
                for row in page:
                    cursor=row['sequence']; event_id=row['interaction_id']
                    if self.deferred.get(event_id,0)>time.monotonic(): continue
                    try:
                        await self.deliver(row); self.deferred.pop(event_id,None)
                    except asyncio.CancelledError: raise
                    except Exception as error:
                        if (self.audit.failed or getattr(self.receipts,'failed',False)
                                or getattr(self.inbox,'failed',False) or getattr(self.outbox,'rate_limit_failed',False)):
                            raise
                        await self.audit.record('slack_question_notice_failure',json.dumps({
                            'interaction_id':event_id,'type':type(error).__name__},ensure_ascii=True).encode())
                        self.deferred[event_id]=time.monotonic()+self.retry_delay
                        self.deferred.move_to_end(event_id)
                        if len(self.deferred)>4096: self.deferred.popitem(last=False)
                if len(page)<100: break
                await asyncio.sleep(0)
            await asyncio.sleep(self.idle_delay)
