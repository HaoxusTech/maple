"""Deliver retained command results independently of worker-event replies."""

import asyncio
from collections import OrderedDict
import json
import math
import time

from .audit_latch import AuditLatch
from .receipt_storage import receipt_call
from .slack_control_result import resolve_control_result


class SlackControlReplySupervisor:
    """Retry uncertain posts after revalidating their original command."""

    def __init__(self,receipts,verify,reply,outbox,audit,*,principal,team_id,bot_id,idle_delay=1.0):
        if (not isinstance(audit,AuditLatch) or getattr(verify,'audit',None) is not audit
                or getattr(reply,'audit',None) is not audit or getattr(outbox,'audit',None) is not audit
                or getattr(verify,'principal',None)!=principal or getattr(outbox,'principal',None)!=principal
                or getattr(verify,'team_id',None)!=team_id or getattr(reply,'team_id',None)!=team_id
                or getattr(outbox,'team_id',None)!=team_id or getattr(verify,'bot_id',None)!=bot_id
                or getattr(outbox,'bot_id',None)!=bot_id or getattr(reply,'rate_limiter',None) is not outbox
                or not isinstance(getattr(outbox,'dispatch_lock',None),asyncio.Lock)
                or not callable(verify) or not callable(getattr(reply,'post_control',None))
                or any(not callable(getattr(receipts,name,None)) for name in
                       ('pending_control_replies','begin_control_reply','finish_control_reply','uncertain_control_reply'))
                or type(idle_delay) not in (int,float) or not math.isfinite(idle_delay) or idle_delay<=0):
            raise ValueError('Shared trusted control-reply dependencies are required')
        self.receipts,self.verify,self.reply,self.outbox,self.audit=receipts,verify,reply,outbox,audit
        self.principal,self.team_id,self.bot_id=principal,team_id,bot_id
        self.idle_delay=idle_delay
        self.deferred=OrderedDict()

    async def deliver(self,row):
        request,text=await resolve_control_result(row,self.verify,principal=self.principal,
                                                  team_id=self.team_id,bot_id=self.bot_id)
        async with self.outbox.dispatch_lock:
            event_id=row['event_id']
            await self.audit.record('slack_control_reply_intent',json.dumps({
                'event_id':event_id,'control_attempt':row['attempt'],'correlation':row['correlation'],
                'principal':self.principal},ensure_ascii=True).encode())
            attempt=await receipt_call(self.receipts.begin_control_reply,event_id)
            try:
                result=await self.reply.post_control(request=request,principal=self.principal,text=text,
                    attempt=row['attempt'],correlation=row['correlation'],status=row['status'],
                    historical_dm=request.command is None)
                await self.audit.record('slack_control_reply_outcome',json.dumps({
                    'event_id':event_id,'attempt':attempt,'result':result},ensure_ascii=True,allow_nan=False).encode())
                await receipt_call(self.receipts.finish_control_reply,event_id,attempt,result)
            except BaseException:
                try: await receipt_call(self.receipts.uncertain_control_reply,event_id,attempt)
                except Exception: pass  # Reopen fences interrupted attempts; cancellation propagates.
                raise

    async def run(self):
        while True:
            cursor=0
            while True:
                page=await receipt_call(self.receipts.pending_control_replies,after=cursor,limit=100)
                if not page: break
                for row in page:
                    cursor=row['sequence']
                    event_id=row['event_id']
                    if self.deferred.get(event_id,0)>time.monotonic(): continue
                    try:
                        await self.deliver(row)
                        self.deferred.pop(event_id,None)
                    except asyncio.CancelledError:
                        raise
                    except Exception as error:
                        if (self.audit.failed or getattr(self.receipts,'failed',False)
                                or getattr(self.outbox,'rate_limit_failed',False)):
                            raise
                        await self.audit.record('slack_control_reply_failure',json.dumps({
                            'event_id':event_id,'type':type(error).__name__},ensure_ascii=True).encode())
                        self.deferred.pop(event_id,None)
                        self.deferred[event_id]=time.monotonic()+5
                        if len(self.deferred)>4096: self.deferred.popitem(last=False)
                if len(page)<100: break
                await asyncio.sleep(0)
            await asyncio.sleep(self.idle_delay)
