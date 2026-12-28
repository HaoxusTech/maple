"""Supervise retained native-question interactions for one Slack principal."""

import asyncio
from collections import OrderedDict
import json
import math
import re
import time

from .audit_latch import AuditLatch
from .receipt_storage import receipt_call
from .slack_ingress import InvalidIngress
from .slack_interaction import extract_interaction
from .slack_question_submission import QuestionRejected
from .worker_transport import _json


def trigger_deadline(raw,*,now_wall,now_mono):
    """Leave a half-second margin on Slack's three-second trigger lifetime.

    Slack enforces expiry independently. An unsynchronized local clock may
    expire a click early or cause Slack to reject it; it cannot extend Slack's
    server-side lifetime. Cap the local wait even if the timestamp is future.
    """
    try:
        timestamp=_json(raw)['payload']['actions'][0]['action_ts']
        if not isinstance(timestamp,str) or not re.fullmatch(r'[0-9]{1,20}\.[0-9]{1,20}',timestamp): return None
        remaining=min(2.5,float(timestamp)+2.5-now_wall)
        if not math.isfinite(remaining) or remaining<=0: return None
        return now_mono+remaining
    except (KeyError,IndexError,TypeError,ValueError):
        return None


class SlackQuestionSupervisor:
    """Dispatch received interactions; fence uncertain effects and stale clicks."""

    def __init__(self,receipts,click,answer,audit,*,principal,team_id,bot_id,idle_delay=.1,retry_delay=1.0):
        if (not isinstance(audit,AuditLatch) or getattr(click,'audit',None) is not audit
                or getattr(answer,'audit',None) is not audit
                or any(getattr(component,'receipts',None) is not receipts for component in (click,answer))
                or any((getattr(component,'principal',None),getattr(component,'team_id',None),
                        getattr(component,'bot_id',None))!=(principal,team_id,bot_id) for component in (click,answer))
                or not callable(getattr(click,'open',None)) or not callable(getattr(answer,'submit',None))
                or not callable(getattr(click,'verify',None)) or getattr(answer,'verify',None) is not click.verify
                or getattr(click.verify,'audit',None) is not audit or getattr(click.verify,'principal',None)!=principal
                or not callable(getattr(getattr(click,'modal',None),'close',None))
                or any(not callable(getattr(receipts,name,None)) for name in
                       ('pending_interactions','begin_interaction','finish_interaction','finish_question_outcome'))
                or any(type(v) not in (int,float) or not math.isfinite(v) or v<=0
                       for v in (idle_delay,retry_delay))):
            raise ValueError('Shared trusted question supervisor dependencies are required')
        self.receipts,self.click,self.answer,self.audit=receipts,click,answer,audit
        self.principal,self.team_id,self.bot_id=principal,team_id,bot_id
        self.idle_delay,self.retry_delay=idle_delay,retry_delay
        self.deferred=OrderedDict()

    def defer(self,event_id):
        self.deferred[event_id]=time.monotonic()+self.retry_delay
        self.deferred.move_to_end(event_id)
        if len(self.deferred)>4096: self.deferred.popitem(last=False)

    async def owns(self,interaction):
        try:
            return await self.click.verify(interaction)==self.principal
        except InvalidIngress:
            return False

    async def retire(self,row,kind,**details):
        await self.audit.record(kind,json.dumps({'interaction_id':row[1],'principal':self.principal,
                                                 **details},ensure_ascii=True).encode())
        attempt=await receipt_call(self.receipts.begin_interaction,row[1])
        try:
            status='expired' if kind=='slack_question_trigger_expired' else 'rejected'
            reason=details.get('reason') or 'The Slack question form expired before it could be opened.'
            await receipt_call(self.receipts.finish_question_outcome,row[1],attempt,status=status,reason=reason)
        except BaseException:
            try: await receipt_call(self.receipts.finish_interaction,row[1],attempt,confirmed=False)
            except Exception: pass  # Reopen fences interrupted attempts; cancellation propagates.
            raise

    async def scan(self,*,kind=None):
        if kind not in (None,'block_actions','view_submission'):
            raise ValueError('A supported interaction kind is required')
        cursor=0
        while True:
            page=await receipt_call(self.receipts.pending_interactions,after=cursor,limit=100)
            if not page: return
            for row in page:
                cursor=row[0]
                if row[2]!='received': continue
                if self.deferred.get(row[1],0)>time.monotonic(): continue
                try:
                    interaction=extract_interaction(row[4],team_id=self.team_id,bot_id=self.bot_id)
                    if interaction is None or interaction.event_id!=row[1]: raise ValueError('Invalid retained interaction')
                    if kind is not None and interaction.kind!=kind: continue
                    if interaction.kind=='block_actions':
                        deadline=trigger_deadline(row[4],now_wall=time.time(),now_mono=time.monotonic())
                        if deadline is None:
                            if not await self.owns(interaction):
                                self.defer(row[1]); continue
                            await self.retire(row,'slack_question_trigger_expired')
                        else: await self.click.open(row,deadline=deadline)
                    elif interaction.kind=='view_submission':
                        try:
                            result=await self.answer.submit(row)
                        except QuestionRejected as error:
                            if not await self.owns(interaction):
                                self.defer(row[1]); continue
                            await self.retire(row,'slack_question_submission_rejected',reason=str(error))
                        else:
                            if result['status']=='deferred':
                                self.defer(row[1]); continue
                    self.deferred.pop(row[1],None)
                except asyncio.CancelledError:
                    raise
                except Exception as error:
                    if (self.audit.failed or getattr(self.receipts,'failed',False)
                            or getattr(self.click.inbox,'failed',False) or getattr(self.click.outbox,'failed',False)):
                        raise
                    await self.audit.record('slack_question_dispatch_failure',json.dumps({
                        'interaction_id':row[1],'type':type(error).__name__},ensure_ascii=True).encode())
                    self.defer(row[1])
            if len(page)<100: return
            await asyncio.sleep(0)

    async def _run_kind(self,kind):
        while True:
            if self.audit.failed or getattr(self.receipts,'failed',False):
                raise OSError('Trusted question storage is unavailable')
            await self.scan(kind=kind)
            await asyncio.sleep(self.idle_delay)

    async def run(self):
        tasks=[asyncio.create_task(self._run_kind(kind)) for kind in ('block_actions','view_submission')]
        try:
            done,_=await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
            for task in done: await task
            raise RuntimeError('Slack question supervisor stopped unexpectedly')
        finally:
            for task in tasks: task.cancel()
            await asyncio.gather(*tasks,return_exceptions=True)
            await self.click.modal.close()
