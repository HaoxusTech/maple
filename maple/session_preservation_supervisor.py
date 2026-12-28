"""Schedule same-session preservation from retained Slack inactivity."""

import asyncio
import json
import uuid

from .agent import ControlRefused, UncertainDelivery
from .receipt_storage import receipt_call
from .session_ledger_postgres import SessionConflict


class SessionPreservationSupervisor:
    def __init__(self, receipts, worker, audit, *, interval=60.0, session_ledger=None, session_binding=None):
        if (not callable(getattr(receipts,'begin_inactive_preservation',None))
                or not callable(getattr(receipts,'confirm_inactive_preservation',None))
                or not callable(getattr(worker,'preserve_inactive',None))
                or not callable(getattr(audit,'record',None))
                or type(interval) not in (int,float) or not 0<interval<=3600):
            raise ValueError('Receipt state, worker, audit and an interval are required')
        if session_ledger is not None and (getattr(session_ledger,'audit',None) is not audit
                or not callable(getattr(session_ledger,'current_session',None))
                or not callable(getattr(session_ledger,'retrospective_for_goal',None))
                or not callable(getattr(receipts,'current_inactive_preservation',None))
                or not callable(getattr(worker,'inspect_preservation',None))):
            raise ValueError('Session observation requires a shared audit, ledger and worker')
        if getattr(receipts,'requires_native_sessions',False) and (not callable(session_binding)
                or getattr(session_binding,'worker',None) is not worker
                or any(getattr(session_binding,key,None)!=getattr(receipts,key,None)
                       for key in ('principal','team_id','user_id'))):
            raise ValueError('Scoped preservation requires the same trusted native-session binding')
        if session_binding is not None and not callable(session_binding):
            raise ValueError('Session binding must be callable')
        self.receipts,self.worker,self.audit,self.interval=receipts,worker,audit,interval
        self.session_ledger=session_ledger
        self.session_binding=session_binding
        self.scope=({key:getattr(session_binding,key) for key in ('principal','team_id','user_id')}
                    if getattr(receipts,'requires_native_sessions',False) else {})
        self.last_observation=None
        self.lock=asyncio.Lock()

    async def _native_session(self):
        if self.session_binding is None: return None
        try: session=await self.session_binding()
        except ValueError as error:
            raise ControlRefused('The saved native session is unavailable') from error
        if not isinstance(session,str) or not session:
            raise ControlRefused('The saved native session is unavailable')
        return session

    async def _observe(self):
        candidate=await receipt_call(self.receipts.current_inactive_preservation)
        if candidate is None:
            self.last_observation=None
            return
        correlation=str(uuid.uuid4())
        try:
            expected=await self._native_session()
            session_id=await self.session_ledger.current_session()
            kwargs={'expected_session':expected} if expected is not None else {}
            native=await self.worker.inspect_preservation(candidate['goal_id'],correlation,**kwargs)
            report=None
            if native['goal_status']=='complete' and native['objective_version'] in ('current','previous'):
                report=await self.session_ledger.retrospective_for_goal(session_id,candidate['goal_id'])
            current=await receipt_call(self.receipts.current_inactive_preservation)
            still_current=(current==candidate and await self.session_ledger.current_session()==session_id
                           and (self.session_binding is None or await self._native_session()==expected))
        except (ControlRefused,UncertainDelivery,SessionConflict) as error:
            await self.audit.record('session_preservation_observation_deferred',json.dumps({
                **self.scope,**candidate,'correlation':correlation,'type':type(error).__name__},ensure_ascii=True).encode())
            return
        observation={**self.scope,**candidate,'session_id':session_id,'native':native,'report':report,
                     'still_current':still_current,
                     **({'native_session_id':expected} if expected is not None else {})}
        if observation!=self.last_observation:
            await self.audit.record('session_preservation_observed',json.dumps({
                **observation,'correlation':correlation},ensure_ascii=True).encode())
            self.last_observation=observation
        if (not still_current or native['objective_version'] not in ('current','previous')
                or native['goal_status']!='complete' or native['thread_status']!='idle'
                or report is not None and report.get('status')=='complete'):
            return
        try:
            # Recheck the latest report and session immediately before retrying;
            # the worker independently checks its exact goal and idle state.
            latest=await self.session_ledger.retrospective_for_goal(session_id,candidate['goal_id'])
            if (latest is not None and latest.get('status')=='complete'
                    or await receipt_call(self.receipts.current_inactive_preservation)!=candidate
                    or await self.session_ledger.current_session()!=session_id
                    or self.session_binding is not None and await self._native_session()!=expected):
                return
            await self.audit.record('session_preservation_retry_due',json.dumps({
                **self.scope,**candidate,'session_id':session_id,'correlation':correlation},ensure_ascii=True).encode())
            kwargs={'expected_session':expected} if expected is not None else {}
            await self.worker.preserve_inactive(candidate['goal_id'],[],correlation,retry_completed=True,**kwargs)
            await self.audit.record('session_preservation_retry_scheduled',json.dumps({
                **self.scope,**candidate,'session_id':session_id,'correlation':correlation},ensure_ascii=True).encode())
        except (ControlRefused,UncertainDelivery,SessionConflict) as error:
            await self.audit.record('session_preservation_retry_deferred',json.dumps({
                **self.scope,**candidate,'correlation':correlation,'type':type(error).__name__},ensure_ascii=True).encode())

    async def _reconcile_predecessors(self, candidate, correlation, expected):
        """Permit replacement only of the observed predecessor with a complete report."""
        session_id=await self.session_ledger.current_session()
        kwargs={'expected_session':expected} if expected is not None else {}
        verified=[]
        for goal_id in candidate['previous_goal_ids']:
            native=await self.worker.inspect_preservation(goal_id,correlation,**kwargs)
            if native['objective_version'] not in ('current','previous'):
                continue
            if native['goal_status']!='complete' or native['thread_status']!='idle':
                raise ControlRefused('The previous preservation goal is not complete and idle')
            report=await self.session_ledger.retrospective_for_goal(session_id,goal_id)
            # New activity or a changed session invalidates this attempt. The worker
            # also checks native activity and the exact goal under its input lock.
            if (await receipt_call(self.receipts.begin_inactive_preservation)!=candidate
                    or await self.session_ledger.current_session()!=session_id
                    or self.session_binding is not None and await self._native_session()!=expected):
                raise ControlRefused('The preservation context changed')
            latest=await self.session_ledger.retrospective_for_goal(session_id,goal_id)
            if latest!=report:
                raise ControlRefused('The previous retrospective changed')
            if (await receipt_call(self.receipts.begin_inactive_preservation)!=candidate
                    or await self.session_ledger.current_session()!=session_id
                    or self.session_binding is not None and await self._native_session()!=expected):
                raise ControlRefused('The preservation context changed')
            if latest is None or latest.get('status')!='complete':
                await self.audit.record('session_preservation_retry_due',json.dumps({
                    **self.scope,'goal_id':goal_id,'session_id':session_id,
                    'correlation':correlation},ensure_ascii=True).encode())
                await self.worker.preserve_inactive(goal_id,[],correlation,retry_completed=True,**kwargs)
                await self.audit.record('session_preservation_retry_scheduled',json.dumps({
                    **self.scope,'goal_id':goal_id,'session_id':session_id,
                    'correlation':correlation},ensure_ascii=True).encode())
                return None
            verified.append(goal_id)
        if await receipt_call(self.receipts.begin_inactive_preservation)!=candidate:
            raise ControlRefused('The preservation context changed')
        return verified

    async def tick(self):
        async with self.lock:
            if getattr(self.receipts,'conversation',None) is not None and await self.session_binding.saved() is None:
                return False
            candidate=await receipt_call(self.receipts.begin_inactive_preservation)
            if candidate is None:
                if self.session_ledger is not None: await self._observe()
                return False
            correlation=str(uuid.uuid4())
            await self.audit.record('session_preservation_due',json.dumps(
                {**self.scope,**candidate,'correlation':correlation},ensure_ascii=True).encode())
            expected=None
            try:
                expected=await self._native_session()
                kwargs={'expected_session':expected} if expected is not None else {}
                previous=candidate['previous_goal_ids']
                if self.session_ledger is not None:
                    previous=await self._reconcile_predecessors(candidate,correlation,expected)
                    if previous is None: return False
                result=await self.worker.preserve_inactive(candidate['goal_id'],
                                                           previous,correlation,**kwargs)
                if self.session_binding is not None:
                    try: current=await self._native_session()
                    except (ControlRefused,UncertainDelivery) as error:
                        raise UncertainDelivery('The native session could not be rechecked') from error
                    if current!=expected:
                        raise UncertainDelivery('The native session changed after preservation was requested')
            except (ControlRefused,UncertainDelivery,SessionConflict) as error:
                await self.audit.record('session_preservation_deferred',json.dumps({
                    **self.scope,**candidate,'correlation':correlation,'type':type(error).__name__,
                    **({'native_session_id':expected} if expected is not None else {})},ensure_ascii=True).encode())
                return False
            await self.audit.record('session_preservation_scheduled',json.dumps({
                **self.scope,**candidate,'correlation':correlation,'result':result,
                **({'native_session_id':expected} if expected is not None else {})},ensure_ascii=True).encode())
            confirmed=await receipt_call(self.receipts.confirm_inactive_preservation,
                                         revision=candidate['revision'],goal_id=candidate['goal_id'])
            if not confirmed:
                await self.audit.record('session_preservation_stale',json.dumps({
                    **self.scope,**candidate,'correlation':correlation},ensure_ascii=True).encode())
                return False
            return True

    async def run(self):
        while True:
            await self.tick()
            await asyncio.sleep(self.interval)
