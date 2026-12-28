"""Exercise retained inactivity and the same-session native preservation control."""

import asyncio
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from maple.agent import ControlRefused, UncertainDelivery
from maple.live import NativeSession
from maple.session_preservation import goal_objective
from maple.session_preservation_supervisor import SessionPreservationSupervisor
from maple.slack_ingress import extract
from maple.slack_receipts import SlackReceipts
from maple.worker_transport import WorkerClient, WorkerServer


SIX_HOURS=6*60*60*1_000_000_000


def frame(event,text):
    return json.dumps({'type':'events_api','envelope_id':'E'+event,'payload':{'team_id':'T1','event_id':event,
        'event':{'type':'message','channel_type':'im','user':'U1','channel':'D1','ts':'123.45','text':text}}}).encode()


class Audit:
    def __init__(self): self.rows=[]
    async def record(self,kind,raw): self.rows.append((kind,json.loads(raw)))


class Worker:
    preserve_inactive=NativeSession.preserve_inactive
    inspect_preservation=NativeSession.inspect_preservation
    def __init__(self,clock):
        self.input_lock=asyncio.Lock(); self.thread='thread'; self.clock=clock
        self.last_native_activity_ns=clock(); self.active=False; self.goal=None; self.calls=[]; self.inputs=[]
        self.last_input_activity_ns=self.last_native_activity_ns
        self.status={'type':'idle'}; self.queue=[]; self.background=[]; self.fail_set_once=False
        self.input_page={'data':[{'itemsView':'full','items':[{'type':'userMessage','clientId':'source-1'}]}]}
    def ensure_ready(self): pass
    def ensure_keyboard_idle(self):
        if self.active: raise ControlRefused('busy')
    async def ensure_composer_empty(self): pass
    async def send(self,text,correlation):
        self.last_input_activity_ns=self.last_native_activity_ns=self.clock(); self.inputs.append(text)
        return {'turn':{'id':'turn-'+str(len(self.inputs))}}
    async def _call(self,method,params):
        self.calls.append(method)
        if method=='thread/goal/get': return {'goal':self.goal}
        if method=='thread/read': return {'thread':{'id':self.thread,'status':self.status}}
        if method=='thread/turns/list': return self.input_page
        if method=='thread/queue/list': return {'data':self.queue,'nextCursor':None}
        if method=='thread/backgroundTerminals/list': return {'data':self.background,'nextCursor':None}
        if method=='thread/goal/set':
            self.goal={'threadId':self.thread,'objective':params['objective'],'status':'active'}
            if self.fail_set_once:
                self.fail_set_once=False; raise UncertainDelivery('response lost')
            return {'goal':self.goal}
        raise AssertionError(method)


class PreservationTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp=self.enterContext(tempfile.TemporaryDirectory()); self.root=Path(self.tmp)
        self.now=10_000_000_000; self.clock=lambda:self.now
        self.clock_patch=patch('maple.slack_receipts.time.monotonic_ns',side_effect=self.clock)
        self.clock_patch.start(); self.addCleanup(self.clock_patch.stop)
        self.receipts=SlackReceipts(self.root/'receipts'); self.audit=Audit(); self.worker=Worker(self.clock)
        self.path=self.root/'worker.sock'; self.server=await WorkerServer(self.worker).listen(self.path)
        self.client=WorkerClient(self.path,self.audit)
        self.supervisor=SessionPreservationSupervisor(self.receipts,self.client,self.audit)

    async def asyncTearDown(self):
        self.server.close(); await self.server.wait_closed(); self.receipts.close()

    async def deliver(self,event,text):
        self.receipts.ingest(frame(event,text),team_id='T1',bot_id='B1')
        await self.submit_pending()

    async def submit_pending(self):
        # Seed a confirmed input through the same transport the supervisor inspects.
        (event_id, raw), = self.receipts.pending()
        request = extract(raw, team_id='T1', bot_id='B1')
        attempt = self.receipts.begin(event_id)
        await self.client.send(request.text, self.receipts.message_id(event_id))
        self.receipts.confirm(event_id, attempt)

    async def test_goal_change_during_idle_checks_refuses_preservation(self):
        self.now+=SIX_HOURS+1
        original=self.worker._call
        async def changes(method,params):
            result=await original(method,params)
            if method=='thread/queue/list':
                self.worker.goal={'threadId':'thread','status':'active','objective':'other'}
            return result
        self.worker._call=changes
        with self.assertRaises(ControlRefused):
            await self.client.preserve_inactive('a'*32,[],'goal-race')
        self.assertNotIn('thread/goal/set',self.worker.calls)

    async def test_reported_end_schedules_only_for_latest_native_input(self):
        result=await self.client.preserve_inactive('a'*32,[],'reported',expected_session='thread',
                                                  expected_input_correlation='source-1')
        self.assertEqual(result,'Preservation is scheduled.')
        self.assertEqual(self.worker.calls.count('thread/turns/list'),2)
        self.assertIn('concrete, observed evidence',self.worker.goal['objective'])
        self.assertIn('mark the retrospective incomplete',self.worker.goal['objective'])

    async def test_reported_retry_finds_source_before_a_goal_only_turn(self):
        self.worker.input_page={'data':[{'itemsView':'full','items':[{'type':'agentMessage'}]},
                                       {'itemsView':'full','items':[{'type':'userMessage','clientId':'source-1'}]}]}
        result=await self.client.preserve_inactive('a'*32,[],'reported',expected_session='thread',
                                                  expected_input_correlation='source-1')
        self.assertEqual(result,'Preservation is scheduled.')

    async def test_reported_end_refuses_stale_missing_and_partial_native_inputs(self):
        for page in ({'data':[{'itemsView':'full','items':[{'type':'userMessage','clientId':'newer'}]}]},
                     {'data':[{'itemsView':'full','items':[{'type':'userMessage','clientId':'source-1'},
                                                            {'type':'userMessage','clientId':'newer'}]}]},
                     {'data':[{'itemsView':'full','items':[{'type':'userMessage','clientId':None}]}]},
                     {'data':[{'itemsView':'full','items':[]}]},
                     {'data':[{'itemsView':'full','items':[{'type':'userMessage','clientId':'source-1'},None]}]},
                     {'data':[{'itemsView':'full','items':[None,{'type':'userMessage','clientId':'source-1'}]}]},
                     {'data':[{'itemsView':'full','items':[{'type':'userMessage','clientId':7},
                                                            {'type':'userMessage','clientId':'source-1'}]}]},
                     {'data':[{'itemsView':'summary','items':[{'type':'userMessage','clientId':'source-1'}]}]},
                     {'data':[]}):
            self.worker.input_page=page
            with self.subTest(page=page),self.assertRaises(ControlRefused):
                await self.client.preserve_inactive('a'*32,[],'reported',expected_session='thread',
                                                    expected_input_correlation='source-1')
        self.assertNotIn('thread/goal/set',self.worker.calls)

    async def test_reported_end_requires_a_bound_session_and_valid_input_clock(self):
        with self.assertRaises(ValueError):
            await self.client.preserve_inactive('a'*32,[],'reported',expected_input_correlation='source-1')
        self.worker.last_input_activity_ns=self.now+1
        with self.assertRaises(ControlRefused):
            await self.client.preserve_inactive('a'*32,[],'reported',expected_session='thread',
                                                expected_input_correlation='source-1')
        self.assertNotIn('thread/goal/set',self.worker.calls)

    async def test_reported_end_rechecks_native_input_before_scheduling(self):
        call=self.worker._call
        async def changed(method,params):
            result=await call(method,params)
            if method=='thread/queue/list':
                self.worker.input_page={'data':[{'itemsView':'full','items':[{'type':'userMessage','clientId':'later'}]}]}
            return result
        self.worker._call=changed
        with self.assertRaises(ControlRefused):
            await self.client.preserve_inactive('a'*32,[],'reported',expected_session='thread',
                                                expected_input_correlation='source-1')
        self.assertNotIn('thread/goal/set',self.worker.calls)

    async def test_reported_end_refuses_thread_change_during_final_native_input_check(self):
        call=self.worker._call; checks=0
        async def changed(method,params):
            nonlocal checks
            result=await call(method,params)
            if method=='thread/turns/list':
                checks+=1
                if checks==2: self.worker.thread='other-thread'
            return result
        self.worker._call=changed
        with self.assertRaises(ControlRefused):
            await self.client.preserve_inactive('a'*32,[],'reported',expected_session='thread',
                                                expected_input_correlation='source-1')
        self.assertNotIn('thread/goal/set',self.worker.calls)

    async def test_reported_end_reconciles_a_lost_ack_only_for_the_same_input(self):
        self.worker.fail_set_once=True
        with self.assertRaises(UncertainDelivery):
            await self.client.preserve_inactive('a'*32,[],'reported',expected_session='thread',
                                                expected_input_correlation='source-1')
        self.worker.input_page={'data':[{'itemsView':'full','items':[{'type':'userMessage','clientId':'newer'}]}]}
        with self.assertRaises(ControlRefused):
            await self.client.preserve_inactive('a'*32,[],'retry',expected_session='thread',
                                                expected_input_correlation='source-1')
        self.worker.input_page={'data':[{'itemsView':'full','items':[{'type':'userMessage','clientId':'source-1'}]}]}
        result=await self.client.preserve_inactive('a'*32,[],'retry',expected_session='thread',
                                                  expected_input_correlation='source-1')
        self.assertEqual(result,'Preservation is already scheduled.')
        self.assertEqual(self.worker.calls.count('thread/goal/set'),1)

    async def test_reported_end_retry_rechecks_input_after_existing_goal_lookup(self):
        self.worker.goal={'threadId':'thread','objective':goal_objective('a'*32),'status':'active'}
        call=self.worker._call
        async def changed(method,params):
            result=await call(method,params)
            if method=='thread/goal/get':
                self.worker.input_page={'data':[{'itemsView':'full','items':[{'type':'userMessage','clientId':'later'}]}]}
            return result
        self.worker._call=changed
        with self.assertRaises(ControlRefused):
            await self.client.preserve_inactive('a'*32,[],'retry',expected_session='thread',
                                                expected_input_correlation='source-1')
        self.assertNotIn('thread/goal/set',self.worker.calls)

    async def test_inactive_retry_acknowledges_existing_goal_if_keyboard_becomes_active(self):
        self.worker.goal={'threadId':'thread','objective':goal_objective('a'*32),'status':'active'}
        call=self.worker._call
        async def changed(method,params):
            result=await call(method,params)
            if method=='thread/goal/get': self.worker.active=True
            return result
        self.worker._call=changed
        result=await self.client.preserve_inactive('a'*32,[],'retry',expected_session='thread')
        self.assertEqual(result,'Preservation is already scheduled.')
        self.assertNotIn('thread/goal/set',self.worker.calls)

    async def test_reported_end_still_defers_active_or_queued_work(self):
        for field,value in (('status',{'type':'active'}),('queue',[{'id':'queued'}]),
                            ('background',[{'id':'running'}]),('active',True)):
            old=getattr(self.worker,field); setattr(self.worker,field,value)
            try:
                with self.subTest(field=field),self.assertRaises(ControlRefused):
                    await self.client.preserve_inactive('a'*32,[],'reported',expected_session='thread',
                                                        expected_input_correlation='source-1')
            finally: setattr(self.worker,field,old)
        self.assertNotIn('thread/goal/set',self.worker.calls)

    async def test_native_activity_during_idle_checks_defers_goal(self):
        self.now+=SIX_HOURS+1
        original=self.worker._call
        async def activity(method,params):
            result=await original(method,params)
            if method=='thread/queue/list': self.worker.last_native_activity_ns=self.now
            return result
        self.worker._call=activity
        with self.assertRaises(ControlRefused):
            await self.client.preserve_inactive('a'*32,[],'activity-race')
        self.assertNotIn('thread/goal/set',self.worker.calls)

    async def test_preservation_refuses_a_different_saved_session(self):
        self.now+=SIX_HOURS+1
        with self.assertRaises(ControlRefused):
            await self.client.preserve_inactive('a'*32,[],'wrong-session',expected_session='other-thread')
        self.assertEqual(self.worker.calls,[])
        result=await self.client.preserve_inactive('a'*32,[],'right-session',expected_session='thread')
        self.assertEqual(result,'Preservation is scheduled.')

    async def test_preservation_refuses_a_native_thread_change_during_its_final_checks(self):
        self.now+=SIX_HOURS+1
        call=self.worker._call; checks=0
        async def changing(method,params):
            nonlocal checks
            result=await call(method,params)
            if method=='thread/backgroundTerminals/list':
                checks+=1
                if checks==2: self.worker.thread='new-thread'
            return result
        self.worker._call=changing
        with self.assertRaises(ControlRefused):
            await self.client.preserve_inactive('a'*32,[],'thread-changed',expected_session='thread')
        self.assertNotIn('thread/goal/set',self.worker.calls)

    async def test_preservation_inspection_refuses_a_different_saved_session(self):
        with self.assertRaises(ControlRefused):
            await self.client.inspect_preservation('a'*32,'inspect-wrong',expected_session='other-thread')
        self.assertEqual(self.worker.calls,[])
        result=await self.client.inspect_preservation('a'*32,'inspect-right',expected_session='thread')
        self.assertEqual(result['goal_status'],'missing')

    async def test_thread_change_after_goal_effect_remains_uncertain(self):
        self.now+=SIX_HOURS+1
        call=self.worker._call
        async def changing(method,params):
            result=await call(method,params)
            if method=='thread/goal/set': self.worker.thread='new-thread'
            return result
        self.worker._call=changing
        with self.assertRaises(UncertainDelivery):
            await self.client.preserve_inactive('a'*32,[],'thread-changed-after',expected_session='thread')
        self.assertEqual(self.worker.calls.count('thread/goal/set'),1)

    async def test_thread_change_during_existing_goal_lookup_is_not_confirmed(self):
        goal_id='a'*32
        self.worker.goal={'threadId':'thread','objective':goal_objective(goal_id),'status':'active'}
        call=self.worker._call
        async def changing(method,params):
            result=await call(method,params)
            if method=='thread/goal/get': self.worker.thread='new-thread'
            return result
        self.worker._call=changing
        with self.assertRaises(ControlRefused):
            await self.client.preserve_inactive(goal_id,[],'old-goal',expected_session='thread')
        self.assertNotIn('thread/goal/set',self.worker.calls)

    async def test_scoped_supervisor_requires_binding_and_defers_when_thread_changes(self):
        class Scope:
            requires_native_sessions=True
            principal='owner@example.org'; team_id='T1'; user_id='U1'
            def __getattr__(scope,name): return getattr(self.receipts,name)
        scope=Scope()
        class Binding:
            principal='owner@example.org'; team_id='T1'; user_id='U1'
            def __init__(binding): binding.worker=self.client; binding.value='thread'
            async def __call__(binding): return binding.value
        binding=Binding()
        with self.assertRaises(ValueError): SessionPreservationSupervisor(scope,self.client,self.audit)
        binding.user_id='U2'
        with self.assertRaises(ValueError):
            SessionPreservationSupervisor(scope,self.client,self.audit,session_binding=binding)
        binding.user_id='U1'
        supervisor=SessionPreservationSupervisor(scope,self.client,self.audit,session_binding=binding)
        await self.deliver('one','first'); self.now+=SIX_HOURS+1
        preserve=self.client.preserve_inactive
        async def racing(*args,**kwargs):
            self.worker.thread='new-thread'
            return await preserve(*args,**kwargs)
        self.client.preserve_inactive=racing
        self.assertFalse(await supervisor.tick())
        self.assertNotIn('thread/goal/set',self.worker.calls)
        deferred=[row for kind,row in self.audit.rows if kind=='session_preservation_deferred'][-1]
        self.assertEqual((deferred['principal'],deferred['user_id']),('owner@example.org','U1'))
        self.client.preserve_inactive=preserve; self.worker.thread='thread'
        binding.value=None
        self.assertFalse(await supervisor.tick())
        self.assertNotIn('thread/goal/set',self.worker.calls)
        binding.value='thread'
        self.assertTrue(await supervisor.tick())
        result=[row for kind,row in self.audit.rows if kind=='session_preservation_scheduled'][-1]
        self.assertEqual((result['user_id'],result['native_session_id']),('U1','thread'))
        class Ledger:
            def __init__(ledger): ledger.audit=self.audit
            async def current_session(ledger): return 'audit-session'
            async def retrospective_for_goal(ledger,session_id,goal_id):
                return {'status':'complete','session_id':session_id,'goal_id':goal_id}
        self.worker.goal['status']='complete'
        observer=SessionPreservationSupervisor(scope,self.client,self.audit,session_binding=binding,session_ledger=Ledger())
        self.assertFalse(await observer.tick())
        observed=[row for kind,row in self.audit.rows if kind=='session_preservation_observed'][-1]
        self.assertEqual((observed['user_id'],observed['native_session_id'],observed['session_id']),
                         ('U1','thread','audit-session'))
        self.assertEqual(observed['report']['status'],'complete')

    async def test_changed_binding_after_effect_is_not_confirmed(self):
        class Scope:
            requires_native_sessions=True
            principal='owner@example.org'; team_id='T1'; user_id='U1'
            def __getattr__(scope,name): return getattr(self.receipts,name)
        class Binding:
            principal='owner@example.org'; team_id='T1'; user_id='U1'
            def __init__(binding): binding.worker=self.client; binding.value='thread'
            async def __call__(binding): return binding.value
        binding=Binding()
        supervisor=SessionPreservationSupervisor(Scope(),self.client,self.audit,session_binding=binding)
        await self.deliver('one','first'); self.now+=SIX_HOURS+1
        preserve=self.client.preserve_inactive
        async def changed(*args,**kwargs):
            result=await preserve(*args,**kwargs)
            binding.value='new-thread'
            return result
        self.client.preserve_inactive=changed
        self.assertFalse(await supervisor.tick())
        self.assertIsNotNone(self.worker.goal)
        self.assertIsNone(self.receipts.current_inactive_preservation())
        deferred=[row for kind,row in self.audit.rows if kind=='session_preservation_deferred'][-1]
        self.assertEqual(deferred['type'],'UncertainDelivery')

    async def test_binding_store_failure_after_effect_stops_without_confirmation(self):
        class Scope:
            requires_native_sessions=True
            principal='owner@example.org'; team_id='T1'; user_id='U1'
            def __getattr__(scope,name): return getattr(self.receipts,name)
        class Binding:
            principal='owner@example.org'; team_id='T1'; user_id='U1'
            def __init__(binding): binding.worker=self.client; binding.calls=0
            async def __call__(binding):
                binding.calls+=1
                if binding.calls==2: raise OSError('mapping unavailable')
                return 'thread'
        supervisor=SessionPreservationSupervisor(Scope(),self.client,self.audit,session_binding=Binding())
        await self.deliver('one','first'); self.now+=SIX_HOURS+1
        with self.assertRaises(OSError): await supervisor.tick()
        self.assertIsNotNone(self.worker.goal)
        self.assertIsNone(self.receipts.current_inactive_preservation())

    async def test_six_hours_are_strict_and_goal_runs_once_per_conversation(self):
        await self.deliver('one','original user input')
        self.now+=SIX_HOURS
        self.assertFalse(await self.supervisor.tick())
        self.now+=1
        self.assertTrue(await self.supervisor.tick())
        self.assertEqual(self.worker.inputs,['original user input'])
        objective = self.worker.goal['objective']
        self.assertIn('shared workspace main', objective)
        self.assertLess(objective.index('Verify the commit contains the intended information'),
                        objective.index('Run maple-decision-note'))
        self.assertIn('after maple-decision-note returns a successful result', objective)
        self.assertIn('keep the verified commit', objective)
        self.assertIn('only under the configured publication policy', objective)
        self.assertIn('private workspace Git', objective)
        self.assertIn('Leave the report incomplete if a needed commit cannot be verified', objective)
        self.assertIn('submit the mandatory retrospective to audit', objective)
        self.assertIn('each material decision and its reason', objective)
        self.assertFalse(await self.supervisor.tick())
        self.assertEqual(self.worker.calls.count('thread/goal/set'),1)
        self.assertTrue(any(kind=='session_preservation_scheduled' for kind,_ in self.audit.rows))
        self.receipts.close(); self.receipts=SlackReceipts(self.root/'receipts')
        self.supervisor.receipts=self.receipts
        self.assertFalse(await self.supervisor.tick())

    async def test_report_is_observed_but_does_not_close_the_session(self):
        class Ledger:
            def __init__(self,audit): self.audit=audit; self.report=None
            async def current_session(self): return 'session-1'
            async def retrospective_for_goal(self,session_id,goal_id):
                self.lookup=(session_id,goal_id)
                return self.report
        ledger=Ledger(self.audit)
        self.supervisor=SessionPreservationSupervisor(self.receipts,self.client,self.audit,session_ledger=ledger)
        await self.deliver('one','first'); self.now+=SIX_HOURS+1
        self.assertTrue(await self.supervisor.tick())
        self.assertFalse(await self.supervisor.tick())
        observed=[value for kind,value in self.audit.rows if kind=='session_preservation_observed'][-1]
        self.assertEqual(observed['native']['goal_status'],'active')
        self.worker.goal['status']='complete'
        self.assertFalse(await self.supervisor.tick())
        observed=[value for kind,value in self.audit.rows if kind=='session_preservation_observed'][-1]
        self.assertIsNone(observed['report'])
        self.assertEqual(ledger.lookup,('session-1',observed['goal_id']))
        self.assertEqual(self.worker.goal['status'],'active')
        self.assertTrue(any(kind=='session_preservation_retry_scheduled' for kind,_ in self.audit.rows))
        self.worker.goal['status']='complete'
        ledger.report={'status':'incomplete','note_id':'note-1'}
        self.assertFalse(await self.supervisor.tick())
        self.assertEqual(self.worker.goal['status'],'active')
        self.worker.goal['status']='complete'
        ledger.report={'status':'complete','note_id':'note-2'}
        self.assertFalse(await self.supervisor.tick())
        self.assertEqual(self.worker.goal['status'],'complete')
        observed=[value for kind,value in self.audit.rows if kind=='session_preservation_observed'][-1]
        self.assertEqual(observed['report']['status'],'complete')
        self.assertTrue(observed['still_current'])
        await self.deliver('two','continue')
        self.assertIsNone(self.receipts.current_inactive_preservation())
        self.assertEqual(await ledger.current_session(),'session-1')

    async def test_prior_confirmed_goal_retries_only_if_report_is_incomplete(self):
        class Ledger:
            def __init__(self,audit): self.audit=audit; self.report={'status':'complete'}
            async def current_session(self): return 'session-1'
            async def retrospective_for_goal(self,session_id,goal_id): return self.report
        ledger=Ledger(self.audit)
        self.supervisor=SessionPreservationSupervisor(self.receipts,self.client,self.audit,session_ledger=ledger)
        await self.deliver('one','first'); self.now+=SIX_HOURS+1
        self.assertTrue(await self.supervisor.tick())
        goal_id=self.receipts.current_inactive_preservation()['goal_id']
        self.worker.goal={'threadId':'thread','objective':identified_goal_objective(goal_id),'status':'complete'}
        before=self.worker.calls.count('thread/goal/set')
        self.assertFalse(await self.supervisor.tick())
        self.assertEqual(self.worker.calls.count('thread/goal/set'),before)
        self.assertEqual(self.worker.goal['status'],'complete')
        ledger.report={'status':'incomplete'}
        self.assertFalse(await self.supervisor.tick())
        self.assertEqual(self.worker.goal['status'],'active')
        self.assertEqual(self.worker.goal['objective'],goal_objective(goal_id))
        self.assertEqual(self.worker.calls.count('thread/goal/set'),before+1)

    async def test_incomplete_predecessor_survives_new_input_and_restart(self):
        class Ledger:
            def __init__(self,audit): self.audit=audit; self.reports={}
            async def current_session(self): return 'session-1'
            async def retrospective_for_goal(self,session_id,goal_id): return self.reports.get(goal_id)
        ledger=Ledger(self.audit)
        self.supervisor=SessionPreservationSupervisor(self.receipts,self.client,self.audit,session_ledger=ledger)
        await self.deliver('one','first'); self.now+=SIX_HOURS+1
        self.assertTrue(await self.supervisor.tick())
        old=self.receipts.current_inactive_preservation()['goal_id']
        ledger.reports[old]={'status':'incomplete'}
        self.worker.goal['status']='complete'
        await self.deliver('two','continue')
        self.receipts.close(); self.receipts=SlackReceipts(self.root/'receipts')
        self.supervisor.receipts=self.receipts
        self.now+=SIX_HOURS+1
        self.assertFalse(await self.supervisor.tick())
        self.assertEqual(self.worker.goal['objective'],goal_objective(old))
        self.assertEqual(self.worker.goal['status'],'active')
        self.assertIsNone(self.receipts.current_inactive_preservation())
        # The predecessor recovery itself emits native turn/item events.
        self.now+=1
        self.worker.last_native_activity_ns=self.now
        self.worker.goal['status']='complete'; ledger.reports[old]={'status':'complete'}
        self.assertTrue(await self.supervisor.tick())
        self.assertNotEqual(self.worker.goal['objective'],goal_objective(old))

    async def test_predecessor_report_or_activity_change_defers_replacement(self):
        receipts=self.receipts
        class Ledger:
            def __init__(self,audit): self.audit=audit; self.calls=0; self.mode='report'
            async def current_session(self): return 'session-1'
            async def retrospective_for_goal(self,session_id,goal_id):
                self.calls+=1
                if self.mode=='activity' and self.calls==2:
                    receipts.ingest(frame('three','new input'),team_id='T1',bot_id='B1')
                return {'status':'complete'} if self.mode=='report' and self.calls==2 else None
        ledger=Ledger(self.audit)
        self.supervisor=SessionPreservationSupervisor(self.receipts,self.client,self.audit,session_ledger=ledger)
        await self.deliver('one','first'); self.now+=SIX_HOURS+1
        self.assertTrue(await self.supervisor.tick())
        old=self.receipts.current_inactive_preservation()['goal_id']
        self.worker.goal['status']='complete'
        await self.deliver('two','continue'); self.now+=SIX_HOURS+1
        before=self.worker.calls.count('thread/goal/set')
        self.assertFalse(await self.supervisor.tick())
        self.assertEqual(self.worker.calls.count('thread/goal/set'),before)
        self.assertEqual(self.worker.goal['objective'],goal_objective(old))
        ledger.calls=0; ledger.mode='activity'
        self.assertFalse(await self.supervisor.tick())
        self.assertEqual(self.worker.calls.count('thread/goal/set'),before)
        await self.submit_pending()
        self.assertTrue(self.worker.inputs[-1].endswith('new input'))
        self.now+=SIX_HOURS+1; ledger.calls=0; ledger.mode='missing'
        self.assertFalse(await self.supervisor.tick())
        self.assertEqual(self.worker.goal['objective'],goal_objective(old))
        self.assertEqual(self.worker.goal['status'],'active')

    async def test_retrospective_retry_rechecks_report_and_defers_active_work(self):
        class Ledger:
            def __init__(self,audit): self.audit=audit; self.count=0; self.race=True
            async def current_session(self): return 'session-1'
            async def retrospective_for_goal(self,session_id,goal_id):
                self.count+=1
                return {'status':'complete'} if self.race and self.count%2==0 else None
        ledger=Ledger(self.audit)
        self.supervisor=SessionPreservationSupervisor(self.receipts,self.client,self.audit,session_ledger=ledger)
        await self.deliver('one','first'); self.now+=SIX_HOURS+1
        self.assertTrue(await self.supervisor.tick()); self.worker.goal['status']='complete'
        await self.supervisor.tick()
        self.assertEqual(self.worker.goal['status'],'complete')
        ledger.race=False; self.worker.active=True
        await self.supervisor.tick()
        self.assertEqual(self.worker.goal['status'],'complete')
        self.assertTrue(any(kind=='session_preservation_retry_deferred' for kind,_ in self.audit.rows))
        self.worker.active=False
        await self.supervisor.tick()
        self.assertEqual(self.worker.goal['status'],'active')

    async def test_new_input_during_report_lookup_prevents_retry(self):
        receipts=self.receipts
        class Ledger:
            def __init__(self,audit): self.audit=audit; self.count=0
            async def current_session(self): return 'session-1'
            async def retrospective_for_goal(self,session_id,goal_id):
                self.count+=1
                if self.count==2: receipts.ingest(frame('two','new input'),team_id='T1',bot_id='B1')
                return None
        ledger=Ledger(self.audit)
        self.supervisor=SessionPreservationSupervisor(receipts,self.client,self.audit,session_ledger=ledger)
        await self.deliver('one','first'); self.now+=SIX_HOURS+1
        self.assertTrue(await self.supervisor.tick()); self.worker.goal['status']='complete'
        self.assertFalse(await self.supervisor.tick())
        self.assertEqual(self.worker.goal['status'],'complete')
        await self.submit_pending()
        self.assertTrue(self.worker.inputs[-1].endswith('new input'))
        self.assertFalse(any(kind=='session_preservation_retry_scheduled' for kind,_ in self.audit.rows))

    async def test_retry_does_not_replace_a_different_or_missing_goal(self):
        await self.deliver('one','first'); self.now+=SIX_HOURS+1
        self.assertTrue(await self.supervisor.tick())
        goal_id=self.receipts.current_inactive_preservation()['goal_id']
        self.worker.goal={'threadId':'thread','objective':'unrelated user goal','status':'complete'}
        with self.assertRaises(ControlRefused):
            await self.client.preserve_inactive(goal_id,[],'retry',retry_completed=True)
        self.assertEqual(self.worker.goal['objective'],'unrelated user goal')
        self.worker.goal=None
        with self.assertRaises(ControlRefused):
            await self.client.preserve_inactive(goal_id,[],'retry-missing',retry_completed=True)
        self.assertIsNone(self.worker.goal)

    async def test_new_message_during_scheduling_invalidates_confirmation(self):
        await self.deliver('one','first'); self.now+=SIX_HOURS+1
        preserve=self.client.preserve_inactive
        async def racing(goal_id,previous,correlation):
            result=await preserve(goal_id,previous,correlation)
            self.receipts.ingest(frame('two','continue'),team_id='T1',bot_id='B1')
            return result
        self.client.preserve_inactive=racing
        self.assertFalse(await self.supervisor.tick())
        self.assertTrue(any(kind=='session_preservation_stale' for kind,_ in self.audit.rows))
        self.assertIsNone(self.receipts.current_inactive_preservation())
        await self.submit_pending()
        self.assertEqual(self.worker.inputs,['first','continue'])

    async def test_inspection_distinguishes_goals_and_rejects_unknown_thread_state(self):
        goal='a'*32
        missing=await self.client.inspect_preservation(goal,'observe-1')
        self.assertEqual((missing['goal_status'],missing['objective_version']),('missing','none'))
        self.worker.goal={'threadId':'thread','objective':previous_goal_objective(goal),'status':'complete'}
        previous=await self.client.inspect_preservation(goal,'observe-2')
        self.assertEqual((previous['goal_status'],previous['objective_version']),('complete','previous'))
        self.worker.goal['objective']='unrelated goal'
        other=await self.client.inspect_preservation(goal,'observe-3')
        self.assertEqual(other['objective_version'],'other')
        self.worker.status={'type':'unrecognized'}
        with self.assertRaises(ControlRefused): await self.client.inspect_preservation(goal,'observe-4')

    async def test_existing_goal_and_pending_input_are_preserved(self):
        await self.deliver('one','first')
        self.worker.goal={'threadId':'thread','objective':'user goal','status':'active'}
        self.now+=SIX_HOURS+1
        self.assertFalse(await self.supervisor.tick())
        self.assertEqual(self.worker.goal['objective'],'user goal')
        self.worker.goal=None
        self.receipts.ingest(frame('two','new input'),team_id='T1',bot_id='B1')
        self.assertFalse(await self.supervisor.tick())
        await self.submit_pending()
        self.assertEqual(self.worker.inputs,['first','new input'])
        self.now+=SIX_HOURS+1
        self.worker.queue=[{'id':'queued'}]
        self.assertFalse(await self.supervisor.tick()); self.worker.queue=[]
        self.worker.background=[{'processId':'one'}]
        self.assertFalse(await self.supervisor.tick()); self.worker.background=[]
        self.assertTrue(await self.supervisor.tick())

    async def test_lost_ack_reconciles_same_goal_and_new_conversation_waits(self):
        await self.deliver('one','first'); self.now+=SIX_HOURS+1
        self.worker.fail_set_once=True
        self.assertFalse(await self.supervisor.tick())
        objective=self.worker.goal['objective']
        self.assertTrue(await self.supervisor.tick())
        self.assertEqual(self.worker.calls.count('thread/goal/set'),1)
        await self.deliver('two','continue'); self.now+=SIX_HOURS+1
        self.assertFalse(await self.supervisor.tick())
        self.assertEqual(self.worker.goal['objective'],objective)
        self.worker.goal['status']='complete'
        self.assertTrue(await self.supervisor.tick())
        self.assertNotEqual(self.worker.goal['objective'],objective)

    async def test_lost_ack_and_upgrade_do_not_repeat_a_complete_report(self):
        class Ledger:
            def __init__(self,audit): self.audit=audit; self.lookups=[]
            async def current_session(self): return 'session-1'
            async def retrospective_for_goal(self,session_id,goal_id):
                self.lookups.append((session_id,goal_id))
                return {'status':'complete'}
        ledger=Ledger(self.audit)
        self.supervisor=SessionPreservationSupervisor(self.receipts,self.client,self.audit,session_ledger=ledger)
        await self.deliver('one','first'); self.now+=SIX_HOURS+1
        self.worker.fail_set_once=True
        self.assertFalse(await self.supervisor.tick())
        candidate=self.receipts.begin_inactive_preservation()
        self.worker.goal.update(objective=identified_goal_objective(candidate['goal_id']),status='complete')
        self.assertTrue(await self.supervisor.tick())
        self.assertFalse(await self.supervisor.tick())
        self.assertEqual(self.worker.goal['status'],'complete')
        self.assertEqual(self.worker.goal['objective'],identified_goal_objective(candidate['goal_id']))
        self.assertEqual(self.worker.calls.count('thread/goal/set'),1)
        self.assertEqual(ledger.lookups,[('session-1',candidate['goal_id'])])

    async def test_duplicate_and_reboot_do_not_start_a_premature_goal(self):
        await self.deliver('one','first'); self.now+=SIX_HOURS-1
        self.receipts.ingest(frame('one','first'),team_id='T1',bot_id='B1')
        self.now+=2
        self.receipts.boot_id='different-boot'
        self.assertFalse(await self.supervisor.tick())
        self.now+=SIX_HOURS+1
        self.assertTrue(await self.supervisor.tick())

    async def test_recent_native_input_defers_even_if_slack_has_been_quiet(self):
        await self.deliver('one','first'); self.now+=SIX_HOURS+1
        self.worker.last_input_activity_ns=self.worker.last_native_activity_ns=self.now
        self.assertFalse(await self.supervisor.tick())
        self.assertIsNone(self.worker.goal)
        self.now+=SIX_HOURS+1
        self.assertTrue(await self.supervisor.tick())

    async def test_paused_goal_is_not_confirmed_as_scheduled(self):
        await self.deliver('one','first'); self.now+=SIX_HOURS+1
        candidate=self.receipts.begin_inactive_preservation()
        self.worker.goal={'threadId':'thread','objective':goal_objective(candidate['goal_id']),'status':'paused'}
        self.assertFalse(await self.supervisor.tick())
        self.assertNotIn('thread/goal/set',self.worker.calls)

    async def test_active_legacy_goal_finishes_before_retrospective_is_scheduled(self):
        await self.deliver('one','first'); self.now+=SIX_HOURS+1
        candidate=self.receipts.begin_inactive_preservation()
        self.worker.goal={'threadId':'thread','objective':legacy_goal_objective(candidate['goal_id']),'status':'active'}
        self.assertFalse(await self.supervisor.tick())
        self.assertNotIn('thread/goal/set',self.worker.calls)
        self.worker.goal['status']='complete'
        self.assertTrue(await self.supervisor.tick())
        self.assertEqual(self.worker.goal['objective'],goal_objective(candidate['goal_id']))

    async def test_previous_retrospective_goal_is_preserved_until_complete(self):
        await self.deliver('one','first'); self.now+=SIX_HOURS+1
        candidate=self.receipts.begin_inactive_preservation()
        previous=previous_goal_objective(candidate['goal_id'])
        self.assertNotIn('goal_id set to',previous)
        self.worker.goal={'threadId':'thread','objective':previous,'status':'active'}
        self.assertTrue(await self.supervisor.tick())
        self.assertNotIn('thread/goal/set',self.worker.calls)
        self.worker.goal['status']='complete'
        self.assertFalse(await self.supervisor.tick())
        self.assertEqual(self.worker.goal['objective'],previous)

    def test_identified_goal_matches_pre_upgrade_persisted_objective(self):
        # Hash captured from the 87c6f80 goal for the fixed ID; native goals
        # store the complete objective and must remain recognizable on upgrade.
        prior=identified_goal_objective('a'*32).encode('utf-8')
        self.assertEqual(hashlib.sha256(prior).hexdigest(),
                         'c5a0854a46f3d4736bd5dfeea78415b1f36470ca50878b41a439dae160b7833e')

    async def test_pre_commit_retrospective_is_recognized_without_replacement(self):
        goal_id = 'b' * 32
        prior = previous_tool_goal_objective(goal_id) + (
            ' For each material decision, cite concrete, observed evidence that an auditor can retrieve, such as '
            'a session message ID, an audit request ID, or a verified artifact path and revision. Do '
            'not substitute vague descriptions or invent references. If material evidence is '
            'unavailable, record the uncertainty and mark the retrospective incomplete.'
        )
        self.worker.goal = {'threadId': 'thread', 'objective': prior, 'status': 'active'}
        inspected = await self.client.inspect_preservation(goal_id, 'observe-pre-commit')
        self.assertEqual(inspected['objective_version'], 'previous')
        self.assertEqual(
            await self.client.preserve_inactive(goal_id, [], 'retry-pre-commit', expected_session='thread'),
            'Preservation is already scheduled.',
        )
        self.assertNotIn('thread/goal/set', self.worker.calls)
        self.assertEqual(self.worker.goal['objective'], prior)

    async def test_existing_tool_goal_is_recognized_without_replacement(self):
        goal_id='a'*32
        prior=previous_tool_goal_objective(goal_id)
        self.assertEqual(hashlib.sha256(prior.encode()).hexdigest(),
                         '98286d30196608f6fbd678279b27b4968c3e148293697a2e4615556b089518e5')
        self.worker.goal={'threadId':'thread','objective':prior,'status':'active'}
        inspected=await self.client.inspect_preservation(goal_id,'observe-old')
        self.assertEqual((inspected['goal_status'],inspected['objective_version']),('active','previous'))
        result=await self.client.preserve_inactive(goal_id,[],'retry-old',expected_session='thread')
        self.assertEqual(result,'Preservation is already scheduled.')
        self.assertNotIn('thread/goal/set',self.worker.calls)
        self.assertEqual(self.worker.goal['objective'],prior)

    async def test_completed_tool_goal_allows_a_later_preservation(self):
        self.now+=SIX_HOURS+1
        self.worker.goal={'threadId':'thread','objective':previous_tool_goal_objective('a'*32),'status':'complete'}
        result=await self.client.preserve_inactive('b'*32,['a'*32],'next-goal')
        self.assertEqual(result,'Preservation is scheduled.')
        self.assertEqual(self.worker.goal['objective'],goal_objective('b'*32))

    async def test_prior_identified_goal_finishes_before_updated_guidance(self):
        await self.deliver('one','first'); self.now+=SIX_HOURS+1
        candidate=self.receipts.begin_inactive_preservation()
        prior=identified_goal_objective(candidate['goal_id'])
        self.worker.goal={'threadId':'thread','objective':prior,'status':'active'}
        self.assertTrue(await self.supervisor.tick())
        self.assertNotIn('thread/goal/set',self.worker.calls)
        self.worker.goal['status']='complete'
        self.assertFalse(await self.supervisor.tick())
        self.assertEqual(self.worker.goal['objective'],prior)

    async def test_missing_goal_state_never_replaces_an_unknown_goal(self):
        await self.deliver('one','first'); self.now+=SIX_HOURS+1
        call=self.worker._call
        async def malformed(method,params):
            if method=='thread/goal/get': return {}
            return await call(method,params)
        self.worker._call=malformed
        self.assertFalse(await self.supervisor.tick())
        self.assertNotIn('thread/goal/set',self.worker.calls)

    async def test_refused_replacement_does_not_forget_real_predecessor(self):
        await self.deliver('one','first'); self.now+=SIX_HOURS+1
        self.assertTrue(await self.supervisor.tick())
        original=self.worker.goal['objective']
        await self.deliver('two','continue'); self.now+=SIX_HOURS+1
        self.assertFalse(await self.supervisor.tick())  # original goal still active
        await self.deliver('three','continue again'); self.now+=SIX_HOURS+1
        self.worker.goal['status']='complete'
        self.assertTrue(await self.supervisor.tick())
        self.assertNotEqual(self.worker.goal['objective'],original)
        self.assertEqual(self.receipts.db.execute('SELECT count(*) FROM preservation_goals').fetchone()[0],1)

    async def test_uncertain_replacement_remains_known_after_new_input(self):
        await self.deliver('one','first'); self.now+=SIX_HOURS+1
        self.assertTrue(await self.supervisor.tick())
        self.worker.goal['status']='complete'
        await self.deliver('two','continue'); self.now+=SIX_HOURS+1
        self.worker.fail_set_once=True
        self.assertFalse(await self.supervisor.tick())
        uncertain=self.worker.goal['objective']
        self.receipts.close(); self.receipts=SlackReceipts(self.root/'receipts')
        self.supervisor.receipts=self.receipts
        await self.deliver('three','continue again'); self.now+=SIX_HOURS+1
        self.worker.goal['status']='complete'
        self.assertTrue(await self.supervisor.tick())
        self.assertNotEqual(self.worker.goal['objective'],uncertain)


# Pre-upgrade fixtures. Never used by the runtime.
def legacy_goal_objective(goal_id):
    """Recognize goals already retained before the retrospective direction."""
    return (f'[Maple session preservation {goal_id}] Review the concluded inactive conversation and its worktree. '
        'Follow the workspace guidance to identify useful reusable lessons and resources, improve relevant skills, '
        'keep binary artifacts on the persistent volume, and select suitable text-based changes. '
        'Publish selected work to the shared workspace main and its configured remote through the governed publisher. '
        'Do not publish credentials or audit history. Preserve unfinished work and report conflicts, pending publication '
        'or a valid no-change outcome honestly. New user input takes priority; do not interrupt active work.')


def _retrospective_objective(goal_id, *, identify, tool=False):
    method=('with maple-decision-note using JSON on stdin (kind=retrospective; summary and outcome strings; '
            'decisions array with action, reason and evidence list per decision; uncertainties array; status complete or incomplete)'
            if tool else 'through the session note tool')
    note=method + (f' with goal_id set to "{goal_id}" in the retrospective JSON' if identify else '') + '. '
    no_change=('A no-change outcome is valid when nothing should be preserved. '
               if tool else 'No change is valid when nothing should be preserved. ')
    return (f'[Maple session preservation {goal_id}] Complete a mandatory case-style retrospective of the concluded '
        'conversation, even when learning is off. Explain what happened, each material decision and its reason, '
        'evidence, outcomes, failures, uncertainties and unfinished work. Distinguish observed facts from your account; '
        'mark unknown reasons and the retrospective incomplete rather than inventing them. Record the retrospective '
        + note + 'If the tool is unavailable or recording is unconfirmed, leave the retrospective '
        'pending, report that and do not mark this goal complete. '
        'Strongly consider preserving useful lessons and resources under the configured learning and publication rules: '
        'keep binary artifacts on the persistent volume and publish eligible text to shared workspace main through InkBox. '
        + no_change + 'Propose protected governance rules only when clearly '
        'necessary or requested; leave review and merge to a human. Do not publish credentials or audit history. '
        'Preserve unfinished work and report conflicts or pending publication. New user input takes priority; '
        'do not interrupt active work.')


def previous_goal_objective(goal_id):
    """Recognize the earlier retrospective objective during safe goal replacement."""
    return _retrospective_objective(goal_id,identify=False)


def identified_goal_objective(goal_id):
    """Recognize the prior goal that already binds the report to its ID."""
    return _retrospective_objective(goal_id,identify=True)


def previous_tool_goal_objective(goal_id):
    """Recognize the earlier goal that named the decision-note tool."""
    return _retrospective_objective(goal_id,identify=True,tool=True)
