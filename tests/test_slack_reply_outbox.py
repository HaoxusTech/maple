"""Durable governed-reply attempt checks; no real Slack calls."""

import base64
import asyncio
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import sys
import unittest
from unittest.mock import patch

from maple.audit_latch import AuditLatch
from maple.slack_ingress import SlackRequest, extract
from maple.slack_reply_contract import ReplyConflict, StaleReplyAttempt
from maple.slack_reply_outbox import SlackReplyOutbox


def frame():
    return json.dumps({'type':'events_api','envelope_id':'E1','payload':{'team_id':'T1','event_id':'one',
        'event':{'type':'message','channel_type':'im','user':'U1','channel':'D1','ts':'123.45',
                 'text':'original Ω'}}},ensure_ascii=True).encode()


class Audit:
    def __init__(self): self.rows,self.fail=[],None
    async def record(self, kind, raw):
        if kind==self.fail: raise OSError('audit unavailable')
        self.rows.append((kind,json.loads(raw)))


class ReplyOutboxTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp=self.enterContext(tempfile.TemporaryDirectory()); self.path=Path(self.tmp)/'outbox'
        self.raw=Audit(); self.audit=AuditLatch(self.raw)
        self.outbox=self.open(); self.request=extract(frame(),team_id='T1',bot_id='B1')

    def open(self):
        return SlackReplyOutbox(self.path,self.audit,principal='owner@example.org',team_id='T1',bot_id='B1')

    async def asyncTearDown(self): self.outbox.close()

    async def enqueue(self, **changes):
        args={'request':self.request,'worker_event_id':'worker-1','event_ids':['event:one','event:two'],
              'text':'reply Ω\n','justification':b'agent reason'}; args.update(changes)
        return await self.outbox.enqueue(**args)

    async def test_interrupted_attempt_is_retried_after_reopen(self):
        job=await self.enqueue(); self.assertEqual(await self.enqueue(),job)
        with self.assertRaises(ReplyConflict): await self.enqueue(text='different')
        first=await self.outbox.begin_next(); self.assertEqual(first['job_id'],job); self.assertEqual(first['attempt'],1)
        self.assertEqual(base64.b64decode(first['payload']['justification_base64']),b'agent reason')
        self.assertEqual(base64.b64decode(first['payload']['raw_envelope_base64']),frame())
        self.outbox.close(); self.outbox=self.open()
        retry=await self.outbox.begin_next(); self.assertEqual(retry['job_id'],job); self.assertEqual(retry['attempt'],2)
        delivered={'decision':True,'delivered':True,'ts':'456.78','thread':'confirmed',
                   'fidelity':'exact','request_id':'review-1'}
        with self.assertRaises(StaleReplyAttempt): await self.outbox.finish(job,1,delivered)
        await self.outbox.finish(job,2,delivered)
        self.outbox.close(); self.outbox=self.open()
        confirmed=await self.outbox.confirmed_reply('worker-1','D1','123.45')
        self.assertEqual(confirmed['job_id'],job)
        self.assertEqual(confirmed['result'],delivered)
        self.assertEqual(confirmed['payload']['text'],'reply \u03a9\n')
        self.assertIsNone(await self.outbox.confirmed_reply('worker-1','D2','123.45'))
        self.assertIsNone(await self.outbox.begin_next())
        self.assertEqual(await self.enqueue(),job)
        self.assertEqual([kind for kind,_ in self.raw.rows].count('slack_reply_attempt'),2)

    async def test_uncertain_attempt_retries_and_denial_is_terminal(self):
        job=await self.enqueue(); first=await self.outbox.begin_next()
        await self.outbox.uncertain(job,first['attempt'])
        retry=await self.outbox.begin_next(); self.assertEqual(retry['attempt'],2)
        await self.outbox.finish(job,2,{'decision':False,'reason':'fixture denial'})
        self.assertIsNone(await self.outbox.confirmed_reply('worker-1','D1','123.45'))
        self.assertIsNone(await self.outbox.begin_next())

    async def test_turn_final_requires_confirmed_delivery_and_correct_destination(self):
        job=await self.enqueue(stream={'turn_id':'turn-1','position':1,'kind':'final'})
        self.assertIsNone(await self.outbox.confirmed_turn_final('turn-1','D1','123.45'))
        first=await self.outbox.begin_next(); await self.outbox.uncertain(job,first['attempt'])
        self.assertIsNone(await self.outbox.confirmed_turn_final('turn-1','D1','123.45'))
        retry=await self.outbox.begin_next()
        await self.outbox.finish(job,retry['attempt'],{'decision':True,'delivered':True,'ts':'456.78',
            'thread':'confirmed','fidelity':'exact','request_id':'review-1'})
        self.assertEqual(await self.outbox.confirmed_turn_final('turn-1','D1','123.45'),'worker-1')
        self.assertIsNone(await self.outbox.confirmed_turn_final('turn-2','D1','123.45'))
        self.assertIsNone(await self.outbox.confirmed_turn_final('turn-1','D2','123.45'))
        await self.enqueue(worker_event_id='later',stream={'turn_id':'turn-1','position':2,'kind':'final'})
        self.assertIsNone(await self.outbox.confirmed_turn_final('turn-1','D1','123.45'))

    async def test_audit_failure_before_attempt_leaves_job_retryable(self):
        await self.enqueue(); self.raw.fail='slack_reply_attempt'
        with self.assertRaises(OSError): await self.outbox.begin_next()
        self.assertTrue(self.audit.failed)
        self.outbox.close(); self.raw=Audit(); self.audit=AuditLatch(self.raw); self.outbox=self.open()
        self.assertEqual((await self.outbox.begin_next())['attempt'],1)

    async def test_unconfirmed_or_unaudited_outcome_is_retried_after_restart(self):
        job=await self.enqueue(); await self.outbox.begin_next()
        with self.assertRaises(ValueError): await self.outbox.finish(job,1,{'decision':True,'delivered':False})
        self.raw.fail='slack_reply_attempt_outcome'
        result={'decision':True,'delivered':True,'ts':'456.78','thread':'confirmed',
                'fidelity':'exact','request_id':'review-1'}
        with self.assertRaises(OSError): await self.outbox.finish(job,1,result)
        self.outbox.close(); self.raw=Audit(); self.audit=AuditLatch(self.raw); self.outbox=self.open()
        self.assertIsNone(await self.outbox.confirmed_reply('worker-1','D1','123.45'))
        self.assertEqual((await self.outbox.begin_next())['attempt'],2)

    async def test_preview_is_not_a_complete_final_after_restart(self):
        job=await self.enqueue(stream={'turn_id':'turn-1','position':1,'kind':'final'})
        attempt=await self.outbox.begin_next()
        await self.outbox.finish(job,attempt['attempt'],{'decision':True,'delivered':True,'ts':'456.78',
            'thread':'confirmed','fidelity':'preview','request_id':'review-1'})
        self.outbox.close(); self.outbox=self.open()
        self.assertIsNone(await self.outbox.confirmed_turn_final('turn-1','D1','123.45'))
        retained=await self.outbox.turn_final_replies('turn-1','D1','123.45')
        self.assertEqual(retained[0]['result']['fidelity'],'preview')

    async def test_unconfirmed_thread_never_becomes_an_edit_anchor(self):
        job=await self.enqueue(); await self.outbox.begin_next()
        await self.outbox.finish(job,1,{'decision':True,'delivered':True,'ts':'456.78',
            'thread':'unconfirmed','fidelity':'unconfirmed','request_id':'review-1'})
        self.assertIsNone(await self.outbox.confirmed_reply('worker-1','D1','123.45'))

    async def test_legacy_jobs_without_outcome_are_not_edit_anchors(self):
        job=await self.enqueue(); await self.outbox.begin_next()
        await self.outbox.finish(job,1,{'decision':True,'delivered':True,'ts':'456.78',
            'thread':'confirmed','fidelity':'exact','request_id':'review-1'})
        self.outbox.db.execute('ALTER TABLE replies DROP COLUMN outcome')
        self.outbox.close(); self.outbox=self.open()
        self.assertIsNone(await self.outbox.confirmed_reply('worker-1','D1','123.45'))
        self.assertEqual((await self.outbox.staged('worker-1','D1','123.45'))['state'],'delivered')

    async def test_outcome_is_snapshotted_before_the_audit_await(self):
        job=await self.enqueue(); await self.outbox.begin_next()
        result={'decision':True,'delivered':True,'ts':'456.78',
                'thread':'confirmed','fidelity':'exact','request_id':'review-1'}
        record=self.raw.record
        async def mutate(kind,raw):
            if kind=='slack_reply_attempt_outcome': result['ts']='999.00'
            await record(kind,raw)
        self.raw.record=mutate
        await self.outbox.finish(job,1,result)
        self.assertEqual((await self.outbox.confirmed_reply('worker-1','D1','123.45'))['result']['ts'],'456.78')
        self.assertEqual(self.raw.rows[-1][1]['result']['ts'],'456.78')

    async def test_stream_provenance_is_snapshotted_and_immutable(self):
        stream={'turn_id':'turn-1','position':1,'kind':'progress'}
        record=self.raw.record
        async def mutate(kind,raw):
            if kind=='slack_reply_enqueue': stream['turn_id']='another-turn'
            await record(kind,raw)
        self.raw.record=mutate
        job=await self.enqueue(stream=stream)
        row=self.outbox.db.execute('SELECT stream_turn,payload FROM replies WHERE job_id=?',(job,)).fetchone()
        self.assertEqual(row[0],'turn-1')
        self.assertEqual(json.loads(row[1])['stream']['turn_id'],row[0])
        with self.assertRaises(sqlite3.IntegrityError):
            self.outbox.db.execute("UPDATE replies SET stream_turn='other' WHERE job_id=?",(job,))

    async def test_retried_progress_does_not_allow_later_edits_without_reconciliation(self):
        old=await self.enqueue(worker_event_id='old',stream={'turn_id':'turn-1','position':1,'kind':'progress'})
        first=await self.outbox.begin_next(); await self.outbox.uncertain(old,first['attempt'])
        retry=await self.outbox.begin_next()
        await self.outbox.finish(old,retry['attempt'],{'decision':True,'delivered':True,'ts':'456.78',
            'thread':'confirmed','fidelity':'exact','request_id':'review-1'})
        new=await self.enqueue(worker_event_id='new',stream={'turn_id':'turn-1','position':2,'kind':'progress'})
        job=await self.outbox.begin_next()
        self.assertTrue((await self.outbox.stream_state(new,job['payload']))['waiting'])

    async def test_superseded_retry_keeps_uncertain_effect_blocking_edits_after_reopen(self):
        old=await self.enqueue(worker_event_id='old',stream={'turn_id':'turn-1','position':1,'kind':'final'})
        first=await self.outbox.begin_next(); await self.outbox.uncertain(old,first['attempt'])
        retry=await self.outbox.begin_next(); await self.outbox.supersede(old,retry['attempt'])
        self.outbox.close(); self.outbox=self.open()
        new=await self.enqueue(worker_event_id='new',stream={'turn_id':'turn-1','position':2,'kind':'final'})
        job=await self.outbox.begin_next()
        self.assertTrue((await self.outbox.stream_state(new,job['payload']))['waiting'])
        self.assertTrue(await self.outbox.unsettled_thread('D1','123.45',new))

    async def test_superseded_first_attempt_without_effect_does_not_block_edits(self):
        old=await self.enqueue(worker_event_id='old',stream={'turn_id':'turn-1','position':1,'kind':'final'})
        first=await self.outbox.begin_next(); await self.outbox.supersede(old,first['attempt'])
        new=await self.enqueue(worker_event_id='new',stream={'turn_id':'turn-1','position':2,'kind':'final'})
        job=await self.outbox.begin_next()
        self.assertFalse((await self.outbox.stream_state(new,job['payload']))['waiting'])
        self.assertFalse(await self.outbox.unsettled_thread('D1','123.45',new))

    async def test_preflight_deferrals_remain_safe_after_retry_supersession_and_restart(self):
        old=await self.enqueue(worker_event_id='old',stream={'turn_id':'turn-1','position':1,'kind':'progress'})
        for expected in (1,2):
            job=await self.outbox.begin_next(); self.assertEqual(job['attempt'],expected)
            await self.outbox.defer(old,expected)
        self.assertFalse(await self.outbox.unsettled_thread('D1','123.45','other'))
        self.outbox.close(); self.outbox=self.open()
        job=await self.outbox.begin_next(); self.assertEqual(job['attempt'],3)
        await self.outbox.supersede(old,job['attempt'])
        self.outbox.close(); self.outbox=self.open()
        new=await self.enqueue(worker_event_id='new',stream={'turn_id':'turn-1','position':2,'kind':'final'})
        job=await self.outbox.begin_next()
        self.assertFalse((await self.outbox.stream_state(new,job['payload']))['waiting'])
        self.assertFalse(await self.outbox.unsettled_thread('D1','123.45',new))
        self.assertEqual([kind for kind,_ in self.raw.rows].count('slack_reply_attempt_deferred'),2)

    async def test_preflight_deferral_does_not_erase_earlier_uncertain_delivery(self):
        old=await self.enqueue(worker_event_id='old',stream={'turn_id':'turn-1','position':1,'kind':'progress'})
        first=await self.outbox.begin_next(); await self.outbox.uncertain(old,first['attempt'])
        retry=await self.outbox.begin_next(); await self.outbox.defer(old,retry['attempt'])
        self.assertTrue(await self.outbox.unsettled_thread('D1','123.45','other'))
        retry=await self.outbox.begin_next(); await self.outbox.supersede(old,retry['attempt'])
        self.outbox.close(); self.outbox=self.open()
        new=await self.enqueue(worker_event_id='new',stream={'turn_id':'turn-1','position':2,'kind':'final'})
        job=await self.outbox.begin_next()
        self.assertTrue((await self.outbox.stream_state(new,job['payload']))['waiting'])
        self.assertTrue(await self.outbox.unsettled_thread('D1','123.45',new))

    async def test_delivered_earlier_turn_does_not_block_an_unrelated_turn(self):
        old=await self.enqueue(worker_event_id='old',stream={'turn_id':'turn-1','position':1,'kind':'progress'})
        first=await self.outbox.begin_next(); await self.outbox.uncertain(old,first['attempt'])
        retry=await self.outbox.begin_next()
        await self.outbox.finish(old,retry['attempt'],{'decision':True,'delivered':True,'ts':'456.78',
            'thread':'confirmed','fidelity':'exact','request_id':'review-1'})
        new=await self.enqueue(worker_event_id='new',stream={'turn_id':'turn-2','position':2,'kind':'progress'})
        job=await self.outbox.begin_next()
        self.assertFalse((await self.outbox.stream_state(new,job['payload']))['waiting'])
        self.assertFalse(await self.outbox.unsettled_thread('D1','123.45',new))

    async def test_failed_deferral_audit_recovers_inflight_as_uncertain(self):
        old=await self.enqueue(worker_event_id='old',stream={'turn_id':'turn-1','position':1,'kind':'progress'})
        job=await self.outbox.begin_next(); self.raw.fail='slack_reply_attempt_deferred'
        with self.assertRaises(OSError): await self.outbox.defer(old,job['attempt'])
        self.outbox.close(); self.raw=Audit(); self.audit=AuditLatch(self.raw); self.outbox=self.open()
        self.assertEqual(self.outbox.db.execute('SELECT state,effect_uncertain FROM replies WHERE job_id=?',
                                               (old,)).fetchone(),('uncertain',1))

    async def test_legacy_uncertainty_migration_retains_ambiguous_attempts(self):
        retry=await self.enqueue(worker_event_id='retry')
        uncertain=await self.enqueue(worker_event_id='uncertain')
        superseded=await self.enqueue(worker_event_id='superseded')
        self.outbox.db.execute("UPDATE replies SET state='delivered',attempt=2 WHERE job_id=?",(retry,))
        self.outbox.db.execute("UPDATE replies SET state='uncertain',attempt=1 WHERE job_id=?",(uncertain,))
        self.outbox.db.execute("UPDATE replies SET state='inflight',attempt=1 WHERE job_id=?",(superseded,))
        self.outbox.db.execute('INSERT INTO superseded_jobs(job_id) VALUES(?)',(superseded,))
        self.outbox.db.execute('DROP TRIGGER replies_mark_uncertain')
        self.outbox.db.execute('ALTER TABLE replies DROP COLUMN effect_uncertain')
        self.outbox.close(); self.outbox=self.open()
        rows=dict(self.outbox.db.execute('SELECT job_id,effect_uncertain FROM replies').fetchall())
        self.assertEqual(rows,{retry:1,uncertain:1,superseded:0})

    async def test_failed_supersession_audit_does_not_discard_a_job(self):
        job=await self.enqueue(stream={'turn_id':'turn-1','position':1,'kind':'progress'})
        await self.outbox.begin_next(); self.raw.fail='slack_reply_superseded'
        with self.assertRaises(OSError): await self.outbox.supersede(job,1)
        self.outbox.close(); self.raw=Audit(); self.audit=AuditLatch(self.raw); self.outbox=self.open()
        self.assertEqual((await self.outbox.begin_next())['job_id'],job)

    async def test_final_waits_to_edit_when_a_later_progress_effect_is_uncertain(self):
        later=await self.enqueue(worker_event_id='later',stream={'turn_id':'turn-1','position':2,'kind':'progress'})
        attempt=await self.outbox.begin_next(); await self.outbox.uncertain(later,attempt['attempt'])
        final=await self.enqueue(worker_event_id='final',stream={'turn_id':'turn-1','position':1,'kind':'final'})
        job=await self.outbox.begin_next()
        self.assertEqual(job['job_id'],final)
        self.assertTrue((await self.outbox.stream_state(final,job['payload']))['waiting'])

    async def test_rejects_forged_frame_and_duplicate_provenance(self):
        wrong=SlackRequest('E1','event:one','T1','U1','D2','original Ω',frame(),thread_ts='123.45')
        with self.assertRaises(ValueError): await self.enqueue(request=wrong)
        with self.assertRaises(ValueError): await self.enqueue(event_ids=['event:one','event:one'])
        self.assertEqual(self.raw.rows,[])
        self.assertIsNone(await self.outbox.begin_next())

    async def test_exclusive_owner(self):
        with self.assertRaises(BlockingIOError): self.open()

    async def test_channel_reservation_is_durable_before_any_network_effect(self):
        await self.enqueue()
        with patch('maple.slack_reply_outbox.time.time_ns',return_value=100_000_000_000):
            await self.outbox.pace_channel('D1',starting=True)
            with self.assertRaises(RuntimeError): await self.outbox.pace_channel('D1',starting=True)
            self.assertIsNone(await self.outbox.begin_next())
        self.outbox.close(); self.outbox=self.open()
        with patch('maple.slack_reply_outbox.time.time_ns',return_value=130_999_999_999):
            self.assertIsNone(await self.outbox.begin_next())
        with patch('maple.slack_reply_outbox.time.time_ns',return_value=131_000_000_001):
            self.assertIsNotNone(await self.outbox.begin_next())

    async def test_channel_pacing_failure_stops_the_queue(self):
        await self.enqueue(); self.raw.fail='slack_reply_channel_pacing'
        with self.assertRaises(OSError): await self.outbox.pace_channel('D1',starting=True)
        self.raw.fail=None
        with self.assertRaises(OSError): await self.outbox.begin_next()

    async def test_inflight_channel_remains_blocked_until_after_attempt_ends(self):
        await self.enqueue()
        with patch('maple.slack_reply_outbox.time.time_ns',return_value=100_000_000_000):
            await self.outbox.pace_channel('D1',starting=True)
        with patch('maple.slack_reply_outbox.time.time_ns',return_value=105_000_000_000):
            self.assertIsNone(await self.outbox.begin_next())
            with self.assertRaises(RuntimeError): await self.outbox.pace_channel('D1',starting=True)
            await self.outbox.pace_channel('D1',starting=False)
            self.assertIsNone(await self.outbox.begin_next())
        with patch('maple.slack_reply_outbox.time.time_ns',return_value=106_000_000_001):
            self.assertIsNotNone(await self.outbox.begin_next())

    async def test_channel_reservation_survives_killed_owner(self):
        await self.enqueue(); self.outbox.close()
        script='''
import asyncio,sys
from pathlib import Path
from maple.audit_latch import AuditLatch
from maple.audit_journal import AuditJournal
from maple.slack_reply_outbox import SlackReplyOutbox
import maple.slack_reply_outbox as module
async def main():
    module.time.time_ns=lambda:100_000_000_000
    journal=AuditJournal(Path(sys.argv[1])/'audit')
    outbox=SlackReplyOutbox(Path(sys.argv[1])/'outbox',AuditLatch(journal),
        principal='owner@example.org',team_id='T1',bot_id='B1')
    await outbox.pace_channel('D1',starting=True)
    print('reserved',flush=True)
    await asyncio.Event().wait()
asyncio.run(main())
'''
        child=None
        try:
            child=await asyncio.create_subprocess_exec(sys.executable,'-c',script,str(Path(self.tmp)),
                stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.DEVNULL)
            self.assertEqual(await asyncio.wait_for(child.stdout.readline(),5),b'reserved\n')
            child.kill(); await child.wait()
        finally:
            if child is not None and child.returncode is None:
                child.kill(); await child.wait()
            self.outbox=self.open()
        with patch('maple.slack_reply_outbox.time.time_ns',return_value=130_999_999_999):
            self.assertIsNone(await self.outbox.begin_next())
        with patch('maple.slack_reply_outbox.time.time_ns',return_value=131_000_000_001):
            self.assertIsNotNone(await self.outbox.begin_next())

    async def test_rate_limit_uses_longest_header_and_fails_closed_on_bad_values(self):
        await self.enqueue()
        with patch('maple.slack_reply_outbox.time.time_ns',return_value=100_000_000_000):
            await self.outbox.observe_rate_limit(((b'Retry-After',b'10'),(b'retry-after',b'90')))
            await self.outbox.observe_rate_limit(((b'Retry-After',b'invalid'),))
            self.assertEqual(self.outbox.db.execute('SELECT not_before_ns FROM method_rate_limit').fetchone()[0],
                             190_000_000_000)
            self.assertIsNone(await self.outbox.begin_next())
        self.outbox.close(); self.outbox=self.open()
        with patch('maple.slack_reply_outbox.time.time_ns',return_value=190_000_000_001):
            self.assertIsNotNone(await self.outbox.begin_next())

    async def test_rate_limit_audit_failure_stops_the_queue(self):
        await self.enqueue(); self.raw.fail='slack_reply_rate_limit'
        with self.assertRaises(OSError): await self.outbox.observe_rate_limit(((b'Retry-After',b'30'),))
        self.raw.fail=None
        with self.assertRaises(OSError): await self.outbox.begin_next()

    async def test_update_rate_limit_is_retained_and_audited_as_update(self):
        await self.enqueue()
        with patch('maple.slack_reply_outbox.time.time_ns',return_value=100_000_000_000):
            await self.outbox.observe_rate_limit(((b'Retry-After',b'10'),),method='chat.update')
            self.assertIsNone(await self.outbox.begin_next())
        self.assertEqual([row for kind,row in self.raw.rows if kind=='slack_reply_rate_limit'][-1]['method'],'chat.update')
        with self.assertRaises(ValueError):
            await self.outbox.observe_rate_limit(((b'Retry-After',b'10'),),method='other')

    async def test_overflowing_rate_limit_never_wraps_to_an_early_retry(self):
        await self.outbox.observe_rate_limit(((b'Retry-After',b'9'*40),))
        self.assertEqual(self.outbox.db.execute('SELECT not_before_ns FROM method_rate_limit').fetchone()[0],2**63-1)

    async def test_rate_limit_seconds_can_have_leading_zeroes(self):
        with patch('maple.slack_reply_outbox.time.time_ns',return_value=100_000_000_000):
            await self.outbox.observe_rate_limit(((b'Retry-After',b'0'*30+b'1'),))
        self.assertEqual(self.outbox.db.execute('SELECT not_before_ns FROM method_rate_limit').fetchone()[0],
                         101_000_000_000)

    async def test_deferred_attempt_does_not_block_a_later_job_and_reopens_retryable(self):
        first=await self.enqueue()
        other=json.loads(frame()); other['envelope_id']='E2'; other['payload']['event_id']='two'
        other['payload']['event']['ts']='123.46'
        request=extract(json.dumps(other).encode(),team_id='T1',bot_id='B1')
        second=await self.enqueue(request=request,event_ids=['event:two'])
        started=await self.outbox.begin_next(); self.assertEqual(started['job_id'],first)
        await self.outbox.uncertain(first,started['attempt'],retry_delay=5)
        next_job=await self.outbox.begin_next(); self.assertEqual(next_job['job_id'],second)
        await self.outbox.finish(second,next_job['attempt'],{'decision':False,'reason':'fixture denial'})
        self.assertIsNone(await self.outbox.begin_next())
        self.outbox.close(); self.outbox=self.open()
        self.assertEqual((await self.outbox.begin_next())['job_id'],first)

    async def test_existing_outbox_schema_is_migrated(self):
        path=Path(self.tmp)/'old'; path.mkdir(mode=0o700)
        database=path/'slack-reply-outbox.sqlite3'
        descriptor=os.open(database,os.O_CREAT|os.O_WRONLY,0o600); os.close(descriptor)
        db=sqlite3.connect(database)
        db.execute('CREATE TABLE replies (sequence INTEGER PRIMARY KEY AUTOINCREMENT, job_id TEXT NOT NULL UNIQUE, '
                   'principal TEXT NOT NULL, worker_event_id TEXT NOT NULL, channel TEXT NOT NULL, '
                   'thread_ts TEXT NOT NULL, payload BLOB NOT NULL, state TEXT NOT NULL, attempt INTEGER NOT NULL DEFAULT 0, '
                   'UNIQUE(principal,worker_event_id,channel,thread_ts))')
        db.execute('INSERT INTO replies(job_id,principal,worker_event_id,channel,thread_ts,payload,state,attempt) '
                   "VALUES ('old','owner@example.org','worker','D1','123.45',?,'uncertain',1)",(b'{}',))
        db.commit(); db.close()
        migrated=SlackReplyOutbox(path,self.audit,principal='owner@example.org',team_id='T1',bot_id='B1')
        try:
            result=await migrated.begin_next()
            self.assertEqual((result['job_id'],result['attempt']),('old',2))
        finally: migrated.close()
