"""Exercise PostgreSQL Slack replies against disposable loopback databases."""

from followup_fixture import confirm_followup

import asyncio
import base64
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit
import uuid

from maple.audit_latch import AuditLatch
from maple.model_limits import REQUEST_TOO_LARGE_MESSAGE
from maple.native_user_sessions import SlackConversation
from maple.slack_ingress import extract
from maple.slack_reply_contract import PacingBusy, ReplyConflict, StaleReplyAttempt, chat_turn
from maple.slack_reply_migration import import_snapshot
from maple.slack_reply_outbox import SlackReplyOutbox
from maple.slack_reply_outbox_postgres import PostgresSlackReplyOutbox, ReplyUnavailable
from test_slack_reply_outbox import Audit, frame


@unittest.skipUnless(os.environ.get('MAPLE_TEST_PG_ADMIN'),'Set the disposable loopback PostgreSQL fixture URI')
class PostgresSlackReplyTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import asyncpg
        uri=os.environ['MAPLE_TEST_PG_ADMIN']; parsed=urlsplit(uri)
        if (parsed.scheme not in ('postgres','postgresql') or parsed.hostname!='127.0.0.1'
                or parsed.username!='postgres' or parsed.path!='/maple_audit_fixture'
                or parsed.query!='sslmode=disable' or parsed.port is None):
            raise ValueError('A dedicated loopback PostgreSQL fixture administrator is required')
        self.admin=await asyncpg.connect(uri)
        self.owner=self.outbox=None; self.created_role=self.created_db=False
        suffix=uuid.uuid4().hex
        self.database='maple_reply_fixture_'+suffix; self.role='maple_reply_writer_'+suffix
        self.addAsyncCleanup(self._cleanup_postgres)
        await self.admin.execute(f'CREATE ROLE "{self.role}" LOGIN PASSWORD \'fixture-password\'')
        self.created_role=True
        await self.admin.execute(f'CREATE DATABASE "{self.database}"')
        self.created_db=True
        self.owner=await asyncpg.connect(uri,database=self.database)
        migration=(Path(__file__).resolve().parents[1]/'config'/'slack-replies-postgres.sql').read_text()
        await self.owner.execute(migration)
        await self.owner.execute(f'''
            GRANT USAGE ON SCHEMA maple_slack_replies TO "{self.role}";
            GRANT SELECT,INSERT ON ALL TABLES IN SCHEMA maple_slack_replies TO "{self.role}";
            GRANT UPDATE(state,attempt,retry_after_ns,rotation,outcome) ON maple_slack_replies.replies TO "{self.role}";
            GRANT UPDATE(not_before_ns) ON maple_slack_replies.method_rate_limit TO "{self.role}";
            GRANT UPDATE(not_before_ns) ON maple_slack_replies.channel_pacing TO "{self.role}";
            GRANT USAGE ON ALL SEQUENCES IN SCHEMA maple_slack_replies TO "{self.role}";
        ''')
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.secret=root/'postgres-uri'
        self.secret.write_text(f'postgresql://{self.role}:fixture-password@127.0.0.1:{parsed.port}/'
                               f'{self.database}?sslmode=disable',encoding='ascii')
        self.secret.chmod(0o600)
        self.raw=Audit(); self.audit=AuditLatch(self.raw)
        self.outbox=await self._open()
        self.request=extract(frame(),team_id='T1',bot_id='B1')

    async def _cleanup_postgres(self):
        if self.outbox is not None: await self.outbox.close()
        if self.owner is not None: await self.owner.close()
        try:
            if self.created_db: await self.admin.execute(f'DROP DATABASE "{self.database}"')
            if self.created_role: await self.admin.execute(f'DROP ROLE "{self.role}"')
        finally: await self.admin.close()

    async def _open(self,*,audit=None,principal='owner@example.org',team_id='T1',bot_id='B1',conversation=None):
        return await PostgresSlackReplyOutbox.open(self.secret,audit or self.audit,principal=principal,
            team_id=team_id,bot_id=bot_id,conversation=conversation,allow_insecure_loopback_fixture=True)

    async def test_legacy_scheduled_reply_is_retained_but_fenced_after_restart(self):
        legacy='legacy-job-1'
        await self.owner.execute('INSERT INTO maple_slack_replies.replies '
            '(job_id,principal,worker_event_id,channel,thread_ts,payload,state) '
            "VALUES($1,$2,$3,$4,$5,$6,'pending')",legacy,'owner@example.org',
            'maple-schedule:fixture','D1','123.45',b'{"source_kind":"schedule"}')
        await self.outbox.close(); self.outbox=None; self.outbox=await self._open()
        self.assertIsNone(await self.outbox.begin_next())
        normal=await self.enqueue()
        attempt=await self.outbox.begin_next()
        self.assertEqual(attempt['job_id'],normal)
        retained=await self.owner.fetchrow('SELECT state,attempt FROM maple_slack_replies.replies WHERE job_id=$1',legacy)
        self.assertEqual((retained['state'],retained['attempt']),('pending',0))

    async def test_slack_principal_reply_state_is_separate_after_restart(self):
        await self.outbox.close(); self.outbox=None
        await self.owner.execute('DELETE FROM maple_slack_replies.identity')
        self.outbox=await self._open(principal='slack:T1:U1')
        job=await self.enqueue()
        other=await self._open(principal='slack:T1:U2')
        try:
            self.assertIsNone(await other.staged('worker-1','D1','123.45'))
            with self.assertRaisesRegex(ValueError,'another Slack user'):
                await other.enqueue(request=self.request,worker_event_id='worker-1',event_ids=['event:one'],text='wrong')
            self.assertIsNone(await other.begin_next())
        finally:
            await other.close()
        with self.assertRaises(ValueError): await self._open(principal='slack:T2:U1')
        await self.outbox.close(); self.outbox=None
        self.outbox=await self._open(principal='slack:T1:U1')
        self.assertEqual((await self.outbox.staged('worker-1','D1','123.45'))['job_id'],job)

    async def legacy_chat_job(self, text):
        # Only imported jobs can carry a chat source. New worker submissions reject it.
        source = chat_turn(self.request.event_id) + ':final'
        payload = dict(source_kind='chat', source_id=source, event_id=self.request.event_id,
                       channel='D1', thread_ts='123.45', team_id='T1', text=text,
                       raw_envelope_base64=base64.b64encode(self.request.raw_envelope).decode())
        job = str(uuid.uuid4())
        await self.owner.execute(
            'INSERT INTO maple_slack_replies.replies '
            '(job_id,principal,worker_event_id,channel,thread_ts,payload,state) '
            "VALUES($1,$2,$3,'D1','123.45',$4,'pending')",
            job, 'owner@example.org', source, json.dumps(payload).encode())
        return job

    async def test_nonretryable_chat_post_does_not_hold_a_worker(self):
        job=await self.legacy_chat_job('Six.')
        self.assertTrue(await self.outbox.has_pending_replies())
        attempt=await self.outbox.begin_next()
        self.assertTrue(await self.outbox.has_pending_replies())
        await self.outbox.uncertain(job,attempt['attempt'])
        await self.outbox.close()
        self.outbox=await self._open()
        self.assertIsNone(await self.outbox.begin_next())
        self.assertFalse(await self.outbox.has_pending_replies())
        self.assertEqual(await self.owner.fetchval(
            'SELECT state FROM maple_slack_replies.replies WHERE job_id=$1',job),'uncertain')

    async def test_uncertain_chat_file_share_can_be_reconciled_after_restart(self):
        job=await self.legacy_chat_job('x'*40001)
        attempt=await self.outbox.begin_next()
        record={'job_id':job,'channel':'D1','thread_ts':'123.45','sha256':'a'*64,'file_id':'F1'}
        await self.outbox.save_association('maple-file:'+job,record)
        await self.outbox.uncertain(job,attempt['attempt'])
        await self.outbox.close(); self.outbox=None
        self.outbox=await self._open()
        self.assertEqual(await self.outbox.association('maple-file:'+job),record)
        self.assertTrue(await self.outbox.has_pending_replies())
        retry=await self.outbox.begin_next()
        self.assertEqual((retry['job_id'],retry['attempt']),(job,2))

    async def test_exhausted_file_delivery_is_not_retried_after_restart(self):
        job=await self.outbox.enqueue(request=self.request,worker_event_id='worker-1',
            event_ids=['event:one'],text='x'*40001)
        for number in range(1,5):
            attempt=await self.outbox.begin_next()
            self.assertEqual(attempt['attempt'],number)
            if number==4:
                await self.outbox.save_association('maple-file-exhausted:'+job,{'job_id':job,
                    'event_id':'event:one','channel':'D1','thread_ts':'123.45'})
            await self.outbox.uncertain(job,number)
        await self.outbox.close(); self.outbox=None
        self.outbox=await self._open()
        self.assertIsNone(await self.outbox.begin_next())
        self.assertEqual((await self.outbox.staged('worker-1','D1','123.45'))['state'],'uncertain')

    async def test_principal_restart_does_not_recover_another_users_active_reply(self):
        await self.outbox.close(); self.outbox=None
        self.outbox=await self._open(principal='slack:T1:U1')
        first=await self.enqueue()
        self.assertEqual((await self.outbox.begin_next())['attempt'],1)
        raw=json.loads(frame()); raw['payload']['event_id']='two'
        raw['payload']['event'].update(user='U2',channel='D2',ts='234.56')
        request=extract(json.dumps(raw).encode(),team_id='T1',bot_id='B1')
        other=await self._open(principal='slack:T1:U2')
        try:
            self.assertEqual((await self.outbox.staged('worker-1','D1','123.45'))['state'],'inflight')
            second=await other.enqueue(request=request,worker_event_id='worker-1',event_ids=['event:two'],text='second')
            self.assertEqual((await other.begin_next())['attempt'],1)
            await other.close(); other=await self._open(principal='slack:T1:U2')
            self.assertEqual((await self.outbox.staged('worker-1','D1','123.45'))['state'],'inflight')
            retry=await other.begin_next()
            self.assertEqual((retry['job_id'],retry['attempt']),(second,2))
            result={'decision':True,'delivered':True,'ts':'456.78','thread':'confirmed',
                    'fidelity':'exact','request_id':'review-1'}
            await self.outbox.finish(first,1,result)
            await other.finish(second,2,result)
            self.assertEqual((await self.outbox.confirmed_reply('worker-1','D1','123.45'))['payload']['text'],'reply \u03a9\n')
            self.assertEqual((await other.confirmed_reply('worker-1','D2','234.56'))['payload']['text'],'second')
            self.assertIsNone(await other.confirmed_reply('worker-1','D1','123.45'))
        finally:
            await other.close()

    async def test_same_user_threads_own_distinct_replies_and_share_channel_pacing(self):
        first_scope = SlackConversation('D1', '123.45')
        second_scope = SlackConversation('D1', '234.56')
        first = await self._open(conversation=first_scope)
        second = await self._open(conversation=second_scope)
        raw = json.loads(frame())
        raw['payload']['event_id'] = 'two'
        raw['payload']['event']['ts'] = second_scope.thread_ts
        second_request = extract(json.dumps(raw).encode(),team_id='T1',bot_id='B1')
        try:
            with self.assertRaises(BlockingIOError):
                await self._open(conversation=second_scope)
            with self.assertRaisesRegex(ValueError, 'another Slack thread'):
                await first.enqueue(request=second_request,worker_event_id='worker-1',
                                    event_ids=[second_request.event_id],text='wrong thread')
            await self.outbox.save_association('worker-1',{'thread':'legacy'})
            await first.save_association('worker-1',{'thread':'first'})
            await second.save_association('worker-1',{'thread':'second'})
            first_job = await first.enqueue(request=self.request,worker_event_id='worker-1',
                                            event_ids=['event:one'],text='first answer')
            await self.outbox.save_association('maple-file-exhausted:'+first_job,{'other_scope':True})
            self.assertTrue(await first.has_pending_replies())
            self.assertFalse(await second.has_pending_replies())
            self.assertFalse(await self.outbox.has_pending_replies())
            second_job = await second.enqueue(request=second_request,worker_event_id='worker-1',
                                              event_ids=['event:two'],text='second answer')
            self.assertEqual((await first.begin_next())['job_id'],first_job)
            self.assertEqual((await second.begin_next())['job_id'],second_job)
            self.assertIsNone(await self.outbox.begin_next())
            with self.assertRaises(StaleReplyAttempt):
                await first.uncertain(second_job,1)
            await second.close()
            second = await self._open(conversation=second_scope)
            self.assertEqual((await first.staged('worker-1','D1','123.45'))['state'],'inflight')
            self.assertEqual((await second.staged('worker-1','D1','234.56'))['state'],'uncertain')
            self.assertEqual(await first.association('worker-1'),{'thread':'first'})
            self.assertEqual(await second.association('worker-1'),{'thread':'second'})
            self.assertEqual(await self.outbox.association('worker-1'),{'thread':'legacy'})
            self.assertIsNone(await second.staged('worker-1','D1','123.45'))
            await first.pace_channel('D1',starting=True,spacing=5)
            try:
                self.assertIsNone(await second.begin_next())
            finally:
                await first.pace_channel('D1',starting=False)
            await self.owner.execute('UPDATE maple_slack_replies.channel_pacing SET not_before_ns=0')
            recovered = await second.begin_next()
            self.assertEqual((recovered['job_id'],recovered['attempt']),(second_job,2))
        finally:
            await first.close()
            await second.close()

    async def test_legacy_and_per_principal_owners_exclude_each_other(self):
        legacy=0x4D41504C4552504C
        self.assertFalse(await self.owner.fetchval('SELECT pg_try_advisory_lock($1::bigint)',legacy))
        other=await self._open(principal='other@example.org')
        await other.close()
        with self.assertRaises(BlockingIOError): await self._open()
        await self.outbox.close(); self.outbox=None
        self.assertTrue(await self.owner.fetchval('SELECT pg_try_advisory_lock($1::bigint)',legacy))
        try:
            with self.assertRaises(BlockingIOError): await self._open(principal='other@example.org')
        finally:
            await self.owner.execute('SELECT pg_advisory_unlock($1::bigint)',legacy)
        self.outbox=await self._open()

    async def test_two_principals_can_initialize_the_same_app_concurrently(self):
        await self.outbox.close(); self.outbox=None
        await self.owner.execute('DELETE FROM maple_slack_replies.identity')
        await self.owner.execute('''CREATE FUNCTION maple_slack_replies.delay_identity() RETURNS trigger
            LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(0.2); RETURN NEW; END $$;
            CREATE TRIGGER delay_identity BEFORE INSERT ON maple_slack_replies.identity
            FOR EACH ROW EXECUTE FUNCTION maple_slack_replies.delay_identity();''')
        first,other=await asyncio.gather(self._open(principal='slack:T1:U1'),
                                         self._open(principal='slack:T1:U2'))
        self.outbox=first
        try:
            self.assertEqual(await first.begin_next(),None)
            self.assertEqual(await other.begin_next(),None)
            row=await self.owner.fetchrow('SELECT principal,team_id,bot_id FROM maple_slack_replies.identity')
            self.assertIn(row['principal'],('slack:T1:U1','slack:T1:U2'))
            self.assertEqual((row['team_id'],row['bot_id']),('T1','B1'))
        finally:
            await other.close()

    async def test_concurrent_initialization_cannot_mix_slack_apps(self):
        await self.outbox.close(); self.outbox=None
        await self.owner.execute('DELETE FROM maple_slack_replies.identity')
        await self.owner.execute('''CREATE FUNCTION maple_slack_replies.delay_identity() RETURNS trigger
            LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(0.2); RETURN NEW; END $$;
            CREATE TRIGGER delay_identity BEFORE INSERT ON maple_slack_replies.identity
            FOR EACH ROW EXECUTE FUNCTION maple_slack_replies.delay_identity();''')
        outcomes=await asyncio.gather(self._open(principal='slack:T1:U1'),
            self._open(principal='slack:T2:U2',team_id='T2',bot_id='B2'),return_exceptions=True)
        owners=[value for value in outcomes if isinstance(value,PostgresSlackReplyOutbox)]
        self.assertEqual(len(owners),1)
        self.outbox=owners[0]
        self.assertEqual(sum(isinstance(value,ValueError) for value in outcomes),1)
        row=await self.owner.fetchrow('SELECT team_id,bot_id FROM maple_slack_replies.identity')
        self.assertEqual((row['team_id'],row['bot_id']),(self.outbox.team_id,self.outbox.bot_id))

    async def test_channel_pacing_and_rate_limits_are_shared_across_principals(self):
        other=await self._open(principal='other@example.org')
        try:
            with patch('maple.slack_reply_outbox_postgres.time.time_ns',return_value=100_000_000_000):
                results=await asyncio.gather(self.outbox.pace_channel('D1',starting=True),
                                             other.pace_channel('D1',starting=True),return_exceptions=True)
                self.assertEqual(sum(value is None for value in results),1)
                self.assertEqual(sum(isinstance(value,RuntimeError) for value in results),1)
                winner,loser=(self.outbox,other) if results[0] is None else (other,self.outbox)
                await loser.pace_channel('D2',starting=True)
                await loser.pace_channel('D2',starting=False)
            # An active sender still owns the channel even if its deadline has elapsed.
            with patch('maple.slack_reply_outbox_postgres.time.time_ns',return_value=1_000_000_000_000):
                with self.assertRaises(RuntimeError): await loser.pace_channel('D1',starting=True)
                await winner.pace_channel('D1',starting=False)
                with self.assertRaises(RuntimeError): await loser.pace_channel('D1',starting=True)
            with patch('maple.slack_reply_outbox_postgres.time.time_ns',return_value=1_010_000_000_000):
                await loser.pace_channel('D1',starting=True)
                with self.assertRaises(ValueError): await winner.pace_channel('D1',starting=False)
                await loser.pace_channel('D1',starting=False)
                await loser.observe_rate_limit(((b'Retry-After',b'90'),))
                with self.assertRaises(RuntimeError): await winner.pace_channel('D3',starting=True)
            await other.close(); other=await self._open(principal='other@example.org')
            with patch('maple.slack_reply_outbox_postgres.time.time_ns',return_value=1_099_000_000_000):
                with self.assertRaises(RuntimeError): await self.outbox.pace_channel('D3',starting=True)
            with patch('maple.slack_reply_outbox_postgres.time.time_ns',return_value=1_101_000_000_000):
                await self.outbox.pace_channel('D3',starting=True)
                await self.outbox.pace_channel('D3',starting=False)
        finally:
            await other.close()

    async def test_rate_limit_observation_serializes_with_another_principals_admission(self):
        entered=asyncio.Event(); release=asyncio.Event()
        class BlockingAudit:
            async def record(self,kind,raw):
                if kind=='slack_reply_channel_pacing': entered.set(); await release.wait()
        await self.outbox.close(); self.outbox=None
        self.outbox=await self._open(audit=AuditLatch(BlockingAudit()))
        other=await self._open(principal='other@example.org')
        start=limit=None
        try:
            with patch('maple.slack_reply_outbox_postgres.time.time_ns',return_value=100_000_000_000):
                start=asyncio.create_task(self.outbox.pace_channel('D1',starting=True))
                await asyncio.wait_for(entered.wait(),3)
                limit=asyncio.create_task(other.observe_rate_limit(((b'Retry-After',b'90'),)))
                with self.assertRaises(TimeoutError): await asyncio.wait_for(asyncio.shield(limit),0.15)
                release.set(); await asyncio.gather(start,limit)
                with self.assertRaises(RuntimeError): await other.pace_channel('D2',starting=True)
                await self.outbox.pace_channel('D1',starting=False)
        finally:
            release.set()
            for task in (start,limit):
                if task is not None and not task.done(): task.cancel()
            await asyncio.gather(*(task for task in (start,limit) if task is not None),return_exceptions=True)
            await other.close()

    async def test_connection_loss_releases_channel_lease_but_keeps_the_pacing_deadline(self):
        from maple.slack_reply_limits import CHANNEL_SPACING_SECONDS, HTTP_TIMEOUT_SECONDS
        other=await self._open(principal='other@example.org')
        try:
            with patch('maple.slack_reply_outbox_postgres.time.time_ns',return_value=100_000_000_000):
                await self.outbox.pace_channel('D1',starting=True)
                pid=await self.outbox.connection.fetchval('SELECT pg_backend_pid()')
                await self.admin.fetchval('SELECT pg_terminate_backend($1)',pid)
                with self.assertRaises(RuntimeError): await other.pace_channel('D1',starting=True)
            later=100_000_000_000+(HTTP_TIMEOUT_SECONDS+CHANNEL_SPACING_SECONDS+1)*1_000_000_000
            with patch('maple.slack_reply_outbox_postgres.time.time_ns',return_value=later):
                await other.pace_channel('D1',starting=True)
                await other.pace_channel('D1',starting=False)
        finally:
            await other.close()

    async def test_slack_429_for_one_user_delays_another_users_real_sender(self):
        from aiohttp import web
        from maple.slack_reply_contract import SlackRateLimited
        from maple.slack_reply import SlackReply
        from test_mediation import CheckBox, Loader
        other=await self._open(principal='other@example.org')
        calls=[]
        async def send(request):
            payload=await request.json(); calls.append(payload)
            if payload['channel']=='D1':
                return web.Response(status=429,headers={'Retry-After':'90'},body=b'rate limited')
            return web.json_response({'ok':True,'channel':payload['channel'],'ts':'456.78',
                'message':{'text':payload['text'],'thread_ts':payload['thread_ts']}})
        app=web.Application(); app.router.add_post('/api/chat.postMessage',send)
        runner=web.AppRunner(app); await runner.setup()
        site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
        endpoint='http://127.0.0.1:%d/api/chat.postMessage' % site._server.sockets[0].getsockname()[1]
        raw=json.loads(frame()); raw['payload']['event_id']='two'
        raw['payload']['event'].update(user='U2',channel='D2',ts='234.56')
        request_b=extract(json.dumps(raw).encode(),team_id='T1',bot_id='B1')
        def sender(outbox):
            return SlackReply(self.audit,Loader(self.audit),CheckBox(),team_id='T1',token='xoxb-fixture',
                              endpoint=endpoint,allow_loopback_fixture=True,rate_limiter=outbox)
        try:
            with patch('maple.slack_reply_outbox_postgres.time.time_ns',return_value=100_000_000_000):
                with self.assertRaises(SlackRateLimited) as rejected:
                    await sender(self.outbox).post(request=self.request,principal='owner@example.org',text='first')
                self.assertEqual(rejected.exception.delay, 90)
                with self.assertRaises(PacingBusy):
                    await sender(other).post(request=request_b,principal='other@example.org',text='second')
                self.assertEqual([item['channel'] for item in calls],['D1'])
            await other.close(); other=await self._open(principal='other@example.org')
            with patch('maple.slack_reply_outbox_postgres.time.time_ns',return_value=191_000_000_000):
                result=await sender(other).post(request=request_b,principal='other@example.org',text='second')
                self.assertTrue(result['delivered'])
            self.assertEqual([item['channel'] for item in calls],['D1','D2'])
        finally:
            await runner.cleanup(); await other.close()

    async def _reopen(self):
        await self.outbox.close(); self.outbox=await self._open()

    async def enqueue(self,**changes):
        args={'request':self.request,'worker_event_id':'worker-1','event_ids':['event:one','event:two'],
              'text':'reply Ω\n','justification':b'agent reason'}
        args.update(changes)
        return await self.outbox.enqueue(**args)

    async def test_exact_reply_and_unconfirmed_attempt_survive_reopen(self):
        import asyncpg
        job=await self.enqueue(); self.assertEqual(await self.enqueue(),job)
        with self.assertRaises(ReplyConflict): await self.enqueue(text='different')
        self.assertEqual(await self.outbox.staged_events(('worker-1','worker-2')),{'worker-1'})
        staged=await self.outbox.staged('worker-1','D1','123.45')
        self.assertEqual(staged['job_id'],job)
        self.assertEqual(base64.b64decode(staged['payload']['raw_envelope_base64']),frame())
        self.assertEqual(base64.b64decode(staged['payload']['justification_base64']),b'agent reason')
        first=await self.outbox.begin_next(); self.assertEqual((first['job_id'],first['attempt']),(job,1))
        with self.assertRaises(asyncpg.InsufficientPrivilegeError):
            await self.outbox.connection.execute("UPDATE maple_slack_replies.replies SET payload='changed'")
        with self.assertRaises(asyncpg.InsufficientPrivilegeError):
            await self.outbox.connection.execute('DELETE FROM maple_slack_replies.replies')
        await self._reopen()
        retry=await self.outbox.begin_next(); self.assertEqual((retry['job_id'],retry['attempt']),(job,2))
        result={'decision':True,'delivered':True,'ts':'456.78','thread':'confirmed',
                'fidelity':'exact','request_id':'review-1'}
        with self.assertRaises(StaleReplyAttempt): await self.outbox.finish(job,1,result)
        await self.outbox.finish(job,2,result)
        await self._reopen()
        confirmed=await self.outbox.confirmed_reply('worker-1','D1','123.45')
        self.assertEqual((confirmed['job_id'],confirmed['result']),(job,result))
        self.assertEqual(confirmed['payload']['text'],'reply \u03a9\n')
        self.assertIsNone(await self.outbox.confirmed_reply('worker-1','D2','123.45'))
        self.assertIsNone(await self.outbox.begin_next())
        self.assertEqual((await self.outbox.staged('worker-1','D1','123.45'))['state'],'delivered')

    async def test_association_is_immutable_and_survives_reopen(self):
        import asyncpg
        value={'request':{'messages':['u-0001']},'result':{'associations':[]}}
        self.assertIsNone(await self.outbox.association('worker-1'))
        await self.outbox.save_association('worker-1',value)
        await self.outbox.save_association('worker-1',value)
        with self.assertRaises(ReplyConflict):
            await self.outbox.save_association('worker-1',{'changed':True})
        with self.assertRaises(asyncpg.InsufficientPrivilegeError):
            await self.outbox.connection.execute('DELETE FROM maple_slack_replies.associations')
        await self._reopen()
        self.assertEqual(await self.outbox.association('worker-1'),value)

    async def test_existing_database_needs_association_migration_and_restricted_grant(self):
        await self.outbox.close(); self.outbox=None
        root = Path(__file__).resolve().parents[1]
        await self.owner.execute((root/'tests/fixtures/slack-replies-legacy-scope-postgres.sql').read_text())
        await self.owner.execute('DROP TABLE maple_slack_replies.associations')
        with self.assertRaisesRegex(ValueError,'schema is incomplete'): await self._open()
        await self.owner.execute((root/'config/slack-replies-associations-postgres.sql').read_text())
        with self.assertRaisesRegex(ValueError,'invalid privileges'): await self._open()
        await self.owner.execute(f'GRANT SELECT,INSERT ON maple_slack_replies.associations TO "{self.role}"')
        with self.assertRaisesRegex(ValueError,'conversation migration is required'):
            await self._open()
        await self.owner.execute((root/'config/slack-replies-conversations-postgres.sql').read_text())
        self.outbox=await self._open()
        await self.outbox.save_association('worker-1',{'test':'value'})
        self.assertEqual(await self.outbox.association('worker-1'),{'test':'value'})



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

    async def test_preview_is_not_a_complete_final_after_restart(self):
        job=await self.enqueue(stream={'turn_id':'turn-1','position':1,'kind':'final'})
        attempt=await self.outbox.begin_next()
        await self.outbox.finish(job,attempt['attempt'],{'decision':True,'delivered':True,'ts':'456.78',
            'thread':'confirmed','fidelity':'preview','request_id':'review-1'})
        await self._reopen()
        self.assertIsNone(await self.outbox.confirmed_turn_final('turn-1','D1','123.45'))
        retained=await self.outbox.turn_final_replies('turn-1','D1','123.45')
        self.assertEqual(retained[0]['result']['fidelity'],'preview')

    async def test_incomplete_reply_is_not_a_complete_final_after_restart(self):
        job=await self.enqueue(stream={'turn_id':'turn-1','position':1,'kind':'final'},incomplete=True)
        attempt=await self.outbox.begin_next()
        await self.outbox.finish(job,attempt['attempt'],{'decision':True,'delivered':True,'ts':'456.78',
            'thread':'confirmed','fidelity':'exact','request_id':'review-1'})
        await self._reopen()
        self.assertIsNone(await self.outbox.confirmed_turn_final('turn-1','D1','123.45'))
        retained=await self.outbox.turn_final_replies('turn-1','D1','123.45')
        self.assertTrue(retained[0]['payload']['response_incomplete'])

    async def test_unconfirmed_thread_never_becomes_an_edit_anchor(self):
        job=await self.enqueue(); await self.outbox.begin_next()
        await self.outbox.finish(job,1,{'decision':True,'delivered':True,'ts':'456.78',
            'thread':'unconfirmed','fidelity':'unconfirmed','request_id':'review-1'})
        await self._reopen()
        self.assertIsNone(await self.outbox.confirmed_reply('worker-1','D1','123.45'))

    async def test_live_order_and_supersession_survive_reopen(self):
        async def enqueue(event_id,position):
            return await self.outbox.enqueue(request=self.request,worker_event_id=event_id,
                event_ids=['event:one'],text=event_id,
                stream={'turn_id':'turn-1','position':position,'kind':'progress'})
        new=await enqueue('newer',2); job=await self.outbox.begin_next()
        await self.outbox.finish(new,job['attempt'],{'decision':True,'delivered':True,'ts':'456.78',
            'thread':'confirmed','fidelity':'exact','request_id':'review-1'})
        old=await enqueue('older',1); job=await self.outbox.begin_next()
        state=await self.outbox.stream_state(old,job['payload'])
        self.assertEqual(state['latest']['position'],2)
        self.assertEqual(state['anchor']['job_id'],new)
        await self.outbox.supersede(old,job['attempt'])
        await self._reopen()
        self.assertEqual((await self.outbox.staged('older','D1','123.45'))['state'],'superseded')
        self.assertIsNone(await self.outbox.begin_next())

    async def test_final_reply_history_retains_confirmed_and_pending_coverage(self):
        first=await self.enqueue(worker_event_id='first',event_ids=['event:one','event:two'],
            answered_event_ids=['event:one'],stream={'turn_id':'turn-1','position':1,'kind':'final'})
        attempt=await self.outbox.begin_next()
        await self.outbox.finish(first,attempt['attempt'],{'decision':True,'delivered':True,'ts':'456.78',
            'thread':'confirmed','fidelity':'exact','request_id':'review-1'})
        await self.enqueue(worker_event_id='second',event_ids=['event:one','event:two'],
            answered_event_ids=['event:two'],stream={'turn_id':'turn-1','position':2,'kind':'final'})
        await self._reopen()
        history=await self.outbox.turn_final_replies('turn-1','D1','123.45')
        self.assertEqual([(row['worker_event_id'],row['state'],row['payload']['answered_event_ids'])
                          for row in history], [('first','delivered',['event:one']),
                                                ('second','pending',['event:two'])])
        self.assertEqual(history[0]['result']['fidelity'],'exact')
        self.assertEqual(await self.outbox.turn_final_replies('other','D1','123.45'),[])

    async def test_stream_state_reports_pending_older_reply(self):
        progress=await self.enqueue(worker_event_id='progress',event_ids=['event:one'],
            stream={'turn_id':'turn-1','position':1,'kind':'progress'})
        attempt=await self.outbox.begin_next()
        await self.outbox.finish(progress,attempt['attempt'],{'decision':True,'delivered':True,'ts':'456.78',
            'thread':'confirmed','fidelity':'changed','request_id':'review-1'})
        await self.enqueue(worker_event_id='final',event_ids=['event:one'],
            stream={'turn_id':'turn-1','position':2,'kind':'final'})
        current=await self.outbox.staged('progress','D1','123.45')
        state=await self.outbox.stream_state('future-job',current['payload'])
        self.assertEqual(state['latest']['kind'],'progress')
        self.assertTrue(state['pending'])
        self.assertEqual(await self.outbox.anchor_turn('D1','123.45','456.78'),'turn-1')
        self.assertIsNone(await self.outbox.anchor_turn('D1','123.45','different'))

    async def test_denied_stream_sources_survive_reopen_and_are_turn_scoped(self):
        job=await self.enqueue(stream={'turn_id':'turn-1','position':1,'kind':'progress'})
        attempt=await self.outbox.begin_next()
        await self.outbox.finish(job,attempt['attempt'],{'decision':False,'reason':'fixture denial'})
        await self._reopen()
        selected=await self.outbox.denied_stream_replies({'channel':'D1','thread_ts':'123.45',
                                                           'stream':{'turn_id':'turn-1'}})
        self.assertEqual(len(selected),1)
        self.assertEqual((selected[0]['job_id'],selected[0]['result']['reason']),(job,'fixture denial'))
        self.assertEqual(await self.outbox.denied_stream_replies({'channel':'D1','thread_ts':'123.45',
                                                                  'stream':{'turn_id':'other'}}),[])

    async def test_newest_progress_and_final_are_selected_within_one_stream(self):
        async def enqueue(event_id,position,kind):
            return await self.outbox.enqueue(request=self.request,worker_event_id=event_id,event_ids=['event:one'],
                text=event_id,stream={'turn_id':'turn-1','position':position,'kind':kind})
        await enqueue('older',1,'progress'); newer=await enqueue('newer',2,'progress')
        job=await self.outbox.begin_next(); self.assertEqual(job['job_id'],newer)
        await self.outbox.finish(newer,job['attempt'],{'decision':True,'delivered':True,'ts':'456.78',
            'thread':'confirmed','fidelity':'exact','request_id':'review-1'})
        final=await enqueue('final',3,'final')
        self.assertEqual((await self.outbox.begin_next())['job_id'],final)

    async def test_uncertain_worker_reply_with_nul_remains_retryable(self):
        job=await self.enqueue(text='worker output\x00after')
        first=await self.outbox.begin_next()
        await self.outbox.uncertain(job,first['attempt'])
        self.assertEqual((await self.outbox.begin_next())['job_id'],job)

    async def test_worker_reply_cannot_use_reserved_chat_source(self):
        with self.assertRaises(ValueError): await self.enqueue(worker_event_id='maple-chat:forged')

    async def test_existing_database_stream_migration(self):
        await self.outbox.close(); self.outbox=None
        await self.owner.execute('DROP TABLE maple_slack_replies.superseded_jobs')
        await self.owner.execute('ALTER TABLE maple_slack_replies.replies DROP COLUMN stream_turn, '
                                 'DROP COLUMN stream_position, DROP COLUMN stream_kind')
        migration=(Path(__file__).resolve().parents[1]/'config'/'slack-replies-stream-postgres.sql').read_text()
        await self.owner.execute(migration); await self.owner.execute(migration)
        await self.owner.execute(f'GRANT SELECT,INSERT ON maple_slack_replies.superseded_jobs TO "{self.role}"')
        self.outbox=await self._open()
        self.assertIsNone(await self.outbox.begin_next())

    async def test_stream_queries_preserve_unusual_reply_text(self):
        job=await self.outbox.enqueue(request=self.request,worker_event_id='one',event_ids=['event:one'],
            text='\x00Ω',stream={'turn_id':'turn-1','position':1,'kind':'progress'})
        attempt=await self.outbox.begin_next()
        await self.outbox.finish(job,attempt['attempt'],{'decision':True,'delivered':True,'ts':'456.78',
            'thread':'confirmed','fidelity':'exact','request_id':'review-1'})
        await self.outbox.enqueue(request=self.request,worker_event_id='two',event_ids=['event:one'],
            text='later',stream={'turn_id':'turn-1','position':2,'kind':'progress'})
        next_job=await self.outbox.begin_next()
        state=await self.outbox.stream_state(next_job['job_id'],next_job['payload'])
        self.assertEqual(state['anchor']['payload']['text'],'\x00Ω')
        with self.assertRaisesRegex(ValueError,'Invalid prepared reply'):
            await self.outbox.enqueue(request=self.request,worker_event_id='invalid',event_ids=['event:one'],
                text='\ud800',stream={'turn_id':'turn-1','position':3,'kind':'progress'})

    async def test_final_checks_for_later_uncertain_progress(self):
        later=await self.outbox.enqueue(request=self.request,worker_event_id='later',event_ids=['event:one'],
            text='later',stream={'turn_id':'turn-1','position':2,'kind':'progress'})
        attempt=await self.outbox.begin_next(); await self.outbox.uncertain(later,attempt['attempt'])
        final=await self.outbox.enqueue(request=self.request,worker_event_id='final',event_ids=['event:one'],
            text='final',stream={'turn_id':'turn-1','position':1,'kind':'final'})
        job=await self.outbox.begin_next()
        self.assertEqual(job['job_id'],final)
        self.assertTrue((await self.outbox.stream_state(final,job['payload']))['waiting'])

    async def test_retired_progress_releases_worker_and_upgrade_after_restart(self):
        old = await self.enqueue(worker_event_id='old',stream={'turn_id':'turn-1','position':1,'kind':'progress'})
        job = await self.outbox.begin_next()
        self.assertTrue(await self.outbox.has_pending_replies())
        await self.outbox.supersede(old, job['attempt'])
        self.assertFalse(await self.outbox.has_pending_replies())
        await self._reopen()
        self.assertIsNone(await self.outbox.begin_next())
        self.assertFalse(await self.outbox.has_pending_replies())
        await self.enqueue(worker_event_id='new',stream={'turn_id':'turn-1','position':2,'kind':'final'})
        self.assertTrue(await self.outbox.has_pending_replies())

    async def test_superseded_retry_keeps_uncertain_effect_blocking_edits_after_reopen(self):
        old=await self.enqueue(worker_event_id='old',stream={'turn_id':'turn-1','position':1,'kind':'final'})
        first=await self.outbox.begin_next(); await self.outbox.uncertain(old,first['attempt'])
        retry=await self.outbox.begin_next(); await self.outbox.supersede(old,retry['attempt'])
        await self._reopen()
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
        await self._reopen()
        job=await self.outbox.begin_next(); self.assertEqual(job['attempt'],3)
        await self.outbox.supersede(old,job['attempt'])
        await self._reopen()
        new=await self.enqueue(worker_event_id='new',stream={'turn_id':'turn-1','position':2,'kind':'final'})
        job=await self.outbox.begin_next()
        self.assertFalse((await self.outbox.stream_state(new,job['payload']))['waiting'])
        self.assertFalse(await self.outbox.unsettled_thread('D1','123.45',new))

    async def test_preflight_deferral_does_not_erase_earlier_uncertain_delivery(self):
        old=await self.enqueue(worker_event_id='old',stream={'turn_id':'turn-1','position':1,'kind':'progress'})
        first=await self.outbox.begin_next(); await self.outbox.uncertain(old,first['attempt'])
        retry=await self.outbox.begin_next(); await self.outbox.defer(old,retry['attempt'])
        self.assertTrue(await self.outbox.unsettled_thread('D1','123.45','other'))
        retry=await self.outbox.begin_next(); await self.outbox.supersede(old,retry['attempt'])
        await self._reopen()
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
        with self.assertRaises(ReplyUnavailable): await self.outbox.defer(old,job['attempt'])
        self.raw=Audit(); self.audit=AuditLatch(self.raw); await self._reopen()
        row=await self.owner.fetchrow('SELECT state,effect_uncertain FROM maple_slack_replies.replies WHERE job_id=$1',old)
        self.assertEqual(tuple(row),('uncertain',True))

    async def test_uncertainty_migration_preserves_legacy_ambiguity_and_requires_stopped_owners(self):
        retry=await self.enqueue(worker_event_id='retry')
        uncertain=await self.enqueue(worker_event_id='uncertain')
        superseded=await self.enqueue(worker_event_id='superseded')
        await self.owner.execute("UPDATE maple_slack_replies.replies SET state='delivered',attempt=2 WHERE job_id=$1",retry)
        await self.owner.execute("UPDATE maple_slack_replies.replies SET state='uncertain',attempt=1 WHERE job_id=$1",uncertain)
        await self.owner.execute("UPDATE maple_slack_replies.replies SET state='inflight',attempt=1 WHERE job_id=$1",superseded)
        await self.owner.execute('INSERT INTO maple_slack_replies.superseded_jobs(job_id) VALUES($1)',superseded)
        migration=(Path(__file__).resolve().parents[1]/'config'/'slack-replies-effect-uncertainty-postgres.sql').read_text()
        with self.assertRaisesRegex(Exception,'Stop Slack reply owners'): await self.owner.execute(migration)
        await self.owner.execute('ROLLBACK')
        await self.outbox.close(); self.outbox=None
        await self.owner.execute('DROP TRIGGER replies_mark_uncertain ON maple_slack_replies.replies')
        await self.owner.execute('ALTER TABLE maple_slack_replies.replies DROP COLUMN effect_uncertain')
        with self.assertRaisesRegex(ValueError,'uncertainty migration'): await self._open()
        await self.owner.execute(migration); await self.owner.execute(migration)
        rows=await self.owner.fetch('SELECT job_id,effect_uncertain FROM maple_slack_replies.replies')
        self.assertEqual({row['job_id']:row['effect_uncertain'] for row in rows},
                         {retry:True,uncertain:True,superseded:False})
        self.outbox=await self._open()
        await self.outbox.connection.execute("UPDATE maple_slack_replies.replies SET state='uncertain' WHERE job_id=$1",superseded)
        self.assertTrue(await self.owner.fetchval('SELECT effect_uncertain FROM maple_slack_replies.replies WHERE job_id=$1',
                                                  superseded))

    async def test_existing_database_migration_keeps_historical_jobs_unconfirmed(self):
        job=await self.enqueue(); await self.outbox.begin_next()
        await self.outbox.finish(job,1,{'decision':True,'delivered':True,'ts':'456.78',
            'thread':'confirmed','fidelity':'exact','request_id':'review-1'})
        await self.outbox.close(); self.outbox=None
        await self.owner.execute('ALTER TABLE maple_slack_replies.replies DROP COLUMN outcome')
        migration=(Path(__file__).resolve().parents[1]/'config'/'slack-replies-outcome-postgres.sql').read_text()
        await self.owner.execute(migration)
        await self.owner.execute(migration)
        await self.owner.execute(f'GRANT UPDATE(outcome) ON maple_slack_replies.replies TO "{self.role}"')
        self.outbox=await self._open()
        self.assertIsNone(await self.outbox.confirmed_reply('worker-1','D1','123.45'))
        self.assertEqual((await self.outbox.staged('worker-1','D1','123.45'))['state'],'delivered')

    async def test_reply_without_justification_survives_reopen(self):
        job=await self.outbox.enqueue(request=self.request,worker_event_id='worker-1',
                                      event_ids=['event:one','event:two'],text='reply')
        await self._reopen()
        staged=await self.outbox.staged('worker-1','D1','123.45')
        self.assertEqual(staged['job_id'],job)
        self.assertEqual(staged['payload']['justification_base64'],'')
        self.assertEqual((await self.outbox.begin_next())['job_id'],job)

    async def test_identity_lease_and_restricted_role_are_enforced(self):
        with self.assertRaises(ValueError): await self._open(bot_id='bad\x00bot')
        with self.assertRaises(BlockingIOError): await self._open()
        await self.outbox.close(); self.outbox=None
        with self.assertRaises(ValueError): await self._open(team_id='T2')
        other=await self._open(principal='other@example.org')
        await other.close()
        await self.owner.execute(f'GRANT UPDATE(payload) ON maple_slack_replies.replies TO "{self.role}"')
        with self.assertRaises(ValueError): await self._open()
        await self.owner.execute(f'REVOKE UPDATE(payload) ON maple_slack_replies.replies FROM "{self.role}"')
        self.outbox=await self._open()

    async def test_invalid_worker_identifier_does_not_latch_postgres_reply_queue(self):
        with self.assertRaises(ValueError): await self.outbox.has_staged_for_event('bad\ud800id')
        self.assertFalse(self.outbox.rate_limit_failed)
        self.assertIsNotNone(await self.enqueue())

    async def test_update_rate_limit_is_recorded_and_survives_reopen(self):
        await self.enqueue()
        with patch('maple.slack_reply_outbox_postgres.time.time_ns',return_value=100_000_000_000):
            await self.outbox.observe_rate_limit(((b'Retry-After',b'10'),),method='chat.update')
            self.assertIsNone(await self.outbox.begin_next())
        self.assertEqual([row for kind,row in self.raw.rows if kind=='slack_reply_rate_limit'][-1]['method'],'chat.update')
        await self._reopen()
        with patch('maple.slack_reply_outbox_postgres.time.time_ns',return_value=110_000_000_001):
            self.assertIsNotNone(await self.outbox.begin_next())

    async def test_pacing_and_rate_limit_survive_reopen(self):
        await self.enqueue()
        with patch('maple.slack_reply_outbox_postgres.time.time_ns',return_value=100_000_000_000):
            await self.outbox.pace_channel('D1',starting=True)
            await self.outbox.observe_rate_limit(((b'Retry-After',b'10'),(b'retry-after',b'90')))
            with self.assertRaises(RuntimeError): await self.outbox.pace_channel('D1',starting=True)
        await self._reopen()
        with patch('maple.slack_reply_outbox_postgres.time.time_ns',return_value=189_999_999_999):
            self.assertIsNone(await self.outbox.begin_next())
        with patch('maple.slack_reply_outbox_postgres.time.time_ns',return_value=190_000_000_001):
            self.assertIsNotNone(await self.outbox.begin_next())

    async def test_audit_and_database_failures_stop_until_reopen(self):
        await self.enqueue(); self.raw.fail='slack_reply_attempt'
        with self.assertRaises(ReplyUnavailable): await self.outbox.begin_next()
        self.assertTrue(self.audit.failed); self.assertTrue(self.outbox.rate_limit_failed)
        self.raw=Audit(); self.audit=AuditLatch(self.raw)
        await self._reopen()
        self.assertEqual((await self.outbox.begin_next())['attempt'],1)
        pid=await self.outbox.connection.fetchval('SELECT pg_backend_pid()')
        await self.admin.fetchval('SELECT pg_terminate_backend($1)',pid)
        with self.assertRaises(ReplyUnavailable): await self.outbox.begin_next()
        with self.assertRaises(ReplyUnavailable): await self.outbox.begin_next()
        await self._reopen()
        self.assertEqual((await self.outbox.begin_next())['attempt'],2)

    async def test_killed_owner_retries_an_inflight_attempt(self):
        await self.enqueue(); await self.outbox.close(); self.outbox=None
        code='''
import asyncio,sys
from maple.audit_latch import AuditLatch
from maple.slack_reply_outbox_postgres import PostgresSlackReplyOutbox
class Audit:
    async def record(self,kind,raw): return 1
async def main():
    outbox=await PostgresSlackReplyOutbox.open(sys.argv[1],AuditLatch(Audit()),principal='owner@example.org',
        team_id='T1',bot_id='B1',allow_insecure_loopback_fixture=True)
    job=await outbox.begin_next()
    print(job['attempt'],flush=True)
    await asyncio.Event().wait()
asyncio.run(main())
'''
        process=await asyncio.create_subprocess_exec(sys.executable,'-c',code,str(self.secret),
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        try: self.assertEqual(await asyncio.wait_for(process.stdout.readline(),10),b'1\n')
        finally:
            if process.returncode is None: process.kill()
            await asyncio.wait_for(process.communicate(),5)
        async with asyncio.timeout(5):
            while self.outbox is None:
                try: self.outbox=await self._open()
                except BlockingIOError: await asyncio.sleep(.05)
        self.assertEqual((await self.outbox.begin_next())['attempt'],2)





if __name__=='__main__': unittest.main()
