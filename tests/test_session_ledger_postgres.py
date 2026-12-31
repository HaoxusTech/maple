"""Qualify stable session and chat delivery against disposable PostgreSQL."""

from followup_fixture import confirm_followup

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
import sys
from urllib.parse import urlsplit
from unittest.mock import patch
import uuid

from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditClient, CheckBoxAuditServer
from maple.checkbox_postgres import CheckBoxPostgresAudit
from maple.session_audit_history import SessionAuditSnapshot, _event
from maple.session_ledger_postgres import PostgresSessionLedger, SessionConflict
from maple.native_user_sessions import PostgresNativeUserSessions, SessionBindingConflict, SlackConversation
from maple.decision_notes import DecisionNoteClient, DecisionNoteRelay, NoteInvalid, validate_note
from maple.mediation import EffectUncertain
from maple.slack_delivery import SlackDelivery
from maple.slack_receipts_postgres import PostgresSlackReceipts
from maple.session_preservation_supervisor import SessionPreservationSupervisor


class Audit:
    def __init__(self): self.rows=[]; self.fail_after=None
    async def record(self,kind,raw):
        self.rows.append((kind,raw))
        if self.fail_after==kind:
            self.fail_after=None
            raise OSError('Synthetic lost audit acknowledgement')
        return len(self.rows)


@unittest.skipUnless(os.environ.get('MAPLE_TEST_PG_ADMIN'),'Set the disposable loopback PostgreSQL fixture URI')
class SessionLedgerPostgresTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import asyncpg
        uri=os.environ['MAPLE_TEST_PG_ADMIN']; parsed=urlsplit(uri)
        if (parsed.scheme not in ('postgres','postgresql') or parsed.hostname!='127.0.0.1'
                or parsed.username!='postgres' or parsed.path!='/maple_audit_fixture'
                or parsed.query!='sslmode=disable' or parsed.port is None):
            raise ValueError('A dedicated loopback fixture administrator is required')
        self.admin=await asyncpg.connect(uri); self.owner=self.ledger=self.native_sessions=None
        self.extra=[]
        self.created_db=self.created_role=False
        suffix=uuid.uuid4().hex; self.database='maple_session_fixture_'+suffix; self.role='maple_session_'+suffix
        self.addAsyncCleanup(self.cleanup_postgres)
        await self.admin.execute(f'CREATE ROLE "{self.role}" LOGIN PASSWORD \'fixture-password\'')
        self.created_role=True
        await self.admin.execute(f'CREATE DATABASE "{self.database}"'); self.created_db=True
        self.owner=await asyncpg.connect(uri,database=self.database)
        migration=(Path(__file__).resolve().parents[1]/'config'/'session-ledger-postgres.sql').read_text()
        await self.owner.execute(migration)
        native=(Path(__file__).resolve().parents[1]/'config'/'native-user-sessions-postgres.sql').read_text()
        await self.owner.execute(native)
        receipts=(Path(__file__).resolve().parents[1]/'config'/'slack-receipts-postgres.sql').read_text()
        await self.owner.execute(receipts)
        await self.owner.execute(f'''
            GRANT USAGE ON SCHEMA maple_session_ledger TO "{self.role}";
            GRANT SELECT,INSERT ON ALL TABLES IN SCHEMA maple_session_ledger TO "{self.role}";
            GRANT UPDATE(state,audit_sequence) ON maple_session_ledger.events TO "{self.role}";
            GRANT UPDATE(thread_id) ON maple_session_ledger.native_user_sessions TO "{self.role}";
            GRANT USAGE ON ALL SEQUENCES IN SCHEMA maple_session_ledger TO "{self.role}";
            GRANT USAGE ON SCHEMA maple_slack_receipts TO "{self.role}";
            GRANT SELECT,INSERT ON ALL TABLES IN SCHEMA maple_slack_receipts TO "{self.role}";
            GRANT UPDATE(state,attempt,lease_until,failure_due) ON maple_slack_receipts.requests TO "{self.role}";
            GRANT UPDATE(refused) ON maple_slack_receipts.native_queue_inputs TO "{self.role}";
            GRANT UPDATE(state,attempt) ON maple_slack_receipts.interactions TO "{self.role}";
            GRANT UPDATE(state,attempt,retry_after_ns,outcome) ON maple_slack_receipts.control_reply_delivery TO "{self.role}";
            GRANT UPDATE(state,attempt,retry_after_ns,outcome) ON maple_slack_receipts.question_notice_delivery TO "{self.role}";
            GRANT UPDATE(revision,boot_id,last_ns,last_wall_ns,goal_id,armed)
                ON maple_slack_receipts.conversation_activity TO "{self.role}";
            GRANT DELETE ON maple_slack_receipts.preservation_goals TO "{self.role}";
            GRANT UPDATE(revision,boot_id,last_ns,last_wall_ns,goal_id,armed) ON maple_slack_receipts.user_conversation_activity TO "{self.role}";
            GRANT DELETE ON maple_slack_receipts.user_preservation_goals TO "{self.role}";
            GRANT UPDATE(paused) ON maple_slack_receipts.delivery_pause,maple_slack_receipts.user_delivery_pause TO "{self.role}";
            GRANT USAGE ON ALL SEQUENCES IN SCHEMA maple_slack_receipts TO "{self.role}";
        ''')
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.secret=root/'postgres-uri'
        self.secret.write_text(f'postgresql://{self.role}:fixture-password@127.0.0.1:{parsed.port}/'
                               f'{self.database}?sslmode=disable',encoding='ascii')
        self.secret.chmod(0o600)
        self.sink=Audit(); self.audit=AuditLatch(self.sink)
        self.native_sessions=await PostgresNativeUserSessions.open(self.secret,allow_insecure_loopback_fixture=True)
        self.thread=str(uuid.uuid4())
        await self.native_sessions.bind(email='owner@example.org',team_id='T1',user_id='U1',thread_id=self.thread)
        self.ledger=await self.open()

    async def open(self,*,principal='owner@example.org'):
        return await PostgresSessionLedger.open(self.secret,self.audit,principal=principal,
            native_sessions=self.native_sessions,team_id='T1',
                                                allow_insecure_loopback_fixture=True)

    async def cleanup_postgres(self):
        if self.ledger is not None: await self.ledger.close()
        for item in self.extra: await item.close()
        if self.native_sessions is not None: await self.native_sessions.close()
        if self.owner is not None: await self.owner.close()
        try:
            if self.created_db: await self.admin.execute(f'DROP DATABASE "{self.database}"')
            if self.created_role: await self.admin.execute(f'DROP ROLE "{self.role}"')
        finally: await self.admin.close()

    async def test_sandbox_input_is_audited_in_the_verified_session_and_retry_is_stable(self):
        from maple.session_event import event_text
        from maple.worker_events import _project
        session=await self.ledger.record_user_message('event:Ev1','Watch MSFT.')
        text=event_text(origin='u-0001',level='WARNING',context='Market check',output='MSFT +6%')
        params={'threadId':self.thread,'turnId':'event-turn','item':{'type':'userMessage','id':'input-1',
                  'content':[{'type':'text','text':text}]}}
        event={'id':'sandbox-observation','event':_project('item/completed',params)}
        self.assertEqual(await self.ledger.record_sandbox_input(['event:Ev1'],event),session)
        self.assertEqual(await self.ledger.record_sandbox_input(['event:Ev1'],event),session)
        rows=[(kind,raw) for kind,raw in self.sink.rows if kind=='session_activity']
        self.assertEqual(len(rows),1)
        observed=_event(3,*rows[0],principal='owner@example.org',session_id=session)
        content=json.loads(observed.content)
        self.assertEqual((content['kind'],content['level'],content['context'],content['output']),
                         ('sandbox_input','WARNING','Market check','MSFT +6%'))
        events=tuple(_event(index,kind,raw,principal='owner@example.org',session_id=session)
                     for index,(kind,raw) in enumerate(self.sink.rows,1))
        snapshot=SessionAuditSnapshot(principal='owner@example.org',session_id=session,
                                      watermark=len(events),events=events,audit=self.audit)
        result=await snapshot.query(categories=['tool'])
        self.assertEqual(len(result['records']),1)
        record=await snapshot.read_record(sequence=result['records'][0]['sequence'])
        self.assertEqual(json.loads(base64.b64decode(record['data_base64'])),content)
        changed={'id':event['id'],'event':_project('item/completed',
            {**params,'item':{**params['item'],'content':[{'type':'text','text':event_text(
                origin='u-0001',level='WARNING',context='Market check',output='changed')}]}})}
        with self.assertRaises(SessionConflict):
            await self.ledger.record_sandbox_input(['event:Ev1'],changed)
        foreign={'id':'foreign','event':_project('item/completed',{**params,'threadId':str(uuid.uuid4())})}
        with self.assertRaises(SessionConflict):
            await self.ledger.record_sandbox_input(['event:Ev1'],foreign)

    async def test_verified_messages_keep_one_stable_session_across_retries_and_restart(self):
        session=await self.ledger.record_user_message('Ev1','exact text Ω\nnext line')
        self.assertEqual(session,self.thread)
        self.assertEqual(await self.ledger.record_user_message('Ev1','exact text Ω\nnext line'),session)
        self.assertEqual(await self.ledger.record_user_message('Ev2','second'),session)
        self.assertEqual([kind for kind,_ in self.sink.rows],
                         ['session_context_started','session_chat_message','session_chat_message'])
        with self.assertRaises(SessionConflict): await self.ledger.record_user_message('Ev1','different')
        with self.assertRaises(BlockingIOError): await self.open()
        await self.ledger.close(); self.ledger=await self.open()
        self.assertEqual(await self.ledger.record_user_message('Ev3','third'),session)
        events=tuple(_event(i,kind,raw,principal='owner@example.org',session_id=session)
                     for i,(kind,raw) in enumerate(self.sink.rows,1))
        snapshot=SessionAuditSnapshot(principal='owner@example.org',session_id=session,
                                      watermark=len(events),events=events,audit=self.audit)
        context=await snapshot.initial_context()
        self.assertEqual([item['event_id'] for item in context['chat']],['Ev1','Ev2','Ev3'])
        self.assertEqual(base64.b64decode(context['chat'][0]['content_base64']).decode(),'exact text Ω\nnext line')

    async def test_chat_history_retains_all_recorded_messages_in_order_across_restart(self):
        session=None
        for index in range(35):
            event='Ev'+str(index)
            session=await self.ledger.record_user_message(event,'question '+str(index)+' Ω')
            outcome={'decision':True,'delivered':True,'ts':str(1000+index)+'.01',
                     'thread':'confirmed','fidelity':'exact','request_id':'review-'+str(index)}
            await self.ledger.record_reply(session,[event],'D1','answer '+str(index),outcome)
        await self.ledger.record_user_message('current','What did we discuss?')
        context=await self.ledger.chat_history('current')
        self.assertEqual(context['session_id'],session)
        self.assertTrue(context['all_recorded']); self.assertFalse(context['delivery_gaps'])
        self.assertEqual(len(context['history']),70)
        self.assertEqual(context['history'][0],{'role':'user','text':'question 0 Ω'})
        self.assertEqual(context['history'][-1],{'role':'assistant','text':'answer 34'})
        self.assertNotIn('What did we discuss?',repr(context['history']))
        recorded=json.loads(self.sink.rows[-1][1])
        self.assertEqual(recorded['count'],70)
        self.assertNotIn('question 0',repr(recorded))
        await self.ledger.close(); self.ledger=await self.open()
        self.assertEqual((await self.ledger.chat_history('current'))['history'],context['history'])

    async def test_chat_history_budget_reports_omissions_without_truncating_messages(self):
        await self.ledger.record_user_message('older','older text '+('x'*80))
        await self.ledger.record_user_message('recent','recent Ω')
        await self.ledger.record_user_message('current','next')
        context=await self.ledger.chat_history('current',max_bytes=80)
        self.assertFalse(context['all_recorded'])
        self.assertEqual(context['history'],[{'role':'user','text':'recent Ω'}])
        self.assertLessEqual(len(json.dumps(context['history'],ensure_ascii=True,separators=(',',':')).encode()),80)
        self.assertEqual((await self.ledger.chat_history('current',max_bytes=2))['history'],[])
        for invalid in (True,1,512*1024+1):
            with self.assertRaises(ValueError): await self.ledger.chat_history('current',max_bytes=invalid)

    async def test_same_user_conversations_have_independent_audit_history(self):
        config = Path(__file__).resolve().parents[1] / 'config'
        for name in ('native-session-immutable-postgres.sql', 'native-slack-thread-sessions-postgres.sql',
                     'native-slack-thread-origins-postgres.sql'):
            await self.owner.execute((config / name).read_text())
        await self.owner.execute(f'''
            GRANT SELECT,INSERT ON maple_session_ledger.native_slack_thread_sessions TO "{self.role}";
            GRANT UPDATE(thread_id,bound_at), DELETE ON maple_session_ledger.native_slack_thread_sessions TO "{self.role}";
        ''')
        store = await PostgresNativeUserSessions.open(self.secret, allow_insecure_loopback_fixture=True,
                                                      thread_scoped=True)
        self.addAsyncCleanup(store.close)
        identity = {'email': 'owner@example.org', 'team_id': 'T1', 'user_id': 'U1'}
        first = store.for_conversation(**identity, conversation=SlackConversation('D1', '123.01'))
        second = store.for_conversation(**identity, conversation=SlackConversation('D1', '123.02'))
        self.assertIsNone(await first.lookup(**identity))
        self.assertEqual(await self.native_sessions.lookup(**identity), self.thread)
        with self.assertRaises(SessionBindingConflict):
            await first.bind(**identity, thread_id=self.thread)
        first_id, second_id = str(uuid.uuid4()), str(uuid.uuid4())
        await asyncio.gather(first.bind(**identity, thread_id=first_id), second.bind(**identity, thread_id=second_id))
        with self.assertRaises(SessionBindingConflict):
            await second.bind(**identity, thread_id=first_id)

        async def open_ledger(sessions):
            ledger = await PostgresSessionLedger.open(self.secret, self.audit,
                principal=identity['email'], native_sessions=sessions, team_id='T1',
                allow_insecure_loopback_fixture=True)
            self.addAsyncCleanup(ledger.close)
            return ledger

        left, right = await asyncio.gather(open_ledger(first), open_ledger(second))
        self.assertEqual(await left.record_user_message('event:thread-a', 'First thread only'), first_id)
        self.assertEqual(await right.record_user_message('event:thread-b', 'Second thread only'), second_id)
        await left.record_user_message('event:thread-a-reply', 'Follow up in the first thread')
        history = await left.chat_history('event:thread-a-reply')
        self.assertEqual([entry['text'] for entry in history['history']], ['First thread only'])
        self.assertEqual(await right.current_session(), second_id)

        from maple.postgres_bootstrap import _scope_reader_grants
        from maple.review_scope_postgres import PostgresReviewScopeResolver

        role=self.role+'_reader'
        await self.admin.execute(f"CREATE ROLE {role} LOGIN PASSWORD 'fixture-password'")

        async def drop_reader():
            await self.owner.execute(f'DROP OWNED BY {role}')
            await self.admin.execute(f'DROP ROLE {role}')

        self.addAsyncCleanup(drop_reader)
        await self.owner.execute(_scope_reader_grants(role))
        secret=self.secret.with_name('review-scope')
        secret.write_text(self.secret.read_text().replace(self.role,role,1),encoding='ascii')
        secret.chmod(0o600)
        resolver=PostgresReviewScopeResolver(secret,team_id='T1',
            allow_insecure_loopback_fixture=True,require_immutable_sessions=True)
        for native in (first_id,second_id):
            scope=await resolver.resolve(identity['email'],native_thread=native)
            self.assertEqual((scope.principal,scope.thread,scope.session),
                             (identity['email'],native,native))

        foreign={'email':'other@example.org','team_id':'T1','user_id':'U2'}
        foreign_id=str(uuid.uuid4())
        other=store.for_conversation(**foreign,conversation=SlackConversation('D2','456.01'))
        await other.bind(**foreign,thread_id=foreign_id)
        with self.assertRaisesRegex(ValueError,'Native session does not match the resolved scope'):
            await resolver.resolve(identity['email'],native_thread=foreign_id)

    async def test_chat_history_is_scoped_and_marks_unconfirmed_delivery_content(self):
        session=await self.ledger.record_user_message('shared','owner secret')
        await self.native_sessions.bind(email='other@example.org',team_id='T1',user_id='U2',thread_id=str(uuid.uuid4()))
        other=await self.open(principal='other@example.org'); self.extra.append(other)
        await other.record_user_message('shared','other secret')
        await other.record_user_message('other-only','only other')
        result={'decision':True,'delivered':True,'ts':'456.79','thread':'confirmed',
                'fidelity':'changed','request_id':'review-gap'}
        await self.ledger.record_reply(session,['shared'],'D1','unconfirmed text',result)
        await self.ledger.record_user_message('current','owner current')
        context=await self.ledger.chat_history('current')
        self.assertEqual(context['history'],[{'role':'user','text':'owner secret'}])
        self.assertTrue(context['delivery_gaps'])
        with self.assertRaises(SessionConflict): await self.ledger.chat_history('other-only')
        other_context=await other.chat_history('other-only')
        self.assertEqual(other_context['history'],[{'role':'user','text':'other secret'}])
        self.assertFalse(other_context['delivery_gaps'])

    async def test_chat_history_refuses_changed_binding_and_unavailable_audit(self):
        await self.ledger.record_user_message('current','question')
        self.sink.fail_after='session_chat_history_selected'
        with self.assertRaises(OSError): await self.ledger.chat_history('current')
        await self.ledger.close(); self.audit=AuditLatch(self.sink); self.ledger=await self.open()
        await self.owner.execute('UPDATE maple_session_ledger.native_user_sessions SET thread_id=$1 WHERE email=$2',
                                 str(uuid.uuid4()),'owner@example.org')
        with self.assertRaises(SessionConflict): await self.ledger.chat_history('current')

    async def test_chat_history_rechecks_session_after_snapshot(self):
        await self.ledger.record_user_message('current','question')
        original=self.ledger._binding; calls=0
        async def change_after_read(connection):
            nonlocal calls
            calls+=1
            if calls==3:
                await self.owner.execute('UPDATE maple_session_ledger.native_user_sessions SET thread_id=$1 WHERE email=$2',
                                         str(uuid.uuid4()),'owner@example.org')
            return await original(connection)
        with patch.object(self.ledger,'_binding',side_effect=change_after_read):
            with self.assertRaises(SessionConflict): await self.ledger.chat_history('current')
        self.assertFalse(any(kind=='session_chat_history_selected' for kind,_ in self.sink.rows))

    async def test_worker_context_contains_only_prior_direct_chat(self):
        session=await self.ledger.record_user_message('direct','What is RAM?')
        await self.ledger.record_chat_route('direct',{'route':'answer','text':'Temporary memory.',
                                                      'preliminary_plan':''})
        outcome={'decision':True,'delivered':True,'ts':'456.01','thread':'confirmed',
                 'fidelity':'exact','request_id':'direct-review'}
        await self.ledger.record_reply(session,['direct'],'D1','Temporary memory.',outcome)
        await self.ledger.record_user_message('worker','Check the report')
        await self.ledger.record_chat_route('worker',{'route':'delegate','preliminary_plan':''})
        await self.ledger.record_reply(session,['worker'],'D1','Report checked.',{**outcome,'ts':'456.02'})
        await self.ledger.record_user_message('pending','Translate hello')
        await self.ledger.record_chat_route('pending',{'route':'answer','text':'Bonjour','preliminary_plan':''})
        await self.ledger.record_user_message('current','Use that information')
        context=await self.ledger.chat_history('current',include_direct=True)
        self.assertEqual(context['direct_history'],[{'role':'user','text':'What is RAM?'},
            {'role':'assistant','text':'Temporary memory.'},{'role':'user','text':'Translate hello'}])
        self.assertEqual(json.loads(self.sink.rows[-1][1])['direct_count'],3)
        self.assertNotIn('What is RAM?',self.sink.rows[-1][1].decode())
        limited=await self.ledger.chat_history('current',max_bytes=70,include_direct=True)
        self.assertFalse(limited['all_recorded'])
        self.assertEqual(limited['direct_history'],[{'role':'user','text':'Translate hello'}])
        split=await self.ledger.chat_history('current',max_bytes=512*1024,include_direct=True,direct_max_bytes=70)
        self.assertTrue(split['all_recorded'])
        self.assertFalse(split['direct_complete'])
        self.assertEqual(split['direct_history'],limited['direct_history'])

    async def test_worker_direct_context_survives_large_delegated_exchange(self):
        session=await self.ledger.record_user_message('direct','The nickname is Garden Lantern.')
        await self.ledger.record_chat_route('direct',{'route':'answer','text':'Noted.',
                                                      'preliminary_plan':''})
        outcome={'decision':True,'delivered':True,'ts':'456.01','thread':'confirmed',
                 'fidelity':'exact','request_id':'direct-review'}
        await self.ledger.record_reply(session,['direct'],'D1','Noted.',outcome)
        await self.ledger.record_user_message('worker','Run a command')
        await self.ledger.record_chat_route('worker',{'route':'delegate','preliminary_plan':''})
        await self.ledger.record_reply(session,['worker'],'D1','x'*300,{**outcome,'ts':'456.02'})
        await self.ledger.record_user_message('current','Use the nickname')
        context=await self.ledger.chat_history('current',max_bytes=160,include_direct=True)
        self.assertEqual(context['direct_history'],[
            {'role':'user','text':'The nickname is Garden Lantern.'},
            {'role':'assistant','text':'Noted.'}])
        self.assertTrue(context['direct_complete'])
        await self.ledger.close(); self.ledger=await self.open()
        self.assertEqual((await self.ledger.chat_history('current',max_bytes=160,include_direct=True))['direct_history'],
                         context['direct_history'])

    async def test_worker_direct_scan_limit_reports_incomplete(self):
        await self.ledger.record_user_message('direct','Earlier question')
        await self.ledger.record_chat_route('direct',{'route':'answer','text':'Earlier answer',
                                                      'preliminary_plan':''})
        await self.ledger.record_user_message('current','Current question')
        with patch('maple.session_ledger_postgres._MAX_DIRECT_SCAN_BYTES',1):
            context=await self.ledger.chat_history('current',include_direct=True)
        self.assertFalse(context['direct_complete'])
        self.assertEqual(context['direct_history'],[])
        self.assertFalse(json.loads(self.sink.rows[-1][1])['direct_complete'])

    async def test_worker_direct_history_with_unknown_route_is_incomplete(self):
        await self.ledger.record_user_message('older','A message without a recorded route')
        await self.ledger.record_user_message('current','Current question')
        context=await self.ledger.chat_history('current',include_direct=True)
        self.assertTrue(context['all_recorded'])
        self.assertFalse(context['direct_complete'])
        self.assertEqual(context['direct_history'],[])

    async def test_worker_direct_context_crosses_scan_batches(self):
        await self.ledger.record_user_message('direct','Remember this')
        await self.ledger.record_chat_route('direct',{'route':'answer','text':'Noted',
                                                      'preliminary_plan':''})
        for index in range(40):
            await self.ledger.record_user_message('worker'+str(index),'Delegated '+str(index))
            await self.ledger.record_chat_route('worker'+str(index),{'route':'delegate','preliminary_plan':''})
        await self.ledger.record_user_message('current','Follow up')
        context=await self.ledger.chat_history('current',max_bytes=100,include_direct=True)
        self.assertEqual(context['direct_history'],[{'role':'user','text':'Remember this'}])
        self.assertTrue(context['direct_complete'])

    async def test_direct_worker_context_does_not_include_another_user(self):
        await self.ledger.record_user_message('same','Owner question')
        await self.ledger.record_chat_route('same',{'route':'answer','text':'Owner answer','preliminary_plan':''})
        await self.native_sessions.bind(email='other@example.org',team_id='T1',user_id='U2',thread_id=str(uuid.uuid4()))
        other=await self.open(principal='other@example.org'); self.extra.append(other)
        await other.record_user_message('same','Other private question')
        await other.record_chat_route('same',{'route':'answer','text':'Other private answer','preliminary_plan':''})
        await self.ledger.record_user_message('current','Follow-up')
        context=await self.ledger.chat_history('current',include_direct=True)
        self.assertEqual(context['direct_history'],[{'role':'user','text':'Owner question'}])

    async def test_chat_route_is_audited_immutable_and_survives_restart(self):
        await self.ledger.record_user_message('Ev1','What is 3 + 3?')
        self.assertIsNone(await self.ledger.chat_route('Ev1'))
        result={'route':'answer','text':'6','preliminary_plan':''}
        self.assertEqual(await self.ledger.record_chat_route('Ev1',result),result)
        self.assertEqual(await self.ledger.record_chat_route('Ev1',result),result)
        self.assertEqual(await self.ledger.record_chat_route('Ev1',
            {'preliminary_plan':'','text':'6','route':'answer'}),result)
        self.assertEqual(await self.ledger.chat_route('Ev1'),result)
        self.assertEqual(sum(kind=='session_activity' for kind,_ in self.sink.rows),1)
        with self.assertRaises(SessionConflict):
            await self.ledger.record_chat_route('Ev1',{'route':'delegate','preliminary_plan':''})
        await self.ledger.close(); self.ledger=await self.open()
        self.assertEqual(await self.ledger.chat_route('Ev1'),result)

    async def test_chat_route_is_scoped_to_the_audited_user_message(self):
        await self.ledger.record_user_message('same','owner request')
        await self.native_sessions.bind(email='other@example.org',team_id='T1',user_id='U2',thread_id=str(uuid.uuid4()))
        other=await self.open(principal='other@example.org'); self.extra.append(other)
        await other.record_user_message('same','other request')
        one={'route':'answer','text':'owner reply','preliminary_plan':'answer'}
        two={'route':'delegate','preliminary_plan':'investigate'}
        await self.ledger.record_chat_route('same',one)
        self.assertIsNone(await other.chat_route('same'))
        await other.record_chat_route('same',two)
        self.assertEqual(await self.ledger.chat_route('same'),one)
        self.assertEqual(await other.chat_route('same'),two)
        with self.assertRaises(SessionConflict): await self.ledger.chat_route('unrecorded')
        with self.assertRaises(SessionConflict): await self.ledger.record_chat_route('unrecorded',one)

    async def test_chat_route_rejects_invalid_output_and_recovers_audit_failure(self):
        await self.ledger.record_user_message('Ev1','request')
        for value in ({'route':'answer','text':'','preliminary_plan':''},
                      {'route':'delegate','preliminary_plan':'','text':'unexpected'},
                      {'route':'answer','text':'\ud800','preliminary_plan':''}):
            with self.assertRaises(ValueError): await self.ledger.record_chat_route('Ev1',value)
        result={'route':'delegate','preliminary_plan':'look into it'}
        self.sink.fail_after='session_activity'
        with self.assertRaises(OSError): await self.ledger.record_chat_route('Ev1',result)
        await self.ledger.close(); self.audit=AuditLatch(self.sink); self.ledger=await self.open()
        self.assertEqual(await self.ledger.chat_route('Ev1'),result)
        self.assertEqual(await self.ledger.record_chat_route('Ev1',result),result)

    async def test_chat_route_refuses_a_changed_native_session(self):
        await self.ledger.record_user_message('Ev1','request')
        await self.ledger.record_chat_route('Ev1',{'route':'delegate','preliminary_plan':''})
        await self.owner.execute('UPDATE maple_session_ledger.native_user_sessions SET thread_id=$1 WHERE email=$2',
                                 str(uuid.uuid4()),'owner@example.org')
        with self.assertRaises(SessionConflict): await self.ledger.chat_route('Ev1')
        with self.assertRaises(SessionConflict):
            await self.ledger.record_chat_route('Ev1',{'route':'delegate','preliminary_plan':''})

    async def test_tool_observation_is_chunked_bound_and_retry_safe(self):
        from maple.worker_events import _project
        session=await self.ledger.record_user_message('event:one','question')
        event={'id':'worker-event-1','event':_project('item/commandExecution/outputDelta',{
            'threadId':self.thread,'turnId':'turn-1','itemId':'item-1','delta':'x'*90000})}
        self.assertEqual(await self.ledger.record_tool_activity(['event:one'],event),session)
        rows=await self.owner.fetch("SELECT kind,raw,audit_sequence FROM maple_session_ledger.events "
                                    "WHERE kind='session_activity' ORDER BY sequence")
        self.assertGreater(len(rows),1)
        chunks=[json.loads(base64.b64decode(json.loads(bytes(row['raw']))['raw_base64'])) for row in rows]
        recovered=b''.join(base64.b64decode(chunk['data_base64']) for chunk in chunks)
        self.assertEqual(json.loads(recovered),event)
        self.assertEqual([chunk['offset'] for chunk in chunks],list(range(0,len(recovered),32*1024)))
        self.assertTrue(all(chunk['source_message_ids']==['event:one'] for chunk in chunks))
        self.assertEqual(len({chunk['sha256'] for chunk in chunks}),1)
        first_sequences=[row['audit_sequence'] for row in rows]
        await self.ledger.record_tool_activity(['event:one'],event)
        again=await self.owner.fetch("SELECT audit_sequence FROM maple_session_ledger.events "
                                     "WHERE kind='session_activity' ORDER BY sequence")
        self.assertEqual([row['audit_sequence'] for row in again],first_sequences)
        changed={'id':event['id'],'event':dict(event['event'])}
        changed['event']['params']=dict(changed['event']['params'],delta='different')
        with self.assertRaises(SessionConflict): await self.ledger.record_tool_activity(['event:one'],changed)
        with self.assertRaises(SessionConflict): await self.ledger.record_tool_activity(['missing'],event)

    async def test_tool_observation_lost_audit_ack_recovers_without_losing_bytes(self):
        from maple.worker_events import _project
        session=await self.ledger.record_user_message('event:one','question')
        event={'id':'worker-event-2','event':_project('item/commandExecution/outputDelta',{
            'threadId':self.thread,'turnId':'turn','itemId':'item','delta':'tool output'})}
        self.sink.fail_after='session_activity'
        with self.assertRaises(OSError): await self.ledger.record_tool_activity(['event:one'],event)
        await self.ledger.close(); self.audit=AuditLatch(self.sink); self.ledger=await self.open()
        self.assertEqual(await self.ledger.record_tool_activity(['event:one'],event),session)
        rows=await self.owner.fetch("SELECT state,raw FROM maple_session_ledger.events WHERE kind='session_activity'")
        self.assertEqual(len(rows),1); self.assertEqual(rows[0]['state'],'delivered')
        observation=json.loads(bytes(rows[0]['raw']))
        chunk=json.loads(base64.b64decode(observation['raw_base64']))
        self.assertEqual(json.loads(base64.b64decode(chunk['data_base64'])),event)

    async def test_lost_start_ack_replays_exact_marker_before_message(self):
        self.sink.fail_after='session_context_started'
        with self.assertRaises(OSError): await self.ledger.record_user_message('Ev1','message')
        await self.ledger.close(); self.audit=AuditLatch(self.sink); self.ledger=await self.open()
        session=await self.ledger.record_user_message('Ev1','message')
        self.assertEqual(self.sink.rows[0],self.sink.rows[1])
        events=tuple(_event(i,kind,raw,principal='owner@example.org',session_id=session)
                     for i,(kind,raw) in enumerate(self.sink.rows,1))
        snapshot=SessionAuditSnapshot(principal='owner@example.org',session_id=session,
                                      watermark=len(events),events=events,audit=self.audit)
        self.assertEqual(len((await snapshot.initial_context())['chat']),1)

    async def test_confirmed_reply_and_delivery_gap_are_bound_to_source_session(self):
        session=await self.ledger.record_user_message('Ev1','question')
        await self.ledger.record_user_message('Ev2','follow up')
        self.assertEqual(await self.ledger.prepare_reply(['Ev1','Ev2']),session)
        self.assertEqual(await self.ledger.review_session_for_reply(['Ev1','Ev2']),self.thread)
        with self.assertRaises(SessionConflict): await self.ledger.prepare_reply(['Ev1','missing'])
        with self.assertRaises(SessionConflict): await self.ledger.review_session_for_reply(['Ev1','missing'])
        result={'decision':True,'delivered':True,'ts':'456.78','thread':'confirmed',
                'fidelity':'exact','request_id':'review-1'}
        await self.ledger.record_reply(session,['Ev1','Ev2'],'D1','answer Ω',result)
        observation=json.loads(self.sink.rows[-1][1])
        self.assertEqual(observation['source_message_ids'],['Ev1','Ev2'])
        self.assertEqual(observation['review_request_id'],'review-1')
        count=len(self.sink.rows)
        await self.ledger.record_reply(session,['Ev1','Ev2'],'D1','answer Ω',result)
        self.assertEqual(len(self.sink.rows),count)
        with self.assertRaises(SessionConflict):
            await self.ledger.record_reply(session,['Ev1','Ev2'],'D1','different',result)
        gap={**result,'ts':'456.79','fidelity':'changed','request_id':'review-2'}
        await self.ledger.record_reply(session,['Ev1','Ev2'],'D1','not necessarily delivered',gap)
        events=tuple(_event(i,kind,raw,principal='owner@example.org',session_id=session)
                     for i,(kind,raw) in enumerate(self.sink.rows,1))
        snapshot=SessionAuditSnapshot(principal='owner@example.org',session_id=session,
                                      watermark=len(events),events=events,audit=self.audit)
        context=await snapshot.initial_context()
        self.assertEqual([entry['role'] for entry in context['chat']],['user','user','assistant'])
        self.assertEqual(base64.b64decode(context['chat'][-1]['content_base64']).decode(),'answer Ω')
        self.assertEqual(len(context['delivery_gaps']),1)
        gap_content=json.loads(base64.b64decode(context['delivery_gaps'][0]['content_base64']))
        self.assertEqual(gap_content['fidelity'],'changed')
        self.assertEqual(gap_content['source_ids'],['Ev1','Ev2'])
        self.assertEqual(gap_content['request_id'],'review-2')
        self.assertEqual(json.loads(self.sink.rows[-1][1])['delivery_gaps'],[events[-1].sequence])

    async def test_reply_sources_from_different_sessions_are_refused(self):
        await self.ledger.record_user_message('Ev1','question')
        await self.native_sessions.bind(email='other@example.org',team_id='T1',user_id='U2',thread_id=str(uuid.uuid4()))
        other=await self.open(principal='other@example.org'); self.extra.append(other)
        await other.record_user_message('Ev2','other question')
        with self.assertRaises(SessionConflict): await self.ledger.prepare_reply(['Ev1','Ev2'])
        with self.assertRaises(SessionConflict): await self.ledger.review_session_for_reply(['Ev1','Ev2'])
        from maple.worker_events import _project
        event={'id':'worker-cross-session','event':_project('item/commandExecution/outputDelta',{
            'threadId':self.thread,'turnId':'turn','itemId':'item','delta':'output'})}
        with self.assertRaises(SessionConflict): await self.ledger.record_tool_activity(['Ev1','Ev2'],event)
        foreign={'id':'foreign-thread','event':_project('item/commandExecution/outputDelta',{
            'threadId':str(uuid.uuid4()),'turnId':'turn','itemId':'item','delta':'output'})}
        with self.assertRaises(SessionConflict): await self.ledger.record_tool_activity(['Ev1'],foreign)
        self.assertEqual(await self.owner.fetchval("SELECT count(*) FROM maple_session_ledger.events "
                                                   "WHERE kind='session_activity'"),0)

    async def test_reply_review_session_rechecks_a_changed_native_binding(self):
        await self.ledger.record_user_message('Ev1','question')
        original=self.ledger._binding; calls=0
        async def changed(connection):
            nonlocal calls
            calls+=1
            if calls==3:
                await self.owner.execute('UPDATE maple_session_ledger.native_user_sessions SET thread_id=$1 WHERE email=$2',
                                         str(uuid.uuid4()),'owner@example.org')
            return await original(connection)
        with patch.object(self.ledger,'_binding',side_effect=changed):
            with self.assertRaises(SessionConflict): await self.ledger.review_session_for_reply(['Ev1'])

    async def test_governed_retrospective_retries_reconcile_by_note_id(self):
        from test_decision_notes import retrospective
        from test_mediation import CheckBox, Loader
        session=await self.ledger.record_user_message('Ev1','question')
        gate=CheckBox(); path=self.secret.parent/'notes.sock'
        relay=DecisionNoteRelay(self.audit,Loader(self.audit),gate,principal='owner@example.org',
                                session_id=session,peer_uid=os.getuid(),session_ledger=self.ledger)
        server=await relay.listen(path); client=DecisionNoteClient(path,peer_uid=os.getuid())
        try:
            raw=retrospective()
            first,second=await asyncio.gather(client.record('a'*32,raw),client.record('a'*32,raw))
            self.assertEqual(first['audit_sequence'],second['audit_sequence'])
            notes=[item for item in self.sink.rows if item[0]=='agent_session_note']
            self.assertEqual(len(notes),1)
            self.assertEqual(base64.b64decode(json.loads(notes[0][1])['note_base64']),raw)
            self.assertEqual(len(gate.material),2)
            with self.assertRaises(EffectUncertain):
                await client.record('a'*32,retrospective(reason='A different explanation'))
            self.assertEqual(len([item for item in self.sink.rows if item[0]=='agent_session_note']),1)
            gate.raw=b'{"decision":false,"explaination":"fixture denial","mutating":true}'
            denied=await client.record('b'*32,raw)
            self.assertFalse(denied['decision'])
            self.assertEqual(len([item for item in self.sink.rows if item[0]=='agent_session_note']),1)
        finally:
            server.close(); await server.wait_closed()

    async def test_legacy_uncited_retry_requires_the_same_retained_note_and_session(self):
        from test_decision_notes import retrospective
        from test_mediation import CheckBox, Loader
        from maple.model_relay import _encode, _parse, _read, _write
        session=await self.ledger.record_user_message('Ev1','question')
        value=json.loads(retrospective()); value['decisions'][0]['evidence']=[]
        raw=json.dumps(value).encode()
        with self.assertRaises(ValueError): validate_note(raw)
        self.assertEqual(validate_note(raw,legacy=True),value)

        async def seed_legacy(note_id,state):
            observation=json.dumps({'version':1,'source':'sandbox_process','principal':'owner@example.org',
                'session_id':session,'note_id':note_id,'kind':'retrospective','recorded_ns':time.time_ns(),
                'sha256':hashlib.sha256(raw).hexdigest(),'note_base64':base64.b64encode(raw).decode('ascii'),
                'review_request_id':'legacy-review'},separators=(',',':')).encode()
            sequence=await self.audit.record('agent_session_note',observation) if state=='delivered' else None
            await self.owner.execute('INSERT INTO maple_session_ledger.events '
                '(principal,event_key,session_id,kind,raw,state,audit_sequence) '
                "VALUES($1,$2,$3,'agent_session_note',$4,$5,$6)",
                'owner@example.org','note:'+note_id,session,observation,state,sequence)
            return sequence

        recorded=await seed_legacy('a'*32,'delivered')
        await seed_legacy('b'*32,'pending')
        gate=CheckBox(); path=self.secret.parent/'legacy-notes.sock'
        relay=DecisionNoteRelay(self.audit,Loader(self.audit),gate,principal='owner@example.org',
                                session_id=session,peer_uid=os.getuid(),session_ledger=self.ledger)
        server=await relay.listen(path); client=DecisionNoteClient(path,peer_uid=os.getuid())
        try:
            self.assertTrue(await self.ledger.has_retained_note(session,'a'*32,raw))
            self.assertFalse(await self.ledger.has_retained_note(session,'c'*32,raw))
            first=await client.record('a'*32,raw)
            self.assertEqual(first['audit_sequence'],recorded)
            reader,writer=await asyncio.open_unix_connection(str(path))
            try:
                await _write(writer,_encode({'note_id':'a'*32,'note_base64':base64.b64encode(raw).decode('ascii')}))
                old_client_reply=_parse(await _read(reader))
            finally:
                writer.close(); await writer.wait_closed()
            self.assertEqual(old_client_reply['audit_sequence'],recorded)
            self.assertTrue(old_client_reply['decision'])
            pending=await client.record('b'*32,raw)
            self.assertGreater(pending['audit_sequence'],0)
            self.assertEqual(await self.owner.fetchval('SELECT state FROM maple_session_ledger.events '
                'WHERE principal=$1 AND event_key=$2','owner@example.org','note:'+'b'*32),'delivered')
            self.assertEqual(len([1 for kind,_ in self.sink.rows if kind=='agent_session_note']),2)
            self.assertEqual(len(gate.material),3)

            with self.assertRaises(NoteInvalid): await client.record('c'*32,raw)
            with self.assertRaises(SessionConflict): await self.ledger.record_note(session,'c'*32,raw,'new-review')
            changed=dict(value); changed['summary']='Changed after recording'
            with self.assertRaises(EffectUncertain):
                await client.record('a'*32,json.dumps(changed).encode())
            self.assertEqual(len(gate.material),3)
            self.assertEqual(await self.owner.fetchval('SELECT count(*) FROM maple_session_ledger.events '
                "WHERE principal=$1 AND kind='agent_session_note'",'owner@example.org'),2)

            await self.ledger.close(); self.ledger=await self.open(); relay.session_ledger=self.ledger
            again=await client.record('a'*32,raw)
            self.assertEqual(again['audit_sequence'],recorded)
            self.assertEqual(len([1 for kind,_ in self.sink.rows if kind=='agent_session_note']),2)

            await self.native_sessions.bind(email='other@example.org',team_id='T1',user_id='U2',
                                            thread_id=str(uuid.uuid4()))
            other=await self.open(principal='other@example.org'); self.extra.append(other)
            other_session=await other.record_user_message('Ev2','other question')
            other_path=self.secret.parent/'other-legacy-notes.sock'
            other_gate=CheckBox()
            other_relay=DecisionNoteRelay(self.audit,Loader(self.audit),other_gate,principal='other@example.org',
                                          session_id=other_session,peer_uid=os.getuid(),session_ledger=other)
            other_server=await other_relay.listen(other_path)
            try:
                with self.assertRaises(NoteInvalid):
                    await DecisionNoteClient(other_path,peer_uid=os.getuid()).record('a'*32,raw)
                self.assertEqual(other_gate.material,[])
            finally:
                other_server.close(); await other_server.wait_closed()
        finally:
            server.close(); await server.wait_closed()

    async def test_note_command_uses_verified_session_and_refuses_unbound_or_changed_session(self):
        from test_decision_notes import retrospective
        from test_mediation import CheckBox, Loader
        gate=CheckBox(); path=self.secret.parent/'dynamic-notes.sock'
        relay=DecisionNoteRelay(self.audit,Loader(self.audit),gate,principal='owner@example.org',
                                session_id=None,peer_uid=os.getuid(),session_ledger=self.ledger)
        server=await relay.listen(path)
        client=DecisionNoteClient(path,peer_uid=os.getuid()); raw=retrospective()
        receipts=await PostgresSlackReceipts.open(self.secret,team_id='T1',bot_id='B1',principal='owner@example.org',
                                                  allow_insecure_loopback_fixture=True)
        try:
            with self.assertRaises(EffectUncertain): await client.record('a'*32,raw)
            self.assertTrue(any(kind=='agent_note_unbound_ingress' for kind,_ in self.sink.rows))
            message=json.dumps({'type':'events_api','envelope_id':'E1','payload':{
                'team_id':'T1','event_id':'Ev1','event':{'type':'message','channel_type':'im',
                'user':'U1','channel':'D1','ts':'123.45','text':'question'}}}).encode()
            await receipts.ingest(message,team_id='T1',bot_id='B1')
            async def verify(request): return 'owner@example.org'
            async def resolve(request): return 'owner@example.org','owner@example.org'
            verify.resolve=resolve
            class Worker:
                async def session_identity(worker,correlation): return self.thread
                async def send(worker,text,correlation,*,expected_session=None): return {'turn':{'id':'turn-1'}}
            delivery=SlackDelivery(receipts,self.audit,verify,Worker(),team_id='T1',bot_id='B1',
                                   principal='owner@example.org',session_ledger=self.ledger,
                                   native_sessions=self.native_sessions)
            self.assertTrue(await delivery.deliver_next())
            session=await self.ledger.current_session()
            env=dict(os.environ,MAPLE_NOTE_SOCKET=str(path),MAPLE_INKBOX_UID=str(os.getuid()))
            process=await asyncio.create_subprocess_exec(sys.executable,'-m','scripts.decision_note',
                '--note-id','a'*32,stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,env=env)
            output,error=await asyncio.wait_for(process.communicate(raw),15)
            self.assertEqual(process.returncode,0,error.decode()); self.assertTrue(json.loads(output)['decision'])
            note=json.loads(next(value for kind,value in self.sink.rows if kind=='agent_session_note'))
            self.assertEqual(note['session_id'],session)
            await self.owner.execute('UPDATE maple_session_ledger.native_user_sessions SET thread_id=$1 WHERE email=$2',
                                     str(uuid.uuid4()),'owner@example.org')
            with self.assertRaises(EffectUncertain): await client.record('b'*32,raw)
            self.assertEqual(len([1 for kind,_ in self.sink.rows if kind=='agent_session_note']),1)
        finally:
            server.close(); await server.wait_closed(); await receipts.close()

    async def test_note_reconciliation_returns_confirmed_checkbox_postgres_sequence(self):
        from test_decision_notes import retrospective
        from test_mediation import CheckBox, Loader
        schema=(Path(__file__).resolve().parents[1]/'config'/'checkbox-postgres.sql').read_text()
        await self.owner.execute(schema)
        writer=self.role+'_audit'
        await self.admin.execute(f'CREATE ROLE "{writer}" LOGIN PASSWORD \'fixture-password\'')
        journal=auditor=server=None
        try:
            await self.owner.execute(f'''
                GRANT USAGE ON SCHEMA maple_checkbox_audit TO "{writer}";
                GRANT INSERT ON maple_checkbox_audit.observations TO "{writer}";
                GRANT SELECT(sequence) ON maple_checkbox_audit.observations TO "{writer}";
                GRANT USAGE ON SEQUENCE maple_checkbox_audit.observations_sequence_seq TO "{writer}";
            ''')
            secret=self.secret.parent/'audit-writer'
            secret.write_text(self.secret.read_text().replace(self.role+':',writer+':'),encoding='ascii'); secret.chmod(0o600)
            journal=await CheckBoxPostgresAudit.open(secret,allow_insecure_loopback_fixture=True)
            audit_path=self.secret.parent/'audit.sock'
            auditor=await CheckBoxAuditServer(AuditLatch(journal),peer_uid=os.getuid()).listen(audit_path)
            await self.ledger.close()
            self.audit=AuditLatch(CheckBoxAuditClient(audit_path,peer_uid=os.getuid()))
            self.ledger=await self.open()
            session=await self.ledger.record_user_message('Ev1','question')
            gate=CheckBox(); path=self.secret.parent/'notes.sock'
            relay=DecisionNoteRelay(self.audit,Loader(self.audit),gate,principal='owner@example.org',
                                    session_id=session,peer_uid=os.getuid(),session_ledger=self.ledger)
            server=await relay.listen(path); client=DecisionNoteClient(path,peer_uid=os.getuid())
            raw=retrospective(); first=await client.record('a'*32,raw); second=await client.record('a'*32,raw)
            self.assertEqual(first['audit_sequence'],second['audit_sequence'])
            row=await self.owner.fetchrow('SELECT kind,raw FROM maple_checkbox_audit.observations WHERE sequence=$1',
                                          first['audit_sequence'])
            envelope=json.loads(bytes(row['raw']))
            self.assertEqual((row['kind'],envelope['kind']),('checkbox_observation','agent_session_note'))
            note=json.loads(base64.b64decode(envelope['raw_base64']))
            self.assertEqual((note['session_id'],base64.b64decode(note['note_base64'])),(session,raw))
            rows=await self.owner.fetch("SELECT raw FROM maple_checkbox_audit.observations WHERE kind='checkbox_observation'")
            self.assertEqual(sum(json.loads(bytes(item['raw']))['kind']=='agent_session_note' for item in rows),1)
        finally:
            if server is not None: server.close(); await server.wait_closed()
            if auditor is not None: auditor.close(); await auditor.wait_closed()
            if journal is not None: await journal.close()
            await self.owner.execute(f'DROP OWNED BY "{writer}"')
            await self.admin.execute(f'DROP ROLE "{writer}"')

    async def test_latest_goal_bound_retrospective_is_recovered_without_implying_completion(self):
        from test_decision_notes import retrospective
        session=await self.ledger.record_user_message('Ev1','question'); goal='b'*32
        self.assertIsNone(await self.ledger.retrospective_for_goal(session,goal))
        old=retrospective(); await self.ledger.record_note(session,'1'*32,old,'review-old')
        self.assertIsNone(await self.ledger.retrospective_for_goal(session,goal))
        incomplete=json.loads(retrospective(status='incomplete',reason=None)); incomplete['goal_id']=goal
        raw=json.dumps(incomplete).encode(); sequence=await self.ledger.record_note(session,'2'*32,raw,'review-2')
        first=await self.ledger.retrospective_for_goal(session,goal)
        self.assertEqual((first['note_id'],first['status'],first['audit_sequence']),('2'*32,'incomplete',sequence))
        complete=json.loads(retrospective()); complete['goal_id']=goal
        raw=json.dumps(complete).encode(); sequence=await self.ledger.record_note(session,'3'*32,raw,'review-3')
        latest=await self.ledger.retrospective_for_goal(session,goal)
        self.assertEqual((latest['note_id'],latest['status'],latest['audit_sequence']),('3'*32,'complete',sequence))
        self.assertEqual(latest['review_request_id'],'review-3')
        self.assertEqual(len(latest['sha256']),64)
        raw=json.dumps(incomplete).encode(); await self.ledger.record_note(session,'4'*32,raw,'review-4')
        self.assertEqual((await self.ledger.retrospective_for_goal(session,goal))['status'],'incomplete')
        self.assertEqual(self.sink.rows[-1][0],'session_retrospective_lookup')
        with self.assertRaises(SessionConflict): await self.ledger.retrospective_for_goal('missing',goal)

    async def test_latest_session_end_claim_is_audited_scoped_and_survives_restart(self):
        from test_decision_notes import note
        session=await self.ledger.record_user_message('Ev1','We are done')
        self.assertIsNone(await self.ledger.latest_session_end_claim(session))
        end=b'{"kind":"session_end","last_message_id":"u-0001"}'
        sequence=await self.ledger.record_note(session,'a'*32,end,'review-1',source_event_id='Ev1')
        await self.ledger.record_note(session,'b'*32,note(),'review-2')
        expected={'session_id':session,'note_id':'a'*32,'source_event_id':'Ev1',
                  'last_message_id':'u-0001','audit_sequence':sequence}
        self.assertEqual(await self.ledger.latest_session_end_claim(session),expected)
        self.assertEqual(self.sink.rows[-1][0],'session_end_lookup')
        self.assertEqual(json.loads(self.sink.rows[-1][1])['result'],expected)

        # The lookup returns a claim, even after later activity; it does not
        # establish that the source is still the latest input or is schedulable.
        await self.ledger.record_user_message('Ev2','One more thing')
        self.assertEqual(await self.ledger.latest_session_end_claim(session),expected)
        second=b'{"kind":"session_end","last_message_id":"u-0002"}'
        next_sequence=await self.ledger.record_note(session,'c'*32,second,'review-3',source_event_id='Ev2')
        expected.update(note_id='c'*32,source_event_id='Ev2',last_message_id='u-0002',
                        audit_sequence=next_sequence)
        await self.ledger.close(); self.ledger=await self.open()
        self.assertEqual(await self.ledger.latest_session_end_claim(session),expected)
        with self.assertRaises(SessionConflict): await self.ledger.latest_session_end_claim('wrong-session')

        other_thread=str(uuid.uuid4())
        await self.native_sessions.bind(email='other@example.org',team_id='T1',user_id='U2',thread_id=other_thread)
        other=await self.open(principal='other@example.org'); self.extra.append(other)
        await other.record_user_message('Ev3','Other user')
        self.assertIsNone(await other.latest_session_end_claim(other_thread))

        # Legacy notes lack the trusted source and must never be substituted
        # with an older claim, even when their text names a message ID.
        record=next(json.loads(raw) for kind,raw in self.sink.rows
                    if kind=='agent_session_note' and json.loads(raw)['note_id']=='c'*32)
        record.pop('source_event_id'); record['note_id']='d'*32
        await self.owner.execute("INSERT INTO maple_session_ledger.events "
            "(principal,event_key,session_id,kind,raw,state,audit_sequence) VALUES "
            "($1,$2,$3,'agent_session_note',$4,'delivered',$5)",
            'owner@example.org','note:'+'d'*32,session,json.dumps(record).encode(),next_sequence)
        with self.assertRaises(SessionConflict): await self.ledger.latest_session_end_claim(session)

    async def test_session_end_note_requires_a_retained_same_session_user_message(self):
        from test_decision_notes import note
        from test_mediation import CheckBox, Loader
        receipts=await PostgresSlackReceipts.open(self.secret,team_id='T1',bot_id='B1',
            principal='owner@example.org',allow_insecure_loopback_fixture=True)
        self.addAsyncCleanup(receipts.close)
        def frame(event,user,text):
            return json.dumps({'type':'events_api','envelope_id':'env-'+event,'payload':{'team_id':'T1',
                'event_id':event,'event':{'type':'message','channel_type':'im','user':user,
                'channel':'D1','ts':'123.45','text':text}}}).encode()
        request=await receipts.ingest(frame('E1','U1','We are done'),team_id='T1',bot_id='B1')
        scope=receipts.scope(principal='owner@example.org',user_id='U1')
        self.assertEqual(await scope.message_id(request.event_id),'u-0001')
        from maple.receipt_storage import ReceiptConflict
        with self.assertRaises(ReceiptConflict): await scope.event_for_message_id('u-00001')
        session=await self.ledger.record_user_message(request.event_id,'We are done')
        raw=b'{"kind":"session_end","last_message_id":"u-0001"}'
        other_thread=str(uuid.uuid4())
        await self.native_sessions.bind(email='other@example.org',team_id='T1',user_id='U2',thread_id=other_thread)
        other=await self.open(principal='other@example.org'); self.extra.append(other)
        await receipts.ingest(frame('E2','U2','Other user first'),team_id='T1',bot_id='B1')
        other_request=await receipts.ingest(frame('E3','U2','Other user only'),team_id='T1',bot_id='B1')
        await other.record_user_message(other_request.event_id,'Other user only')
        async def resolve(): return session
        relay=DecisionNoteRelay(self.audit,Loader(self.audit),CheckBox(),principal='owner@example.org',
                                session_id=None,peer_uid=os.getuid(),session_ledger=self.ledger,
                                session_resolver=resolve,source_resolver=scope.event_for_message_id)
        path=self.secret.parent/'end-note.sock'; server=await relay.listen(path)
        self.addAsyncCleanup(server.wait_closed); self.addCleanup(server.close)
        client=DecisionNoteClient(path,peer_uid=os.getuid())
        env=dict(os.environ,MAPLE_NOTE_SOCKET=str(path),MAPLE_INKBOX_UID=str(os.getuid()))
        process=await asyncio.create_subprocess_exec(sys.executable,'-m','scripts.decision_note','--note-id','a'*32,
            stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,env=env)
        output,error=await asyncio.wait_for(process.communicate(raw),15)
        self.assertEqual(process.returncode,0,error.decode())
        first=json.loads(output)['audit_sequence']
        recorded=next(json.loads(value) for kind,value in self.sink.rows
                      if kind=='agent_session_note' and json.loads(value)['note_id']=='a'*32)
        self.assertEqual(recorded['source_event_id'],request.event_id)
        self.assertEqual(base64.b64decode(recorded['note_base64']),raw)
        self.assertEqual((await client.record('a'*32,raw))['audit_sequence'],first)
        with self.assertRaises(EffectUncertain):
            await client.record('b'*32,b'{"kind":"session_end","last_message_id":"u-0002"}')
        for index in range(5):
            await self.ledger.record_note(session,format(index,'032x'),note(),'review-'+str(index))
        await client.record('c'*32,raw)
        later=await receipts.ingest(frame('E4','U1','Later input'),team_id='T1',bot_id='B1')
        await self.ledger.record_user_message(later.event_id,'Later input')
        with self.assertRaises(SessionConflict):
            await self.ledger.record_note(session,'a'*32,raw,'review-conflict',source_event_id=later.event_id)
        legacy=dict(recorded); legacy.pop('source_event_id'); legacy['note_id']='d'*32
        legacy_raw=json.dumps(legacy,separators=(',',':')).encode()
        self.assertEqual(_event(1,'agent_session_note',legacy_raw,principal='owner@example.org',
                                session_id=session).event_id,'d'*32)
        await self.owner.execute("INSERT INTO maple_session_ledger.events "
            "(principal,event_key,session_id,kind,raw,state,audit_sequence) VALUES "
            "($1,$2,$3,'agent_session_note',$4,'delivered',$5)",
            'owner@example.org','note:'+'d'*32,session,legacy_raw,first)
        with self.assertRaises(SessionConflict):
            await self.ledger.record_note(session,'d'*32,raw,'review-legacy',source_event_id=request.event_id)
        await self.ledger.close(); self.ledger=await self.open()
        self.assertEqual(await self.ledger.record_note(session,'a'*32,raw,'review-1',
                                                     source_event_id=request.event_id),first)
        events=tuple(event for event in (_event(i,kind,value,principal='owner@example.org',session_id=session)
                     for i,(kind,value) in enumerate(self.sink.rows,1)) if event is not None)
        snapshot=SessionAuditSnapshot(principal='owner@example.org',session_id=session,
                                      watermark=len(self.sink.rows),events=events,audit=self.audit)
        notes=(await snapshot.initial_context())['notes']
        self.assertEqual(len(notes),5)
        self.assertTrue(all(json.loads(base64.b64decode(n['content_base64']))['kind']=='decision_note' for n in notes))

    async def test_supervisor_observes_goal_report_from_postgres_without_closing_session(self):
        from test_decision_notes import retrospective
        receipts=await PostgresSlackReceipts.open(self.secret,team_id='T1',bot_id='B1',
            principal='owner@example.org',allow_insecure_loopback_fixture=True)
        self.addAsyncCleanup(receipts.close)
        frame=json.dumps({'type':'events_api','envelope_id':'E1','payload':{'team_id':'T1',
            'event_id':'Ev1','event':{'type':'message','channel_type':'im','user':'U1',
            'channel':'D1','ts':'123.45','text':'question'}}}).encode()
        class Worker:
            async def session_identity(worker,correlation): return self.thread
            async def send(worker,text,correlation,*,expected_session=None): return {'turn':{'id':'turn-1'}}
            async def preserve_inactive(self,goal,previous,correlation,*,retry_completed=False):
                self.goal=goal; self.retries=getattr(self,'retries',0)+int(retry_completed)
                return 'Preservation is scheduled.'
            async def inspect_preservation(self,goal,correlation):
                return {'goal_id':goal,'goal_status':'complete','objective_version':'current','thread_status':'idle'}
        worker=Worker()
        async def verify(request): return 'owner@example.org'
        async def resolve(request): return 'owner@example.org','owner@example.org'
        verify.resolve=resolve
        delivery=SlackDelivery(receipts,self.audit,verify,worker,team_id='T1',bot_id='B1',
                               principal='owner@example.org',session_ledger=self.ledger,
                               native_sessions=self.native_sessions)
        await receipts.ingest(frame,team_id='T1',bot_id='B1')
        self.assertTrue(await delivery.deliver_next())
        session=await self.ledger.current_session()
        now=10_000_000_000+6*60*60*1_000_000_000+1
        await self.owner.execute('UPDATE maple_slack_receipts.conversation_activity SET last_ns=$1 WHERE singleton=true',
                                 10_000_000_000)
        supervisor=SessionPreservationSupervisor(receipts,worker,self.audit,session_ledger=self.ledger)
        with patch('maple.slack_receipts_postgres.time.monotonic_ns',return_value=now):
            self.assertTrue(await supervisor.tick())
            note=json.loads(retrospective(status='incomplete',reason=None)); note['goal_id']=worker.goal
            await self.ledger.record_note(session,'a'*32,json.dumps(note).encode(),'review-1')
            self.assertFalse(await supervisor.tick())
            self.assertEqual(worker.retries,1)
            note=json.loads(retrospective()); note['goal_id']=worker.goal
            await self.ledger.record_note(session,'b'*32,json.dumps(note).encode(),'review-2')
            self.assertFalse(await supervisor.tick())
            self.assertEqual(worker.retries,1)
        observed=[json.loads(raw) for kind,raw in self.sink.rows if kind=='session_preservation_observed'][-1]
        self.assertEqual(observed['session_id'],session)
        self.assertEqual(observed['report']['note_id'],'b'*32)
        self.assertEqual(observed['report']['status'],'complete')
        self.assertEqual(await self.ledger.current_session(),session)

    async def test_incomplete_predecessor_is_retried_after_new_postgres_receipt(self):
        from test_decision_notes import retrospective
        receipts=await PostgresSlackReceipts.open(self.secret,team_id='T1',bot_id='B1',
            principal='owner@example.org',allow_insecure_loopback_fixture=True)
        self.addAsyncCleanup(receipts.close)
        class Worker:
            goal=None; status='complete'; retries=0
            async def session_identity(worker,correlation): return self.thread
            async def send(worker,text,correlation,*,expected_session=None): return {'turn':{'id':correlation}}
            async def preserve_inactive(worker,goal,previous,correlation,*,retry_completed=False):
                if retry_completed:
                    self.assertEqual(goal,worker.goal); worker.retries+=1
                else:
                    if worker.goal is not None: self.assertIn(worker.goal,previous)
                    worker.goal=goal
                worker.status='active'
                return 'Preservation is scheduled.'
            async def inspect_preservation(worker,goal,correlation):
                return {'goal_id':goal,'goal_status':worker.status,'thread_status':'idle',
                        'objective_version':'current' if worker.goal==goal else 'other'}
        worker=Worker()
        async def verify(request): return 'owner@example.org'
        async def resolve(request): return 'owner@example.org','owner@example.org'
        verify.resolve=resolve
        delivery=SlackDelivery(receipts,self.audit,verify,worker,team_id='T1',bot_id='B1',
                               principal='owner@example.org',session_ledger=self.ledger,
                               native_sessions=self.native_sessions)
        def frame(event):
            return json.dumps({'type':'events_api','envelope_id':'E'+event,'payload':{'team_id':'T1',
                'event_id':event,'event':{'type':'message','channel_type':'im','user':'U1',
                'channel':'D1','ts':event,'text':'question'}}}).encode()
        now=[10_000_000_000]; threshold=6*60*60*1_000_000_000
        supervisor=SessionPreservationSupervisor(receipts,worker,self.audit,session_ledger=self.ledger)
        with patch('maple.slack_receipts_postgres.time.monotonic_ns',side_effect=lambda:now[0]):
            await receipts.ingest(frame('1'),team_id='T1',bot_id='B1')
            self.assertTrue(await delivery.deliver_next()); now[0]+=threshold+1
            self.assertTrue(await supervisor.tick()); old=worker.goal; worker.status='complete'
            session=await self.ledger.current_session()
            note=json.loads(retrospective(status='incomplete',reason=None)); note['goal_id']=old
            await self.ledger.record_note(session,'a'*32,json.dumps(note).encode(),'review-1')
            await receipts.ingest(frame('2'),team_id='T1',bot_id='B1')
            self.assertTrue(await delivery.deliver_next()); now[0]+=threshold+1
            self.assertFalse(await supervisor.tick())
            self.assertEqual((worker.goal,worker.retries),(old,1))
            worker.status='complete'
            note=json.loads(retrospective()); note['goal_id']=old
            await self.ledger.record_note(session,'b'*32,json.dumps(note).encode(),'review-2')
            self.assertTrue(await supervisor.tick())
            self.assertNotEqual(worker.goal,old)

    async def test_retrospective_lookup_audit_failure_is_not_an_empty_result(self):
        session=await self.ledger.record_user_message('Ev1','question')
        self.sink.fail_after='session_retrospective_lookup'
        with self.assertRaises(OSError): await self.ledger.retrospective_for_goal(session,'b'*32)

    async def test_retrospective_scan_limit_is_not_reported_as_absence(self):
        from test_decision_notes import retrospective
        session=await self.ledger.record_user_message('Ev1','question')
        goal='b'*32; earlier=json.loads(retrospective()); earlier['goal_id']=goal
        await self.ledger.record_note(session,'1'*32,json.dumps(earlier).encode(),'review-1')
        await self.ledger.record_note(session,'2'*32,retrospective(),'review-2')
        with patch('maple.session_ledger_postgres._MAX_NOTE_SCAN',1):
            with self.assertRaises(SessionConflict): await self.ledger.retrospective_for_goal(session,goal)
        self.assertEqual(self.sink.rows[-1][0],'session_retrospective_lookup_intent')

    async def test_lost_retrospective_ack_recovers_exact_note_after_restart(self):
        from test_decision_notes import retrospective
        from test_mediation import CheckBox, Loader
        session=await self.ledger.record_user_message('Ev1','question')
        gate=CheckBox(); path=self.secret.parent/'notes.sock'; raw=retrospective()
        relay=DecisionNoteRelay(self.audit,Loader(self.audit),gate,principal='owner@example.org',
                                session_id=session,peer_uid=os.getuid(),session_ledger=self.ledger)
        server=await relay.listen(path)
        self.sink.fail_after='agent_session_note'
        try:
            with self.assertRaises(EffectUncertain):
                await DecisionNoteClient(path,peer_uid=os.getuid()).record('a'*32,raw)
        finally:
            server.close(); await server.wait_closed(); path.unlink()
        await self.ledger.close(); self.audit=AuditLatch(self.sink); self.ledger=await self.open()
        relay=DecisionNoteRelay(self.audit,Loader(self.audit),gate,principal='owner@example.org',
                                session_id=session,peer_uid=os.getuid(),session_ledger=self.ledger)
        server=await relay.listen(path)
        try:
            result=await DecisionNoteClient(path,peer_uid=os.getuid()).record('a'*32,raw)
            self.assertTrue(result['decision'])
            notes=[item for item in self.sink.rows if item[0]=='agent_session_note']
            self.assertEqual(len(notes),2); self.assertEqual(notes[0],notes[1])
            row=await self.owner.fetchrow('SELECT audit_sequence,state FROM maple_session_ledger.events '
                                          'WHERE event_key=$1','note:'+'a'*32)
            self.assertEqual((row['audit_sequence'],row['state']),(result['audit_sequence'],'delivered'))
        finally:
            server.close(); await server.wait_closed()

    async def test_lost_reply_audit_ack_replays_identical_observation(self):
        session=await self.ledger.record_user_message('Ev1','question')
        result={'decision':True,'delivered':True,'ts':'456.78','thread':'confirmed',
                'fidelity':'exact','request_id':'review-1'}
        self.sink.fail_after='session_chat_message'
        with self.assertRaises(OSError):
            await self.ledger.record_reply(session,['Ev1'],'D1','answer',result)
        await self.ledger.close(); self.audit=AuditLatch(self.sink); self.ledger=await self.open()
        await self.ledger.record_reply(session,['Ev1'],'D1','answer',result)
        self.assertEqual(self.sink.rows[-1],self.sink.rows[-2])
        events=tuple(_event(i,kind,raw,principal='owner@example.org',session_id=session)
                     for i,(kind,raw) in enumerate(self.sink.rows,1))
        context=await SessionAuditSnapshot(principal='owner@example.org',session_id=session,
                    watermark=len(events),events=events,audit=self.audit).initial_context()
        self.assertEqual([entry['role'] for entry in context['chat']],['user','assistant'])

    async def dispatch_legacy_progress_fixture(self,fixture,request):
        """Seed a work message that a release before this change had already dispatched."""
        from unittest.mock import patch

        async def legacy_chat_reply(job_id,payload):
            session=await self.ledger.prepare_reply([request.event_id])
            return request,session,None,False

        with patch.object(fixture.dispatcher,'_chat_reply',legacy_chat_reply):
            return await fixture.dispatcher.dispatch_next()






    async def finish_slack_intake(self,delivery):
        if await delivery.deliver_next(): return True
        if delivery._route_task is not None:
            await asyncio.wait_for(asyncio.gather(delivery._route_task,return_exceptions=True),5)
            return await delivery.deliver_next()
        return False

    async def test_cancelled_history_query_rolls_back_and_keeps_ledger_usable(self):
        await self.ledger.record_user_message('current','the current message')
        binding=self.ledger._binding; started=asyncio.Event(); calls=0
        async def slow_binding(connection):
            nonlocal calls
            calls+=1
            if calls==2:
                started.set()
                await connection.execute('SELECT pg_sleep(30)')
            return await binding(connection)
        self.ledger._binding=slow_binding
        task=asyncio.create_task(self.ledger.chat_history('current'))
        try:
            await asyncio.wait_for(started.wait(),5)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError): await asyncio.wait_for(task,5)
        finally:
            self.ledger._binding=binding
        self.assertFalse(self.ledger.failed)
        result=await asyncio.wait_for(self.ledger.chat_history('current'),5)
        self.assertEqual(result['history'],[])

    async def test_history_scope_conflict_does_not_disable_the_ledger(self):
        await self.ledger.record_user_message('current','the current message')
        binding=self.ledger._binding
        async def conflict(connection): raise SessionConflict('Conflicting scope')
        self.ledger._binding=conflict
        try:
            with self.assertRaises(SessionConflict): await self.ledger.chat_history('current')
        finally:
            self.ledger._binding=binding
        self.assertFalse(self.ledger.failed)
        await self.ledger.chat_history('current')

    async def test_cancelled_history_finishes_pending_audit_before_releasing_ledger(self):
        await self.ledger.record_user_message('current','the current message')
        await self.owner.execute("UPDATE maple_session_ledger.events SET state='pending', audit_sequence=NULL "
                                 "WHERE principal=$1 AND event_key='user:current'",'owner@example.org')
        record=self.sink.record; started=asyncio.Event(); release=asyncio.Event()
        async def delayed_record(kind,raw):
            if kind=='session_chat_message': started.set(); await release.wait()
            return await record(kind,raw)
        self.sink.record=delayed_record
        task=asyncio.create_task(self.ledger.chat_history('current'))
        try:
            await asyncio.wait_for(started.wait(),5)
            task.cancel(); await asyncio.sleep(0)
            self.assertFalse(task.done())
            release.set()
            with self.assertRaises(asyncio.CancelledError): await asyncio.wait_for(task,5)
        finally:
            release.set(); self.sink.record=record
        state=await self.owner.fetchrow("SELECT state,audit_sequence FROM maple_session_ledger.events "
                                        "WHERE principal=$1 AND event_key='user:current'",'owner@example.org')
        self.assertEqual(state['state'],'delivered')
        self.assertGreater(state['audit_sequence'],0)
        self.assertFalse(self.ledger.failed)
        await self.ledger.chat_history('current')

    async def test_cancelled_history_latches_a_failed_pending_audit(self):
        await self.ledger.record_user_message('current','the current message')
        await self.owner.execute("UPDATE maple_session_ledger.events SET state='pending', audit_sequence=NULL "
                                 "WHERE principal=$1 AND event_key='user:current'",'owner@example.org')
        record=self.sink.record; started=asyncio.Event(); release=asyncio.Event()
        async def failed_record(kind,raw):
            if kind=='session_chat_message':
                started.set(); await release.wait(); raise OSError('Unconfirmed audit')
            return await record(kind,raw)
        self.sink.record=failed_record
        task=asyncio.create_task(self.ledger.chat_history('current'))
        try:
            await asyncio.wait_for(started.wait(),5)
            task.cancel(); release.set()
            with self.assertRaises(asyncio.CancelledError): await asyncio.wait_for(task,5)
        finally:
            release.set(); self.sink.record=record
        self.assertTrue(self.audit.failed)
        self.assertTrue(self.ledger.failed)
        with self.assertRaises(OSError): await self.ledger.chat_history('current')

    async def test_cancelled_history_finishes_selection_audit(self):
        await self.ledger.record_user_message('current','the current message')
        record=self.sink.record; started=asyncio.Event(); release=asyncio.Event()
        async def delayed_record(kind,raw):
            if kind=='session_chat_history_selected': started.set(); await release.wait()
            return await record(kind,raw)
        self.sink.record=delayed_record
        task=asyncio.create_task(self.ledger.chat_history('current'))
        try:
            await asyncio.wait_for(started.wait(),5)
            task.cancel(); await asyncio.sleep(0)
            self.assertFalse(task.done())
            release.set()
            with self.assertRaises(asyncio.CancelledError): await asyncio.wait_for(task,5)
        finally:
            release.set(); self.sink.record=record
        self.assertFalse(self.ledger.failed)
        self.assertEqual(sum(kind=='session_chat_history_selected' for kind,_ in self.sink.rows),1)
        await self.ledger.chat_history('current')

    async def test_slow_history_does_not_block_or_expose_another_principal(self):
        await self.ledger.record_user_message('first','private first message')
        thread=str(uuid.uuid4())
        await self.native_sessions.bind(email='second@example.org',team_id='T1',user_id='U2',thread_id=thread)
        second=await self.open(principal='second@example.org'); self.extra.append(second)
        await second.record_user_message('second','private second message')
        binding=self.ledger._binding; started=asyncio.Event(); calls=0
        async def slow_binding(connection):
            nonlocal calls
            calls+=1
            if calls==2:
                started.set(); await connection.execute('SELECT pg_sleep(30)')
            return await binding(connection)
        self.ledger._binding=slow_binding
        task=asyncio.create_task(self.ledger.chat_history('first'))
        try:
            await asyncio.wait_for(started.wait(),5)
            history=await asyncio.wait_for(second.chat_history('second'),5)
            self.assertEqual(history['history'],[])
            with self.assertRaises(SessionConflict): await second.chat_history('first')
        finally:
            task.cancel(); await asyncio.gather(task,return_exceptions=True); self.ledger._binding=binding
        self.assertFalse(self.ledger.failed)

    async def test_two_principals_share_database_without_sharing_events(self):
        await self.ledger.record_user_message('Ev1','message')
        other_thread=str(uuid.uuid4())
        await self.native_sessions.bind(email='other@example.org',team_id='T1',user_id='U2',thread_id=other_thread)
        other=await self.open(principal='other@example.org'); self.extra.append(other)
        self.assertEqual(await other.record_user_message('Ev1','different user'),other_thread)
        self.assertEqual(await self.ledger.prepare_reply(['Ev1']),self.thread)
        self.assertEqual(await other.prepare_reply(['Ev1']),other_thread)
        self.assertEqual(await asyncio.gather(
            self.ledger.record_user_message('Ev3','owner concurrent'),
            other.record_user_message('Ev3','other concurrent')),[self.thread,other_thread])
        messages=[json.loads(raw) for kind,raw in self.sink.rows if kind=='session_chat_message']
        concurrent={item['principal']:base64.b64decode(item['text_base64']) for item in messages
                    if item['message_id']=='Ev3'}
        self.assertEqual(concurrent,{'owner@example.org':b'owner concurrent','other@example.org':b'other concurrent'})
        from test_decision_notes import retrospective
        await self.ledger.record_note(self.thread,'a'*32,retrospective(reason='owner reason'),'owner-review')
        await other.record_note(other_thread,'a'*32,retrospective(reason='other reason'),'other-review')
        await other.record_user_message('Ev2','other only')
        with self.assertRaises(SessionConflict): await self.ledger.prepare_reply(['Ev2'])
        with self.assertRaises(BlockingIOError): await self.open(principal='other@example.org')
        await other.close(); self.extra.remove(other)
        other=await self.open(principal='other@example.org'); self.extra.append(other)
        self.assertEqual(await other.current_session(),other_thread)

    async def test_overprivileged_role_fails_closed(self):
        await self.ledger.close(); self.ledger=None
        await self.owner.execute(f'GRANT UPDATE(raw) ON maple_session_ledger.events TO "{self.role}"')
        with self.assertRaises(ValueError): await self.open()

    async def test_legacy_scope_migration_preserves_audit_history_and_requires_native_binding(self):
        import asyncpg

        await self.ledger.close(); self.ledger=None
        await self.native_sessions.close(); self.native_sessions=None
        await self.owner.execute('DROP SCHEMA maple_session_ledger CASCADE')
        root=Path(__file__).resolve().parents[1]
        await self.owner.execute((root/'tests'/'fixtures'/'session-ledger-legacy-postgres.sql').read_text())
        await self.owner.execute((root/'config'/'native-user-sessions-postgres.sql').read_text())
        await self.owner.execute(f'''
            GRANT USAGE ON SCHEMA maple_session_ledger TO "{self.role}";
            GRANT SELECT,INSERT ON ALL TABLES IN SCHEMA maple_session_ledger TO "{self.role}";
            GRANT UPDATE(state,audit_sequence) ON maple_session_ledger.events TO "{self.role}";
            GRANT UPDATE(thread_id) ON maple_session_ledger.native_user_sessions TO "{self.role}";
            GRANT USAGE ON ALL SEQUENCES IN SCHEMA maple_session_ledger TO "{self.role}";
        ''')
        self.native_sessions=await PostgresNativeUserSessions.open(self.secret,allow_insecure_loopback_fixture=True)
        alias=uuid.uuid4().hex
        start={'version':1,'source':'session_coordinator','principal':'owner@example.org',
               'session_id':alias,'recorded_ns':1}
        def chat(event,text,when):
            return {'version':1,'source':'trusted_ingress','principal':'owner@example.org','session_id':alias,
                    'message_id':event,'role':'user','recorded_ns':when,
                    'text_base64':base64.b64encode(text.encode()).decode()}
        start_raw=json.dumps(start).encode(); old_raw=json.dumps(chat('old','earlier',2)).encode()
        pending_raw=json.dumps(chat('pending','pending',3)).encode()
        await self.owner.execute("INSERT INTO maple_session_ledger.identity(principal) VALUES('owner@example.org')")
        await self.owner.execute('INSERT INTO maple_session_ledger.sessions(session_id,started_ns) VALUES($1,1)',alias)
        await self.owner.execute('INSERT INTO maple_session_ledger.current_session(session_id) VALUES($1)',alias)
        await self.owner.execute("INSERT INTO maple_session_ledger.events(event_key,session_id,kind,raw,state,audit_sequence) "
            "VALUES($1,$2,'session_context_started',$3,'delivered',1)",'start:'+alias,alias,start_raw)
        await self.owner.execute("INSERT INTO maple_session_ledger.events(event_key,session_id,kind,raw,state,audit_sequence) "
            "VALUES('user:old',$1,'session_chat_message',$2,'delivered',2)",alias,old_raw)
        await self.owner.execute("INSERT INTO maple_session_ledger.events(event_key,session_id,kind,raw,state) "
            "VALUES('user:pending',$1,'session_chat_message',$2,'pending')",alias,pending_raw)
        columns='sequence,event_key,session_id,kind,raw,state,audit_sequence'
        before=[dict(row) for row in await self.owner.fetch(f'SELECT {columns} FROM maple_session_ledger.events ORDER BY sequence')]
        migration=(root/'config'/'session-ledger-native-scope-postgres.sql').read_text()
        with self.assertRaises(asyncpg.RaiseError): await self.owner.execute(migration)
        await self.owner.execute('ROLLBACK')
        self.assertIsNotNone(await self.owner.fetchval("SELECT to_regclass('maple_session_ledger.identity')"))
        await self.native_sessions.bind(email='owner@example.org',team_id='T1',user_id='U1',thread_id=self.thread)
        with self.assertRaises(asyncpg.RaiseError): await self.owner.execute(migration)
        await self.owner.execute('ROLLBACK')
        await self.owner.execute("SELECT set_config('maple.legacy_scope_confirmation',$1,false)",
                                 json.dumps(['owner@example.org',alias,self.thread]))
        await self.owner.execute("SELECT set_config('maple.legacy_scope_evidence',$1,false)",'fixture:audit-bindings')
        legacy=await asyncpg.connect(os.environ['MAPLE_TEST_PG_ADMIN'],database=self.database)
        try:
            await legacy.execute('SELECT pg_advisory_lock($1::bigint)',0x4D41504C45534553)
            with self.assertRaises(asyncpg.RaiseError): await self.owner.execute(migration)
            await self.owner.execute('ROLLBACK')
            await legacy.execute('SELECT pg_advisory_unlock($1::bigint)',0x4D41504C45534553)
            await self.owner.execute(migration)
        finally: await legacy.close()
        after=[dict(row) for row in await self.owner.fetch(f'SELECT {columns} FROM maple_session_ledger.events ORDER BY sequence')]
        self.assertEqual(after,before)
        self.assertIsNone(await self.owner.fetchval("SELECT to_regclass('maple_session_ledger.identity')"))
        self.sink.rows=[('session_context_started',start_raw),('session_chat_message',old_raw)]
        self.ledger=await self.open()
        self.assertEqual(await self.ledger.current_session(),alias)
        self.assertEqual(await self.ledger.record_user_message('fresh','after migration'),alias)
        self.assertEqual(await self.ledger.review_session_for_reply(['fresh']),self.thread)
        events=tuple(_event(i,kind,raw,principal='owner@example.org',session_id=alias)
                     for i,(kind,raw) in enumerate(self.sink.rows,1))
        snapshot=SessionAuditSnapshot(principal='owner@example.org',session_id=alias,
                                      watermark=len(events),events=events,audit=self.audit)
        context=await snapshot.initial_context()
        self.assertEqual([item['event_id'] for item in context['chat']],['old','pending','fresh'])
        link=next(event for event in events if event.event_id=='native-session:'+self.thread)
        self.assertEqual(json.loads(link.content)['native_thread'],self.thread)
        self.assertEqual(json.loads(link.content)['evidence_reference'],'fixture:audit-bindings')

    async def test_old_message_cannot_be_delivered_under_a_changed_session(self):
        await self.ledger.record_user_message('Ev1','message')
        await self.owner.execute('UPDATE maple_session_ledger.native_user_sessions SET thread_id=$1 WHERE email=$2',
                                 str(uuid.uuid4()),'owner@example.org')
        with self.assertRaises(SessionConflict): await self.ledger.record_user_message('Ev1','message')
        with self.assertRaises(SessionConflict): await self.ledger.record_user_message('Ev2','new')
        self.assertEqual(len(self.sink.rows),2)

    async def test_slack_delivery_audits_verified_chat_before_worker_and_recovers_lost_ack(self):
        receipts=await PostgresSlackReceipts.open(self.secret,team_id='T1',bot_id='B1',principal='owner@example.org',
                                                  allow_insecure_loopback_fixture=True)
        try:
            original='A verified message Ω\nwith a second line'
            raw=json.dumps({'type':'events_api','envelope_id':'E1','payload':{
                'team_id':'T1','event_id':'Ev1','event':{'type':'message','channel_type':'im',
                'user':'U1','channel':'D1','ts':'123.45','text':original}}},ensure_ascii=False).encode()
            await receipts.ingest(raw,team_id='T1',bot_id='B1')
            async def verify(request): return 'owner@example.org'
            async def resolve(request): return 'owner@example.org','owner@example.org'
            verify.resolve=resolve
            class Worker:
                def __init__(_): _.messages=[]
                async def session_identity(_,correlation): return self.thread
                async def send(_,text,correlation,*,expected_session=None):
                    _.messages.append(text)
                    return {'turn':{'id':'turn-1'}}
            worker=Worker()
            delivery=SlackDelivery(receipts,self.audit,verify,worker,team_id='T1',bot_id='B1',
                                   principal='owner@example.org',session_ledger=self.ledger,
                                   native_sessions=self.native_sessions)
            self.sink.fail_after='session_context_started'
            with self.assertRaises(OSError): await delivery.deliver_next()
            self.assertEqual(worker.messages,[])
            self.assertEqual(len(await receipts.pending()),1)
            await self.ledger.close(); self.audit=AuditLatch(self.sink); self.ledger=await self.open()
            delivery=SlackDelivery(receipts,self.audit,verify,worker,team_id='T1',bot_id='B1',
                                   principal='owner@example.org',session_ledger=self.ledger,
                                   native_sessions=self.native_sessions)
            self.assertTrue(await delivery.deliver_next())
            self.assertEqual(worker.messages,[f'[Message ID: u-0001; label the reply [Reply to: u-0001].]\n{original}'])
            self.assertEqual([kind for kind,_ in self.sink.rows],['native_session_binding','session_context_started',
                'session_context_started','session_chat_message','native_session_binding',
                'worker_submission','worker_submission_result'])
        finally: await receipts.close()


if __name__=='__main__': unittest.main()
