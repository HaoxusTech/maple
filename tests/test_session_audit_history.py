"""Verify bounded, scope-preserving governance audit context selection."""

import base64
from dataclasses import FrozenInstanceError
import hashlib
import json
import unittest

from maple.audit_latch import AuditLatch
from maple.decision_notes import validate_note
from maple.session_audit_history import (SessionAuditSnapshot, SessionEvent, SessionHistoryUnavailable,
                                         _event, _unwrap)
from test_decision_notes import note


class Audit:
    def __init__(self): self.rows=[]
    async def record(self,kind,raw):
        self.rows.append((kind,json.loads(raw)))
        return len(self.rows)


def event(sequence,category,event_id,content=b'',role=None,*,principal='owner@example.org',session='session-1'):
    return SessionEvent(sequence,principal,session,category,event_id,1000+sequence,content,role)


def numbered_note(index, *, reason=None):
    return json.dumps({'kind':'decision_note','action':f'action {index}',
                       'reason':reason or f'reason {index}','evidence':[]}).encode()


class SessionAuditHistoryTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self): self.writer=Audit(); self.audit=AuditLatch(self.writer)

    def snapshot(self,events,*,watermark=1000):
        return SessionAuditSnapshot(principal='owner@example.org',session_id='session-1',watermark=watermark,
                                    events=tuple(events),audit=self.audit)

    async def test_replayed_prepared_decision_is_exposed_once_and_conflicts_fail_closed(self):
        identifier='checkbox-review:'+'a'*32
        events=(event(1,'start','start'),event(2,'governance',identifier,b'original'),
                event(3,'governance',identifier,b'original'))
        records=(await self.snapshot(events).query(categories=['governance']))['records']
        self.assertEqual(len(records),1); self.assertEqual(records[0]['sequence'],2)
        self.assertEqual(base64.b64decode(records[0]['content_base64']),b'original')
        with self.assertRaises(SessionHistoryUnavailable):
            self.snapshot(events+(event(4,'governance',identifier,b'conflicting'),))

    async def test_latest_five_notes_and_twenty_four_chat_messages(self):
        events=[event(1,'start','start')]
        for index in range(8):
            events.append(event(2+index,'note',f'{index:032x}',numbered_note(index)))
        for index in range(30):
            events.append(event(10+index,'chat',f'message-{index}',f'message {index}'.encode(),
                                'user' if index%2==0 else 'assistant'))
        # Retried deliveries of the first note and message do not change recency.
        events.extend((event(40,'note',f'{0:032x}',numbered_note(0)),
                       event(41,'chat','message-0',b'message 0','user')))
        context=await self.snapshot(events).initial_context()
        self.assertEqual([item['event_id'] for item in context['notes']],[f'{i:032x}' for i in range(3,8)])
        self.assertEqual([item['event_id'] for item in context['chat']],[f'message-{i}' for i in range(6,30)])
        self.assertEqual(context['older_chat_count'],6)
        self.assertEqual(base64.b64decode(context['chat'][-1]['content_base64']),b'message 29')
        self.assertEqual(self.writer.rows[-1][0],'governance_session_context')

    async def test_replayed_worker_tool_chunks_are_deduplicated_and_conflicts_refused(self):
        from maple.worker_events import _project
        worker={'id':'worker-1','event':_project('item/commandExecution/outputDelta',{
            'threadId':'thread','turnId':'turn','itemId':'item','delta':'output'})}
        raw=json.dumps(worker,ensure_ascii=True,allow_nan=False,sort_keys=True,separators=(',',':')).encode()
        identifier='worker-tool:'+hashlib.sha256(b'worker-1').hexdigest()+':0'
        chunk=json.dumps({'version':1,'worker_event_id':'worker-1','turn_id':'turn',
            'sha256':hashlib.sha256(raw).hexdigest(),'total_bytes':len(raw),'offset':0,'chunks':1,
            'source_message_ids':['message-1'],'data_base64':base64.b64encode(raw).decode()}).encode()
        items=(event(1,'start','start'),event(2,'chat','message-1',b'question','user'),
               event(3,'tool',identifier,chunk),event(4,'tool',identifier,chunk),
               event(5,'tool','other-tool',b'other'))
        snapshot=self.snapshot(items)
        result=await snapshot.query(categories=['tool'])
        self.assertEqual([item['sequence'] for item in result['records']],[5,3])
        conflict=items+(event(6,'tool',identifier,b'conflicting'),)
        with self.assertRaises(SessionHistoryUnavailable): self.snapshot(conflict)

    async def test_worker_tool_chunks_require_complete_consistent_observation(self):
        from maple.worker_events import _project
        worker={'id':'worker-large','event':_project('item/commandExecution/outputDelta',{
            'threadId':'thread','turnId':'turn','itemId':'item','delta':'x'*40000})}
        raw=json.dumps(worker,ensure_ascii=True,allow_nan=False,sort_keys=True,separators=(',',':')).encode()
        key=hashlib.sha256(b'worker-large').hexdigest()
        def chunk(index,content):
            value={'version':1,'worker_event_id':'worker-large','turn_id':'turn',
                   'sha256':hashlib.sha256(raw).hexdigest(),'total_bytes':len(raw),
                   'offset':index*32768,'chunks':2,'source_message_ids':['message-1'],
                   'data_base64':base64.b64encode(content).decode()}
            return event(3+index,'tool',f'worker-tool:{key}:{index}',json.dumps(value).encode())
        prefix=(event(1,'start','start'),event(2,'chat','message-1',b'question','user'))
        first=chunk(0,raw[:32768]); second=chunk(1,raw[32768:])
        with self.assertRaises(SessionHistoryUnavailable): self.snapshot(prefix+(first,))
        corrupt=chunk(1,b'z'+raw[32769:])
        with self.assertRaises(SessionHistoryUnavailable): self.snapshot(prefix+(first,corrupt))
        snapshot=self.snapshot(prefix+(first,second))
        self.assertEqual(len((await snapshot.query(categories=['tool']))['records']),2)

    async def test_incomplete_tool_marker_is_visible_in_scoped_history(self):
        marker={'id':'worker-marker','event':{'type':'tool_activity_incomplete','turn_id':'turn',
            'thread_id':'thread','method':'item/completed','item_id':'item','item_type':'commandExecution',
            'bytes':1048577,'sha256':'a'*64}}
        raw=json.dumps(marker,ensure_ascii=True,sort_keys=True,separators=(',',':')).encode()
        identity='worker-tool:'+hashlib.sha256(b'worker-marker').hexdigest()+':0'
        chunk=json.dumps({'version':1,'worker_event_id':'worker-marker','turn_id':'turn',
            'sha256':hashlib.sha256(raw).hexdigest(),'total_bytes':len(raw),'offset':0,'chunks':1,
            'source_message_ids':['message-1'],'data_base64':base64.b64encode(raw).decode()}).encode()
        snapshot=self.snapshot((event(1,'start','start'),event(2,'chat','message-1',b'question','user'),
                                event(3,'tool',identity,chunk)))
        records=(await snapshot.query(categories=['tool']))['records']
        retained=json.loads(base64.b64decode(records[0]['content_base64']))
        self.assertEqual(json.loads(base64.b64decode(retained['data_base64'])),marker)

    async def test_no_notes_is_valid_but_missing_scope_marker_is_not(self):
        context=await self.snapshot([event(1,'start','start')]).initial_context()
        self.assertEqual(context['notes'],[]); self.assertEqual(context['chat'],[])
        with self.assertRaises(SessionHistoryUnavailable): self.snapshot([])
        with self.assertRaises(SessionHistoryUnavailable): self.snapshot([event(2,'chat','m',b'hi','user')])

    async def test_retried_identical_start_marker_preserves_coverage_but_conflicts_fail(self):
        start=event(1,'start','start',b'coverage')
        replay=SessionEvent(3,start.principal,start.session_id,'start','start',start.recorded_ns,start.content)
        snapshot=self.snapshot([start,event(2,'chat','m',b'hello','user'),replay])
        self.assertEqual(len((await snapshot.initial_context())['chat']),1)
        with self.assertRaises(FrozenInstanceError): snapshot.session_id='other'
        conflict=SessionEvent(3,start.principal,start.session_id,'start','start',start.recorded_ns,b'other')
        with self.assertRaises(SessionHistoryUnavailable):
            self.snapshot([start,event(2,'chat','m',b'hello','user'),conflict])

    async def test_cross_session_and_conflicting_event_ids_fail_closed(self):
        with self.assertRaises(ValueError):
            self.snapshot([event(1,'start','start'),event(2,'chat','m',b'secret','user',session='other')])
        with self.assertRaises(SessionHistoryUnavailable):
            self.snapshot([event(1,'start','start'),event(2,'note','a'*32,numbered_note(1)),
                           event(3,'note','a'*32,numbered_note(2))])
        with self.assertRaises(SessionHistoryUnavailable):
            self.snapshot([event(1,'start','start'),event(2,'chat','same',b'one','user'),
                           event(3,'chat','same',b'two','user')])

    async def test_context_omissions_are_visible_and_record_is_chunk_readable(self):
        big=b'x'*9000
        snapshot=self.snapshot([event(1,'start','start'),event(2,'chat','big',big,'user')])
        context=await snapshot.initial_context(max_bytes=8192)
        self.assertEqual(context['chat'][0]['content_omitted'],'size_budget')
        first=await snapshot.read_record(sequence=2,offset=0,length=4096)
        second=await snapshot.read_record(sequence=2,offset=4096,length=8192)
        self.assertEqual(base64.b64decode(first['data_base64'])+base64.b64decode(second['data_base64']),big)
        self.assertFalse(first['eof']); self.assertTrue(second['eof'])
        self.assertEqual(second['sha256'],hashlib.sha256(big).hexdigest())
        with self.assertRaises(SessionHistoryUnavailable): await snapshot.read_record(sequence=999)
        self.assertEqual(self.writer.rows[-1][0],'governance_history_refused')

    async def test_notes_are_never_silently_dropped_for_budget(self):
        events=[event(1,'start','start')]+[event(i+2,'note',f'{i:032x}',numbered_note(i,reason='x'*4000)) for i in range(5)]
        with self.assertRaises(SessionHistoryUnavailable):
            await self.snapshot(events).initial_context(max_bytes=8192)

    async def test_legacy_larger_notes_remain_readable_but_cannot_be_newly_submitted(self):
        legacy=numbered_note(1,reason='x'*40000)
        with self.assertRaises(ValueError): validate_note(legacy)
        self.assertEqual(validate_note(legacy,legacy=True)['kind'],'decision_note')
        snapshot=self.snapshot([event(1,'start','start'),event(2,'note','a'*32,legacy)])
        context=await snapshot.initial_context()
        self.assertEqual(base64.b64decode(context['notes'][0]['content_base64']),legacy)

    async def test_query_is_scoped_bounded_and_audited(self):
        snapshot=self.snapshot([event(1,'start','start'),event(2,'chat','one',b'hello','user'),
                                event(3,'tool','tool-1',b'read file'),event(4,'chat','two',b'done','assistant')])
        page=await snapshot.query(categories=['chat','tool'],limit=2)
        self.assertEqual([item['sequence'] for item in page['records']],[4,3])
        self.assertEqual(page['next_before'],3)
        rest=await snapshot.query(categories=['chat','tool'],before=page['next_before'],limit=2)
        self.assertEqual([item['sequence'] for item in rest['records']],[2])
        self.assertIsNone(rest['next_before'])
        with self.assertRaises(ValueError): await snapshot.query(categories=['chat'],limit=101)
        self.assertEqual([kind for kind,_ in self.writer.rows],['governance_history_query','governance_history_query'])

    async def test_note_observation_is_decoded_and_verified(self):
        content=note()
        value={'version':1,'source':'sandbox_process','principal':'owner@example.org','session_id':'session-1',
               'note_id':'a'*32,'kind':'decision_note','recorded_ns':1,'sha256':hashlib.sha256(content).hexdigest(),
               'note_base64':base64.b64encode(content).decode(),'review_request_id':'review-1'}
        raw=json.dumps(value).encode()
        wrapped=json.dumps({'id':'b'*32,'uid':1000,'kind':'agent_session_note',
                            'raw_base64':base64.b64encode(raw).decode()}).encode()
        kind,decoded=_unwrap('checkbox_observation',wrapped)
        result=_event(5,kind,decoded,principal='owner@example.org',session_id='session-1')
        self.assertEqual(result.content,content)
        self.assertIsNone(_event(5,kind,decoded,principal='owner@example.org',session_id='different'))
        value['source_event_id']='event:unexpected'
        with self.assertRaises(ValueError):
            _event(5,'agent_session_note',json.dumps(value).encode(),principal='owner@example.org',session_id='session-1')
        del value['source_event_id']
        value['sha256']='0'*64
        with self.assertRaises(ValueError):
            _event(5,'agent_session_note',json.dumps(value).encode(),principal='owner@example.org',session_id='session-1')


if __name__=='__main__': unittest.main()
