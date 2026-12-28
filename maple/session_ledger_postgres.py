"""Deliver session-scoped observations using the trusted native-session mapping.

This ledger is transactional recovery state, not the authoritative audit or a
native session manager. The host must isolate workers and authenticate ingress.
"""

import asyncio
import base64
from contextlib import asynccontextmanager
import hashlib
import json
import time
import uuid

from .audit_latch import AuditLatch
from .cancellation import finish_on_cancel
from .postgres_config import postgres_dsn
from .postgres_permissions import require_transaction_role
from .session_audit_history import _event, _identifier, _scope
from .trusted_secret import read_secret
from .slack_reply_contract import outcome_state
from .slack_ingress import canonical_principal, slack_principal
from .native_user_sessions import SessionBindingConflict
from .decision_notes import _ID, _note_for_submission, validate_note


_MAX_CHAT=256*1024
_MAX_CHAT_CONTEXT=512*1024
_MAX_DIRECT_SCAN_BYTES=16*1024*1024
_DIRECT_SCAN_BATCH=32
_MAX_NOTE_SCAN=4096
_MAX_NOTE_SCAN_BYTES=64*1024*1024
_TOOL_CHUNK=32*1024
_MAX_TOOL_EVENT=1024*1024


def _encode(value):
    return json.dumps(value,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()


class SessionConflict(ValueError):
    """The same trusted source ID was used for different message bytes."""


class ThreadRootConflict(SessionConflict):
    """A historical root cannot be established from its retained record."""


async def _retained_note(connection, *, principal, session_id, note_id, raw):
    row=await connection.fetchrow('SELECT session_id,kind,raw FROM maple_session_ledger.events '
                                  'WHERE principal=$1 AND event_key=$2',principal,'note:'+note_id)
    if row is None: return None
    event=_event(1,row['kind'],bytes(row['raw']),principal=principal,session_id=session_id)
    if (row['session_id']!=session_id or event is None or event.category!='note'
            or event.event_id!=note_id or event.content!=raw):
        raise SessionConflict('Note ID has conflicting contents or session')
    return row



async def _check_role(connection):
    await require_transaction_role(connection,schema='maple_session_ledger',
        tables={'audit_scopes','events'},updates={'events':{'state','audit_sequence'}},
        deletes=set(),sequences={'events_sequence_seq'})


class PostgresSessionLedger:
    """Serialize a principal's session start and durable audit outbox."""

    def __init__(self,connection,audit,*,principal,native_sessions,team_id):
        self.connection,self.audit,self.principal=connection,audit,principal
        self.native_sessions,self.team_id=native_sessions,team_id
        self.conversation=getattr(native_sessions,'conversation',None)
        self.scope_by_native=self.conversation is not None or getattr(native_sessions,'thread_scoped',False)
        self.lock=asyncio.Lock(); self.failed=False

    @classmethod
    async def open(cls,secret_path,audit,*,principal,native_sessions,team_id,allow_insecure_loopback_fixture=False):
        import asyncpg
        principal=canonical_principal(principal)
        slack_principal(team_id,'U0')
        _scope(principal,'scope-check')
        if (not isinstance(audit,AuditLatch) or not callable(getattr(native_sessions,'lookup_principal',None))
                or type(allow_insecure_loopback_fixture) is not bool):
            raise ValueError('A trusted audit and session identity are required')
        dsn=postgres_dsn(read_secret(secret_path),allow_insecure_loopback_fixture=allow_insecure_loopback_fixture)
        connection=await asyncpg.connect(dsn,timeout=10,command_timeout=15,
            server_settings={'application_name':'maple-session-ledger','synchronous_commit':'on'})
        try:
            await _check_role(connection)
            lock_scope=['session-ledger',principal]
            conversation=getattr(native_sessions,'conversation',None)
            if conversation is not None:
                lock_scope.extend((conversation.channel_id,conversation.thread_ts))
            lock=int.from_bytes(hashlib.sha256(_encode(lock_scope)).digest()[:8],
                                byteorder='big',signed=True)
            if not await connection.fetchval('SELECT pg_try_advisory_lock($1::bigint)',lock):
                raise BlockingIOError('Another session ledger owner is active for this principal')
            result=cls(connection,audit,principal=principal,native_sessions=native_sessions,team_id=team_id)
            await result.flush()
            return result
        except BaseException:
            await connection.close()
            raise

    @asynccontextmanager
    async def _operation(self, *, cancel_safe=False):
        async with self.lock:
            if self.failed or self.connection is None or self.audit.failed:
                raise OSError('Session ledger is unavailable')
            try: yield self.connection
            except SessionConflict: raise
            except asyncio.CancelledError:
                if not cancel_safe or self.connection.is_closed() or self.connection.is_in_transaction():
                    self.failed=True
                raise
            except BaseException:
                self.failed=True
                raise

    async def _binding(self,connection):
        try:
            thread=await self.native_sessions.lookup_principal(principal=self.principal,team_id=self.team_id)
        except SessionBindingConflict:
            raise SessionConflict('Native session identity requires reconciliation') from None
        if not self.scope_by_native:
            rows=await connection.fetch('SELECT native_thread,session_id FROM maple_session_ledger.audit_scopes '
                                        'WHERE principal=$1',self.principal)
        else:
            rows=await connection.fetch('SELECT native_thread,session_id FROM maple_session_ledger.audit_scopes '
                                        'WHERE principal=$1 AND native_thread=$2',self.principal,thread)
        if len(rows)>1 or rows and (thread is None or rows[0]['native_thread']!=thread):
            raise SessionConflict('Native session does not match retained audit scope')
        return thread,rows[0]['session_id'] if rows else None

    async def _finish_write(self, operation, *, cancel_safe):
        """Finish an admitted write before propagating cancellation."""
        if not cancel_safe: return await operation
        async def run():
            try: return await operation
            except BaseException:
                self.failed=True
                raise
        return await finish_on_cancel(run())

    async def _link_legacy_scope(self,connection,thread,session,*,cancel_safe=False):
        if thread==session: return
        key='native-session:'+thread
        evidence=await connection.fetchval('SELECT legacy_evidence FROM maple_session_ledger.audit_scopes '
            'WHERE principal=$1 AND native_thread=$2 AND session_id=$3',self.principal,thread,session)
        if not isinstance(evidence,str) or not evidence.strip():
            raise SessionConflict('Historical native-session evidence is unavailable')
        content=_encode({'type':'native_session_binding','native_thread':thread,'evidence_reference':evidence})
        row=await connection.fetchrow('SELECT session_id,kind,raw FROM maple_session_ledger.events '
                                      'WHERE principal=$1 AND event_key=$2',self.principal,key)
        if row is not None:
            event=_event(1,row['kind'],bytes(row['raw']),principal=self.principal,session_id=session)
            if (row['session_id']!=session or event is None or event.category!='outcome'
                    or event.event_id!=key or event.content!=content):
                raise SessionConflict('Historical native-session link conflicts')
            return
        value={'version':1,'source':'trusted_observer','principal':self.principal,'session_id':session,
               'event_id':key,'category':'outcome','recorded_ns':time.time_ns(),
               'raw_base64':base64.b64encode(content).decode('ascii')}
        await self._finish_write(connection.execute('INSERT INTO maple_session_ledger.events '
            "(principal,event_key,session_id,kind,raw,state) VALUES($1,$2,$3,'session_activity',$4,'pending')",
            self.principal,key,session,_encode(value)),cancel_safe=cancel_safe)

    async def _flush(self, *, cancel_safe=False):
        thread,session=await self._binding(self.connection)
        if session is None: return
        marker=await self.connection.fetchrow('SELECT kind,raw FROM maple_session_ledger.events '
            'WHERE principal=$1 AND event_key=$2',self.principal,'start:'+session)
        observed=(_event(1,marker['kind'],bytes(marker['raw']),principal=self.principal,session_id=session)
                  if marker is not None else None)
        if observed is None or observed.category!='start':
            raise SessionConflict('Session coverage requires reconciliation')
        await self._link_legacy_scope(self.connection,thread,session,cancel_safe=cancel_safe)
        while True:
            row=await self.connection.fetchrow('SELECT sequence,kind,raw FROM maple_session_ledger.events '
                "WHERE principal=$1 AND session_id=$2 AND state='pending' ORDER BY sequence LIMIT 1",
                self.principal,session)
            if row is None: return
            if _event(1,row['kind'],bytes(row['raw']),principal=self.principal,session_id=session) is None:
                raise SessionConflict('Session observation scope requires reconciliation')
            async def deliver():
                remote=await self.audit.record(row['kind'],bytes(row['raw']))
                if type(remote) is not int or remote<=0: raise OSError('Session audit was not confirmed')
                changed=await self.connection.fetchval("UPDATE maple_session_ledger.events SET state='delivered', "
                    "audit_sequence=$1 WHERE sequence=$2 AND principal=$3 AND session_id=$4 AND state='pending' "
                    'RETURNING sequence',remote,row['sequence'],self.principal,session)
                if changed!=row['sequence']: raise OSError('Session audit delivery changed')
            await self._finish_write(deliver(),cancel_safe=cancel_safe)

    async def flush(self):
        async with self._operation(): await self._flush()

    async def current_session(self):
        """Resolve an audited current session without accepting an agent-supplied ID."""
        async with self._operation() as connection:
            await self._flush()
            _,session=await self._binding(connection)
            if session is None: raise SessionConflict('No verified session is available')
            _scope(self.principal,session)
            marker=await connection.fetchrow('SELECT kind,raw,state FROM maple_session_ledger.events '
                                             'WHERE principal=$1 AND event_key=$2',self.principal,'start:'+session)
            event=(_event(1,marker['kind'],bytes(marker['raw']),principal=self.principal,session_id=session)
                   if marker is not None else None)
            if marker is None or marker['state']!='delivered' or event is None or event.category!='start':
                raise SessionConflict('Session coverage is unavailable')
            return session

    async def record_user_message(self,message_id,text):
        """Persist a verified message's scope and audit it before worker input."""
        _identifier(message_id)
        if not isinstance(text,str): raise ValueError('Message text is required')
        raw_text=text.encode('utf-8')
        if len(raw_text)>_MAX_CHAT: raise ValueError('Message exceeds the session history limit')
        key='user:'+message_id
        async with self._operation() as connection:
            async with connection.transaction():
                thread,current=await self._binding(connection)
                if thread is None: raise SessionConflict('No verified native session is available')
                row=await connection.fetchrow('SELECT session_id,kind,raw FROM maple_session_ledger.events '
                                              'WHERE principal=$1 AND event_key=$2',self.principal,key)
                if row is not None:
                    if current!=row['session_id']:
                        raise SessionConflict('A prior session message requires reconciliation')
                    observed=_event(1,row['kind'],bytes(row['raw']),principal=self.principal,session_id=current)
                    if (observed is None or observed.category!='chat' or observed.role!='user'
                            or observed.event_id!=message_id or observed.content!=raw_text):
                        raise SessionConflict('A message identifier has conflicting content')
                    session_id=row['session_id']
                else:
                    if current is None:
                        existing='SELECT EXISTS(SELECT 1 FROM maple_session_ledger.events WHERE principal=$1'
                        if not self.scope_by_native:
                            existing_events=await connection.fetchval(existing+')',self.principal)
                        else:
                            existing_events=await connection.fetchval(existing+' AND session_id=$2)',self.principal,thread)
                        if existing_events:
                            raise ValueError('Existing session state requires reconciliation')
                        session_id=thread; started=time.time_ns()
                        if self.conversation is None:
                            await connection.execute('INSERT INTO maple_session_ledger.audit_scopes '
                                '(principal,native_thread,session_id,started_ns) VALUES($1,$2,$3,$4)',
                                self.principal,thread,session_id,started)
                        else:
                            await connection.execute('INSERT INTO maple_session_ledger.audit_scopes '
                                '(principal,native_thread,session_id,started_ns,conversation_key) VALUES($1,$2,$3,$4,$5)',
                                self.principal,thread,session_id,started,self.conversation.storage_key)
                        marker=_encode({'version':1,'source':'session_coordinator','principal':self.principal,
                                        'session_id':session_id,'recorded_ns':started})
                        await connection.execute('INSERT INTO maple_session_ledger.events '
                            "(principal,event_key,session_id,kind,raw,state) "
                            "VALUES($1,$2,$3,'session_context_started',$4,'pending')",
                            self.principal,'start:'+session_id,session_id,marker)
                    else:
                        session_id=current
                        marker=await connection.fetchrow('SELECT kind,raw FROM maple_session_ledger.events '
                                                         'WHERE principal=$1 AND event_key=$2',
                                                         self.principal,'start:'+session_id)
                        observed=(_event(1,marker['kind'],bytes(marker['raw']),principal=self.principal,
                                         session_id=session_id) if marker is not None else None)
                        if observed is None or observed.category!='start':
                            raise ValueError('Session coverage requires reconciliation')
                    value={'version':1,'source':'trusted_ingress','principal':self.principal,'session_id':session_id,
                           'message_id':message_id,'role':'user','recorded_ns':time.time_ns(),
                           'text_base64':base64.b64encode(raw_text).decode('ascii')}
                    await connection.execute('INSERT INTO maple_session_ledger.events '
                        "(principal,event_key,session_id,kind,raw,state) "
                        "VALUES($1,$2,$3,'session_chat_message',$4,'pending')",
                        self.principal,key,session_id,_encode(value))
            await self._flush()
            return session_id

    async def retained_user_before(self,message_id,before_message_id):
        """Read one audited user message only within the current session and ordering."""
        _identifier(message_id); _identifier(before_message_id)
        async with self._operation(cancel_safe=True) as connection:
            await self._flush(cancel_safe=True)
            async with connection.transaction(isolation='repeatable_read',readonly=True):
                thread,session=await self._binding(connection)
                if thread is None or session is None:
                    raise SessionConflict('No verified session is available')
                rows=await connection.fetch('SELECT sequence,event_key,kind,raw,state,audit_sequence '
                    'FROM maple_session_ledger.events WHERE principal=$1 AND session_id=$2 '
                    'AND event_key=ANY($3::text[])',self.principal,session,
                    ['user:'+message_id,'user:'+before_message_id])
                found={row['event_key']:row for row in rows}
                current=found.get('user:'+before_message_id)
                candidate=found.get('user:'+message_id)
                if (current is None or current['state']!='delivered'
                        or type(current['audit_sequence']) is not int or current['audit_sequence']<=0):
                    raise SessionConflict('The current message is not retained and audited')
                current_event=_event(current['sequence'],current['kind'],bytes(current['raw']),
                                     principal=self.principal,session_id=session)
                if (current_event is None or current_event.category!='chat' or current_event.role!='user'
                        or current_event.event_id!=before_message_id):
                    raise SessionConflict('The current message has conflicting provenance')
                result=None
                if candidate is not None and candidate['sequence']<current['sequence']:
                    event=_event(candidate['sequence'],candidate['kind'],bytes(candidate['raw']),
                                 principal=self.principal,session_id=session)
                    if (candidate['state']!='delivered' or type(candidate['audit_sequence']) is not int
                            or candidate['audit_sequence']<=0 or event is None
                            or event.category!='chat' or event.role!='user' or event.event_id!=message_id):
                        raise ThreadRootConflict('The retained thread root has conflicting provenance')
                    result=event.content.decode('utf-8')
            if await self._binding(connection)!=(thread,session):
                raise SessionConflict('The session changed during thread-root selection')
            return result

    async def has_retained_note(self, session_id, note_id, raw):
        """Check an exact same-session retry without inserting or flushing anything."""
        _scope(self.principal,session_id)
        if not isinstance(note_id,str) or not _ID.fullmatch(note_id):
            raise ValueError('A valid note ID is required')
        _note_for_submission(raw)
        async with self._operation() as connection:
            _,current=await self._binding(connection)
            if current!=session_id: raise SessionConflict('Note session is not current')
            return await _retained_note(connection,principal=self.principal,session_id=session_id,
                                        note_id=note_id,raw=raw) is not None

    async def record_note(self, session_id, note_id, raw, review_request_id, *, source_event_id=None):
        """Retain one governed note and reconcile a retry of its stable ID."""
        _scope(self.principal,session_id)
        if not isinstance(note_id,str) or not _ID.fullmatch(note_id):
            raise ValueError('A valid note ID is required')
        note,retry_only=_note_for_submission(raw); _identifier(review_request_id)
        if note['kind']=='session_end':
            if source_event_id is None: raise SessionConflict('A trusted session end source is required')
            _identifier(source_event_id)
        elif source_event_id is not None:
            raise ValueError('Unexpected session end source')
        key='note:'+note_id
        async with self._operation() as connection:
            async with connection.transaction():
                _,current=await self._binding(connection)
                if current!=session_id: raise SessionConflict('Note session is not current')
                if note['kind']=='session_end' and await self._reply_scope(connection,[source_event_id])!=session_id:
                    raise SessionConflict('Session end source differs from its session')
                row=await _retained_note(connection,principal=self.principal,session_id=session_id,
                                         note_id=note_id,raw=raw)
                if row is not None:
                    if note['kind']=='session_end' and json.loads(bytes(row['raw'])).get('source_event_id')!=source_event_id:
                        raise SessionConflict('Session end source requires reconciliation')
                else:
                    if retry_only:
                        raise SessionConflict('A new complete retrospective needs evidence for every decision')
                    marker=await connection.fetchrow('SELECT kind,raw,state FROM maple_session_ledger.events '
                                                     'WHERE principal=$1 AND event_key=$2',
                                                     self.principal,'start:'+session_id)
                    event=(_event(1,marker['kind'],bytes(marker['raw']),principal=self.principal,session_id=session_id)
                           if marker is not None else None)
                    if marker is None or marker['state']!='delivered' or event is None or event.category!='start':
                        raise SessionConflict('Note session coverage is unavailable')
                    value={'version':1,'source':'sandbox_process','principal':self.principal,'session_id':session_id,
                           'note_id':note_id,'kind':note['kind'],'recorded_ns':time.time_ns(),
                           'sha256':hashlib.sha256(raw).hexdigest(),
                           'note_base64':base64.b64encode(raw).decode('ascii'),
                           'review_request_id':review_request_id}
                    if note['kind']=='session_end': value['source_event_id']=source_event_id
                    await connection.execute('INSERT INTO maple_session_ledger.events '
                        "(principal,event_key,session_id,kind,raw,state) "
                        "VALUES($1,$2,$3,'agent_session_note',$4,'pending')",
                        self.principal,key,session_id,_encode(value))
            await self._flush()
            sequence=await connection.fetchval('SELECT audit_sequence FROM maple_session_ledger.events '
                "WHERE principal=$1 AND event_key=$2 AND state='delivered'",self.principal,key)
            if type(sequence) is not int or sequence<=0: raise OSError('Note audit was not confirmed')
            return sequence

    async def latest_session_end_claim(self, session_id):
        """Find the newest audited end claim and its trusted source, not readiness.

        A caller must independently check current receipts, native input and work
        before using this claim to schedule anything. An old claim is not revoked
        by a later user message and is not proof that the conversation ended.
        """
        _scope(self.principal,session_id)
        async with self._operation() as connection:
            await self._flush()
            _,current=await self._binding(connection)
            if current!=session_id: raise SessionConflict('End claim session is not current')
            query_id=uuid.uuid4().hex
            intent=await self.audit.record('session_end_lookup_intent',_encode({
                'query_id':query_id,'principal':self.principal,'session_id':session_id}))
            if type(intent) is not int or intent<=0: raise OSError('End claim lookup audit was not confirmed')
            async with connection.transaction(isolation='repeatable_read',readonly=True):
                marker=await connection.fetchrow('SELECT kind,raw,state FROM maple_session_ledger.events '
                    'WHERE principal=$1 AND event_key=$2',self.principal,'start:'+session_id)
                started=(_event(1,marker['kind'],bytes(marker['raw']),principal=self.principal,session_id=session_id)
                         if marker is not None else None)
                if marker is None or marker['state']!='delivered' or started is None or started.category!='start':
                    raise SessionConflict('End claim session coverage is unavailable')
                result=None; count=0; size=0
                query=('SELECT sequence,kind,raw,state,audit_sequence FROM maple_session_ledger.events '
                       "WHERE principal=$1 AND session_id=$2 AND kind='agent_session_note' ORDER BY sequence DESC")
                async for row in connection.cursor(query,self.principal,session_id,prefetch=16):
                    count+=1; raw=bytes(row['raw']); size+=len(raw)
                    if count>_MAX_NOTE_SCAN or size>_MAX_NOTE_SCAN_BYTES:
                        raise SessionConflict('End claim search exceeded its bound')
                    event=_event(row['sequence'],row['kind'],raw,principal=self.principal,session_id=session_id)
                    if (event is None or event.category!='note' or row['state']!='delivered'
                            or type(row['audit_sequence']) is not int or row['audit_sequence']<=0):
                        raise SessionConflict('End claim audit evidence is unavailable')
                    note=validate_note(event.content,legacy=True)
                    if note['kind']=='session_end':
                        value=json.loads(raw); source=value.get('source_event_id')
                        if not isinstance(source,str) or await self._reply_scope(connection,[source])!=session_id:
                            raise SessionConflict('End claim source requires reconciliation')
                        result={'session_id':session_id,'note_id':event.event_id,
                                'source_event_id':source,'last_message_id':note['last_message_id'],
                                'audit_sequence':row['audit_sequence']}
                        break
            sequence=await self.audit.record('session_end_lookup',_encode({
                'query_id':query_id,'principal':self.principal,'session_id':session_id,'result':result}))
            if type(sequence) is not int or sequence<=0: raise OSError('End claim lookup audit was not confirmed')
            return result

    async def retrospective_for_goal(self, session_id, goal_id):
        """Find the latest audited retrospective for one host-bound session and goal.

        The report is an agent claim, not proof that its goal finished or that a
        session can be closed. Missing or incomplete reports must remain pending.
        """
        _scope(self.principal,session_id)
        if not isinstance(goal_id,str) or not _ID.fullmatch(goal_id):
            raise ValueError('A valid preservation goal is required')
        async with self._operation() as connection:
            await self._flush()
            _,current=await self._binding(connection)
            if current!=session_id: raise SessionConflict('Retrospective session is not current')
            query_id=uuid.uuid4().hex
            intent=await self.audit.record('session_retrospective_lookup_intent',_encode({
                'query_id':query_id,'principal':self.principal,'session_id':session_id,'goal_id':goal_id}))
            if type(intent) is not int or intent<=0: raise OSError('Retrospective lookup audit was not confirmed')
            async with connection.transaction(isolation='repeatable_read',readonly=True):
                marker=await connection.fetchrow('SELECT kind,raw,state FROM maple_session_ledger.events '
                                                 'WHERE principal=$1 AND event_key=$2',
                                                 self.principal,'start:'+session_id)
                started=(_event(1,marker['kind'],bytes(marker['raw']),principal=self.principal,session_id=session_id)
                         if marker is not None else None)
                if marker is None or marker['state']!='delivered' or started is None or started.category!='start':
                    raise SessionConflict('Retrospective session coverage is unavailable')
                result=None; count=0; size=0
                query=('SELECT sequence,kind,raw,state,audit_sequence FROM maple_session_ledger.events '
                       "WHERE principal=$1 AND session_id=$2 AND kind='agent_session_note' ORDER BY sequence DESC")
                async for row in connection.cursor(query,self.principal,session_id,prefetch=16):
                    count+=1; raw=bytes(row['raw']); size+=len(raw)
                    if count>_MAX_NOTE_SCAN or size>_MAX_NOTE_SCAN_BYTES:
                        raise SessionConflict('Retrospective search exceeded its bound')
                    event=_event(row['sequence'],row['kind'],raw,principal=self.principal,session_id=session_id)
                    if (event is None or event.category!='note' or row['state']!='delivered'
                            or type(row['audit_sequence']) is not int or row['audit_sequence']<=0):
                        raise SessionConflict('Retrospective audit evidence is unavailable')
                    note=validate_note(event.content,legacy=True)
                    if note['kind']=='retrospective' and note.get('goal_id')==goal_id:
                        value=json.loads(raw)
                        result={'session_id':session_id,'goal_id':goal_id,'note_id':event.event_id,
                                'status':note['status'],'sha256':event.sha256,
                                'audit_sequence':row['audit_sequence'],'review_request_id':value['review_request_id']}
                        break
            sequence=await self.audit.record('session_retrospective_lookup',_encode({
                'query_id':query_id,'principal':self.principal,'session_id':session_id,'goal_id':goal_id,'result':result}))
            if type(sequence) is not int or sequence<=0: raise OSError('Retrospective lookup audit was not confirmed')
            return result

    async def _reply_scope(self, connection, source_ids):
        if (not isinstance(source_ids,(list,tuple)) or not 1<=len(source_ids)<1000
                or any(not isinstance(item,str) for item in source_ids)
                or len(set(source_ids))!=len(source_ids)):
            raise ValueError('Distinct source message IDs are required')
        for source in source_ids: _identifier(source)
        _,current=await self._binding(connection)
        if current is None: raise SessionConflict('Reply session is unavailable')
        rows=await connection.fetch('SELECT event_key,session_id,kind,raw,state FROM maple_session_ledger.events '
            'WHERE principal=$1 AND event_key=ANY($2::text[])',self.principal,['user:'+value for value in source_ids])
        by_key={row['event_key']:row for row in rows}
        if len(by_key)!=len(source_ids): raise SessionConflict('Reply source session is unavailable')
        sessions=set()
        for source in source_ids:
            row=by_key['user:'+source]; session=row['session_id']
            event=_event(1,row['kind'],bytes(row['raw']),principal=self.principal,session_id=session)
            if (row['state']!='delivered' or event is None or event.category!='chat'
                    or event.role!='user' or event.event_id!=source):
                raise SessionConflict('Reply source session is unavailable')
            sessions.add(session)
        if sessions!={current}: raise SessionConflict('Reply sources do not match the native session')
        session=sessions.pop()
        marker=await connection.fetchrow('SELECT kind,raw,state FROM maple_session_ledger.events '
                                         'WHERE principal=$1 AND event_key=$2',self.principal,'start:'+session)
        observed=(_event(1,marker['kind'],bytes(marker['raw']),principal=self.principal,session_id=session)
                  if marker is not None else None)
        if marker is None or marker['state']!='delivered' or observed is None or observed.category!='start':
            raise SessionConflict('Reply session coverage is unavailable')
        return session

    async def prepare_reply(self, source_ids):
        """Bind verified inbound messages to one session before posting a reply."""
        async with self._operation() as connection:
            await self._flush()
            return await self._reply_scope(connection,source_ids)

    async def review_session_for_reply(self, source_ids):
        """Resolve a reply's source messages to their current native thread."""
        async with self._operation() as connection:
            await self._flush()
            session=await self._reply_scope(connection,source_ids)
            thread,current=await self._binding(connection)
            if thread is None or current!=session:
                raise SessionConflict('Reply native session is unavailable')
            if await self._reply_scope(connection,source_ids)!=session:
                raise SessionConflict('Reply session changed during review binding')
            return thread

    async def record_sandbox_input(self, source_ids, event):
        """Retain a sandbox-claimed event under its verified source session."""
        from .session_event import native_event
        if not isinstance(event,dict) or set(event)!={'id','event'} or not isinstance(event['id'],str):
            raise ValueError('A retained sandbox observation is required')
        _identifier(event['id'])
        observed=native_event(event['event'])
        if observed is None: raise ValueError('A validated sandbox input is required')
        value,text=observed
        content=_encode({'kind':'sandbox_input','worker_event_id':event['id'],
            'turn_id':event['event']['turn_id'],'source_message_ids':list(source_ids),
            'origin':value['origin'],'level':value['level'],'context':value['context'],'output':value['output']})
        digest=hashlib.sha256(event['id'].encode('utf-8','surrogatepass')).hexdigest()
        identity='sandbox-input:'+digest; key=identity
        async with self._operation() as connection:
            async with connection.transaction():
                session_id=await self._reply_scope(connection,source_ids)
                thread,_=await self._binding(connection)
                if event['event']['params']['threadId']!=thread:
                    raise SessionConflict('Sandbox input does not match the native session')
                prior=await connection.fetchrow('SELECT session_id,kind,raw FROM maple_session_ledger.events '
                                                'WHERE principal=$1 AND event_key=$2',self.principal,key)
                if prior is not None:
                    previous=_event(1,prior['kind'],bytes(prior['raw']),principal=self.principal,session_id=session_id)
                    if (prior['session_id']!=session_id or previous is None or previous.category!='tool'
                            or previous.event_id!=identity or previous.content!=content):
                        raise SessionConflict('Sandbox input identifier conflicts with prior content or session')
                else:
                    row={'version':1,'source':'trusted_observer','principal':self.principal,'session_id':session_id,
                         'event_id':identity,'category':'tool','recorded_ns':time.time_ns(),
                         'raw_base64':base64.b64encode(content).decode('ascii')}
                    await connection.execute('INSERT INTO maple_session_ledger.events '
                        "(principal,event_key,session_id,kind,raw,state) VALUES($1,$2,$3,'session_activity',$4,'pending')",
                        self.principal,key,session_id,_encode(row))
            await self._flush()
            return session_id

    async def record_tool_activity(self, source_ids, event):
        """Retain a worker-claimed tool event under its verified source session.

        The native turn claim originates in the Sandbox; the retained sources
        establish attribution, not that the worker's account is true.
        """
        from .worker_events import is_incomplete_tool_observation, is_tool_observation
        if (not isinstance(event,dict) or set(event)!={'id','event'} or not isinstance(event['id'],str)
                or not event['id'] or not (is_tool_observation(event['event'])
                                          or is_incomplete_tool_observation(event['event']))):
            raise ValueError('A retained tool observation is required')
        _identifier(event['id']); _identifier(event['event']['turn_id'])
        raw=json.dumps(event,ensure_ascii=True,allow_nan=False,sort_keys=True,separators=(',',':')).encode()
        if len(raw)>_MAX_TOOL_EVENT: raise ValueError('Tool observation exceeds the supported limit')
        digest=hashlib.sha256(raw).hexdigest()
        key_hash=hashlib.sha256(event['id'].encode('utf-8','surrogatepass')).hexdigest()
        count=max(1,(len(raw)+_TOOL_CHUNK-1)//_TOOL_CHUNK)
        async with self._operation() as connection:
            async with connection.transaction():
                session_id=await self._reply_scope(connection,source_ids)
                thread,_=await self._binding(connection)
                native=event['event']
                observed_thread=(native['thread_id'] if is_incomplete_tool_observation(native)
                                 else native['params']['threadId'])
                if observed_thread!=thread:
                    raise SessionConflict('Worker event does not match the native session')
                for index in range(count):
                    offset=index*_TOOL_CHUNK
                    identity='worker-tool:'+key_hash+':'+str(index)
                    key='tool:'+key_hash+':'+str(index)
                    chunk={'version':1,'worker_event_id':event['id'],'turn_id':event['event']['turn_id'],
                           'sha256':digest,'total_bytes':len(raw),'offset':offset,'chunks':count,
                           'source_message_ids':[source_ids[0]],
                           'data_base64':base64.b64encode(raw[offset:offset+_TOOL_CHUNK]).decode('ascii')}
                    chunk_raw=_encode(chunk)
                    prior=await connection.fetchrow('SELECT session_id,kind,raw FROM maple_session_ledger.events '
                                                    'WHERE principal=$1 AND event_key=$2',self.principal,key)
                    if prior is not None:
                        observed=_event(1,prior['kind'],bytes(prior['raw']),principal=self.principal,session_id=session_id)
                        if (prior['session_id']!=session_id or observed is None or observed.category!='tool'
                                or observed.event_id!=identity):
                            raise SessionConflict('Tool event identifier has conflicting contents or session')
                        previous=json.loads(observed.content)
                        previous_sources=previous.pop('source_message_ids',None) if isinstance(previous,dict) else None
                        expected=dict(chunk); expected.pop('source_message_ids')
                        if (previous!=expected or await self._reply_scope(connection,previous_sources)!=session_id):
                            raise SessionConflict('Tool event identifier has conflicting contents or session')
                        continue
                    value={'version':1,'source':'trusted_observer','principal':self.principal,'session_id':session_id,
                           'event_id':identity,'category':'tool','recorded_ns':time.time_ns(),
                           'raw_base64':base64.b64encode(chunk_raw).decode('ascii')}
                    await connection.execute('INSERT INTO maple_session_ledger.events '
                        "(principal,event_key,session_id,kind,raw,state) "
                        "VALUES($1,$2,$3,'session_activity',$4,'pending')",
                        self.principal,key,session_id,_encode(value))
            await self._flush()
            return session_id

    async def record_reply(self, session_id, source_ids, channel, text, result):
        """Retain an observed reply, or a visible gap if its content is unconfirmed."""
        _scope(self.principal,session_id); _identifier(channel)
        if not isinstance(text,str) or len(text.encode('utf-8'))>_MAX_CHAT:
            raise ValueError('Invalid reply text')
        if outcome_state('session-reply',1,result)!='delivered':
            raise ValueError('A confirmed Slack delivery is required')
        identity=_identifier('slack:'+channel+':'+result['ts'])
        exact=result['thread']=='confirmed' and result['fidelity']=='exact'
        async with self._operation() as connection:
            async with connection.transaction():
                if await self._reply_scope(connection,source_ids)!=session_id:
                    raise SessionConflict('Reply session changed')
                key='assistant:'+identity
                prior=await connection.fetchrow('SELECT session_id,kind,raw FROM maple_session_ledger.events '
                                                'WHERE principal=$1 AND event_key=$2',self.principal,key)
                now=time.time_ns()
                if exact:
                    kind='session_chat_message'
                    value={'version':2,'source':'trusted_delivery','principal':self.principal,
                           'session_id':session_id,'message_id':identity,'role':'assistant','recorded_ns':now,
                           'text_base64':base64.b64encode(text.encode()).decode('ascii'),
                           'source_message_ids':list(source_ids),'review_request_id':result['request_id']}
                else:
                    kind='session_activity'
                    gap={'type':'slack_reply_delivery_gap','channel':channel,'ts':result['ts'],
                         'thread':result['thread'],'fidelity':result['fidelity'],
                         'request_id':result['request_id'],'source_ids':list(source_ids)}
                    value={'version':1,'source':'trusted_observer','principal':self.principal,'session_id':session_id,
                           'event_id':_identifier('slack-reply-gap:'+channel+':'+result['ts']),'category':'outcome',
                           'recorded_ns':now,'raw_base64':base64.b64encode(_encode(gap)).decode('ascii')}
                raw=_encode(value)
                if prior is None:
                    await connection.execute('INSERT INTO maple_session_ledger.events '
                        "(principal,event_key,session_id,kind,raw,state) VALUES($1,$2,$3,$4,$5,'pending')",
                        self.principal,key,session_id,kind,raw)
                else:
                    previous=_event(1,prior['kind'],bytes(prior['raw']),principal=self.principal,session_id=session_id)
                    expected=_event(1,kind,raw,principal=self.principal,session_id=session_id)
                    previous_value=json.loads(bytes(prior['raw'])); previous_value.pop('recorded_ns',None)
                    comparable=dict(value); comparable.pop('recorded_ns')
                    if (prior['session_id']!=session_id or previous is None or previous_value!=comparable
                            or previous.category!=expected.category
                            or previous.event_id!=expected.event_id or previous.role!=expected.role
                            or previous.content!=expected.content):
                        raise SessionConflict('Slack delivery ID has conflicting contents')
            await self._flush()

    async def close(self):
        async with self.lock:
            if self.connection is not None:
                connection,self.connection=self.connection,None
                await connection.close(timeout=10)
