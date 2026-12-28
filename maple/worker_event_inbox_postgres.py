"""PostgreSQL worker-event receipts and immutable command-output batches."""

import asyncio
from contextlib import asynccontextmanager
import hashlib
import json

from .audit_latch import AuditLatch
from .native_user_sessions import SlackConversation
from .postgres_config import postgres_dsn
from .postgres_permissions import require_transaction_role
from .slack_ingress import canonical_principal
from .trusted_secret import read_secret
from .worker_event_contract import (EventConflict, _BATCH_MAX_EVENTS, _BATCH_MAX_RAW_BYTES,
                                 _BATCH_MAX_TEXT_BYTES, _TAIL_MAX_EVENTS, CommandOutputLimitExceeded,
                                 decode_command_tail, decode_output_batch, first_observed_read, observed_save_revision,
                                    _READ_DIAGNOSTIC_WINDOW)
from .worker_events import command_output_progress, is_lifecycle_observation, is_tool_observation


_COMPLETION_QUERY_TIMEOUT=0.25


class WorkerInboxUnavailable(OSError):
    """An inbox database operation was not confirmed and needs recovery."""


def _id(value):
    if not isinstance(value,str) or not value: raise ValueError('Event id required')
    raw=value.encode('utf-8','surrogatepass')
    return hashlib.sha256(raw).digest(),raw


def _owner_lock(principal, conversation_key=''):
    label = principal if not conversation_key else principal + '\x00' + conversation_key
    digest = hashlib.sha256(b'maple-worker-events\x00' + label.encode()).digest()
    return int.from_bytes(digest[:8], 'big', signed=True)


def _final_turn(native):
    if (not isinstance(native,dict) or set(native)-{'private_workspace_save'}!={'type','turn_id','text'}
            or native.get('type')!='final_answer' or not isinstance(native.get('turn_id'),str)
            or not isinstance(native.get('text'),str)):
        return None,None
    raw=native['turn_id'].encode('utf-8','surrogatepass')
    return hashlib.sha256(raw).digest(),raw


def _command_identity(turn,thread,item):
    raw=json.dumps([turn,thread,item],ensure_ascii=True,separators=(',',':')).encode()
    return hashlib.sha256(raw).digest(),raw


def _delta_identity(native):
    if (not isinstance(native,dict) or native.get('type')!='tool_activity'
            or native.get('method')!='item/commandExecution/outputDelta'
            or not isinstance(native.get('params'),dict)):
        return None,None
    params=native['params']; values=(native.get('turn_id'),params.get('threadId'),params.get('itemId'))
    if any(not isinstance(value,str) for value in values): return None,None
    return _command_identity(*values)


async def _check_role(connection):
    await require_transaction_role(connection,schema='maple_worker_events',
        tables={'identity','events','output_batches','output_batch_members'},
        updates={'events':{'processed'}},deletes=set(),sequences={'events_sequence_seq'})


class PostgresWorkerEventInbox:
    """One exclusive worker's durable event store."""

    def __init__(self,connection,audit,*,principal,conversation,conversation_key):
        self.connection,self.audit,self.principal=connection,audit,principal
        self.conversation = conversation
        self.conversation_key = conversation_key
        self.lock=asyncio.Lock(); self.receive_lock=asyncio.Lock(); self.failed=False

    @classmethod
    async def open(cls,secret_path,audit,*,principal,conversation=None,allow_insecure_loopback_fixture=False):
        import asyncpg
        principal=canonical_principal(principal)
        if not isinstance(audit,AuditLatch) or len(principal)>256:
            raise ValueError('A latched audit and principal are required')
        if conversation is not None and not isinstance(conversation, SlackConversation):
            raise ValueError('A trusted Slack conversation is required')
        conversation_key = '' if conversation is None else conversation.storage_key
        dsn=postgres_dsn(read_secret(secret_path),allow_insecure_loopback_fixture=allow_insecure_loopback_fixture)
        connection=await asyncpg.connect(dsn,timeout=10,command_timeout=15,
            server_settings={'application_name':'maple-worker-events','synchronous_commit':'on'})
        try:
            await _check_role(connection)
            # Keep the legacy lease and give each conversation its own collector lease.
            if not await connection.fetchval('SELECT pg_try_advisory_lock($1::bigint)',_owner_lock(principal,conversation_key)):
                raise BlockingIOError('Another worker event inbox owner is active')
            async with connection.transaction():
                # Refuse an unmigrated database during startup, before the
                # collector can acknowledge an event.
                try:
                    for table in ('events','output_batches','output_batch_members'):
                        await connection.execute(f'SELECT principal FROM maple_worker_events.{table} LIMIT 0')
                except asyncpg.UndefinedColumnError:
                    raise ValueError('Worker event schema requires the principal migration') from None
                try:
                    for table in ('events','output_batches','output_batch_members'):
                        await connection.execute(f'SELECT conversation_key FROM maple_worker_events.{table} LIMIT 0')
                except asyncpg.UndefinedColumnError:
                    raise ValueError('Worker event schema requires the conversation migration') from None
                await connection.execute('INSERT INTO maple_worker_events.identity(principal) VALUES($1) '
                                         'ON CONFLICT DO NOTHING',principal)
            return cls(connection,audit,principal=principal,conversation=conversation,
                       conversation_key=conversation_key)
        except BaseException:
            await connection.close()
            raise

    @asynccontextmanager
    async def _operation(self):
        async with self.lock:
            if self.failed or self.connection is None or self.audit.failed:
                raise WorkerInboxUnavailable('Trusted worker inbox is unavailable')
            try:
                yield self.connection
            except (EventConflict,KeyError,ValueError):
                raise
            except asyncio.CancelledError:
                self.failed=True
                raise
            except Exception:
                self.failed=True
                raise WorkerInboxUnavailable('PostgreSQL worker inbox operation was not confirmed') from None
            except BaseException:
                self.failed=True
                raise

    async def receive(self,source):
        if (getattr(source,'audit',None) is not self.audit or getattr(source,'principal',None)!=self.principal
                or getattr(source,'conversation',None)!=self.conversation
                or not callable(getattr(source,'next',None)) or not callable(getattr(source,'ack',None))):
            raise ValueError('The event source must share this audit, principal and conversation')
        # Waiting for a worker event must not monopolize the database connection
        # needed by the concurrent reply stager.
        async with self.receive_lock:
            if self.failed or self.connection is None or self.audit.failed:
                raise WorkerInboxUnavailable('Trusted worker inbox is unavailable')
            observed=await source.next()
            if (not isinstance(observed,dict) or set(observed)!={'id','event'}
                    or not isinstance(observed['id'],str) or not observed['id']
                    or not isinstance(observed['event'],dict)):
                raise ValueError('Invalid worker observation')
            event_key,event_id=_id(observed['id'])
            payload=json.dumps(observed,ensure_ascii=True,allow_nan=False,sort_keys=True,separators=(',',':')).encode()
            final_key,final_turn=_final_turn(observed['event'])
            command_key,command_identity=_delta_identity(observed['event'])
            async with self._operation() as db:
                async with db.transaction():
                    existing=await db.fetchrow('SELECT event_id,payload FROM maple_worker_events.events '
                                               'WHERE principal=$1 AND conversation_key=$2 AND event_key=$3',self.principal,self.conversation_key,event_key)
                    if existing is None:
                        await db.execute('INSERT INTO maple_worker_events.events '
                            '(principal,conversation_key,event_key,event_id,payload,final_turn_key,final_turn,command_key,command_identity) '
                            'VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)',self.principal,self.conversation_key,event_key,event_id,payload,final_key,final_turn,
                            command_key,command_identity)
                    elif bytes(existing['event_id'])!=event_id or bytes(existing['payload'])!=payload:
                        raise EventConflict('Worker event identifier was reused with different content')
            await source.ack(observed['id'])
            return observed

    async def pending(self,*,limit=100):
        if type(limit) is not int or not 1<=limit<=1000: raise ValueError('Invalid pending event limit')
        async with self._operation() as db:
            rows=await db.fetch('SELECT payload FROM maple_worker_events.events WHERE principal=$1 AND conversation_key=$2 AND NOT processed '
                                'ORDER BY sequence LIMIT $3',self.principal,self.conversation_key,limit)
            return [json.loads(bytes(row['payload'])) for row in rows]

    async def blocks_retirement(self):
        """Only old, unbound observations may stay on disk without a live worker.

        The caller fences input, checks outstanding receipts and holds the native
        idle guard. Keep recent events pinned while their binding can arrive.
        """
        async with self._operation() as db:
            return await db.fetchval("""
                SELECT EXISTS (
                    SELECT 1 FROM maple_worker_events.events e
                    CROSS JOIN LATERAL (SELECT convert_from(e.payload,'UTF8')::jsonb
                                         #>> '{event,turn_id}' AS turn) t
                    WHERE e.principal=$1 AND e.conversation_key=$2 AND NOT processed
                      AND (final_turn_key IS NOT NULL OR position($3::bytea IN payload)>0)
                      AND (received_at >= now() - interval '1 minute' OR t.turn IS NULL
                           OR EXISTS (SELECT FROM maple_slack_receipts.turn_bindings b
                                      WHERE b.principal=$1 AND b.turn_id=t.turn)
                           OR EXISTS (SELECT FROM maple_slack_receipts.sandbox_inputs s
                                      WHERE s.principal=$1 AND s.turn_id=t.turn)))
                """, self.principal, self.conversation_key, b'"type":"turn/completed"')

    async def has_pending_replies(self):
        """Keep the worker's reply pipeline running while final output is unstaged."""
        async with self._operation() as db:
            return await db.fetchval(
                'SELECT EXISTS(SELECT 1 FROM maple_worker_events.events WHERE principal=$1 AND conversation_key=$2 '
                'AND NOT processed AND (final_turn_key IS NOT NULL OR position($3::bytea IN payload)>0))',
                self.principal,self.conversation_key,b'"type":"turn/completed"')

    async def _get(self,db,event_id,*,pending=False):
        key,raw=_id(event_id)
        row=await db.fetchrow('SELECT event_id,payload,processed FROM maple_worker_events.events '
                              'WHERE principal=$1 AND conversation_key=$2 AND event_key=$3',self.principal,self.conversation_key,key)
        if row is None: return None
        if bytes(row['event_id'])!=raw: raise EventConflict('Worker event identifier digest conflicts')
        if pending and row['processed']: return None
        return json.loads(bytes(row['payload']))

    async def get(self,event_id):
        async with self._operation() as db: return await self._get(db,event_id)

    async def position(self,event_id):
        """Return the immutable retention order of this principal's observation."""
        key,raw=_id(event_id)
        async with self._operation() as db:
            row=await db.fetchrow('SELECT event_id,sequence FROM maple_worker_events.events '
                                  'WHERE principal=$1 AND conversation_key=$2 AND event_key=$3',self.principal,self.conversation_key,key)
            if row is None: return None
            if bytes(row['event_id'])!=raw: raise EventConflict('Worker event identifier digest conflicts')
            return row['sequence']

    async def get_pending(self,event_id):
        async with self._operation() as db: return await self._get(db,event_id,pending=True)

    async def saved_answer(self, turn_id):
        """A final answer can already be processed when its completion is still pending."""
        key, raw = _id(turn_id)
        async with self._operation() as db:
            payload = await db.fetchval("""SELECT payload FROM maple_worker_events.events
                WHERE principal=$1 AND conversation_key=$2 AND final_turn_key=$3 AND final_turn=$4
                ORDER BY sequence DESC LIMIT 1""",self.principal,self.conversation_key,key,raw)
        return json.loads(bytes(payload))["event"] if payload is not None else None

    async def has_final(self,turn_id):
        if not isinstance(turn_id,str) or not turn_id: raise ValueError('Turn id required')
        key,raw=_id(turn_id)
        async with self._operation() as db:
            return await db.fetchval('SELECT EXISTS(SELECT 1 FROM maple_worker_events.events '
                                     'WHERE principal=$1 AND conversation_key=$2 AND final_turn_key=$3 AND final_turn=$4)',self.principal,self.conversation_key,key,raw)

    async def has_pending_final(self,turn_id):
        """Avoid re-asking while an observed answer is still being staged."""
        if not isinstance(turn_id,str) or not turn_id: raise ValueError('Turn id required')
        key,raw=_id(turn_id)
        async with self._operation() as db:
            return await db.fetchval('SELECT EXISTS(SELECT 1 FROM maple_worker_events.events '
                'WHERE principal=$1 AND conversation_key=$2 AND final_turn_key=$3 AND final_turn=$4 AND NOT processed)',
                self.principal,self.conversation_key,key,raw)

    async def turn_start(self,turn_id):
        """Read the retained start of a known turn, even after it was staged."""
        if not isinstance(turn_id,str) or not turn_id: raise ValueError('Turn id required')
        needle=('"turn_id":'+json.dumps(turn_id,ensure_ascii=True)+',"type":"turn/started"').encode('ascii')
        async with self._operation() as db:
            rows=await db.fetch('SELECT payload FROM maple_worker_events.events '
                                'WHERE principal=$1 AND conversation_key=$2 AND position($3::bytea IN payload)>0 ORDER BY sequence LIMIT 8',
                                self.principal,self.conversation_key,needle,timeout=_COMPLETION_QUERY_TIMEOUT)
        for row in rows:
            event=json.loads(bytes(row['payload']))
            if event.get('event')=={'type':'turn/started','turn_id':turn_id}:
                return event
        return None

    async def has_completion(self,turn_id):
        """Return None when the bounded lookup cannot determine completion."""
        if not isinstance(turn_id,str) or not turn_id: raise ValueError('Turn id required')
        # JSONB cannot represent retained NUL or unpaired surrogate characters.
        # Search canonical ASCII bytes, then validate the full decoded event.
        needle=('"turn_id":'+json.dumps(turn_id,ensure_ascii=True)+',"type":"turn/completed"').encode('ascii')
        async with self._operation() as db:
            try:
                rows=await db.fetch('SELECT payload FROM maple_worker_events.events '
                    'WHERE principal=$1 AND conversation_key=$2 AND position($3::bytea IN payload)>0 LIMIT 1001',self.principal,self.conversation_key,needle,
                    timeout=_COMPLETION_QUERY_TIMEOUT)
            except TimeoutError:
                # Leave the status pending; never guess that a turn completed.
                return None
            if len(rows)>1000: return None
            for row in rows:
                native=json.loads(bytes(row['payload'])).get('event')
                if (is_lifecycle_observation(native) and native['type']=='turn/completed'
                        and native['turn_id']==turn_id):
                    return True
            return False

    async def observed_web_read_command(self,turn_id,position,url):
        """Look for a retained reader invocation before the reply."""
        # Some retained strings cannot be cast to PostgreSQL JSONB. Match
        # canonical byte prefixes, then validate the decoded observation.
        needle=('"turn_id":'+json.dumps(turn_id,ensure_ascii=True)+',"type":"tool_activity"').encode('ascii')
        async with self._operation() as db:
            try:
                rows=await db.fetch("SELECT payload FROM maple_worker_events.events WHERE principal=$1 AND conversation_key=$2 "
                    "AND sequence>=$3 AND sequence<$4 AND position($5::bytea IN payload)>0 "
                    "AND position($6::bytea IN payload)>0 AND position($7::bytea IN payload)>0",
                    self.principal,self.conversation_key,max(1,position-_READ_DIAGNOSTIC_WINDOW),position,needle,
                    b'"method":"item/completed"',b'"type":"commandExecution"',timeout=_COMPLETION_QUERY_TIMEOUT)
            except TimeoutError:
                return None
        return first_observed_read((row['payload'] for row in rows),turn_id,url)

    async def observed_workspace_save(self,turn_id,position):
        """Check for a recorded save result before the final response."""
        needle=('"turn_id":'+json.dumps(turn_id,ensure_ascii=True)+',"type":"tool_activity"').encode('ascii')
        async with self._operation() as db:
            try:
                rows=await db.fetch(
                    "SELECT payload FROM maple_worker_events.events WHERE principal=$1 "
                    "AND sequence>=$2 AND sequence<$3 AND position($4::bytea IN payload)>0 "
                    "AND position($5::bytea IN payload)>0 ORDER BY sequence DESC",
                    self.principal,max(1,position-_READ_DIAGNOSTIC_WINDOW),position,needle,
                    b'"method":"item/completed"',timeout=_COMPLETION_QUERY_TIMEOUT)
            except TimeoutError:
                return None
        return observed_save_revision((row['payload'] for row in rows),turn_id)

    async def _output_batch(self,db,event_id):
        key,raw=_id(event_id)
        row=await db.fetchrow('SELECT m.event_id,m.anchor_key,b.anchor FROM maple_worker_events.output_batch_members m '
            'LEFT JOIN maple_worker_events.output_batches b ON b.principal=m.principal AND b.conversation_key=m.conversation_key AND b.anchor_key=m.anchor_key '
            'WHERE m.principal=$1 AND m.conversation_key=$2 AND m.event_key=$3',self.principal,self.conversation_key,key)
        if row is None: return None
        if bytes(row['event_id'])!=raw: raise EventConflict('Worker event identifier digest conflicts')
        if row['anchor'] is None: raise ValueError('Invalid output batch')
        anchor=bytes(row['anchor']).decode('utf-8','surrogatepass')
        if _id(anchor)[0]!=bytes(row['anchor_key']): raise ValueError('Invalid output batch anchor')
        members=await db.fetch('SELECT m.ordinal,m.event_id,e.event_id AS retained_id,e.payload '
            'FROM maple_worker_events.output_batch_members m LEFT JOIN maple_worker_events.events e '
            'ON e.principal=m.principal AND e.conversation_key=m.conversation_key AND e.event_key=m.event_key '
            'WHERE m.principal=$1 AND m.conversation_key=$2 AND m.anchor_key=$3 ORDER BY m.ordinal LIMIT 101',self.principal,self.conversation_key,row['anchor_key'])
        decoded=[]
        for member in members:
            if member['retained_id'] is None or bytes(member['retained_id'])!=bytes(member['event_id']):
                raise ValueError('Invalid output batch member')
            decoded.append((member['ordinal'],bytes(member['event_id']).decode('utf-8','surrogatepass'),
                            bytes(member['payload'])))
        return decode_output_batch(anchor,decoded)

    async def output_batch(self,event_id):
        async with self._operation() as db: return await self._output_batch(db,event_id)

    async def output_batch_candidates(self,event_id):
        key,raw=_id(event_id)
        async with self._operation() as db:
            row=await db.fetchrow('SELECT sequence,event_id,processed FROM maple_worker_events.events '
                                  'WHERE principal=$1 AND conversation_key=$2 AND event_key=$3',self.principal,self.conversation_key,key)
            if row is None: return ()
            if bytes(row['event_id'])!=raw: raise EventConflict('Worker event identifier digest conflicts')
            if row['processed']: return ()
            rows=await db.fetch('SELECT event_id FROM maple_worker_events.events WHERE principal=$1 AND conversation_key=$2 AND sequence>=$3 '
                                'ORDER BY sequence LIMIT 101',self.principal,self.conversation_key,row['sequence'])
            return tuple(bytes(item['event_id']).decode('utf-8','surrogatepass') for item in rows)

    async def claim_output_batch(self,event_id,can_include):
        if not callable(can_include): raise ValueError('Batch eligibility check required')
        key,raw=_id(event_id)
        async with self._operation() as db:
            existing=await self._output_batch(db,event_id)
            if existing is not None: return existing
            row=await db.fetchrow('SELECT sequence,event_id,processed FROM maple_worker_events.events '
                                  'WHERE principal=$1 AND conversation_key=$2 AND event_key=$3',self.principal,self.conversation_key,key)
            if row is None: return None
            if bytes(row['event_id'])!=raw: raise EventConflict('Worker event identifier digest conflicts')
            if row['processed'] or not can_include(event_id): return None
            rows=await db.fetch('SELECT sequence,event_key,event_id,payload,processed FROM maple_worker_events.events '
                                'WHERE principal=$1 AND conversation_key=$2 AND sequence>=$3 ORDER BY sequence LIMIT 101',self.principal,self.conversation_key,row['sequence'])
            occupied=await db.fetch('SELECT event_key,event_id FROM maple_worker_events.output_batch_members '
                                    'WHERE principal=$1 AND conversation_key=$2 AND event_key=ANY($3::bytea[])',
                                    self.principal,self.conversation_key,[bytes(item['event_key']) for item in rows])
            occupied_ids={bytes(item['event_key']):bytes(item['event_id']) for item in occupied}
            selected=[]; identity=None; size=0; raw_size=0; fragments=[]
            for item in rows:
                member_id=bytes(item['event_id']).decode('utf-8','surrogatepass'); payload=bytes(item['payload'])
                if len(selected)>=_BATCH_MAX_EVENTS or item['processed']: break
                if selected and raw_size+len(payload)>_BATCH_MAX_RAW_BYTES: break
                event=json.loads(payload); native=event.get('event') if isinstance(event,dict) else None
                projected=command_output_progress(native)
                if projected is None: break
                params=native['params']; method=native['method']; completion=method=='item/completed' and bool(selected)
                if method=='item/commandExecution/outputDelta': item_id=params['itemId']
                elif completion: item_id=params['item']['id']
                else: break
                current=(native['turn_id'],params['threadId'],item_id)
                if identity is None: identity=current
                if current!=identity: break
                member_key=bytes(item['event_key'])
                if member_key in occupied_ids and occupied_ids[member_key]!=bytes(item['event_id']):
                    raise EventConflict('Worker event identifier digest conflicts')
                if not can_include(member_id) or member_key in occupied_ids: break
                try: amount=len(projected['text'].encode('utf-8'))
                except UnicodeError: raise ValueError('Command output is not valid UTF-8') from None
                if completion:
                    command_key,command_identity=_command_identity(*identity)
                    earlier=await db.fetchval('SELECT EXISTS(SELECT 1 FROM maple_worker_events.events '
                        'WHERE principal=$1 AND conversation_key=$2 AND sequence<$3 AND command_key=$4 AND command_identity=$5)',
                        self.principal,self.conversation_key,row['sequence'],command_key,command_identity)
                    if earlier or ''.join(fragments) not in projected['text'] or amount>_BATCH_MAX_TEXT_BYTES: break
                elif selected and size+amount>_BATCH_MAX_TEXT_BYTES: break
                selected.append((member_key,bytes(item['event_id']))); size+=amount; raw_size+=len(payload)
                if completion: break
                fragments.append(projected['text'])
            if not selected or selected[0][1]!=raw: return None
            async with db.transaction():
                await db.execute('INSERT INTO maple_worker_events.output_batches(principal,conversation_key,anchor_key,anchor) '
                                 'VALUES($1,$2,$3,$4)',self.principal,self.conversation_key,key,raw)
                await db.executemany('INSERT INTO maple_worker_events.output_batch_members '
                    '(principal,conversation_key,event_key,event_id,anchor_key,ordinal) VALUES($1,$2,$3,$4,$5,$6)',
                    [(self.principal,self.conversation_key,member_key,member_id,key,index) for index,(member_key,member_id) in enumerate(selected)])
            return await self._output_batch(db,event_id)

    async def processed_many(self,event_ids):
        if (not isinstance(event_ids,(tuple,list)) or not 1<=len(event_ids)<=100
                or any(not isinstance(value,str) or not value for value in event_ids)
                or len(set(event_ids))!=len(event_ids)): raise ValueError('Invalid processed event batch')
        async with self._operation() as db:
            async with db.transaction():
                for event_id in event_ids:
                    key,raw=_id(event_id)
                    changed=await db.fetchval('UPDATE maple_worker_events.events SET processed=true '
                        'WHERE principal=$1 AND conversation_key=$2 AND event_key=$3 AND event_id=$4 AND NOT processed RETURNING event_key',
                        self.principal,self.conversation_key,key,raw)
                    if changed is None: raise KeyError('Worker event batch is no longer pending')

    async def command_output_tail(self,event_id):
        key,raw=_id(event_id)
        async with self._operation() as db:
            row=await db.fetchrow('SELECT sequence,event_id,payload FROM maple_worker_events.events '
                                  'WHERE principal=$1 AND conversation_key=$2 AND event_key=$3',self.principal,self.conversation_key,key)
            if row is None: raise ValueError('Command delta is not retained')
            if bytes(row['event_id'])!=raw: raise EventConflict('Worker event identifier digest conflicts')
            event=json.loads(bytes(row['payload'])); native=event.get('event') if isinstance(event,dict) else None
            if not is_tool_observation(native) or native['method']!='item/commandExecution/outputDelta':
                raise ValueError('A retained command delta is required')
            identity=(native['turn_id'],native['params']['threadId'],native['params']['itemId'])
            command_key,command_identity=_command_identity(*identity)
            rows=await db.fetch('SELECT event_id,payload FROM maple_worker_events.events '
                'WHERE principal=$1 AND conversation_key=$2 AND sequence<=$3 AND command_key=$4 AND command_identity=$5 '
                'ORDER BY sequence DESC LIMIT $6',self.principal,self.conversation_key,
                row['sequence'],command_key,command_identity,_TAIL_MAX_EVENTS+1)
            decoded=((bytes(item['event_id']).decode('utf-8','surrogatepass'),bytes(item['payload']))
                     for item in reversed(rows[:_TAIL_MAX_EVENTS]))
            return decode_command_tail(event_id,identity,decoded,omitted=len(rows)>_TAIL_MAX_EVENTS)

    async def command_output_prefix(self,event_id):
        key,raw=_id(event_id)
        async with self._operation() as db:
            row=await db.fetchrow('SELECT sequence,event_id,payload FROM maple_worker_events.events '
                                  'WHERE principal=$1 AND conversation_key=$2 AND event_key=$3',self.principal,self.conversation_key,key)
            if row is None: raise ValueError('Command completion is not retained')
            if bytes(row['event_id'])!=raw: raise EventConflict('Worker event identifier digest conflicts')
            event=json.loads(bytes(row['payload'])); native=event.get('event') if isinstance(event,dict) else None
            if (not is_tool_observation(native) or native['method']!='item/completed'
                    or native['params']['item']['type']!='commandExecution'):
                raise ValueError('A retained command completion is required')
            identity=(native['turn_id'],native['params']['threadId'],native['params']['item']['id'])
            command_key,command_identity=_command_identity(*identity)
            rows=await db.fetch('SELECT event_id,payload,processed FROM maple_worker_events.events '
                'WHERE principal=$1 AND conversation_key=$2 AND sequence<$3 AND command_key=$4 AND command_identity=$5 '
                'ORDER BY sequence LIMIT 1001',self.principal,self.conversation_key,row['sequence'],command_key,command_identity)
            if len(rows)>1000: raise CommandOutputLimitExceeded('Too many retained command output deltas')
            fragments=[]; ids=[]; processed_ids=[]; size=0
            for prior in rows:
                prior_id=bytes(prior['event_id']).decode('utf-8','surrogatepass')
                previous=json.loads(bytes(prior['payload'])); source=previous.get('event') if isinstance(previous,dict) else None
                if not is_tool_observation(source): raise ValueError('Invalid retained command output delta')
                fragment=source['params']['delta']
                try: size+=len(fragment.encode('utf-8'))
                except UnicodeError: raise ValueError('Command output delta is not valid UTF-8') from None
                if size>1024*1024: raise CommandOutputLimitExceeded('Retained command output prefix exceeds limit')
                fragments.append(fragment); ids.append(prior_id)
                if prior['processed'] and fragment: processed_ids.append(prior_id)
            return ''.join(fragments),tuple(ids),tuple(processed_ids)

    async def pending_page(self,*,after=0,limit=100):
        if type(after) is not int or not 0<=after<=2**63-1 or type(limit) is not int or not 1<=limit<=1000:
            raise ValueError('Invalid event page')
        async with self._operation() as db:
            rows=await db.fetch('SELECT sequence,payload FROM maple_worker_events.events '
                                'WHERE principal=$1 AND conversation_key=$2 AND NOT processed AND sequence>$3 ORDER BY sequence LIMIT $4',
                                self.principal,self.conversation_key,after,limit)
            return [(row['sequence'],json.loads(bytes(row['payload']))) for row in rows]

    async def processed(self,event_id):
        key,raw=_id(event_id)
        async with self._operation() as db:
            # Match the SQLite inbox: marking an already processed retained event is allowed.
            changed=await db.fetchval('UPDATE maple_worker_events.events SET processed=true '
                                      'WHERE principal=$1 AND conversation_key=$2 AND event_key=$3 AND event_id=$4 RETURNING event_key',
                                      self.principal,self.conversation_key,key,raw)
            if changed is None: raise KeyError('Unknown worker event')

    async def close(self):
        async with self.lock:
            if self.connection is not None:
                connection,self.connection=self.connection,None
                try: await connection.close(timeout=10)
                except BaseException:
                    connection.terminate()
                    raise
