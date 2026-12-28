"""PostgreSQL-backed durable attempts for Slack replies."""

import asyncio
import base64
from contextlib import asynccontextmanager
import hashlib
import json
import math
import re
import time
import uuid

from .audit_latch import AuditLatch
from .native_user_sessions import SlackConversation
from .postgres_config import postgres_dsn
from .postgres_permissions import require_transaction_role
from .slack_ingress import canonical_principal, identifier, principal_matches_slack
from .slack_reply_limits import CHANNEL_SPACING_SECONDS, HTTP_TIMEOUT_SECONDS
from .slack_reply_contract import (PacingBusy, ReplyConflict, StaleReplyAttempt, _encode, outcome_state, prepare_reply,
                                   rate_limit_deadline, chat_turn)
from .trusted_secret import read_secret


_LOCK=0x4D41504C4552504C


# Recovery, worker retirement and dispatch must agree on which jobs can run again.
# Backoff and pacing delay a job without making it terminal.
DISPATCHABLE_REPLY_SQL = (
    "AND r.worker_event_id NOT LIKE 'maple-schedule:%' "
    "AND NOT (r.effect_uncertain AND r.worker_event_id LIKE 'maple-managed-reply:%') "
    "AND NOT (r.effect_uncertain AND r.worker_event_id LIKE 'maple-chat:%' "
    "AND NOT EXISTS(SELECT 1 FROM maple_slack_replies.associations a WHERE a.principal=r.principal AND a.conversation_key=r.conversation_key "
    "AND a.worker_event_id='maple-file:'||r.job_id)) "
    'AND NOT EXISTS(SELECT 1 FROM maple_slack_replies.superseded_jobs s WHERE s.job_id=r.job_id) '
    "AND NOT EXISTS(SELECT 1 FROM maple_slack_replies.associations a WHERE a.principal=r.principal AND a.conversation_key=r.conversation_key "
    "AND a.worker_event_id='maple-file-exhausted:'||r.job_id) "
)

def _lease(kind,*parts):
    """Use separate PostgreSQL advisory-lock namespaces for reply owners and channels."""
    raw=json.dumps([kind,*parts],ensure_ascii=True,separators=(',',':')).encode()
    return int.from_bytes(hashlib.sha256(raw).digest()[:8],'big',signed=True)


class ReplyUnavailable(OSError):
    """A PostgreSQL reply operation was not confirmed and needs recovery."""


class _PacingPhase(ValueError): pass


def _text(value):
    identifier(value)
    try: value.encode('utf-8')
    except UnicodeError: raise ValueError('Reply identifier is not valid UTF-8') from None
    return value


async def _check_role(connection):
    await require_transaction_role(connection,schema='maple_slack_replies',
        tables={'identity','replies','method_rate_limit','channel_pacing','superseded_jobs','associations',
                'chat_reaction_steps'},
        updates={'replies':{'state','attempt','retry_after_ns','rotation','outcome'},
                 'method_rate_limit':{'not_before_ns'},'channel_pacing':{'not_before_ns'}},
        deletes=set(),sequences={'replies_sequence_seq'})


class PostgresSlackReplyOutbox:
    """One exclusive conversation owner's immutable replies and retryable attempts."""

    def __init__(self,connection,audit,*,principal,team_id,bot_id,conversation,conversation_key):
        self.connection,self.audit=connection,audit
        self.principal,self.team_id,self.bot_id=principal,team_id,bot_id
        self.conversation = conversation
        self._scope = (principal, conversation_key)
        self.lock=asyncio.Lock(); self.dispatch_lock=asyncio.Lock(); self.failed=False; self.active_channels=set()

    @property
    def rate_limit_failed(self): return self.failed

    @classmethod
    async def open(cls,secret_path,audit,*,principal,team_id,bot_id,conversation=None,allow_insecure_loopback_fixture=False):
        import asyncpg
        principal=canonical_principal(principal); bot_id=_text(bot_id)
        if principal.startswith('slack:') and principal.split(':')[1]!=team_id:
            raise ValueError('Slack principal belongs to another workspace')
        if (not isinstance(audit,AuditLatch) or not isinstance(team_id,str)
                or not re.fullmatch(r'T[A-Z0-9]{1,31}',team_id)
                or len(bot_id)>256 or len(principal)>256):
            raise ValueError('A latched audit and Slack identity are required')
        if conversation is not None and not isinstance(conversation, SlackConversation):
            raise ValueError('A trusted Slack conversation is required')
        conversation_key = '' if conversation is None else conversation.storage_key
        dsn=postgres_dsn(read_secret(secret_path),allow_insecure_loopback_fixture=allow_insecure_loopback_fixture)
        connection=await asyncpg.connect(dsn,timeout=10,command_timeout=15,
            server_settings={'application_name':'maple-slack-replies','synchronous_commit':'on'})
        try:
            await _check_role(connection)
            # A shared legacy lease permits current reply owners to coexist,
            # but excludes an older database-wide owner in either direction.
            if not await connection.fetchval('SELECT pg_try_advisory_lock_shared($1::bigint)',_LOCK):
                raise BlockingIOError('A legacy Slack reply owner is active')
            owner_lease = (_lease('reply-owner',team_id,bot_id,principal) if conversation is None else
                           _lease('conversation-reply-owner',team_id,bot_id,principal,conversation_key))
            if not await connection.fetchval('SELECT pg_try_advisory_lock($1::bigint)',owner_lease):
                raise BlockingIOError('Another Slack reply owner is active for this conversation')
            if not await connection.fetchval("SELECT EXISTS(SELECT 1 FROM information_schema.columns "
                    "WHERE table_schema='maple_slack_replies' AND table_name='replies' "
                    "AND column_name='effect_uncertain') AND EXISTS(SELECT 1 FROM pg_trigger "
                    "WHERE tgrelid='maple_slack_replies.replies'::regclass AND tgname='replies_mark_uncertain' "
                    "AND tgenabled IN ('O','A') AND NOT tgisinternal)"):
                raise ValueError('Slack reply uncertainty migration is required')
            try:
                await connection.execute('SELECT conversation_key FROM maple_slack_replies.replies LIMIT 0')
                await connection.execute('SELECT conversation_key FROM maple_slack_replies.associations LIMIT 0')
            except asyncpg.UndefinedColumnError:
                raise ValueError('Slack reply conversation migration is required') from None
            async with connection.transaction():
                bound=await connection.fetchrow('SELECT principal,team_id,bot_id FROM maple_slack_replies.identity '
                                                'WHERE singleton=true')
                if bound is None:
                    if await connection.fetchval('SELECT EXISTS(SELECT 1 FROM maple_slack_replies.replies) '
                            'OR EXISTS(SELECT 1 FROM maple_slack_replies.method_rate_limit) '
                            'OR EXISTS(SELECT 1 FROM maple_slack_replies.channel_pacing) '
                            'OR EXISTS(SELECT 1 FROM maple_slack_replies.associations)'):
                        raise ValueError('Unbound Slack reply state requires reconciliation')
                    await connection.execute('INSERT INTO maple_slack_replies.identity '
                        '(singleton,principal,team_id,bot_id) VALUES(true,$1,$2,$3) ON CONFLICT DO NOTHING',
                        principal,team_id,bot_id)
                    bound=await connection.fetchrow('SELECT principal,team_id,bot_id FROM maple_slack_replies.identity '
                                                    'WHERE singleton=true')
                if bound is None or (bound['team_id'],bound['bot_id'])!=(team_id,bot_id):
                    raise ValueError('Reply database belongs to another Slack app')
                await connection.execute("UPDATE maple_slack_replies.replies SET state='uncertain',retry_after_ns=0 "
                    "WHERE principal=$1 AND conversation_key=$2 AND state='inflight' AND NOT EXISTS "
                    '(SELECT 1 FROM maple_slack_replies.superseded_jobs s WHERE s.job_id=replies.job_id)',principal,conversation_key)
                await connection.execute("UPDATE maple_slack_replies.replies SET retry_after_ns=0 "
                                         "WHERE principal=$1 AND conversation_key=$2 AND state='uncertain'",
                                         principal,conversation_key)
            return cls(connection,audit,principal=principal,team_id=team_id,bot_id=bot_id,
                       conversation=conversation,conversation_key=conversation_key)
        except BaseException:
            await connection.close()
            raise

    @asynccontextmanager
    async def _operation(self, *, cancel_safe=False):
        async with self.lock:
            if self.failed or self.connection is None or self.audit.failed:
                raise ReplyUnavailable('Trusted reply state is unavailable')
            try:
                yield self.connection
            except (ReplyConflict,StaleReplyAttempt,PacingBusy,_PacingPhase):
                raise
            except asyncio.CancelledError:
                if not cancel_safe:
                    self.failed=True
                raise
            except Exception:
                self.failed=True
                raise ReplyUnavailable('PostgreSQL reply operation was not confirmed') from None
            except BaseException:
                self.failed=True
                raise

    async def enqueue(self,*,request,worker_event_id,event_ids,text,justification=b'',worker_event_ids=None,
                      stream=None,question=False,answered_event_ids=None,incomplete=False):
        worker_event_id,channel,thread,payload=prepare_reply(request=request,worker_event_id=worker_event_id,
            event_ids=event_ids,text=text,justification=justification,worker_event_ids=worker_event_ids,
            team_id=self.team_id,bot_id=self.bot_id,stream=stream,question=question,answered_event_ids=answered_event_ids,
            incomplete=incomplete)
        return await self._enqueue(request,worker_event_id,channel,thread,payload)

    async def _enqueue(self,request,worker_event_id,channel,thread,payload):
        # The legacy database column stores the distinct source key for either
        # a worker observation or a chat reply; the payload keeps its true kind.
        if not principal_matches_slack(self.principal,request.team_id,request.user_id):
            raise ValueError('Reply source belongs to another Slack user')
        if self.conversation is not None and (channel,thread)!=(self.conversation.channel_id,self.conversation.thread_ts):
            raise ValueError('Reply source belongs to another Slack thread')
        stream=json.loads(payload).get('stream')
        for value in (worker_event_id,channel,thread): _text(value)
        async with self._operation() as db:
            await self.audit.record('slack_reply_enqueue',_encode({'principal':self.principal,
                'payload_base64':base64.b64encode(payload).decode()}))
            async with db.transaction():
                row=await db.fetchrow('SELECT job_id,payload FROM maple_slack_replies.replies WHERE principal=$1 AND conversation_key=$2 '
                    'AND worker_event_id=$3 AND channel=$4 AND thread_ts=$5',
                    *self._scope,worker_event_id,channel,thread)
                if row is not None:
                    if bytes(row['payload'])!=payload: raise ReplyConflict('Reply destination already has different content')
                    return row['job_id']
                job_id=str(uuid.uuid4())
                rotation=await db.fetchval('SELECT COALESCE(MAX(rotation),0)+1 FROM maple_slack_replies.replies '
                                           'WHERE principal=$1 AND conversation_key=$2',*self._scope)
                await db.execute('INSERT INTO maple_slack_replies.replies '
                    '(job_id,principal,conversation_key,worker_event_id,channel,thread_ts,payload,state,rotation,stream_turn,stream_position,stream_kind) '
                    "VALUES($1,$2,$3,$4,$5,$6,$7,'pending',$8,$9,$10,$11)",
                    job_id,*self._scope,worker_event_id,channel,thread,payload,rotation,
                    stream['turn_id'] if stream else None,stream['position'] if stream else None,stream['kind'] if stream else None)
                return job_id

    async def staged(self,worker_event_id,channel,thread):
        for value in (worker_event_id,channel,thread): _text(value)
        async with self._operation() as db:
            row=await db.fetchrow('SELECT r.job_id,r.payload,r.state,EXISTS(SELECT 1 FROM '
                'maple_slack_replies.superseded_jobs s WHERE s.job_id=r.job_id) AS superseded,r.effect_uncertain '
                'FROM maple_slack_replies.replies r WHERE r.principal=$1 AND r.conversation_key=$2 AND r.worker_event_id=$3 '
                'AND r.channel=$4 AND r.thread_ts=$5',*self._scope,worker_event_id,channel,thread)
            if row is None: return None
            state='superseded' if row['superseded'] else row['state']
            if (worker_event_id.startswith('maple-schedule:') and row['effect_uncertain']
                    and state not in ('delivered','superseded')):
                state='uncertain'
            return {'job_id':row['job_id'],'payload':json.loads(bytes(row['payload'])),'state':state}

    async def association(self,worker_event_id):
        _text(worker_event_id)
        async with self._operation() as db:
            raw=await db.fetchval('SELECT payload FROM maple_slack_replies.associations '
                                  'WHERE principal=$1 AND conversation_key=$2 AND worker_event_id=$3',*self._scope,worker_event_id)
            return json.loads(bytes(raw)) if raw is not None else None

    async def save_association(self,worker_event_id,value):
        _text(worker_event_id); payload=_encode(value)
        async with self._operation() as db:
            async with db.transaction():
                await db.execute('INSERT INTO maple_slack_replies.associations(principal,conversation_key,worker_event_id,payload) '
                                 'VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING',*self._scope,worker_event_id,payload)
                raw=await db.fetchval('SELECT payload FROM maple_slack_replies.associations '
                                      'WHERE principal=$1 AND conversation_key=$2 AND worker_event_id=$3',*self._scope,worker_event_id)
                if bytes(raw)!=payload: raise ReplyConflict('Reply association already has different content')

    async def has_staged_for_event(self,worker_event_id):
        _text(worker_event_id)
        return bool(await self.staged_events((worker_event_id,)))

    async def confirmed_reply(self,worker_event_id,channel,thread):
        """Return the retained job and outcome only for a confirmed thread reply."""
        for value in (worker_event_id,channel,thread): _text(value)
        async with self._operation() as db:
            row=await db.fetchrow('SELECT job_id,payload,outcome FROM maple_slack_replies.replies '
                "WHERE principal=$1 AND conversation_key=$2 AND worker_event_id=$3 AND channel=$4 AND thread_ts=$5 "
                "AND state='delivered' AND outcome IS NOT NULL",*self._scope,worker_event_id,channel,thread)
            if row is None: return None
            result=json.loads(bytes(row['outcome']))
            if result.get('thread')!='confirmed': return None
            return {'job_id':row['job_id'],'payload':json.loads(bytes(row['payload'])),'result':result}

    async def confirmed_turn_final(self,turn,channel,thread):
        """Return the latest final only after its Slack delivery is confirmed."""
        for value in (turn,channel,thread): _text(value)
        async with self._operation() as db:
            row=await db.fetchrow('SELECT r.worker_event_id,r.state,r.outcome,r.payload FROM maple_slack_replies.replies r '
                'WHERE r.principal=$1 AND r.conversation_key=$2 AND r.channel=$3 AND r.thread_ts=$4 AND r.stream_turn=$5 '
                "AND r.stream_kind='final' AND r.worker_event_id NOT LIKE 'maple-notice:%' "
                'AND NOT EXISTS(SELECT 1 FROM maple_slack_replies.superseded_jobs s '
                'WHERE s.job_id=r.job_id) ORDER BY r.stream_position DESC LIMIT 1',*self._scope,channel,thread,turn)
            if row is None or row['state']!='delivered' or row['outcome'] is None: return None
            outcome=json.loads(bytes(row['outcome']))
            return (row['worker_event_id'] if outcome.get('thread')=='confirmed' and outcome.get('fidelity')=='exact'
                    and not json.loads(bytes(row['payload'])).get('response_incomplete') else None)

    async def turn_final_replies(self,turn,channel,thread):
        """Return retained final replies, including delivery state, in order."""
        for value in (turn,channel,thread): _text(value)
        async with self._operation() as db:
            rows=await db.fetch('SELECT r.worker_event_id,r.payload,r.state,r.outcome '
                'FROM maple_slack_replies.replies r WHERE r.principal=$1 AND r.conversation_key=$2 AND r.channel=$3 '
                'AND r.thread_ts=$4 AND r.stream_turn=$5 AND r.stream_kind=\'final\' '
                'AND NOT EXISTS(SELECT 1 FROM maple_slack_replies.superseded_jobs s WHERE s.job_id=r.job_id) '
                'ORDER BY r.stream_position',*self._scope,channel,thread,turn)
            return [{'worker_event_id':row['worker_event_id'],'payload':json.loads(bytes(row['payload'])),
                     'state':row['state'],'result':json.loads(bytes(row['outcome'])) if row['outcome'] is not None else None}
                    for row in rows]

    async def stream_state(self,job_id,payload,*,ignore_unapplied_notice=False):
        """Find delivered and unresolved jobs for this turn and destination."""
        if type(ignore_unapplied_notice) is not bool: raise ValueError('Invalid notice option')
        stream=payload['stream']
        args=(*self._scope,payload['channel'],payload['thread_ts'],stream['turn_id'],job_id)
        scope_base=(' FROM maple_slack_replies.replies r WHERE r.principal=$1 AND r.conversation_key=$2 AND r.channel=$3 AND r.thread_ts=$4 '
                    'AND r.stream_turn=$5 AND r.job_id!=$6 ')
        base=scope_base+'AND NOT EXISTS(SELECT 1 FROM maple_slack_replies.superseded_jobs s WHERE s.job_id=r.job_id) '
        order='r.stream_position'
        async with self._operation() as db:
            latest=await db.fetchrow('SELECT r.payload,r.outcome'+base+"AND r.state='delivered' ORDER BY "+order+' DESC LIMIT 1',*args)
            first=await db.fetchrow('SELECT r.job_id,r.payload,r.outcome'+base+
                "AND r.state='delivered' ORDER BY "+order+' LIMIT 1',*args)
            anchor=first if first and first['outcome'] and json.loads(bytes(first['outcome'])).get('thread')=='confirmed' else None
            waiting=await db.fetchval('SELECT 1'+scope_base+"AND (r.effect_uncertain OR (r.state IN ('inflight','uncertain') "
                'AND NOT EXISTS(SELECT 1 FROM maple_slack_replies.superseded_jobs s WHERE s.job_id=r.job_id))) LIMIT 1',*args)
            pending_sql='SELECT 1'+base+"AND r.state='pending' "
            pending_args=args
            if ignore_unapplied_notice:
                pending_sql+='AND NOT (r.worker_event_id IN ($7,$8) AND NOT r.effect_uncertain) '
                pending_args=(*args,chat_turn(payload['event_id'])+':failure',chat_turn(payload['event_id'])+':resolved')
            pending=await db.fetchval(pending_sql+'LIMIT 1',*pending_args)
            latest_payload=json.loads(bytes(latest['payload'])) if latest else None
            return {'latest':latest_payload['stream'] if latest_payload else None,
                    'latest_event_id':(latest_payload.get('notice_source_event_id') or latest_payload.get('worker_event_id') or
                                       latest_payload.get('source_id')) if latest_payload else None,
                    'anchor':{'job_id':anchor['job_id'],'payload':json.loads(bytes(anchor['payload'])),
                              'result':json.loads(bytes(anchor['outcome']))} if anchor else None,
                    'pending':bool(pending),
                    'waiting':bool(waiting or first and anchor is None or latest and latest['outcome'] and
                        json.loads(bytes(latest['outcome'])).get('thread')!='confirmed' and anchor is None)}

    async def anchor_turn(self,channel,thread,ts):
        """Find the latest confirmed turn that wrote this Slack message."""
        for value in (channel,thread,ts): _text(value)
        async with self._operation() as db:
            return await db.fetchval('SELECT r.stream_turn FROM maple_slack_replies.replies r '
                "WHERE r.principal=$1 AND r.conversation_key=$2 AND r.channel=$3 AND r.thread_ts=$4 AND r.state='delivered' "
                "AND r.outcome IS NOT NULL AND convert_from(r.outcome,'UTF8')::jsonb->>'thread'='confirmed' "
                "AND convert_from(r.outcome,'UTF8')::jsonb->>'ts'=$5 ORDER BY r.rotation DESC,r.sequence DESC LIMIT 1",
                *self._scope,channel,thread,ts)

    async def has_pending_replies(self):
        """Keep recoverable Slack replies, including retries waiting on backoff, running."""
        async with self._operation() as db:
            return await db.fetchval(
                'SELECT EXISTS(SELECT 1 FROM maple_slack_replies.replies r WHERE r.principal=$1 AND r.conversation_key=$2 '
                "AND ((r.state='inflight' AND NOT EXISTS(SELECT 1 FROM maple_slack_replies.superseded_jobs s "
                "WHERE s.job_id=r.job_id)) OR (r.state IN ('pending','uncertain') "
                + DISPATCHABLE_REPLY_SQL + ")))",*self._scope)

    async def unsettled_thread(self,channel,thread,job_id):
        """Detect another attempted reply whose Slack effect is unconfirmed."""
        for value in (channel,thread,job_id): _text(value)
        async with self._operation() as db:
            return bool(await db.fetchval('SELECT 1 FROM maple_slack_replies.replies r WHERE r.principal=$1 AND r.conversation_key=$2 '
                "AND r.channel=$3 AND r.thread_ts=$4 AND r.job_id!=$5 "
                "AND r.state IN ('pending','inflight','uncertain') AND (r.effect_uncertain OR "
                "(r.state IN ('inflight','uncertain') AND NOT EXISTS(SELECT 1 FROM "
                'maple_slack_replies.superseded_jobs s WHERE s.job_id=r.job_id))) LIMIT 1',
                *self._scope,channel,thread,job_id))

    async def denied_stream_replies(self,payload):
        """Read bounded prior governance denials for this work-message stream."""
        stream=payload['stream']
        async with self._operation() as db:
            rows=await db.fetch('SELECT job_id,payload,outcome FROM maple_slack_replies.replies '
                "WHERE principal=$1 AND conversation_key=$2 AND channel=$3 AND thread_ts=$4 AND (stream_turn=$5 OR stream_turn IS NULL) "
                "AND state='denied' "
                'ORDER BY stream_position DESC LIMIT 101',
                *self._scope,payload['channel'],payload['thread_ts'],stream['turn_id'])
            if len(rows)>100: raise ValueError('Too many prior stream denials to reconcile')
            return [{'job_id':row['job_id'],'payload':json.loads(bytes(row['payload'])),
                     'result':json.loads(bytes(row['outcome']))} for row in rows]

    async def supersede(self,job_id,attempt):
        """Retire an older progress job without reporting a Slack delivery or denial."""
        async with self._operation() as db:
            row=await db.fetchrow('SELECT state,attempt FROM maple_slack_replies.replies '
                                  'WHERE job_id=$1 AND principal=$2 AND conversation_key=$3',job_id,*self._scope)
            if row is None or tuple(row)!=('inflight',attempt): raise StaleReplyAttempt('Reply attempt is no longer current')
            await self.audit.record('slack_reply_superseded',_encode({'principal':self.principal,
                                                                     'job_id':job_id,'attempt':attempt}))
            await db.execute('INSERT INTO maple_slack_replies.superseded_jobs(job_id) VALUES($1)',job_id)

    async def staged_events(self,worker_event_ids):
        if not isinstance(worker_event_ids,(tuple,list)) or len(worker_event_ids)>101:
            raise ValueError('Invalid worker observation candidates')
        for value in worker_event_ids: _text(value)
        if not worker_event_ids: return set()
        async with self._operation() as db:
            rows=await db.fetch('SELECT DISTINCT worker_event_id FROM maple_slack_replies.replies '
                'WHERE principal=$1 AND conversation_key=$2 AND worker_event_id=ANY($3::text[])',
                *self._scope,list(worker_event_ids))
            return {row['worker_event_id'] for row in rows}

    async def begin_next(self):
        async with self._operation() as db:
            blocked=await db.fetchval('SELECT not_before_ns FROM maple_slack_replies.method_rate_limit WHERE team_id=$1',
                                      self.team_id)
            now=time.time_ns()
            if blocked is not None and blocked>now: return None
            row=await db.fetchrow('SELECT r.job_id,r.payload,r.attempt FROM maple_slack_replies.replies r '
                'LEFT JOIN maple_slack_replies.channel_pacing p ON p.team_id=$1 AND p.channel=r.channel '
                "WHERE r.principal=$2 AND r.conversation_key=$3 AND r.state IN ('pending','uncertain') AND r.retry_after_ns<=$4 "
                + DISPATCHABLE_REPLY_SQL +
                'AND COALESCE(p.not_before_ns,0)<=$4 AND NOT (r.channel=ANY($5::text[])) '
                "AND (COALESCE(r.stream_kind,'')!='progress' OR NOT EXISTS(SELECT 1 FROM maple_slack_replies.replies n "
                'WHERE n.principal=r.principal AND n.conversation_key=r.conversation_key AND n.channel=r.channel AND n.thread_ts=r.thread_ts '
                "AND n.stream_turn=r.stream_turn AND n.state IN ('pending','uncertain') AND n.retry_after_ns<=$4 "
                "AND (n.stream_kind='final' OR (n.stream_kind='progress' AND n.stream_position>r.stream_position)) "
                'AND NOT EXISTS(SELECT 1 FROM maple_slack_replies.superseded_jobs s WHERE s.job_id=n.job_id))) '
                'ORDER BY r.rotation,r.sequence LIMIT 1',
                self.team_id,*self._scope,now,list(self.active_channels))
            if row is None: return None
            job_id,previous=row['job_id'],row['attempt']; attempt=previous+1
            await self.audit.record('slack_reply_attempt',_encode({'principal':self.principal,
                'job_id':job_id,'attempt':attempt}))
            rotation=await db.fetchval('SELECT COALESCE(MAX(rotation),0)+1 FROM maple_slack_replies.replies '
                                       'WHERE principal=$1 AND conversation_key=$2',*self._scope)
            changed=await db.fetchval("UPDATE maple_slack_replies.replies SET state='inflight',attempt=$1,rotation=$2 "
                "WHERE job_id=$3 AND principal=$4 AND conversation_key=$5 AND state IN ('pending','uncertain') AND attempt=$6 RETURNING job_id",
                attempt,rotation,job_id,*self._scope,previous)
            if changed!=job_id: raise StaleReplyAttempt('Reply attempt is no longer available')
            return {'job_id':job_id,'attempt':attempt,'payload':json.loads(bytes(row['payload']))}

    async def pace_channel(self,channel,*,starting,spacing=CHANNEL_SPACING_SECONDS):
        _text(channel)
        if type(starting) is not bool or type(spacing) is not int or spacing not in (CHANNEL_SPACING_SECONDS,5):
            raise ValueError('A pacing phase and supported spacing are required')
        async with self._operation() as db:
            channel_lease=_lease('slack-channel',self.team_id,channel)
            if starting:
                if channel in self.active_channels or len(self.active_channels)>=256:
                    raise PacingBusy('Slack reply channel is already in flight')
                if not await db.fetchval('SELECT pg_try_advisory_lock($1::bigint)',channel_lease):
                    raise PacingBusy('Slack reply channel is already in flight')
            elif channel not in self.active_channels:
                raise _PacingPhase('Slack reply channel has no active attempt')
            try:
                async with db.transaction():
                    # Synchronize rate-limit observations with admission across
                    # all reply owners of this Slack application.
                    await db.execute('SELECT pg_advisory_xact_lock($1::bigint)',_lease('slack-pacing',self.team_id))
                    now=time.time_ns()
                    if starting:
                        method=await db.fetchval('SELECT not_before_ns FROM maple_slack_replies.method_rate_limit '
                                                 'WHERE team_id=$1',self.team_id)
                        channel_deadline=await db.fetchval('SELECT not_before_ns FROM maple_slack_replies.channel_pacing '
                                                          'WHERE team_id=$1 AND channel=$2',self.team_id,channel)
                        if (method is not None and method>now or channel_deadline is not None and channel_deadline>now):
                            raise PacingBusy('Slack reply pacing has not elapsed')
                    hold=spacing+(HTTP_TIMEOUT_SECONDS if starting else 0)
                    deadline=min(2**63-1,now+hold*1_000_000_000)
                    await self.audit.record('slack_reply_channel_pacing',_encode({'principal':self.principal,
                        'team_id':self.team_id,'channel':channel,'phase':'start' if starting else 'end',
                        'not_before_ns':deadline}))
                    await db.execute('INSERT INTO maple_slack_replies.channel_pacing(team_id,channel,not_before_ns) '
                        'VALUES($1,$2,$3) ON CONFLICT(team_id,channel) DO UPDATE SET not_before_ns=excluded.not_before_ns',
                        self.team_id,channel,deadline)
            except BaseException:
                if starting:
                    try:
                        if not await db.fetchval('SELECT pg_advisory_unlock($1::bigint)',channel_lease):
                            raise RuntimeError('Slack channel lease was lost')
                    except BaseException:
                        self.failed=True
                        db.terminate()
                        raise
                raise
            if starting:
                self.active_channels.add(channel)
            else:
                if not await db.fetchval('SELECT pg_advisory_unlock($1::bigint)',channel_lease):
                    raise RuntimeError('Slack channel lease was lost')
                self.active_channels.remove(channel)

    async def observe_rate_limit(self,raw_headers,*,method='chat.postMessage'):
        if method not in ('chat.postMessage','chat.update'): raise ValueError('Unsupported Slack method')
        deadline=rate_limit_deadline(raw_headers,time.time_ns())
        async with self._operation() as db:
            async with db.transaction():
                await db.execute('SELECT pg_advisory_xact_lock($1::bigint)',_lease('slack-pacing',self.team_id))
                await self.audit.record('slack_reply_rate_limit',_encode({'principal':self.principal,
                    'team_id':self.team_id,'method':method,'not_before_ns':deadline,
                    'raw_headers_base64':[[base64.b64encode(n).decode(),base64.b64encode(v).decode()]
                                          for n,v in raw_headers]}))
                await db.execute('INSERT INTO maple_slack_replies.method_rate_limit(team_id,not_before_ns) VALUES($1,$2) '
                    'ON CONFLICT(team_id) DO UPDATE SET not_before_ns=GREATEST('
                    'maple_slack_replies.method_rate_limit.not_before_ns,excluded.not_before_ns)',self.team_id,deadline)

    async def finish(self,job_id,attempt,result):
        state=outcome_state(job_id,attempt,result)
        outcome=_encode(result)
        async with self._operation() as db:
            row=await db.fetchrow('SELECT state,attempt FROM maple_slack_replies.replies '
                                   'WHERE job_id=$1 AND principal=$2 AND conversation_key=$3',job_id,*self._scope)
            if row is None or tuple(row)!=('inflight',attempt): raise StaleReplyAttempt('Reply attempt is no longer current')
            await self.audit.record('slack_reply_attempt_outcome',_encode({'principal':self.principal,
                'job_id':job_id,'attempt':attempt,'result':json.loads(outcome)}))
            changed=await db.fetchval('UPDATE maple_slack_replies.replies SET state=$1,outcome=$2 WHERE job_id=$3 AND principal=$4 AND conversation_key=$5 '
                "AND state='inflight' AND attempt=$6 AND outcome IS NULL RETURNING job_id",state,outcome,job_id,*self._scope,attempt)
            if changed!=job_id: raise StaleReplyAttempt('Reply attempt is no longer current')

    async def uncertain(self,job_id,attempt,*,retry_delay=0):
        await self._retry(job_id,attempt,retry_delay,'uncertain')

    async def defer(self,job_id,attempt,*,retry_delay=0):
        """Retry a preflight failure that did not start a Slack delivery."""
        await self._retry(job_id,attempt,retry_delay,'pending')

    async def _retry(self,job_id,attempt,retry_delay,state):
        if (type(retry_delay) not in (int,float) or not math.isfinite(retry_delay) or not 0<=retry_delay<=300):
            raise ValueError('Invalid reply retry delay')
        async with self._operation() as db:
            row=await db.fetchrow('SELECT state,attempt FROM maple_slack_replies.replies '
                                   'WHERE job_id=$1 AND principal=$2 AND conversation_key=$3',job_id,*self._scope)
            if row is None or tuple(row)!=('inflight',attempt): raise StaleReplyAttempt('Reply attempt is no longer current')
            deadline=time.time_ns()+int(retry_delay*1_000_000_000)
            kind='slack_reply_attempt_uncertain' if state=='uncertain' else 'slack_reply_attempt_deferred'
            await self.audit.record(kind,_encode({'principal':self.principal,
                'job_id':job_id,'attempt':attempt,'retry_after_ns':deadline}))
            changed=await db.fetchval("UPDATE maple_slack_replies.replies SET state=$1,retry_after_ns=$2 "
                "WHERE job_id=$3 AND principal=$4 AND conversation_key=$5 AND state='inflight' AND attempt=$6 RETURNING job_id",
                state,deadline,job_id,*self._scope,attempt)
            if changed!=job_id: raise StaleReplyAttempt('Reply attempt is no longer current')

    async def close(self):
        async with self.lock:
            if self.connection is not None:
                connection,self.connection=self.connection,None
                try: await connection.close(timeout=10)
                except BaseException:
                    connection.terminate()
                    raise
