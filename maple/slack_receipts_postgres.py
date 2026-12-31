"""PostgreSQL-backed Slack receipt and retry state.

The database and role are provisioned by the trusted host. This component is
not the CheckBox audit store, a complete audit plane, or deployment isolation.
"""

import asyncio
from contextlib import asynccontextmanager
import json
from pathlib import Path
import re
import time
import uuid

from .native_user_sessions import SlackConversation
from .postgres_config import postgres_dsn
from .postgres_permissions import require_transaction_role
from .receipt_storage import (SLACK_DELIVERY_ATTEMPTS, ReceiptConflict, StaleAttempt, RetryExhausted, control_outcome, control_reply_outcome, message_identifier,
                              followup_correlation, followup_turn, is_followup_correlation,
                              UNCERTAIN_ANSWER, UNCERTAIN_MODAL, question_notice_outcome, question_outcome,
                              question_view_source, payload_digest)
from .slack_ingress import extract, history_event_id, identifier, canonical_principal, slack_principal
from .slack_interaction import extract_interaction
from .trusted_secret import read_secret


class ReceiptUnavailable(RuntimeError):
    """Receipt state could not be confirmed; reopen and reconcile."""


_LOCK = 0x4D41504C45534C4B
_TABLES = {'actions','identity','observations','requests','message_ids','interactions','question_views','question_outcomes','local_git_recoveries','question_notice_delivery','turn_bindings','native_queue_inputs','sandbox_inputs','followup_attempts','control_outcomes','control_reply_delivery','conversation_activity','preservation_goals','user_conversation_activity','user_preservation_goals','delivery_pause','user_delivery_pause'}
_SEQUENCES = {'actions_sequence_seq','observations_sequence_seq','requests_sequence_seq','interactions_sequence_seq','turn_bindings_sequence_seq','sandbox_inputs_sequence_seq','control_outcomes_sequence_seq'}
_UPDATES = {'requests':{'state','attempt','lease_until','failure_due'},'native_queue_inputs':{'refused'},'interactions':{'state','attempt'},'control_reply_delivery':{'state','attempt','retry_after_ns','outcome'},
            'question_notice_delivery':{'state','attempt','retry_after_ns','outcome'},
            'conversation_activity':{'revision','boot_id','last_ns','last_wall_ns','goal_id','armed'},'delivery_pause':{'paused'},
            'user_delivery_pause':{'paused'},
            'user_conversation_activity':{'revision','boot_id','last_ns','last_wall_ns','goal_id','armed'}}


async def _check_role(connection):
    await require_transaction_role(connection,schema='maple_slack_receipts',tables=_TABLES,
                                   updates=_UPDATES,deletes={'preservation_goals','user_preservation_goals'},sequences=_SEQUENCES)


class PostgresSlackReceipts:
    """One exclusive intake owner with optional principal-scoped views."""

    def __init__(self,connection,*,team_id,bot_id,principal,boot_id,owner=None,user_id=None,conversation=None,unthreaded_only=False,thread_scoped=False):
        self._owner=self if owner is None else owner
        if owner is None:
            self._connection=connection; self._failed=False; self._lock=asyncio.Lock(); self._scopes={}; self._principals={}
            self.schedule_changed = asyncio.Event()
        else:
            self.schedule_changed = owner.schedule_changed
        self.team_id,self.bot_id,self.principal,self.boot_id=team_id,bot_id,principal,boot_id
        self.user_id=user_id; self.conversation=conversation; self._closed=False
        self.unthreaded_only=unthreaded_only
        self.thread_scoped=thread_scoped

    @property
    def connection(self): return self._owner._connection
    @connection.setter
    def connection(self,value): self._owner._connection=value
    @property
    def failed(self): return self._owner._failed
    @failed.setter
    def failed(self,value): self._owner._failed=value
    @property
    def lock(self): return self._owner._lock

    def scope(self, *, principal, user_id, conversation=None, unthreaded_only=False):
        """Use the same per-user receipt sequence, optionally scoped to one Slack root.

        The trusted caller verifies the Slack identity and session binding;
        this view does not authenticate the supplied identity.
        """
        if self._owner is not self: raise ValueError('Only the receipt owner can create scopes')
        if self.failed or self.connection is None: raise ReceiptUnavailable('Slack receipt store is unavailable')
        if (type(unthreaded_only) is not bool or conversation is not None
                and (unthreaded_only or not isinstance(conversation,SlackConversation))):
            raise ValueError('A single Slack receipt scope is required')
        principal=canonical_principal(principal)
        account=slack_principal(self.team_id,user_id)
        if principal.startswith('slack:') and principal!=account:
            raise ValueError('Slack receipt scope does not match the principal')
        if not principal.startswith('slack:'): principal=principal.casefold()
        if len(principal)>256: raise ValueError('Receipt identity is too long')
        old=self._scopes.get(user_id)
        if old is not None and old!=principal: raise ReceiptConflict('Slack receipt scope changed principal')
        if self._principals.get(principal, user_id) != user_id:
            raise ReceiptConflict('Receipt principal already has a different Slack user')
        self._scopes[user_id]=principal
        self._principals[principal]=user_id
        return _ScopedSlackReceipts(None,team_id=self.team_id,bot_id=self.bot_id,principal=principal,
                                    boot_id=self.boot_id,owner=self,user_id=user_id,conversation=conversation,
                                    unthreaded_only=unthreaded_only,thread_scoped=self.thread_scoped)

    def _belongs(self,raw):
        if self.user_id is None: return True
        request=extract(bytes(raw),team_id=self.team_id,bot_id=self.bot_id)
        if request is None or request.user_id!=self.user_id:
            return False
        if self.unthreaded_only: return request.thread_ts is None
        return (self.conversation is None or (request.channel_id,request.thread_ts)
                == (self.conversation.channel_id,self.conversation.thread_ts))

    async def _interaction_conversation(self,connection,interaction):
        payload=json.loads(interaction.raw_envelope)['payload']
        if interaction.kind=='view_submission':
            row=await connection.fetchrow('SELECT channel,thread_ts FROM maple_slack_receipts.question_views '
                'WHERE view_id=$1 AND user_id=$2',payload['view']['id'],interaction.user_id)
            return SlackConversation(row['channel'],row['thread_ts']) if row is not None else None
        try:
            channel=payload['channel']['id']; clicked=payload['message']
            if clicked.get('thread_ts') is not None:
                return SlackConversation(channel,clicked['thread_ts'])
            message_ts=identifier(clicked['ts'])
            worker_event=identifier(payload['actions'][0]['value'])
        except (KeyError,TypeError,ValueError,AttributeError):
            return None
        # Some button payloads omit thread_ts. Use the retained delivery whose
        # confirmed Slack timestamp matches the clicked message.
        rows=await connection.fetch('SELECT DISTINCT thread_ts FROM maple_slack_replies.replies '
            "WHERE conversation_key<>'' AND channel=$1 AND worker_event_id=$2 AND state='delivered' "
            "AND outcome IS NOT NULL AND convert_from(outcome,'UTF8')::jsonb->>'ts'=$3 "
            "AND convert_from(outcome,'UTF8')::jsonb->>'thread'='confirmed' LIMIT 2",
            channel,worker_event,message_ts)
        return SlackConversation(channel,rows[0]['thread_ts']) if len(rows)==1 else None

    async def _interaction_belongs(self,connection,raw):
        if self.user_id is None: return True
        interaction=extract_interaction(bytes(raw),team_id=self.team_id,bot_id=self.bot_id)
        if interaction is None or interaction.user_id!=self.user_id or self.unthreaded_only:
            return False
        if self.conversation is None:
            return True
        return await self._interaction_conversation(connection,interaction)==self.conversation

    async def _require_request(self,connection,event_id):
        if self.user_id is None: return
        raw=await connection.fetchval('SELECT o.raw_frame FROM maple_slack_receipts.requests r '
            'JOIN maple_slack_receipts.observations o ON o.sequence=r.first_observation WHERE r.event_id=$1',event_id)
        if raw is None or not self._belongs(raw):
            raise ReceiptConflict('Slack receipt does not belong to this scope')

    async def _require_control(self,connection,event_id):
        if self.user_id is None: return
        await self._require_request(connection,event_id)
        principal=await connection.fetchval('SELECT principal FROM maple_slack_receipts.control_outcomes '
                                            'WHERE event_id=$1',event_id)
        if principal!=self.principal: raise ReceiptConflict('Slack control does not belong to this principal')

    async def _require_interaction(self,connection,event_id):
        if self.user_id is None: return
        raw=await connection.fetchval('SELECT o.raw_frame FROM maple_slack_receipts.interactions i '
            'JOIN maple_slack_receipts.observations o ON o.sequence=i.first_observation WHERE i.event_id=$1',event_id)
        if raw is None or not await self._interaction_belongs(connection,raw):
            raise ReceiptConflict('Slack interaction does not belong to this user')

    @classmethod
    async def open(cls,secret_path,*,team_id,bot_id,principal,allow_insecure_loopback_fixture=False,thread_scoped=False,queue_id=None):
        import asyncpg
        team_id,bot_id,principal=identifier(team_id),identifier(bot_id),canonical_principal(principal)
        if principal.startswith('slack:') and principal.split(':')[1]!=team_id:
            raise ValueError('Slack principal belongs to another workspace')
        if any(len(value)>256 for value in (team_id,bot_id,principal)):
            raise ValueError('Receipt identity is too long')
        try: boot_id=str(uuid.UUID(Path('/proc/sys/kernel/random/boot_id').read_text().strip()))
        except (OSError,ValueError): boot_id=str(uuid.uuid4())
        dsn=postgres_dsn(read_secret(secret_path),allow_insecure_loopback_fixture=allow_insecure_loopback_fixture)
        connection=await asyncpg.connect(dsn,timeout=10,command_timeout=15,
            server_settings={'application_name':'maple-slack-receipts','synchronous_commit':'on'})
        try:
            await _check_role(connection)
            if queue_id is not None:
                from .request_queue import check_queue
                await check_queue(connection, queue_id)
            try:
                for table in ('user_conversation_activity','user_preservation_goals'):
                    await connection.execute(f'SELECT conversation_key FROM maple_slack_receipts.{table} LIMIT 0')
            except asyncpg.UndefinedColumnError:
                raise ValueError('Slack conversation activity migration is required') from None
            if not await connection.fetchval('SELECT pg_try_advisory_lock($1::bigint)',_LOCK):
                raise BlockingIOError('Another Slack receipt owner is active')
            async with connection.transaction():
                await connection.execute("SET LOCAL synchronous_commit = 'on'")
                await connection.execute('INSERT INTO maple_slack_receipts.identity '
                    '(singleton,team_id,bot_id,principal) VALUES(true,$1,$2,$3) ON CONFLICT DO NOTHING',
                    team_id,bot_id,principal)
                bound=await connection.fetchrow('SELECT team_id,bot_id,principal FROM maple_slack_receipts.identity '
                                                'WHERE singleton=true')
                if bound is None or tuple(bound)!=(team_id,bot_id,principal):
                    raise ValueError('Receipt database belongs to another Slack principal or app')
                now=time.monotonic_ns()
                await connection.execute('INSERT INTO maple_slack_receipts.conversation_activity '
                    '(singleton,revision,boot_id,last_ns,goal_id,armed) VALUES(true,0,$1,$2,NULL,false) '
                    'ON CONFLICT DO NOTHING',boot_id,now)
                await connection.execute('UPDATE maple_slack_receipts.conversation_activity SET last_ns=$2,last_wall_ns=$3 '
                    'WHERE singleton=true AND boot_id=$1 AND last_ns>$2',boot_id,now,time.time_ns())
                await connection.execute("UPDATE maple_slack_receipts.requests SET state='uncertain' WHERE state='inflight' AND lease_until IS NULL")
                await connection.execute('INSERT INTO maple_slack_receipts.question_outcomes '
                    '(interaction_id,attempt,status,reason_raw) '
                    "SELECT event_id,attempt,'uncertain',CASE WHEN event_id LIKE 'interaction:view:%' THEN $1::bytea ELSE $2::bytea END "
                    "FROM maple_slack_receipts.interactions WHERE state IN ('inflight','uncertain') ON CONFLICT DO NOTHING",
                    UNCERTAIN_ANSWER.encode(),UNCERTAIN_MODAL.encode())
                await connection.execute("UPDATE maple_slack_receipts.interactions SET state='uncertain' WHERE state='inflight'")
                await connection.execute("UPDATE maple_slack_receipts.question_notice_delivery "
                                         "SET state='uncertain',retry_after_ns=0 WHERE state='inflight'")
                await connection.execute("UPDATE maple_slack_receipts.control_reply_delivery "
                                         "SET state='uncertain',retry_after_ns=0 WHERE state='inflight'")
            return cls(connection,team_id=team_id,bot_id=bot_id,principal=principal,boot_id=boot_id,thread_scoped=thread_scoped)
        except BaseException:
            await connection.close()
            raise

    @asynccontextmanager
    async def _operation(self, *, cancel_safe=False):
        async with self.lock:
            if self._closed or self.failed or self.connection is None:
                raise ReceiptUnavailable('Slack receipt store is unavailable')
            try:
                yield self.connection
            except (ReceiptConflict,StaleAttempt):
                raise
            except asyncio.CancelledError:
                if not cancel_safe or self.connection.is_closed() or self.connection.is_in_transaction():
                    self.failed=True
                raise
            except Exception:
                self.failed=True
                raise ReceiptUnavailable('PostgreSQL receipt operation was not confirmed') from None
            except BaseException:
                self.failed=True
                raise

    async def delivery_paused(self):
        async with self._operation() as connection:
            row=await connection.fetchrow('SELECT d.paused OR COALESCE(u.paused,false) AS paused '
                'FROM maple_slack_receipts.delivery_pause d LEFT JOIN maple_slack_receipts.user_delivery_pause u '
                'ON u.user_id=$1 WHERE d.singleton=true',self.user_id)
            if row is None: raise RuntimeError('Delivery pause state is unavailable')
            return row['paused']

    async def set_delivery_paused(self,paused):
        if type(paused) is not bool: raise ValueError('A boolean delivery pause is required')
        async with self._operation() as connection:
            changed=await connection.fetchval('UPDATE maple_slack_receipts.delivery_pause SET paused=$1 '
                                              'WHERE singleton=true RETURNING true',paused)
            if changed is not True: raise RuntimeError('Delivery pause state is unavailable')

    async def _record_activity(self,connection,user_id,conversation=None):
        now=time.monotonic_ns(); wall=time.time_ns(); goal=uuid.uuid4().hex
        await connection.execute('UPDATE maple_slack_receipts.conversation_activity '
            'SET revision=revision+1,boot_id=$1,last_ns=$2,last_wall_ns=$3,goal_id=$4,armed=false WHERE singleton=true',
            self.boot_id,now,wall,goal)
        await connection.execute('INSERT INTO maple_slack_receipts.user_conversation_activity '
            '(user_id,conversation_key,revision,boot_id,last_ns,last_wall_ns,goal_id,armed) '
            'VALUES($1,$2,1,$3,$4,$5,$6,false) ON CONFLICT(user_id,conversation_key) '
            'DO UPDATE SET revision=maple_slack_receipts.user_conversation_activity.revision+1, '
            'boot_id=EXCLUDED.boot_id,last_ns=EXCLUDED.last_ns,last_wall_ns=EXCLUDED.last_wall_ns,goal_id=EXCLUDED.goal_id,armed=false',
            user_id,conversation.storage_key if conversation is not None else '',self.boot_id,now,wall,goal)

    async def ingest(self,raw,*,team_id,bot_id):
        if (team_id,bot_id)!=(self.team_id,self.bot_id):
            raise ValueError('Receipt identity does not match the configured Slack app')
        request=extract(raw,team_id=team_id,bot_id=bot_id)
        interaction=extract_interaction(raw,team_id=team_id,bot_id=bot_id)
        selected=request or interaction
        digest=payload_digest(raw) if selected else None
        conflict=False
        async with self._operation() as connection:
            async with connection.transaction():
                observation=await connection.fetchval('INSERT INTO maple_slack_receipts.observations(event_id,raw_frame) '
                    'VALUES($1,$2) RETURNING sequence',selected.event_id if selected else None,raw)
                if request:
                    old=await connection.fetchval('SELECT payload_sha256 FROM maple_slack_receipts.requests '
                                                  'WHERE event_id=$1',request.event_id)
                    if old is not None:
                        conflict=old!=digest
                    elif request.message_ts is not None:
                        recovered=history_event_id(request.channel_id,request.message_ts)
                        if request.event_id!=recovered and await connection.fetchval(
                                'SELECT EXISTS(SELECT 1 FROM maple_slack_receipts.requests WHERE event_id=$1)',recovered):
                            # Slack can redeliver the event after history already recovered it.
                            request=None
                if request:
                    if old is None:
                        await connection.execute('INSERT INTO maple_slack_receipts.requests '
                            '(event_id,payload_sha256,first_observation,state) VALUES($1,$2,$3,\'received\')',
                            request.event_id,digest,observation)
                        await self._assign_message_id(connection,request)
                        conversation=(SlackConversation(request.channel_id,request.thread_ts)
                                      if self.thread_scoped and request.thread_ts is not None else None)
                        await self._record_activity(connection,request.user_id,conversation)
                elif interaction:
                    old=await connection.fetchval('SELECT payload_sha256 FROM maple_slack_receipts.interactions '
                                                  'WHERE event_id=$1',interaction.event_id)
                    if old is not None: conflict=old!=digest
                    else:
                        await connection.execute('INSERT INTO maple_slack_receipts.interactions '
                            '(event_id,payload_sha256,first_observation,state) VALUES($1,$2,$3,\'received\')',
                            interaction.event_id,digest,observation)
                        conversation=(await self._interaction_conversation(connection,interaction)
                                      if self.thread_scoped else None)
                        await self._record_activity(connection,interaction.user_id,conversation)
            if conflict: raise ReceiptConflict('Slack event ID was reused with different content')
        return request

    async def received_page(self,*,after=0,limit=100):
        """Read a bounded page of messages awaiting submission."""
        if type(after) is not int or not 0<=after<2**63 or type(limit) is not int or not 1<=limit<=1000:
            raise ValueError('A bounded receipt page is required')
        async with self._operation() as connection:
            result=[]; cursor=after; batch=limit if self.user_id is None else max(100,limit)
            while len(result)<limit:
                rows=await connection.fetch('SELECT r.sequence,r.event_id,o.raw_frame FROM maple_slack_receipts.requests r '
                    'JOIN maple_slack_receipts.observations o ON o.sequence=r.first_observation '
                    "WHERE r.state='received' AND r.sequence>$1 ORDER BY r.sequence LIMIT $2",cursor,batch)
                for row in rows:
                    if self._belongs(row['raw_frame']):
                        result.append((row['sequence'],row['event_id'],bytes(row['raw_frame'])))
                        if len(result)==limit: break
                if len(rows)<batch or len(result)==limit: break
                cursor=rows[-1]['sequence']
            return result

    async def resume_page(self,*,after=0,limit=100):
        """Read retained senders so their reply pipelines can restart."""
        if self.user_id is not None or type(after) is not int or not 0<=after<2**63 or type(limit) is not int or not 1<=limit<=1000:
            raise ValueError('A bounded intake-owner page is required')
        async with self._operation() as connection:
            # Migrated IDs can start above one. Select one actual receipt per
            # sender before paging, without loading each historical raw frame.
            rows=await connection.fetch('SELECT r.sequence,r.event_id,o.raw_frame FROM ('
                'SELECT DISTINCT ON (user_id) event_id FROM maple_slack_receipts.message_ids '
                'ORDER BY user_id,user_sequence) m JOIN maple_slack_receipts.requests r USING(event_id) '
                'JOIN maple_slack_receipts.observations o ON o.sequence=r.first_observation '
                'WHERE r.sequence>$1 ORDER BY r.sequence LIMIT $2',after,limit)
            return [(row['sequence'],row['event_id'],bytes(row['raw_frame'])) for row in rows]

    async def is_received(self,event_id):
        identifier(event_id)
        async with self._operation() as connection:
            await self._require_request(connection,event_id)
            return bool(await connection.fetchval("SELECT 1 FROM maple_slack_receipts.requests "
                                                   "WHERE event_id=$1 AND state='received'",event_id))

    async def pending_interactions(self,*,after=0,limit=100):
        if type(after) is not int or not 0<=after<2**63 or type(limit) is not int or not 1<=limit<=1000:
            raise ValueError('A bounded interaction page is required')
        async with self._operation() as connection:
            result=[]; cursor=after; batch=limit if self.user_id is None else max(100,limit)
            while len(result)<limit:
                rows=await connection.fetch('SELECT i.sequence,i.event_id,i.state,i.attempt,o.raw_frame '
                    'FROM maple_slack_receipts.interactions i '
                    'JOIN maple_slack_receipts.observations o ON o.sequence=i.first_observation '
                    "WHERE i.sequence>$1 AND i.state IN ('received','uncertain') ORDER BY i.sequence LIMIT $2",cursor,batch)
                for row in rows:
                    if await self._interaction_belongs(connection,row['raw_frame']):
                        result.append((row['sequence'],row['event_id'],row['state'],row['attempt'],bytes(row['raw_frame'])))
                        if len(result)==limit: break
                if len(rows)<batch or len(result)==limit: break
                cursor=rows[-1]['sequence']
            return result

    async def begin_interaction(self,event_id):
        identifier(event_id)
        async with self._operation() as connection:
            await self._require_interaction(connection,event_id)
            attempt=await connection.fetchval("UPDATE maple_slack_receipts.interactions SET state='inflight', "
                "attempt=attempt+1 WHERE event_id=$1 AND state='received' RETURNING attempt",event_id)
            if attempt is None: raise StaleAttempt('No unattempted interaction is available')
            return attempt

    async def finish_interaction(self,event_id,attempt,*,confirmed):
        identifier(event_id)
        if type(attempt) is not int or attempt<1 or type(confirmed) is not bool:
            raise ValueError('A valid interaction attempt and outcome are required')
        state='confirmed' if confirmed else 'uncertain'
        async with self._operation() as connection:
            await self._require_interaction(connection,event_id)
            changed=await connection.fetchval("UPDATE maple_slack_receipts.interactions SET state=$1 "
                "WHERE event_id=$2 AND state='inflight' AND attempt=$3 RETURNING true",state,event_id,attempt)
            if not changed: raise StaleAttempt('Interaction attempt is no longer current')

    async def finish_question_outcome(self,event_id,attempt,*,status,reason):
        identifier(event_id); question_outcome(event_id,attempt,status,reason)
        if status=='uncertain': raise ValueError('Use the uncertain outcome operation')
        async with self._operation() as connection:
            await self._require_interaction(connection,event_id)
            async with connection.transaction():
                changed=await connection.fetchval("UPDATE maple_slack_receipts.interactions SET state='confirmed' "
                    "WHERE event_id=$1 AND state='inflight' AND attempt=$2 RETURNING true",event_id,attempt)
                if not changed: raise StaleAttempt('Interaction attempt is no longer current')
                await connection.execute('INSERT INTO maple_slack_receipts.question_outcomes '
                    '(interaction_id,attempt,status,reason_raw) VALUES($1,$2,$3,$4)',event_id,attempt,status,reason.encode('utf-8'))

    async def uncertain_question_outcome(self,event_id,attempt,*,reason):
        identifier(event_id); question_outcome(event_id,attempt,'uncertain',reason)
        async with self._operation() as connection:
            await self._require_interaction(connection,event_id)
            async with connection.transaction():
                changed=await connection.fetchval("UPDATE maple_slack_receipts.interactions SET state='uncertain' "
                    "WHERE event_id=$1 AND state='inflight' AND attempt=$2 RETURNING true",event_id,attempt)
                if not changed: raise StaleAttempt('Interaction attempt is no longer current')
                await connection.execute('INSERT INTO maple_slack_receipts.question_outcomes '
                    '(interaction_id,attempt,status,reason_raw) VALUES($1,$2,$3,$4)',event_id,attempt,'uncertain',reason.encode('utf-8'))

    async def question_outcome(self,event_id):
        identifier(event_id)
        async with self._operation() as connection:
            await self._require_interaction(connection,event_id)
            row=await connection.fetchrow('SELECT interaction_id,attempt,status,reason_raw FROM '
                                          'maple_slack_receipts.question_outcomes WHERE interaction_id=$1',event_id)
            return ({'interaction_id':row['interaction_id'],'attempt':row['attempt'],'status':row['status'],
                     'reason':bytes(row['reason_raw']).decode('utf-8')} if row is not None else None)

    async def pending_question_notices(self,*,after=0,limit=100):
        if type(after) is not int or not 0<=after<2**63 or type(limit) is not int or not 1<=limit<=1000:
            raise ValueError('A bounded question notice page is required')
        async with self._operation() as connection:
            result=[]; cursor=after; batch=limit if self.user_id is None else max(100,limit); now=time.time_ns()
            while len(result)<limit:
                rows=await connection.fetch('SELECT i.sequence,q.interaction_id,q.attempt,q.status,q.reason_raw,o.raw_frame '
                    'FROM maple_slack_receipts.question_outcomes q JOIN maple_slack_receipts.interactions i '
                    'ON i.event_id=q.interaction_id JOIN maple_slack_receipts.observations o ON o.sequence=i.first_observation '
                    'LEFT JOIN maple_slack_receipts.question_notice_delivery d ON d.interaction_id=q.interaction_id '
                    'WHERE i.sequence>$1 AND NOT EXISTS (SELECT 1 FROM maple_slack_receipts.local_git_recoveries r '
                    "WHERE r.interaction_id=q.interaction_id) AND (d.interaction_id IS NULL OR (d.state IN ('pending','uncertain') "
                    'AND d.retry_after_ns<=$2)) ORDER BY i.sequence LIMIT $3',cursor,now,batch)
                for row in rows:
                    if await self._interaction_belongs(connection,row['raw_frame']):
                        result.append({'sequence':row['sequence'],'interaction_id':row['interaction_id'],
                            'attempt':row['attempt'],'status':row['status'],
                            'reason':bytes(row['reason_raw']).decode('utf-8'),'raw_frame':bytes(row['raw_frame'])})
                        if len(result)==limit: break
                if len(rows)<batch or len(result)==limit: break
                cursor=rows[-1]['sequence']
            return result

    async def begin_question_notice(self,event_id):
        identifier(event_id)
        async with self._operation() as connection:
            await self._require_interaction(connection,event_id)
            async with connection.transaction():
                await connection.execute("INSERT INTO maple_slack_receipts.question_notice_delivery(interaction_id,state) "
                    "VALUES($1,'pending') ON CONFLICT DO NOTHING",event_id)
                attempt=await connection.fetchval("UPDATE maple_slack_receipts.question_notice_delivery "
                    "SET state='inflight',attempt=attempt+1 WHERE interaction_id=$1 "
                    "AND state IN ('pending','uncertain') AND NOT EXISTS "
                    '(SELECT 1 FROM maple_slack_receipts.local_git_recoveries r WHERE r.interaction_id=$1) '
                    'RETURNING attempt',event_id)
                if attempt is None: raise StaleAttempt('No retryable question notice is available')
                return attempt

    async def finish_question_notice(self,event_id,attempt,result):
        identifier(event_id); state,raw=question_notice_outcome(event_id,attempt,result)
        async with self._operation() as connection:
            await self._require_interaction(connection,event_id)
            changed=await connection.fetchval("UPDATE maple_slack_receipts.question_notice_delivery SET state=$1,outcome=$2 "
                "WHERE interaction_id=$3 AND state='inflight' AND attempt=$4 AND outcome IS NULL RETURNING true",
                state,raw,event_id,attempt)
            if not changed: raise StaleAttempt('Question notice attempt is no longer current')

    async def uncertain_question_notice(self,event_id,attempt,*,retry_delay=5):
        identifier(event_id)
        if type(retry_delay) is not int or not 0<=retry_delay<=300: raise ValueError('Invalid retry delay')
        async with self._operation() as connection:
            await self._require_interaction(connection,event_id)
            changed=await connection.fetchval("UPDATE maple_slack_receipts.question_notice_delivery "
                "SET state='uncertain',retry_after_ns=$1 WHERE interaction_id=$2 "
                "AND state='inflight' AND attempt=$3 RETURNING true",time.time_ns()+retry_delay*1_000_000_000,event_id,attempt)
            if not changed: raise StaleAttempt('Question notice attempt is no longer current')

    async def defer_interaction(self,event_id,attempt):
        identifier(event_id)
        if (not event_id.startswith('interaction:view:') or type(attempt) is not int or attempt<1):
            raise ValueError('A valid view submission attempt is required')
        async with self._operation() as connection:
            await self._require_interaction(connection,event_id)
            changed=await connection.fetchval("UPDATE maple_slack_receipts.interactions SET state='received' "
                "WHERE event_id=$1 AND state='inflight' AND attempt=$2 RETURNING true",event_id,attempt)
            if not changed: raise StaleAttempt('Interaction attempt is no longer current')

    async def reconcile_interaction(self,event_id,attempt):
        identifier(event_id)
        if type(attempt) is not int or attempt<1: raise ValueError('A valid interaction attempt is required')
        async with self._operation() as connection:
            await self._require_interaction(connection,event_id)
            changed=await connection.fetchval("UPDATE maple_slack_receipts.interactions SET state='confirmed' "
                "WHERE event_id=$1 AND state='uncertain' AND attempt=$2 RETURNING true",event_id,attempt)
            if not changed: raise StaleAttempt('Interaction attempt is no longer uncertain')

    async def confirm_interaction_view(self,event_id,attempt,*,view_id,worker_event_id,principal,user_id,team_id,bot_id,
                                       channel,thread_ts,message_ts,request_id,view_sha256):
        identifier(event_id)
        if (type(attempt) is not int or attempt<1 or principal!=self.principal
                or (team_id,bot_id)!=(self.team_id,self.bot_id)
                or (self.user_id is not None and user_id!=self.user_id)
                or self.conversation is not None
                and (channel,thread_ts)!=(self.conversation.channel_id,self.conversation.thread_ts)):
            raise ValueError('A matching identity and interaction attempt are required')
        async with self._operation() as connection:
            await self._require_interaction(connection,event_id)
            row=await connection.fetchrow('SELECT i.state,i.attempt,o.raw_frame FROM maple_slack_receipts.interactions i '
                'JOIN maple_slack_receipts.observations o ON o.sequence=i.first_observation WHERE i.event_id=$1',event_id)
            if row is None or (row['state'],row['attempt'])!=('inflight',attempt):
                raise StaleAttempt('Interaction attempt is no longer current')
            raw=bytes(row['raw_frame'])
        question_view_source(raw,interaction_id=event_id,view_id=view_id,worker_event_id=worker_event_id,
            principal=principal,user_id=user_id,team_id=team_id,bot_id=bot_id,channel=channel,
            thread_ts=thread_ts,message_ts=message_ts,request_id=request_id,view_sha256=view_sha256)
        async with self._operation() as connection:
            await self._require_interaction(connection,event_id)
            async with connection.transaction():
                changed=await connection.fetchval("UPDATE maple_slack_receipts.interactions SET state='confirmed' "
                    "WHERE event_id=$1 AND state='inflight' AND attempt=$2 RETURNING true",event_id,attempt)
                if not changed: raise StaleAttempt('Interaction attempt is no longer current')
                await connection.execute('INSERT INTO maple_slack_receipts.question_views '
                    '(view_id,interaction_id,worker_event_id,principal,user_id,channel,thread_ts,message_ts,request_id,view_sha256) '
                    'VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)',view_id,event_id,worker_event_id,principal,user_id,
                    channel,thread_ts,message_ts,request_id,view_sha256)

    async def question_view(self,view_id):
        if not isinstance(view_id,str) or not re.fullmatch(r'V[A-Z0-9]{1,31}',view_id):
            raise ValueError('A view ID is required')
        async with self._operation() as connection:
            row=await connection.fetchrow('SELECT view_id,interaction_id,worker_event_id,principal,user_id,channel,'
                'thread_ts,message_ts,request_id,view_sha256 FROM maple_slack_receipts.question_views WHERE view_id=$1',view_id)
            if row is not None and (self.user_id is not None and (row['principal'],row['user_id'])!=(self.principal,self.user_id)
                    or self.conversation is not None and (row['channel'],row['thread_ts'])
                    !=(self.conversation.channel_id,self.conversation.thread_ts)):
                raise ReceiptConflict('Slack question view belongs to another scope')
            return dict(row) if row is not None else None

    async def pending(self, *, max_attempts=None):
        async for page in self.pending_pages(max_attempts=max_attempts):
            return page
        return []

    async def pending_pages(self, *, max_attempts=None):
        """Release the database between bounded pages, even when admission stalls."""
        after = 0
        while True:
            async with self._operation() as connection:
                rows = await connection.fetch("""
                    SELECT r.sequence,r.event_id,o.raw_frame FROM maple_slack_receipts.requests r
                    JOIN maple_slack_receipts.observations o ON o.sequence=r.first_observation
                    WHERE r.state IN ('received','uncertain') AND ($1::int IS NULL OR r.attempt < $1)
                      AND r.sequence>$2 AND NOT EXISTS (
                        SELECT FROM maple_slack_receipts.actions a
                        WHERE a.source=r.event_id AND a.kind='subscription_limit')
                      AND NOT EXISTS (SELECT FROM maple_slack_receipts.native_queue_inputs q
                        WHERE q.event_id=r.event_id AND q.attempt=r.attempt AND NOT q.refused)
                    ORDER BY r.sequence LIMIT 100
                """, max_attempts, after)
            found = [(row['event_id'],bytes(row['raw_frame'])) for row in rows if self._belongs(row['raw_frame'])]
            if found:
                yield found
            if len(rows) < 100:
                return
            after = rows[-1]['sequence']

    async def pending_user_chat(self):
        """Iterate one verified Slack user's pending receipts in bounded pages."""
        if self.user_id is None:
            raise ValueError('A verified Slack user scope is required')
        after=0
        while True:
            async with self._operation() as connection:
                rows=await connection.fetch(
                    """SELECT r.sequence,r.event_id,o.raw_frame
                       FROM maple_slack_receipts.requests r
                       JOIN maple_slack_receipts.observations o ON o.sequence=r.first_observation
                       JOIN maple_slack_receipts.message_ids m ON m.event_id=r.event_id
                       WHERE m.user_id=$1 AND r.sequence>$2 AND r.state IN ('received','uncertain')
                         AND NOT EXISTS (SELECT 1 FROM maple_slack_receipts.native_queue_inputs q
                            WHERE q.event_id=r.event_id AND q.attempt=r.attempt AND NOT q.refused)
                       ORDER BY r.sequence LIMIT 100""",self.user_id,after)
            if not rows:
                return
            for row in rows:
                if self._belongs(row['raw_frame']):
                    yield row['event_id'],bytes(row['raw_frame'])
            after=rows[-1]['sequence']

    async def retained_request(self,event_id):
        """Read the scoped original frame and current receipt state."""
        identifier(event_id)
        async with self._operation() as connection:
            row=await connection.fetchrow('SELECT r.state,o.raw_frame FROM maple_slack_receipts.requests r '
                'JOIN maple_slack_receipts.observations o ON o.sequence=r.first_observation WHERE r.event_id=$1',event_id)
            if row is None or not self._belongs(row['raw_frame']):
                raise ReceiptConflict('Slack receipt is unavailable to this user')
            return {'state':row['state'],'raw_frame':bytes(row['raw_frame'])}

    async def retained_requests(self,event_ids):
        """Read available original frames only within this verified user scope."""
        if self.user_id is None or not isinstance(event_ids,(list,tuple)):
            raise ValueError('A scoped list of Slack event IDs is required')
        ids=list(dict.fromkeys(event_ids))
        for event_id in ids: identifier(event_id)
        async with self._operation(cancel_safe=True) as connection:
            rows=await connection.fetch('SELECT r.event_id,o.raw_frame FROM maple_slack_receipts.requests r '
                'JOIN maple_slack_receipts.observations o ON o.sequence=r.first_observation '
                'WHERE r.event_id=ANY($1::text[])',ids)
            return {row['event_id']:bytes(row['raw_frame']) for row in rows if self._belongs(row['raw_frame'])}

    async def retained_thread_root(self,channel,thread_ts):
        """Find a confirmed thread root within this verified user's receipts."""
        if self.user_id is None:
            raise ValueError('A scoped Slack user is required')
        channel,thread_ts=identifier(channel),identifier(thread_ts)
        if self.conversation is not None and (channel,thread_ts)!=(self.conversation.channel_id,self.conversation.thread_ts):
            raise ReceiptConflict('Slack root does not belong to this scope')
        root=None
        async with self._operation(cancel_safe=True) as connection:
            async with connection.transaction(readonly=True):
                rows=connection.cursor('SELECT r.event_id,o.raw_frame FROM maple_slack_receipts.requests r '
                    'JOIN maple_slack_receipts.observations o ON o.sequence=r.first_observation '
                    "WHERE r.state='confirmed' AND position($1::bytea in o.raw_frame)>0",thread_ts.encode(),prefetch=32)
                async for row in rows:
                    request=extract(bytes(row['raw_frame']),team_id=self.team_id,bot_id=self.bot_id)
                    if (request is None or request.user_id!=self.user_id or request.channel_id!=channel
                            or request.message_ts!=thread_ts or request.thread_ts!=thread_ts):
                        continue
                    if request.event_id!=row['event_id']:
                        raise ReceiptConflict('Retained Slack thread root has conflicting provenance')
                    if root is not None:
                        raise ReceiptConflict('Multiple retained Slack thread roots match')
                    root={'event_id':row['event_id'],'text':request.text}
        return root

    async def message_id(self,event_id):
        """Look up the immutable identifier assigned when the request arrived."""
        identifier(event_id)
        async with self._operation() as connection:
            await self._require_request(connection,event_id)
            row=await connection.fetchrow('SELECT user_sequence,legacy FROM maple_slack_receipts.message_ids WHERE event_id=$1',event_id)
            if row is None: raise ValueError('Retained Slack message ID is required')
            return message_identifier(row['user_sequence'],legacy=row['legacy'])

    async def event_for_message_id(self,message_id):
        """Resolve a private short ID only within the verified Slack user scope."""
        if (self.user_id is None or not isinstance(message_id,str)
                or not re.fullmatch(r'u-[0-9]{4,19}',message_id) or not 0<int(message_id[2:])<2**63):
            raise ReceiptConflict('A scoped Slack message ID is required')
        async with self._operation() as connection:
            row=await connection.fetchrow('SELECT event_id,user_sequence,legacy FROM maple_slack_receipts.message_ids '
                'WHERE user_id=$1 AND user_sequence=$2',self.user_id,int(message_id[2:]))
            if row is None or message_identifier(row['user_sequence'],legacy=row['legacy'])!=message_id:
                raise ReceiptConflict('Slack message ID is unavailable to this user')
            await self._require_request(connection,row['event_id'])
            return row['event_id']

    async def bind_sandbox_input(self,observation_id,origin_event_id,*,principal,turn_id,thread_id,payload_sha256):
        """Bind a retained sandbox claim to this user's confirmed request."""
        from .worker_events import _observation_id
        if (self.user_id is None or principal!=self.principal
                or not all(_observation_id(value) for value in (observation_id,origin_event_id,principal,turn_id,thread_id))
                or not isinstance(payload_sha256,str) or re.fullmatch(r'[0-9a-f]{64}',payload_sha256) is None):
            raise ValueError('A scoped sandbox input claim is required')
        async with self._operation() as connection:
            await self._require_request(connection,origin_event_id)
            async with connection.transaction():
                state=await connection.fetchval('SELECT state FROM maple_slack_receipts.requests WHERE event_id=$1',origin_event_id)
                if state!='confirmed' or (not await connection.fetchval(
                        'SELECT EXISTS(SELECT 1 FROM maple_slack_receipts.turn_bindings WHERE event_id=$1 AND principal=$2)',
                        origin_event_id,principal)):
                    raise ReceiptConflict('The original user request has no confirmed worker binding')
                await connection.execute('INSERT INTO maple_slack_receipts.sandbox_inputs '
                    '(observation_id,origin_event_id,principal,turn_id,thread_id,payload_sha256) '
                    'VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING',
                    observation_id,origin_event_id,principal,turn_id,thread_id,payload_sha256)
                row=await connection.fetchrow('SELECT origin_event_id,principal,turn_id,thread_id,payload_sha256 '
                    'FROM maple_slack_receipts.sandbox_inputs WHERE principal=$1 AND observation_id=$2',
                    principal,observation_id)
                if row is None or tuple(row)!=(origin_event_id,principal,turn_id,thread_id,payload_sha256):
                    raise ReceiptConflict('Sandbox observation has conflicting content or ownership')

    async def _assign_message_id(self,connection,request):
        # The exclusive receipt owner serializes insertion and allocation.
        await connection.execute('INSERT INTO maple_slack_receipts.message_ids(event_id,user_id,user_sequence) '
            'SELECT $1,$2,COALESCE(MAX(user_sequence),0)+1 FROM maple_slack_receipts.message_ids WHERE user_id=$2',
            request.event_id,request.user_id)

    async def known_message_ids(self,event_id,candidates):
        """Find candidate IDs previously assigned to this message's user."""
        if not candidates: return set()
        async with self._operation() as connection:
            await self._require_request(connection,event_id)
            user=await connection.fetchval('SELECT user_id FROM maple_slack_receipts.message_ids WHERE event_id=$1',event_id)
            if user is None: raise ValueError('Retained Slack message ID is required')
            rows=await connection.fetch('SELECT user_sequence,legacy FROM maple_slack_receipts.message_ids '
                'WHERE user_id=$1 AND user_sequence=ANY($2::bigint[])',user,[int(value[2:]) for value in candidates])
            return {message_identifier(row['user_sequence'],legacy=row['legacy']) for row in rows} & set(candidates)

    async def has_unconfirmed_submission(self):
        """An accepted worker input can precede its retained turn binding."""
        async with self._operation() as connection:
            if self.user_id is not None:
                rows=await connection.fetch('SELECT o.raw_frame FROM maple_slack_receipts.requests r '
                    'JOIN maple_slack_receipts.observations o ON o.sequence=r.first_observation '
                    "WHERE r.state IN ('inflight','uncertain')")
                return any(self._belongs(row['raw_frame']) for row in rows)
            return await connection.fetchval("SELECT EXISTS(SELECT 1 FROM maple_slack_receipts.requests "
                                             "WHERE state IN ('inflight','uncertain'))")

    async def begin(self,event_id,*,include_previous=False,max_attempts=None,leased=False):
        identifier(event_id)
        if (type(include_previous) is not bool
                or max_attempts is not None and (type(max_attempts) is not int or max_attempts<1)):
            raise ValueError('Invalid receipt admission options')
        async with self._operation() as connection:
            await self._require_request(connection,event_id)
            async with connection.transaction():
                row=await connection.fetchrow("SELECT r.state,r.attempt FROM maple_slack_receipts.requests r "
                    "WHERE r.event_id=$1 AND r.state IN ('received','uncertain') AND NOT EXISTS "
                    "(SELECT 1 FROM maple_slack_receipts.native_queue_inputs q "
                    "WHERE q.event_id=r.event_id AND q.attempt=r.attempt AND NOT q.refused) FOR UPDATE",event_id)
                if row is None: raise StaleAttempt('No retryable Slack request is available')
                previous=row['state']
                if max_attempts is not None and row['attempt']>=max_attempts:
                    raise RetryExhausted('Slack request retry limit reached')
                attempt=await connection.fetchval("UPDATE maple_slack_receipts.requests SET state='inflight', "
                    "lease_until=CASE WHEN $2 THEN now()+interval '90 seconds' END, "
                    "attempt=attempt+1 WHERE event_id=$1 AND state IN ('received','uncertain') RETURNING attempt",event_id,leased)
                if attempt is None: raise StaleAttempt('No retryable Slack request is available')
                return (attempt,previous) if include_previous else attempt

    async def confirm(self,event_id,attempt,*,leased=False):
        identifier(event_id)
        if type(attempt) is not int or attempt<=0: raise StaleAttempt('Slack request attempt is invalid')
        async with self._operation() as connection:
            await self._require_request(connection,event_id)
            changed=await connection.fetchval("UPDATE maple_slack_receipts.requests SET state='confirmed',lease_until=NULL "
                "WHERE event_id=$1 AND state IN ('inflight','uncertain') AND attempt=$2 "
                "AND (NOT $3 OR (state='inflight' AND lease_until>now())) RETURNING true",event_id,attempt,leased)
            if not changed: raise StaleAttempt('Slack request attempt is no longer current')

    async def uncertain(self,event_id,attempt):
        identifier(event_id)
        if type(attempt) is not int or attempt<=0: raise StaleAttempt('Slack request attempt is invalid')
        async with self._operation() as connection:
            await self._require_request(connection,event_id)
            changed=await connection.fetchval("UPDATE maple_slack_receipts.requests SET state='uncertain', "
                "failure_due=CASE WHEN lease_until IS NOT NULL AND attempt >= $3 THEN now() END, lease_until=NULL "
                "WHERE event_id=$1 AND state='inflight' AND attempt=$2 RETURNING true",
                event_id,attempt,SLACK_DELIVERY_ATTEMPTS)
            if not changed: raise StaleAttempt('Slack request attempt is no longer current')

    async def defer(self,event_id,attempt,*,previous_state=None):
        """Restore the prior state after a confirmed refusal, or remain conservative."""
        identifier(event_id)
        if type(attempt) is not int or attempt<=0: raise StaleAttempt('Slack request attempt is invalid')
        if previous_state not in (None,'received','uncertain'): raise ValueError('Invalid prior receipt state')
        async with self._operation() as connection:
            await self._require_request(connection,event_id)
            changed=await connection.fetchval("UPDATE maple_slack_receipts.requests SET state= "
                "COALESCE($3::text,CASE WHEN attempt=1 THEN 'received' ELSE 'uncertain' END) "
                "WHERE event_id=$1 AND state='inflight' AND attempt=$2 RETURNING true",event_id,attempt,previous_state)
            if not changed: raise StaleAttempt('Slack request attempt is no longer current')

    async def confirm_control(self,event_id,attempt,*,principal,operation,correlation,status,result):
        """Atomically confirm a control and retain its observed result."""
        identifier(event_id)
        if principal!=self.principal: raise ValueError('Control principal differs from the configured owner')
        raw=control_outcome(event_id,attempt,principal=principal,operation=operation,correlation=correlation,
                            status=status,result=result)
        async with self._operation() as connection:
            await self._require_request(connection,event_id)
            async with connection.transaction():
                changed=await connection.fetchval("UPDATE maple_slack_receipts.requests SET state='confirmed' "
                    "WHERE event_id=$1 AND state='inflight' AND attempt=$2 RETURNING true",event_id,attempt)
                if not changed: raise StaleAttempt('Slack request attempt is no longer current')
                await connection.execute('INSERT INTO maple_slack_receipts.control_outcomes '
                    '(event_id,attempt,principal,operation,correlation,status,result_raw) VALUES($1,$2,$3,$4,$5,$6,$7)',
                    event_id,attempt,principal,operation,correlation,status,raw)

    def _control_scope(self,start):
        if self.user_id is None:
            return '',()
        filter_sql=f' AND c.principal=${start}'
        params=(self.principal,)
        frame="convert_from(o.raw_frame,'UTF8')::jsonb"
        if self.unthreaded_only:
            filter_sql+=f" AND {frame}->>'type'='slash_commands'"
        if self.conversation is not None:
            filter_sql+=(f" AND {frame}->>'type'='events_api'"
                f" AND {frame}#>>'{{payload,event,channel}}'=${start+1}"
                f" AND COALESCE(NULLIF({frame}#>>'{{payload,event,thread_ts}}',''),"
                f"{frame}#>>'{{payload,event,ts}}')=${start+2}")
            params+=(self.conversation.channel_id,self.conversation.thread_ts)
        return filter_sql,params

    async def control_outcomes(self,*,after=0,limit=100):
        """Read retained outcomes and source frames in outcome-commit order."""
        if type(after) is not int or not 0<=after<2**63 or type(limit) is not int or not 1<=limit<=1000:
            raise ValueError('A bounded control outcome page is required')
        async with self._operation() as connection:
            scope,scope_params=self._control_scope(3)
            params=(after,limit,*scope_params)
            rows=await connection.fetch('SELECT c.sequence,c.event_id,c.attempt,c.principal,c.operation,c.correlation,'
                'c.status,c.result_raw,o.raw_frame FROM maple_slack_receipts.control_outcomes c '
                'JOIN maple_slack_receipts.requests r ON r.event_id=c.event_id '
                'JOIN maple_slack_receipts.observations o ON o.sequence=r.first_observation '
                'WHERE c.sequence>$1'+scope+' ORDER BY c.sequence LIMIT $2',*params)
            if any(not self._belongs(row['raw_frame']) for row in rows):
                raise ReceiptConflict('Slack control belongs to another user')
            return [{**dict(row),'result_raw':bytes(row['result_raw']),'raw_frame':bytes(row['raw_frame'])} for row in rows]

    async def pending_control_replies(self,*,after=0,limit=100):
        if type(after) is not int or not 0<=after<2**63 or type(limit) is not int or not 1<=limit<=1000:
            raise ValueError('A bounded control reply page is required')
        async with self._operation() as connection:
            scope,scope_params=self._control_scope(4)
            params=(after,time.time_ns(),limit,*scope_params)
            rows=await connection.fetch('SELECT c.sequence,c.event_id,c.attempt,c.principal,c.operation,c.correlation,'
                'c.status,c.result_raw,o.raw_frame FROM maple_slack_receipts.control_outcomes c '
                'JOIN maple_slack_receipts.requests r ON r.event_id=c.event_id '
                'JOIN maple_slack_receipts.observations o ON o.sequence=r.first_observation '
                'LEFT JOIN maple_slack_receipts.control_reply_delivery d ON d.event_id=c.event_id '
                "WHERE c.sequence>$1 AND (d.event_id IS NULL OR (d.state IN ('pending','uncertain') AND d.retry_after_ns<=$2)) "
                +scope+' ORDER BY c.sequence LIMIT $3',*params)
            if any(not self._belongs(row['raw_frame']) for row in rows):
                raise ReceiptConflict('Slack control belongs to another user')
            return [{**dict(row),'result_raw':bytes(row['result_raw']),'raw_frame':bytes(row['raw_frame'])} for row in rows]

    async def begin_control_reply(self,event_id):
        identifier(event_id)
        async with self._operation() as connection:
            await self._require_control(connection,event_id)
            async with connection.transaction():
                await connection.execute("INSERT INTO maple_slack_receipts.control_reply_delivery(event_id,state) "
                                         "VALUES($1,'pending') ON CONFLICT DO NOTHING",event_id)
                attempt=await connection.fetchval("UPDATE maple_slack_receipts.control_reply_delivery "
                    "SET state='inflight',attempt=attempt+1 WHERE event_id=$1 "
                    "AND state IN ('pending','uncertain') RETURNING attempt",event_id)
                if attempt is None: raise StaleAttempt('No retryable control reply is available')
                return attempt

    async def finish_control_reply(self,event_id,attempt,result):
        identifier(event_id)
        state,raw=control_reply_outcome(event_id,attempt,result)
        async with self._operation() as connection:
            await self._require_control(connection,event_id)
            changed=await connection.fetchval("UPDATE maple_slack_receipts.control_reply_delivery SET state=$1,outcome=$2 "
                "WHERE event_id=$3 AND state='inflight' AND attempt=$4 AND outcome IS NULL RETURNING true",
                state,raw,event_id,attempt)
            if not changed: raise StaleAttempt('Control reply attempt is no longer current')

    async def uncertain_control_reply(self,event_id,attempt,*,retry_delay=5):
        identifier(event_id)
        if type(attempt) is not int or attempt<1 or type(retry_delay) is not int or not 0<=retry_delay<=300:
            raise ValueError('Invalid retry attempt or delay')
        async with self._operation() as connection:
            await self._require_control(connection,event_id)
            changed=await connection.fetchval("UPDATE maple_slack_receipts.control_reply_delivery "
                "SET state='uncertain',retry_after_ns=$1 WHERE event_id=$2 AND state='inflight' "
                "AND attempt=$3 RETURNING true",time.time_ns()+retry_delay*1_000_000_000,event_id,attempt)
            if not changed: raise StaleAttempt('Control reply attempt is no longer current')

    async def retain_native_queue(self,event_id,attempt,*,thread_id,correlation):
        """Retain the admission before releasing input to the native queue."""
        from .worker_events import _observation_id
        identifier(event_id)
        if (self.user_id is None or type(attempt) is not int or attempt<1
                or not _observation_id(thread_id) or not isinstance(correlation,str)
                or re.fullmatch(r'queued:[0-9a-f]{32}',correlation) is None):
            raise ValueError('A scoped native queue admission is required')
        async with self._operation() as connection:
            await self._require_request(connection,event_id)
            retained=await connection.fetchval('''INSERT INTO maple_slack_receipts.native_queue_inputs
                (event_id,attempt,correlation,principal,thread_id)
                SELECT event_id,attempt,$3,$4,$5 FROM maple_slack_receipts.requests
                WHERE event_id=$1 AND attempt=$2 AND state='inflight' RETURNING true''',
                event_id,attempt,correlation,self.principal,thread_id)
            if not retained:
                raise StaleAttempt('Slack request attempt is no longer current')

    async def defer_native_queue(self,event_id,attempt,*,correlation,previous_state):
        """Restore eligibility only after the worker confirms it accepted nothing."""
        identifier(event_id)
        if (self.user_id is None or type(attempt) is not int or attempt<1
                or previous_state not in ('received','uncertain')):
            raise ValueError('A scoped native queue deferral is required')
        async with self._operation() as connection, connection.transaction():
            await self._require_request(connection,event_id)
            refused=await connection.fetchval('''UPDATE maple_slack_receipts.native_queue_inputs
                SET refused=true WHERE event_id=$1 AND attempt=$2 AND correlation=$3
                AND principal=$4 AND NOT refused RETURNING true''',event_id,attempt,correlation,self.principal)
            changed=await connection.fetchval('''UPDATE maple_slack_receipts.requests SET state=$3
                WHERE event_id=$1 AND attempt=$2 AND state='inflight' RETURNING true''',event_id,attempt,previous_state)
            if not refused or not changed:
                raise StaleAttempt('Native queue admission is no longer current')

    async def bind_native_queue(self,native):
        """Bind only a retained admission carrying the same native client ID."""
        from .worker_events import _observation_id, is_native_user_observation
        if self.user_id is None or not is_native_user_observation(native):
            return None
        params=native['params']
        turn_id,thread_id=params['turnId'],params['threadId']
        correlation=params['item'].get('clientId')
        if (not isinstance(correlation,str) or re.fullmatch(r'queued:[0-9a-f]{32}',correlation) is None
                or not _observation_id(turn_id) or not _observation_id(thread_id)):
            return None
        async with self._operation() as connection, connection.transaction():
            row=await connection.fetchrow('''SELECT q.event_id,q.attempt FROM maple_slack_receipts.native_queue_inputs q
                WHERE q.correlation=$1 AND q.principal=$2 AND q.thread_id=$3 AND NOT q.refused''',
                correlation,self.principal,thread_id)
            if row is None:
                return None
            event_id,attempt=row['event_id'],row['attempt']
            await self._require_request(connection,event_id)
            previous=await connection.fetchrow('''SELECT principal,correlation,turn_id
                FROM maple_slack_receipts.turn_bindings WHERE event_id=$1 AND attempt=$2''',event_id,attempt)
            if previous is not None:
                if tuple(previous)!=(self.principal,correlation,turn_id):
                    raise ReceiptConflict('Native queued input has a conflicting turn binding')
                return event_id
            changed=await connection.fetchval('''UPDATE maple_slack_receipts.requests SET state='confirmed'
                WHERE event_id=$1 AND attempt=$2 AND state IN ('inflight','uncertain') RETURNING true''',event_id,attempt)
            if not changed:
                raise StaleAttempt('Slack request attempt is no longer current')
            await connection.execute('''INSERT INTO maple_slack_receipts.turn_bindings
                (event_id,attempt,correlation,principal,turn_id) VALUES($1,$2,$3,$4,$5)''',
                event_id,attempt,correlation,self.principal,turn_id)
            return event_id

    async def confirm_bound(self,event_id,attempt,*,principal,correlation,result):
        def valid(value):
            return (isinstance(value,str) and 0<len(value)<=256
                    and not any(ord(char)<33 or ord(char)==127 for char in value))
        identifier(event_id)
        if not isinstance(result,dict): raise ValueError('Native result is invalid')
        start=result.get('turn'); start_id=start.get('id') if isinstance(start,dict) else None
        steer_id=result.get('turnId')
        if (type(attempt) is not int or attempt<=0 or principal!=self.principal or not valid(correlation)
                or (('turn' in result)==('turnId' in result)) or (valid(start_id)==valid(steer_id))):
            raise ValueError('Native result has no unique turn claim')
        turn_id=start_id if valid(start_id) else steer_id
        async with self._operation() as connection:
            await self._require_request(connection,event_id)
            async with connection.transaction():
                changed=await connection.fetchval("UPDATE maple_slack_receipts.requests SET state='confirmed' "
                    "WHERE event_id=$1 AND state='inflight' AND attempt=$2 RETURNING true",event_id,attempt)
                if not changed: raise StaleAttempt('Slack request attempt is no longer current')
                await connection.execute('INSERT INTO maple_slack_receipts.turn_bindings '
                    '(event_id,attempt,correlation,principal,turn_id) VALUES($1,$2,$3,$4,$5)',
                    event_id,attempt,correlation,principal,turn_id)
            return turn_id

    async def bindings(self,turn_id,*,principal,limit=100):
        if (not isinstance(turn_id,str) or not turn_id or not isinstance(principal,str) or not principal
                or type(limit) is not int or not 1<=limit<=1000):
            raise ValueError('A principal, turn and bounded limit are required')
        async with self._operation() as connection:
            if principal!=self.principal: return []
            rows=await connection.fetch('SELECT b.event_id,b.attempt,b.correlation,o.raw_frame '
                'FROM maple_slack_receipts.turn_bindings b '
                'JOIN maple_slack_receipts.requests r ON r.event_id=b.event_id '
                'JOIN maple_slack_receipts.observations o ON o.sequence=r.first_observation '
                'WHERE b.principal=$1 AND b.turn_id=$2 ORDER BY b.sequence LIMIT $3',principal,turn_id,limit)
            if len(rows)<limit:
                local=await connection.fetch('SELECT b.origin_event_id AS event_id,0 AS attempt, '
                    "'sandbox:' || b.observation_id AS correlation,o.raw_frame "
                    'FROM maple_slack_receipts.sandbox_inputs b '
                    'JOIN maple_slack_receipts.requests r ON r.event_id=b.origin_event_id '
                    'JOIN maple_slack_receipts.observations o ON o.sequence=r.first_observation '
                    'WHERE b.principal=$1 AND b.turn_id=$2 ORDER BY b.sequence LIMIT $3',
                    principal,turn_id,limit-len(rows))
                rows=list(rows)+list(local)
            if any(not self._belongs(row['raw_frame']) for row in rows):
                raise ReceiptConflict('Turn binding belongs to another Slack user')
            return [(row['event_id'],row['attempt'],row['correlation'],bytes(row['raw_frame'])) for row in rows]

    async def followup_bound(self,event_id,*,principal,correlation=None):
        correlation=followup_correlation(event_id) if correlation is None else correlation
        if not is_followup_correlation(event_id,correlation): raise ValueError('Invalid follow-up correlation')
        if principal!=self.principal: return None
        async with self._operation() as connection:
            await self._require_request(connection,event_id)
            rows=await connection.fetch('SELECT turn_id FROM maple_slack_receipts.turn_bindings '
                'WHERE event_id=$1 AND principal=$2 AND correlation=$3',event_id,principal,correlation)
            if len(rows)>1: raise ReceiptConflict('Duplicate follow-up binding')
            return rows[0]['turn_id'] if rows else None

    async def source_turns(self,event_id,*,principal):
        """Find bounded, trusted native turns previously bound to a source."""
        identifier(event_id)
        if principal!=self.principal: raise ReceiptConflict('Invalid receipt principal')
        async with self._operation() as connection:
            await self._require_request(connection,event_id)
            rows=await connection.fetch('SELECT turn_id FROM maple_slack_receipts.turn_bindings '
                'WHERE event_id=$1 AND principal=$2 ORDER BY sequence LIMIT 1001',event_id,principal)
            if len(rows)>1000: raise ReceiptConflict('Too many source turn bindings')
            return list(dict.fromkeys(row['turn_id'] for row in rows))

    async def followup_origin(self,event_id,*,principal,turn_id,allow_same=False):
        """Return the unique original turn for this bound internal follow-up."""
        correlation=followup_correlation(event_id)
        if not isinstance(principal,str) or not principal or not isinstance(turn_id,str) or not turn_id or type(allow_same) is not bool:
            raise ValueError('A principal and follow-up turn are required')
        if principal!=self.principal: return None
        async with self._operation() as connection:
            await self._require_request(connection,event_id)
            rows=await connection.fetch('SELECT correlation,turn_id FROM maple_slack_receipts.turn_bindings '
                'WHERE event_id=$1 AND principal=$2 LIMIT 1001',event_id,principal)
            if len(rows)>1000: return None
            followups={row['turn_id'] for row in rows if is_followup_correlation(event_id,row['correlation'])}
            origins={row['turn_id'] for row in rows if not is_followup_correlation(event_id,row['correlation'])}
            if turn_id not in followups or len(origins)!=1: return None
            origin=next(iter(origins))
            return origin if allow_same or origin!=turn_id else None

    async def begin_followup(self,event_id,*,principal,correlation=None,max_attempts=None):
        """Durably count a follow-up before it can reach the worker."""
        correlation=followup_correlation(event_id) if correlation is None else correlation
        if not is_followup_correlation(event_id,correlation): raise ValueError('Invalid follow-up correlation')
        if principal!=self.principal: raise ValueError('Follow-up principal is invalid')
        if max_attempts is not None and (type(max_attempts) is not int or max_attempts<1):
            raise ValueError('Invalid follow-up attempt limit')
        async with self._operation() as connection:
            await self._require_request(connection,event_id)
            async with connection.transaction():
                row=await connection.fetchrow('SELECT state,attempt FROM maple_slack_receipts.requests '
                                              'WHERE event_id=$1 FOR UPDATE',event_id)
                if row is None or row['state']!='confirmed':
                    raise StaleAttempt('Follow-up has no confirmed user message')
                if await connection.fetchval('SELECT EXISTS(SELECT 1 FROM maple_slack_receipts.turn_bindings '
                    'WHERE event_id=$1 AND principal=$2 AND correlation=$3)',event_id,principal,correlation):
                    return None
                if not await connection.fetchval('SELECT EXISTS(SELECT 1 FROM maple_slack_receipts.turn_bindings '
                    'WHERE event_id=$1 AND principal=$2)',event_id,principal):
                    raise StaleAttempt('Follow-up has no confirmed user message')
                if max_attempts is not None and row['attempt']>=max_attempts:
                    raise RetryExhausted('Slack request retry limit reached')
                attempt=await connection.fetchval('UPDATE maple_slack_receipts.requests SET attempt=attempt+1 '
                                                  'WHERE event_id=$1 RETURNING attempt',event_id)
                # A proven non-submission can reuse its immutable admission.
                await connection.execute('INSERT INTO maple_slack_receipts.followup_attempts '
                    '(event_id,attempt,principal,correlation) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING',
                    event_id,attempt,principal,correlation)
                if not await connection.fetchval(
                        'SELECT EXISTS(SELECT 1 FROM maple_slack_receipts.followup_attempts '
                        'WHERE event_id=$1 AND attempt=$2 AND principal=$3 AND correlation=$4)',
                        event_id,attempt,principal,correlation):
                    raise StaleAttempt('Follow-up admission has a different owner or correlation')
                return attempt

    async def defer_followup(self, event_id, attempt, *, principal, correlation):
        if principal != self.principal or not is_followup_correlation(event_id, correlation):
            raise ReceiptConflict('Invalid follow-up scope')
        async with self._operation() as db:
            await self._require_request(db, event_id)
            changed = await db.fetchval('''UPDATE maple_slack_receipts.requests SET attempt=attempt-1
                WHERE event_id=$1 AND attempt=$2 AND state='confirmed'
                AND EXISTS (SELECT FROM maple_slack_receipts.followup_attempts
                    WHERE event_id=$1 AND attempt=$2 AND principal=$3 AND correlation=$4)
                AND NOT EXISTS (SELECT FROM maple_slack_receipts.turn_bindings
                    WHERE event_id=$1 AND attempt=$2) RETURNING true''',
                event_id, attempt, principal, correlation)
            if not changed:
                raise StaleAttempt('Follow-up admission changed')

    async def retry_exhausted(self,event_id,*,max_attempts):
        identifier(event_id)
        if type(max_attempts) is not int or max_attempts<1: raise ValueError('Invalid attempt limit')
        async with self._operation() as connection:
            await self._require_request(connection,event_id)
            value=await connection.fetchval('SELECT attempt FROM maple_slack_receipts.requests WHERE event_id=$1',event_id)
            if value is None: raise ReceiptConflict('Slack receipt is unavailable')
            return value>=max_attempts

    async def confirm_followup(self,event_id,*,principal,result,correlation=None,attempt=None):
        correlation=followup_correlation(event_id) if correlation is None else correlation
        if not is_followup_correlation(event_id,correlation): raise ValueError('Invalid follow-up correlation')
        turn_id=followup_turn(result)
        if principal!=self.principal: raise ValueError('Follow-up principal is invalid')
        async with self._operation() as connection:
            await self._require_request(connection,event_id)
            async with connection.transaction():
                previous=await connection.fetchval('SELECT turn_id FROM maple_slack_receipts.turn_bindings '
                    'WHERE event_id=$1 AND principal=$2 AND correlation=$3',event_id,principal,correlation)
                if previous is not None:
                    if previous!=turn_id: raise ReceiptConflict('Follow-up turn claim changed')
                else:
                    if type(attempt) is not int or attempt<2 or not await connection.fetchval(
                        'SELECT EXISTS(SELECT 1 FROM maple_slack_receipts.followup_attempts '
                        'WHERE event_id=$1 AND attempt=$2 AND principal=$3 AND correlation=$4)',
                        event_id,attempt,principal,correlation):
                        raise StaleAttempt('Follow-up attempt was not admitted')
                    await connection.execute('INSERT INTO maple_slack_receipts.turn_bindings '
                        '(event_id,attempt,correlation,principal,turn_id) VALUES($1,$2,$3,$4,$5)',
                        event_id,attempt,correlation,principal,turn_id)
        return turn_id

    def _preservation_scope(self):
        if self.user_id is None:
            return 'conversation_activity','preservation_goals','singleton=true','true',()
        key=(self.user_id,self.conversation.storage_key if self.conversation is not None else '')
        predicate='user_id=$1 AND conversation_key=$2'
        return 'user_conversation_activity','user_preservation_goals',predicate,predicate,key

    async def _has_unconfirmed(self,connection):
        if self.user_id is None:
            return await connection.fetchval("SELECT EXISTS(SELECT 1 FROM maple_slack_receipts.requests "
                "WHERE state!='confirmed') OR EXISTS(SELECT 1 FROM maple_slack_receipts.interactions WHERE state!='confirmed')")
        # Retained Slack frames, rather than an agent-supplied principal, identify each sender.
        for table in ('requests','interactions'):
            cursor=0
            while True:
                rows=await connection.fetch(f'SELECT t.sequence,o.raw_frame FROM maple_slack_receipts.{table} t '
                    'JOIN maple_slack_receipts.observations o ON o.sequence=t.first_observation '
                    "WHERE t.state!='confirmed' AND t.sequence>$1 ORDER BY t.sequence LIMIT 500",cursor)
                for row in rows:
                    raw=bytes(row['raw_frame'])
                    if table=='requests' and self._belongs(raw): return True
                    if table=='interactions' and await self._interaction_belongs(connection,raw): return True
                if len(rows)<500: break
                cursor=rows[-1]['sequence']
        return False

    async def reported_end_source(self,event_id):
        """Observe whether an end claim's Slack source is still current.

        This does not reserve a goal or establish that the native session and
        external effects are idle. Callers must recheck before scheduling.
        """
        identifier(event_id)
        if self.user_id is None: raise ReceiptConflict('A scoped Slack user is required')
        async with self._operation() as connection:
            async with connection.transaction(isolation='repeatable_read',readonly=True):
                row=await connection.fetchrow('SELECT r.state,r.first_observation,o.raw_frame,m.user_sequence '
                    'FROM maple_slack_receipts.requests r JOIN maple_slack_receipts.observations o '
                    'ON o.sequence=r.first_observation JOIN maple_slack_receipts.message_ids m '
                    'ON m.event_id=r.event_id WHERE r.event_id=$1 AND m.user_id=$2',event_id,self.user_id)
                if row is None or not self._belongs(row['raw_frame']):
                    raise ReceiptConflict('End source does not belong to this user')
                activity_table,_,activity_key,_,key=self._preservation_scope()
                activity=await connection.fetchrow('SELECT revision,goal_id,armed FROM '
                    f'maple_slack_receipts.{activity_table} WHERE {activity_key}',*key)
                newer=await connection.fetch('SELECT o.raw_frame FROM maple_slack_receipts.message_ids m '
                    'JOIN maple_slack_receipts.requests r USING(event_id) '
                    'JOIN maple_slack_receipts.observations o ON o.sequence=r.first_observation '
                    'WHERE m.user_id=$1 AND m.user_sequence>$2 ORDER BY m.user_sequence LIMIT 4097',
                    self.user_id,row['user_sequence'])
                if (activity is None or activity['armed'] or not activity['goal_id'] or row['state']!='confirmed'
                        or len(newer)>4096 or any(self._belongs(item['raw_frame']) for item in newer)
                        or await self._has_unconfirmed(connection)):
                    return None
                interactions=await connection.fetch('SELECT o.raw_frame FROM maple_slack_receipts.interactions i '
                    'JOIN maple_slack_receipts.observations o ON o.sequence=i.first_observation '
                    'WHERE i.first_observation>$1 ORDER BY i.first_observation LIMIT 4097',row['first_observation'])
                if len(interactions)>4096: return None
                for item in interactions:
                    if await self._interaction_belongs(connection,item['raw_frame']): return None
                bindings=await connection.fetch('SELECT correlation FROM maple_slack_receipts.turn_bindings '
                    'WHERE event_id=$1 AND principal=$2 ORDER BY sequence LIMIT 4097',event_id,self.principal)
                if len(bindings)>4096: return None
                original=[item['correlation'] for item in bindings
                          if not is_followup_correlation(event_id,item['correlation'])]
                if len(original)!=1: return None
                return {'revision':activity['revision'],'goal_id':activity['goal_id'],
                        'source_event_id':event_id,'input_correlation':original[0]}

    async def begin_inactive_preservation(self,*,threshold_ns=6*60*60*1_000_000_000):
        if type(threshold_ns) is not int or threshold_ns<=0:
            raise ValueError('A positive inactivity threshold is required')
        activity,goals,activity_key,goal_key,key=self._preservation_scope(); n=len(key)
        async with self._operation() as connection:
            async with connection.transaction():
                row=await connection.fetchrow(f'SELECT revision,boot_id,last_ns,last_wall_ns,goal_id,armed '
                    f'FROM maple_slack_receipts.{activity} WHERE {activity_key}',*key)
                if row is None:
                    if self.user_id is None: raise RuntimeError('Conversation activity is unavailable')
                    return None
                now=time.monotonic_ns()
                last_ns=row['last_ns']
                if row['boot_id']!=self.boot_id:
                    wall=time.time_ns(); saved=row['last_wall_ns']
                    valid=saved is not None and 0<saved<=wall
                    age=min(wall-saved,threshold_ns+1,2**62) if valid else 0
                    last_ns=now-age
                    await connection.execute(f'UPDATE maple_slack_receipts.{activity} '
                        f'SET boot_id=${n+1},last_ns=${n+2},last_wall_ns=${n+3} WHERE {activity_key}',
                        *key,self.boot_id,last_ns,saved if valid else (wall if wall>0 else None))
                    if not valid: return None
                elif now<last_ns:
                    await connection.execute(f'UPDATE maple_slack_receipts.{activity} '
                        f'SET last_ns=${n+1},last_wall_ns=${n+2} WHERE {activity_key}',*key,now,time.time_ns())
                    return None
                if (row['revision']==0 or row['armed'] or now-last_ns<=threshold_ns
                        or await self._has_unconfirmed(connection)):
                    return None
                previous=await connection.fetch(f'SELECT goal_id FROM maple_slack_receipts.{goals} '
                    f'WHERE {goal_key} AND goal_id!=${n+1} ORDER BY goal_id LIMIT 4097',*key,row['goal_id'])
                if len(previous)>4096: return None
                columns,values=('user_id,conversation_key,goal_id','$1,$2,$3') if key else ('goal_id','$1')
                await connection.execute(f'INSERT INTO maple_slack_receipts.{goals}({columns}) '
                    f'VALUES({values}) ON CONFLICT DO NOTHING',*key,row['goal_id'])
                return {'revision':row['revision'],'goal_id':row['goal_id'],
                        'previous_goal_ids':[item['goal_id'] for item in previous]}

    async def confirm_inactive_preservation(self,*,revision,goal_id):
        if type(revision) is not int or revision<0 or not isinstance(goal_id,str) or not goal_id:
            raise ValueError('A preservation revision and goal are required')
        activity,goals,activity_key,goal_key,key=self._preservation_scope(); n=len(key)
        async with self._operation() as connection:
            async with connection.transaction():
                changed=await connection.fetchval(f'UPDATE maple_slack_receipts.{activity} SET armed=true '
                    f'WHERE {activity_key} AND revision=${n+1} AND goal_id=${n+2} AND EXISTS '
                    f'(SELECT 1 FROM maple_slack_receipts.{goals} WHERE {goal_key} AND goal_id=${n+2}) '
                    'RETURNING true',*key,revision,goal_id)
                if changed:
                    await connection.execute(f'DELETE FROM maple_slack_receipts.{goals} '
                        f'WHERE {goal_key} AND goal_id!=${n+1}',*key,goal_id)
                return bool(changed)

    async def current_inactive_preservation(self):
        """Observe the currently armed generation without changing it."""
        activity,_,activity_key,_,key=self._preservation_scope()
        async with self._operation() as connection:
            async with connection.transaction(isolation='repeatable_read',readonly=True):
                row=await connection.fetchrow(f'SELECT revision,goal_id,armed FROM '
                    f'maple_slack_receipts.{activity} WHERE {activity_key}',*key)
                if row is None or not row['armed'] or not row['goal_id'] or await self._has_unconfirmed(connection):
                    return None
                return {'revision':row['revision'],'goal_id':row['goal_id']}

    async def close(self):
        async with self.lock:
            if self.connection is not None:
                connection,self.connection=self.connection,None
                try: await connection.close(timeout=10)
                except BaseException:
                    connection.terminate()
                    raise


class _ScopedSlackReceipts(PostgresSlackReceipts):
    """Principal view over one intake's existing receipts and ID sequence."""

    requires_native_sessions=True

    async def _unsupported(self,*args,**kwargs):
        raise NotImplementedError('This receipt operation is not yet scoped per Slack user')

    ingest=_unsupported
    async def set_delivery_paused(self,paused):
        if type(paused) is not bool: raise ValueError('A boolean delivery pause is required')
        async with self._operation() as connection:
            await connection.execute('INSERT INTO maple_slack_receipts.user_delivery_pause(user_id,paused) '
                'VALUES($1,$2) ON CONFLICT(user_id) DO UPDATE SET paused=EXCLUDED.paused',self.user_id,paused)

    async def close(self):
        """The intake owner closes the shared connection."""
        self._closed=True
