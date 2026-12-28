"""Bind trusted Slack identities and conversation roots to native sessions in InkBox."""

import asyncio
from contextlib import asynccontextmanager
from dataclasses import dataclass
import re
import uuid

from .cancellation import finish_shared_operation
from .postgres_config import postgres_dsn
from .postgres_permissions import require_transaction_role
from .slack_ingress import canonical_principal, identifier, slack_principal, verified_email
from .trusted_secret import read_secret


class SessionBindingConflict(ValueError):
    """An email, Slack account or native thread already belongs to someone else."""


@dataclass(frozen=True)
class SlackConversation:
    """Channel and root from verified Slack ingress, retained as exact strings."""

    channel_id: str
    thread_ts: str

    def __post_init__(self):
        if (not isinstance(self.channel_id, str) or not re.fullmatch(r'[CDG][A-Z0-9]{1,31}', self.channel_id)
                or not isinstance(self.thread_ts, str) or not re.fullmatch(r'[0-9]{1,20}\.[0-9]{1,9}', self.thread_ts)):
            raise ValueError('A Slack channel and thread root are required')

    @property
    def storage_key(self):
        return f'{self.channel_id}:{self.thread_ts}'



def _identity(email, team_id, user_id):
    email = verified_email(email).casefold()
    slack_principal(team_id, user_id)
    if len(email) > 256:
        raise ValueError('Email is too long')
    return email, team_id, user_id


def _thread(thread_id):
    thread_id = identifier(thread_id)
    try:
        return str(uuid.UUID(thread_id))
    except (ValueError, AttributeError):
        raise ValueError('A native Codex session ID is required') from None


async def _check_role(connection, *, thread_scoped=False):
    tables = {'native_user_sessions'}
    if thread_scoped:
        tables.add('native_slack_thread_sessions')
    updates = {table: {'thread_id'} for table in tables}
    if thread_scoped:
        updates['native_slack_thread_sessions'].add('bound_at')
    await require_transaction_role(connection, schema='maple_session_ledger',tables=tables,
        updates=updates,deletes={'native_slack_thread_sessions'} if thread_scoped else set(),sequences=set())


# An accepted native turn can reach the worker's durable output queue before
# PostgreSQL sees any output. Use the same evidence to recover it and fence expiry.
_UNFINISHED_WORK = '''(
    EXISTS(SELECT 1 FROM maple_worker_events.events e WHERE e.principal=s.email
           AND e.conversation_key=s.channel_id||':'||s.thread_ts AND NOT e.processed)
    OR EXISTS(SELECT 1 FROM maple_slack_replies.replies r WHERE r.principal=s.email
           AND r.conversation_key=s.channel_id||':'||s.thread_ts
           AND r.state IN ('pending','inflight','uncertain') AND NOT EXISTS (
               SELECT 1 FROM maple_slack_replies.superseded_jobs x WHERE x.job_id=r.job_id))
    OR EXISTS (
        SELECT 1 FROM maple_session_ledger.events m
        JOIN maple_slack_receipts.requests req ON m.event_key='user:'||req.event_id
        LEFT JOIN LATERAL (
            SELECT b.turn_id FROM maple_slack_receipts.turn_bindings b
            WHERE b.event_id=req.event_id AND b.principal=s.email
            ORDER BY b.sequence DESC LIMIT 1
        ) turn ON true
        WHERE m.principal=s.email AND m.session_id=s.thread_id AND m.kind='session_chat_message'
          AND (req.state<>'confirmed' OR (turn.turn_id IS NOT NULL
            -- Same compact JSON pair of protocol IDs as silent_answer_key.
            AND NOT EXISTS (
              SELECT 1 FROM maple_slack_replies.associations a WHERE a.principal=s.email
                AND a.conversation_key=s.channel_id||':'||s.thread_ts
                AND a.worker_event_id='maple-silent-answer:'||encode(sha256(convert_to(
                    '['||to_json(turn.turn_id)::text||','||to_json(req.event_id)::text||']','UTF8')),'hex'))
            AND NOT EXISTS (
              SELECT 1 FROM maple_slack_replies.replies r WHERE r.principal=s.email
                AND r.conversation_key=s.channel_id||':'||s.thread_ts
                AND r.stream_turn=turn.turn_id AND r.stream_kind='final' AND r.state IN ('delivered','denied')
                AND (convert_from(r.payload,'UTF8')::jsonb->'event_ids') ? req.event_id
                AND NOT EXISTS (SELECT 1 FROM maple_slack_replies.superseded_jobs x WHERE x.job_id=r.job_id))))
    )
    OR EXISTS (SELECT 1 FROM maple_github_outbox.jobs j WHERE j.principal=s.email AND j.state<>'confirmed'
               AND convert_from(j.payload,'UTF8')::jsonb->>'native_session_id'=s.thread_id)
    OR EXISTS (SELECT 1 FROM maple_slack_receipts.native_queue_inputs q
               JOIN maple_slack_receipts.requests req ON req.event_id=q.event_id AND req.attempt=q.attempt
               WHERE q.principal=s.email AND q.thread_id=s.thread_id AND NOT q.refused AND req.state<>'confirmed')
)'''
_EXPIRED = "s.bound_at <= CURRENT_TIMESTAMP - INTERVAL '12 hours'"


class PostgresNativeUserSessions:
    """Immutable user-to-thread associations shared by trusted InkBox owners."""

    def __init__(self, connection, *, thread_scoped=False):
        self.connection = connection
        self.thread_scoped = thread_scoped
        self.lock = asyncio.Lock()
        self.failed = False

    @classmethod
    async def open(cls, secret_path, *, allow_insecure_loopback_fixture=False, thread_scoped=False):
        import asyncpg

        dsn = postgres_dsn(read_secret(secret_path),
                           allow_insecure_loopback_fixture=allow_insecure_loopback_fixture)
        connection = await asyncpg.connect(dsn, timeout=10, command_timeout=15,
            server_settings={'application_name':'maple-native-user-sessions','synchronous_commit':'on'})
        try:
            await _check_role(connection, thread_scoped=thread_scoped)
            nullable=await connection.fetchval("SELECT NOT attnotnull FROM pg_catalog.pg_attribute "
                "WHERE attrelid='maple_session_ledger.native_user_sessions'::regclass "
                "AND attname='thread_id' AND NOT attisdropped")
            if nullable is not True:
                raise ValueError('Native session schema requires the reservation migration')
            return cls(connection, thread_scoped=thread_scoped)
        except BaseException:
            await connection.close()
            raise

    @asynccontextmanager
    async def _operation(self, *, cancel_safe=False):
        async with self.lock:
            if self.failed or self.connection is None:
                raise OSError('Native user-session mapping is unavailable')
            try:
                yield self.connection
            except SessionBindingConflict:
                raise
            except asyncio.CancelledError:
                if not cancel_safe or self.connection.is_closed() or self.connection.is_in_transaction():
                    self.failed = True
                raise
            except BaseException:
                self.failed = True
                raise

    @finish_shared_operation
    async def lookup(self, *, email, team_id, user_id):
        """Return the existing thread only when the complete identity matches."""
        email, team_id, user_id = _identity(email, team_id, user_id)
        async with self._operation() as db:
            row = await self._lookup_identity(db, email, team_id, user_id)
            return _thread(row['thread_id']) if row is not None and row['thread_id'] is not None else None

    @staticmethod
    async def _lookup_identity(db, email, team_id, user_id):
        rows = await db.fetch('SELECT email,team_id,user_id,thread_id '
            'FROM maple_session_ledger.native_user_sessions '
            'WHERE email=$1 OR (team_id=$2 AND user_id=$3)', email, team_id, user_id)
        if not rows:
            return None
        if len(rows) != 1 or tuple(rows[0])[:3] != (email, team_id, user_id):
            raise SessionBindingConflict('Slack identity does not match the saved native session')
        return rows[0]

    async def has_identity(self, *, email, team_id, user_id):
        """Check the saved identity without requiring a live or unthreaded session."""
        email, team_id, user_id = _identity(email, team_id, user_id)
        async with self._operation(cancel_safe=True) as db:
            return bool(await db.fetchval(
                'SELECT EXISTS(SELECT 1 FROM maple_session_ledger.native_user_sessions '
                'WHERE email=$1 AND team_id=$2 AND user_id=$3)', email, team_id, user_id))

    async def lookup_principal(self, *, principal, team_id):
        """Resolve the host-configured principal for worker startup."""
        principal = canonical_principal(principal)
        slack_principal(team_id, 'U0')
        async with self._operation(cancel_safe=True) as db:
            if principal.startswith('slack:'):
                _, team, user = principal.split(':')
                if team != team_id: raise SessionBindingConflict('Slack workspace does not match')
                row = await db.fetchrow('SELECT team_id,thread_id FROM maple_session_ledger.native_user_sessions '
                                        'WHERE team_id=$1 AND user_id=$2', team, user)
            else:
                row = await db.fetchrow('SELECT team_id,thread_id FROM maple_session_ledger.native_user_sessions '
                                        'WHERE email=$1', principal.casefold())
            if row is None: return None
            if row['team_id'] != team_id: raise SessionBindingConflict('Slack workspace does not match')
            return _thread(row['thread_id']) if row['thread_id'] is not None else None

    @staticmethod
    async def _reserve(db,email,team_id,user_id):
        await db.execute('INSERT INTO maple_session_ledger.native_user_sessions '
            '(email,team_id,user_id,thread_id) VALUES($1,$2,$3,NULL) ON CONFLICT DO NOTHING',
            email,team_id,user_id)
        row=await db.fetchrow('SELECT email,team_id,user_id,thread_id '
            'FROM maple_session_ledger.native_user_sessions WHERE email=$1 FOR UPDATE',email)
        if row is None or tuple(row)[:3]!=(email,team_id,user_id):
            raise SessionBindingConflict('Slack identity is already reserved for another account')
        return row['thread_id']

    @finish_shared_operation
    async def reserve(self, *, email, team_id, user_id):
        """Reserve a verified identity before starting its first native worker."""
        email,team_id,user_id=_identity(email,team_id,user_id)
        async with self._operation() as db:
            async with db.transaction():
                thread=await self._reserve(db,email,team_id,user_id)
                return _thread(thread) if thread is not None else None

    @finish_shared_operation
    async def bind(self, *, email, team_id, user_id, thread_id):
        """Save one thread once, or confirm that the existing binding is identical."""
        import asyncpg
        email, team_id, user_id = _identity(email, team_id, user_id)
        thread_id = _thread(thread_id)
        async with self._operation() as db:
            async with db.transaction():
                current=await self._reserve(db,email,team_id,user_id)
                if current is None:
                    try:
                        await db.execute('UPDATE maple_session_ledger.native_user_sessions SET thread_id=$2 '
                                         'WHERE email=$1 AND thread_id IS NULL',email,thread_id)
                    except asyncpg.UniqueViolationError:
                        raise SessionBindingConflict('Native session is already bound to another identity') from None
                elif current!=thread_id:
                    raise SessionBindingConflict('Native session is already bound to a different identity')
        return thread_id

    def _require_conversation(self, conversation):
        if not self.thread_scoped or not isinstance(conversation, SlackConversation):
            raise SessionBindingConflict('The trusted Slack thread store is unavailable')

    @finish_shared_operation
    async def lookup_conversation(self, *, email, team_id, user_id, conversation):
        """Look up this conversation only, preserving legacy sessions for historical use."""
        self._require_conversation(conversation)
        email, team_id, user_id = _identity(email, team_id, user_id)
        async with self._operation() as db:
            if await self._lookup_identity(db, email, team_id, user_id) is None:
                return None
            value = await db.fetchval('SELECT thread_id FROM maple_session_ledger.native_slack_thread_sessions '
                'WHERE email=$1 AND channel_id=$2 AND thread_ts=$3',
                email, conversation.channel_id, conversation.thread_ts)
            return _thread(value) if value is not None else None

    async def _reserve_conversation(self, db, email, team_id, user_id, conversation, origin_event_id=None):
        await self._reserve(db, email, team_id, user_id)
        key = (email, conversation.channel_id, conversation.thread_ts)
        await db.execute('INSERT INTO maple_session_ledger.native_slack_thread_sessions '
            '(email,channel_id,thread_ts,origin_event_id) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING',
            *key, origin_event_id)
        return await db.fetchval('SELECT thread_id FROM maple_session_ledger.native_slack_thread_sessions '
            'WHERE email=$1 AND channel_id=$2 AND thread_ts=$3 FOR UPDATE', *key)

    @finish_shared_operation
    async def reserve_conversation(self, *, email, team_id, user_id, conversation, origin_event_id=None):
        self._require_conversation(conversation)
        email, team_id, user_id = _identity(email, team_id, user_id)
        if origin_event_id is not None:
            identifier(origin_event_id)
        async with self._operation() as db:
            async with db.transaction():
                current = await self._reserve_conversation(db, email, team_id, user_id, conversation, origin_event_id)
                return _thread(current) if current is not None else None

    @finish_shared_operation
    async def bind_conversation(self, *, email, team_id, user_id, conversation, thread_id):
        """Bind an opened native session once to its verified Slack conversation."""
        import asyncpg

        self._require_conversation(conversation)
        email, team_id, user_id = _identity(email, team_id, user_id)
        thread_id = _thread(thread_id)
        async with self._operation() as db:
            async with db.transaction():
                current = await self._reserve_conversation(db, email, team_id, user_id, conversation)
                if current is None:
                    try:
                        await db.execute('UPDATE maple_session_ledger.native_slack_thread_sessions SET thread_id=$4,bound_at=clock_timestamp() '
                            'WHERE email=$1 AND channel_id=$2 AND thread_ts=$3 AND thread_id IS NULL',
                            email, conversation.channel_id, conversation.thread_ts, thread_id)
                    except asyncpg.UniqueViolationError:
                        raise SessionBindingConflict('Native session is already bound to another conversation') from None
                elif current != thread_id:
                    raise SessionBindingConflict('Slack conversation already has a different native session')
        return thread_id

    async def resumable_conversations(self, *, team_id, after=('', '', ''), limit=100):
        """Return bound scopes with retained origin receipts, in stable key order."""
        if (not self.thread_scoped or not isinstance(after,tuple) or len(after)!=3
                or not all(isinstance(value,str) for value in after) or type(limit) is not int or not 1<=limit<=1000):
            raise ValueError('A bounded native conversation page is required')
        async with self._operation() as db:
            return await db.fetch('SELECT s.email,s.channel_id,s.thread_ts,s.origin_event_id,u.user_id '
                'FROM maple_session_ledger.native_slack_thread_sessions s '
                'JOIN maple_session_ledger.native_user_sessions u ON u.email=s.email '
                'WHERE u.team_id=$1 AND s.thread_id IS NOT NULL AND s.origin_event_id IS NOT NULL '
                'AND (s.email,s.channel_id,s.thread_ts)>($2,$3,$4) '
                f'AND {_UNFINISHED_WORK} '
                'ORDER BY s.email,s.channel_id,s.thread_ts LIMIT $5',team_id,*after,limit)

    async def expired_conversations(self, *, team_id, after=None):
        """Find candidates for the shared Slack owner's expiry sweep."""
        async with self._operation(cancel_safe=True) as db:
            return await db.fetch(f'''
                SELECT s.email,s.channel_id,s.thread_ts,s.thread_id,s.bound_at,u.user_id
                FROM maple_session_ledger.native_slack_thread_sessions s
                JOIN maple_session_ledger.native_user_sessions u ON u.email=s.email
                WHERE u.team_id=$1 AND {_EXPIRED} AND NOT {_UNFINISHED_WORK}
                  AND ($2::timestamptz IS NULL OR (s.bound_at,s.email,s.channel_id,s.thread_ts)>($2,$3,$4,$5))
                ORDER BY s.bound_at,s.email,s.channel_id,s.thread_ts LIMIT 32
                ''',team_id,*(after or (None,'','','')))

    @finish_shared_operation
    async def expire_conversation(self, *, email, conversation, thread_id, remove_volume):
        """Remove the native generation only while its stored binding still matches."""
        async with self._operation() as db:
            async with db.transaction():
                current=await db.fetchval(f'''
                    SELECT s.thread_id FROM maple_session_ledger.native_slack_thread_sessions s
                    WHERE s.email=$1 AND s.channel_id=$2 AND s.thread_ts=$3 AND s.thread_id=$4
                      AND {_EXPIRED} AND NOT {_UNFINISHED_WORK}
                    FOR UPDATE OF s
                    ''',email,conversation.channel_id,conversation.thread_ts,thread_id)
                if current is None or not await remove_volume():
                    return False
                await db.execute('DELETE FROM maple_session_ledger.native_slack_thread_sessions '
                    'WHERE email=$1 AND channel_id=$2 AND thread_ts=$3 AND thread_id=$4',
                    email,conversation.channel_id,conversation.thread_ts,thread_id)
                return True

    def for_conversation(self, *, email, team_id, user_id, conversation):
        """Give one worker and its trusted relays a lookup confined to their thread."""
        self._require_conversation(conversation)
        return ConversationNativeSessions(self, _identity(email, team_id, user_id), conversation)

    async def close(self):
        async with self.lock:
            if self.connection is not None:
                connection, self.connection = self.connection, None
                await connection.close(timeout=10)


class ConversationNativeSessions:
    """Preserve the existing binding interface inside a verified Slack conversation."""

    def __init__(self, store, identity, conversation):
        self.store = store
        self.identity = identity
        self.conversation = conversation

    @property
    def failed(self):
        return self.store.failed

    def _context(self, email, team_id, user_id):
        if _identity(email, team_id, user_id) != self.identity:
            raise SessionBindingConflict('Slack identity does not match the scoped conversation')
        return {'email': self.identity[0], 'team_id': team_id, 'user_id': user_id,
                'conversation': self.conversation}

    async def lookup(self, *, email, team_id, user_id):
        return await self.store.lookup_conversation(**self._context(email, team_id, user_id))

    async def reserve(self, *, email, team_id, user_id):
        return await self.store.reserve_conversation(**self._context(email, team_id, user_id))

    async def bind(self, *, email, team_id, user_id, thread_id):
        return await self.store.bind_conversation(thread_id=thread_id, **self._context(email, team_id, user_id))

    async def lookup_principal(self, *, principal, team_id):
        email, owner_team, user_id = self.identity
        principal = canonical_principal(principal)
        if team_id != owner_team or principal.casefold() not in (email, slack_principal(owner_team, user_id).casefold()):
            raise SessionBindingConflict('Principal does not match the scoped conversation')
        return await self.lookup(email=email, team_id=team_id, user_id=user_id)
