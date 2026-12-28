"""Durable local attempts for governed Slack replies; no network calls here.

The trusted caller must resolve and verify source requests and use a chat agent
to compose text. This is not
permanent audit storage, a dispatcher, or a deployed isolation boundary.
"""

import asyncio
import base64
import fcntl
import json
import math
import os
import re
import sqlite3
import stat
import time
import uuid

from .audit_latch import AuditLatch
from .private_storage import private_directory
from .slack_ingress import identifier
from .slack_reply_contract import (PacingBusy, ReplyConflict, StaleReplyAttempt, _encode, outcome_state,
                                   prepare_reply, rate_limit_deadline, chat_turn)
from .slack_reply_limits import CHANNEL_SPACING_SECONDS, HTTP_TIMEOUT_SECONDS


class SlackReplyOutbox:
    """One principal's local reply queue with uncertain-attempt recovery."""

    def __init__(self, directory, audit, *, principal, team_id, bot_id):
        if (not isinstance(audit, AuditLatch) or not isinstance(principal, str) or not principal
                or not isinstance(team_id,str) or not re.fullmatch(r'T[A-Z0-9]{1,31}',team_id)
                or not isinstance(bot_id,str) or not bot_id):
            raise ValueError('A latched audit and principal are required')
        self.directory=private_directory(directory,require_absolute=True)
        self.audit,self.principal,self.team_id,self.bot_id,self.lock=audit,principal,team_id,bot_id,asyncio.Lock()
        self.dispatch_lock=asyncio.Lock()
        self.rate_limit_failed=False; self.active_channels=set()
        self.owner=os.open(self.directory/'owner.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        try:
            self._check(self.owner); fcntl.flock(self.owner,fcntl.LOCK_EX|fcntl.LOCK_NB)
            path=self.directory/'slack-reply-outbox.sqlite3'
            descriptor=os.open(path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
            try: self._check(descriptor)
            finally: os.close(descriptor)
            self.db=sqlite3.connect(path,isolation_level=None,timeout=5)
            try:
                if self.db.execute('PRAGMA journal_mode=WAL').fetchone()[0].lower()!='wal':
                    raise RuntimeError('Reply outbox requires SQLite WAL mode')
                self.db.execute('PRAGMA synchronous=FULL')
                self.db.executescript('''
                    CREATE TABLE IF NOT EXISTS replies (
                        sequence INTEGER PRIMARY KEY AUTOINCREMENT, job_id TEXT NOT NULL UNIQUE,
                        principal TEXT NOT NULL, worker_event_id TEXT NOT NULL,
                        channel TEXT NOT NULL, thread_ts TEXT NOT NULL, payload BLOB NOT NULL,
                        state TEXT NOT NULL CHECK(state IN ('pending','inflight','uncertain','delivered','denied')),
                        attempt INTEGER NOT NULL DEFAULT 0, retry_after_ns INTEGER NOT NULL DEFAULT 0,
                        rotation INTEGER NOT NULL DEFAULT 0, effect_uncertain INTEGER NOT NULL DEFAULT 0,
                        UNIQUE(principal,worker_event_id,channel,thread_ts));
                    CREATE TRIGGER IF NOT EXISTS replies_no_delete BEFORE DELETE ON replies
                        BEGIN SELECT RAISE(ABORT, 'reply jobs are immutable'); END;
                    CREATE TRIGGER IF NOT EXISTS replies_no_content_update
                        BEFORE UPDATE OF job_id,principal,worker_event_id,channel,thread_ts,payload ON replies
                        BEGIN SELECT RAISE(ABORT, 'reply job content is immutable'); END;
                    CREATE TABLE IF NOT EXISTS method_rate_limit (
                        team_id TEXT PRIMARY KEY, not_before_ns INTEGER NOT NULL);
                    CREATE TABLE IF NOT EXISTS channel_pacing (
                        team_id TEXT NOT NULL, channel TEXT NOT NULL, not_before_ns INTEGER NOT NULL,
                        PRIMARY KEY(team_id,channel));
                    CREATE TABLE IF NOT EXISTS superseded_jobs (
                        job_id TEXT PRIMARY KEY REFERENCES replies(job_id));
                    CREATE TABLE IF NOT EXISTS associations (
                        principal TEXT NOT NULL, worker_event_id TEXT NOT NULL, payload BLOB NOT NULL,
                        PRIMARY KEY(principal,worker_event_id));
                    CREATE TRIGGER IF NOT EXISTS associations_no_update BEFORE UPDATE ON associations
                        BEGIN SELECT RAISE(ABORT, 'reply associations are immutable'); END;
                    CREATE TRIGGER IF NOT EXISTS associations_no_delete BEFORE DELETE ON associations
                        BEGIN SELECT RAISE(ABORT, 'reply associations are immutable'); END;
                    CREATE TRIGGER IF NOT EXISTS superseded_jobs_no_update BEFORE UPDATE ON superseded_jobs
                        BEGIN SELECT RAISE(ABORT, 'supersession is immutable'); END;
                    CREATE TRIGGER IF NOT EXISTS superseded_jobs_no_delete BEFORE DELETE ON superseded_jobs
                        BEGIN SELECT RAISE(ABORT, 'supersession is immutable'); END;
                ''')
                columns={row[1] for row in self.db.execute('PRAGMA table_info(replies)')}
                if 'retry_after_ns' not in columns:
                    self.db.execute('ALTER TABLE replies ADD COLUMN retry_after_ns INTEGER NOT NULL DEFAULT 0')
                if 'rotation' not in columns:
                    self.db.execute('ALTER TABLE replies ADD COLUMN rotation INTEGER NOT NULL DEFAULT 0')
                if 'outcome' not in columns:
                    self.db.execute('ALTER TABLE replies ADD COLUMN outcome BLOB')
                for column,datatype in (('stream_turn','TEXT'),('stream_position','INTEGER'),('stream_kind','TEXT')):
                    if column not in columns: self.db.execute('ALTER TABLE replies ADD COLUMN '+column+' '+datatype)
                self.db.execute('CREATE TRIGGER IF NOT EXISTS replies_no_stream_update BEFORE UPDATE OF '
                    "stream_turn,stream_position,stream_kind ON replies BEGIN SELECT RAISE(ABORT, 'reply stream is immutable'); END")
                self.db.execute('CREATE INDEX IF NOT EXISTS replies_rotation_idx ON replies(rotation)')
                self.db.execute('CREATE INDEX IF NOT EXISTS replies_stream_idx '
                    'ON replies(principal,channel,thread_ts,stream_turn,stream_position)')
                self.db.execute('BEGIN IMMEDIATE')
                try:
                    if 'effect_uncertain' not in columns:
                        self.db.execute('ALTER TABLE replies ADD COLUMN effect_uncertain INTEGER NOT NULL DEFAULT 0')
                        self.db.execute("UPDATE replies SET effect_uncertain=1 WHERE attempt>1 OR "
                            "(state IN ('inflight','uncertain') AND NOT EXISTS "
                            '(SELECT 1 FROM superseded_jobs s WHERE s.job_id=replies.job_id))')
                    self.db.execute('CREATE TRIGGER IF NOT EXISTS replies_mark_uncertain '
                        "AFTER UPDATE OF state ON replies WHEN NEW.state='uncertain' AND NEW.effect_uncertain=0 "
                        'BEGIN UPDATE replies SET effect_uncertain=1 WHERE job_id=NEW.job_id; END')
                    self.db.execute('COMMIT')
                except BaseException:
                    self.db.execute('ROLLBACK'); raise
                self.db.execute("UPDATE replies SET state='uncertain',retry_after_ns=0 WHERE state='inflight' "
                    'AND NOT EXISTS(SELECT 1 FROM superseded_jobs s WHERE s.job_id=replies.job_id)')
                self.db.execute("UPDATE replies SET retry_after_ns=0 WHERE state='uncertain'")
            except BaseException:
                self.db.close(); raise
        except BaseException:
            os.close(self.owner); raise

    @staticmethod
    def _check(descriptor):
        info=os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode & 0o077:
            raise ValueError('Reply outbox files must be owner-only regular files')

    async def enqueue(self, *, request, worker_event_id, event_ids, text, justification=b'', worker_event_ids=None,
                      stream=None,question=False,answered_event_ids=None,incomplete=False):
        """Retain one immutable prepared reply; repeated identical staging is safe."""
        worker_event_id,channel,thread,payload=prepare_reply(request=request,worker_event_id=worker_event_id,
            event_ids=event_ids,text=text,justification=justification,worker_event_ids=worker_event_ids,
            team_id=self.team_id,bot_id=self.bot_id,stream=stream,question=question,answered_event_ids=answered_event_ids,
            incomplete=incomplete)
        return await self._enqueue(worker_event_id,channel,thread,payload)


    async def _enqueue(self,worker_event_id,channel,thread,payload):
        stream=json.loads(payload).get('stream')
        async with self.lock:
            await self.audit.record('slack_reply_enqueue',_encode({'principal':self.principal,
                'payload_base64':base64.b64encode(payload).decode()}))
            self.db.execute('BEGIN IMMEDIATE')
            try:
                row=self.db.execute('SELECT job_id,payload FROM replies WHERE principal=? AND worker_event_id=? '
                    'AND channel=? AND thread_ts=?',(self.principal,worker_event_id,channel,thread)).fetchone()
                if row is not None:
                    if row[1]!=payload: raise ReplyConflict('Reply destination already has different content')
                    job_id=row[0]
                else:
                    job_id=str(uuid.uuid4())
                    rotation=self.db.execute('SELECT COALESCE(MAX(rotation),0)+1 FROM replies').fetchone()[0]
                    self.db.execute('INSERT INTO replies(job_id,principal,worker_event_id,channel,thread_ts,payload,state,rotation,'
                        'stream_turn,stream_position,stream_kind) '
                        "VALUES (?,?,?,?,?,?,'pending',?,?,?,?)",(job_id,self.principal,worker_event_id,channel,thread,payload,
                        rotation,stream['turn_id'] if stream else None,stream['position'] if stream else None,
                        stream['kind'] if stream else None))
                self.db.execute('COMMIT')
            except BaseException:
                self.db.execute('ROLLBACK'); raise
            return job_id

    async def staged(self, worker_event_id, channel, thread):
        """Read an already staged job for idempotent recovery."""
        for value in (worker_event_id,channel,thread): identifier(value)
        row=self.db.execute('SELECT r.job_id,r.payload,r.state,EXISTS(SELECT 1 FROM superseded_jobs s '
            'WHERE s.job_id=r.job_id),r.effect_uncertain FROM replies r WHERE r.principal=? AND r.worker_event_id=? '
            'AND r.channel=? AND r.thread_ts=?',(self.principal,worker_event_id,channel,thread)).fetchone()
        if row is None: return None
        state='superseded' if row[3] else row[2]
        if worker_event_id.startswith('maple-schedule:') and row[4] and state not in ('delivered','superseded'):
            state='uncertain'
        return {'job_id':row[0],'payload':json.loads(row[1]),'state':state}

    async def association(self,worker_event_id):
        identifier(worker_event_id)
        async with self.lock:
            row=self.db.execute('SELECT payload FROM associations WHERE principal=? AND worker_event_id=?',
                                (self.principal,worker_event_id)).fetchone()
            return json.loads(row[0]) if row is not None else None

    async def save_association(self,worker_event_id,value):
        identifier(worker_event_id); payload=_encode(value)
        async with self.lock:
            self.db.execute('INSERT OR IGNORE INTO associations(principal,worker_event_id,payload) VALUES(?,?,?)',
                            (self.principal,worker_event_id,payload))
            row=self.db.execute('SELECT payload FROM associations WHERE principal=? AND worker_event_id=?',
                                (self.principal,worker_event_id)).fetchone()
            if row[0]!=payload: raise ReplyConflict('Reply association already has different content')

    async def has_staged_for_event(self, worker_event_id):
        """Do not regroup an observation with an existing prepared reply."""
        identifier(worker_event_id)
        return self.db.execute('SELECT 1 FROM replies WHERE principal=? AND worker_event_id=? LIMIT 1',
                               (self.principal,worker_event_id)).fetchone() is not None

    async def confirmed_reply(self, worker_event_id, channel, thread):
        """Return the retained job and outcome only for a confirmed thread reply."""
        for value in (worker_event_id,channel,thread): identifier(value)
        row=self.db.execute('SELECT job_id,payload,outcome FROM replies WHERE principal=? AND worker_event_id=? '
                            "AND channel=? AND thread_ts=? AND state='delivered' AND outcome IS NOT NULL",
                            (self.principal,worker_event_id,channel,thread)).fetchone()
        if row is None: return None
        result=json.loads(row[2])
        if result.get('thread')!='confirmed': return None
        return {'job_id':row[0],'payload':json.loads(row[1]),'result':result}

    async def confirmed_turn_final(self, turn, channel, thread):
        """Return the latest final only after its Slack delivery is confirmed."""
        for value in (turn,channel,thread): identifier(value)
        row=self.db.execute('SELECT r.worker_event_id,r.state,r.outcome,r.payload FROM replies r '
            'WHERE r.principal=? AND r.channel=? AND r.thread_ts=? AND r.stream_turn=? '
            "AND r.stream_kind='final' AND r.worker_event_id NOT LIKE 'maple-notice:%' "
            "AND NOT EXISTS(SELECT 1 FROM superseded_jobs s WHERE s.job_id=r.job_id) "
            'ORDER BY r.stream_position DESC LIMIT 1',(self.principal,channel,thread,turn)).fetchone()
        if row is None or row[1]!='delivered' or row[2] is None: return None
        outcome=json.loads(row[2])
        return (row[0] if outcome.get('thread')=='confirmed' and outcome.get('fidelity')=='exact'
                and not json.loads(row[3]).get('response_incomplete') else None)

    async def turn_final_replies(self, turn, channel, thread):
        """Return retained final replies, including delivery state, in order."""
        for value in (turn,channel,thread): identifier(value)
        rows=self.db.execute('SELECT r.worker_event_id,r.payload,r.state,r.outcome FROM replies r '
            'WHERE r.principal=? AND r.channel=? AND r.thread_ts=? AND r.stream_turn=? '
            "AND r.stream_kind='final' AND NOT EXISTS(SELECT 1 FROM superseded_jobs s WHERE s.job_id=r.job_id) "
            'ORDER BY r.stream_position',(self.principal,channel,thread,turn)).fetchall()
        return [{'worker_event_id':row[0],'payload':json.loads(row[1]),'state':row[2],
                 'result':json.loads(row[3]) if row[3] is not None else None} for row in rows]

    async def stream_state(self, job_id, payload, *, ignore_unapplied_notice=False):
        """Find delivered and unresolved jobs for this turn and destination."""
        if type(ignore_unapplied_notice) is not bool: raise ValueError('Invalid notice option')
        stream=payload['stream']; turn=stream['turn_id']
        scope=(self.principal,payload['channel'],payload['thread_ts'],turn,job_id)
        scope_base=(" FROM replies r WHERE r.principal=? AND r.channel=? AND r.thread_ts=? "
                    'AND r.stream_turn=? AND r.job_id!=? ')
        base=scope_base+"AND NOT EXISTS(SELECT 1 FROM superseded_jobs s WHERE s.job_id=r.job_id) "
        order='r.stream_position'
        latest=self.db.execute('SELECT r.payload,r.outcome'+base+"AND r.state='delivered' ORDER BY "+order+' DESC LIMIT 1',scope).fetchone()
        first=self.db.execute('SELECT r.job_id,r.payload,r.outcome'+base+
            "AND r.state='delivered' ORDER BY "+order+' LIMIT 1',scope).fetchone()
        anchor=first if first and first[2] and json.loads(first[2]).get('thread')=='confirmed' else None
        waiting=self.db.execute('SELECT 1'+scope_base+"AND (r.effect_uncertain=1 OR (r.state IN ('inflight','uncertain') "
            "AND NOT EXISTS(SELECT 1 FROM superseded_jobs s WHERE s.job_id=r.job_id))) LIMIT 1",scope).fetchone()
        pending_sql='SELECT 1'+base+"AND r.state='pending' "
        pending_args=scope
        if ignore_unapplied_notice:
            pending_sql+='AND NOT (r.worker_event_id IN (?,?) AND r.effect_uncertain=0) '
            pending_args=(*scope,chat_turn(payload['event_id'])+':failure',chat_turn(payload['event_id'])+':resolved')
        pending=self.db.execute(pending_sql+'LIMIT 1',pending_args).fetchone()
        latest_payload=json.loads(latest[0]) if latest else None
        return {'latest':latest_payload['stream'] if latest_payload else None,
                'latest_event_id':(latest_payload.get('notice_source_event_id') or latest_payload.get('worker_event_id')
                                   or latest_payload.get('source_id')) if latest_payload else None,
                'anchor':{'job_id':anchor[0],'payload':json.loads(anchor[1]),'result':json.loads(anchor[2])} if anchor else None,
                'pending':pending is not None,
                'waiting':waiting is not None or bool(first and anchor is None) or bool(latest and latest[1] and
                    json.loads(latest[1]).get('thread')!='confirmed' and anchor is None)}

    async def anchor_turn(self,channel,thread,ts):
        """Find the latest confirmed turn that wrote this Slack message."""
        for value in (channel,thread,ts): identifier(value)
        row=self.db.execute('SELECT r.stream_turn FROM replies r WHERE r.principal=? AND r.channel=? '
            "AND r.thread_ts=? AND r.state='delivered' AND r.outcome IS NOT NULL "
            "AND json_extract(CAST(r.outcome AS TEXT),'$.thread')='confirmed' "
            "AND json_extract(CAST(r.outcome AS TEXT),'$.ts')=? ORDER BY r.rotation DESC,r.sequence DESC LIMIT 1",
            (self.principal,channel,thread,ts)).fetchone()
        return row[0] if row else None

    async def unsettled_thread(self,channel,thread,job_id):
        """Detect another attempted reply whose Slack effect is unconfirmed."""
        for value in (channel,thread,job_id): identifier(value)
        return self.db.execute('SELECT 1 FROM replies r WHERE r.principal=? AND r.channel=? AND r.thread_ts=? '
            "AND r.job_id!=? AND r.state IN ('pending','inflight','uncertain') "
            "AND (r.effect_uncertain=1 OR (r.state IN ('inflight','uncertain') AND NOT EXISTS "
            '(SELECT 1 FROM superseded_jobs s WHERE s.job_id=r.job_id))) LIMIT 1',
            (self.principal,channel,thread,job_id)).fetchone() is not None

    async def denied_stream_replies(self,payload):
        """Read bounded prior governance denials for this work-message stream."""
        stream=payload['stream']
        rows=self.db.execute("SELECT job_id,payload,outcome FROM replies WHERE principal=? AND channel=? "
            "AND thread_ts=? AND (stream_turn=? OR stream_turn IS NULL) AND state='denied' "
            "ORDER BY stream_position DESC LIMIT 101",
            (self.principal,payload['channel'],payload['thread_ts'],stream['turn_id'])).fetchall()
        if len(rows)>100: raise ValueError('Too many prior stream denials to reconcile')
        return [{'job_id':job_id,'payload':json.loads(raw),'result':json.loads(outcome)}
                for job_id,raw,outcome in rows]

    async def supersede(self, job_id, attempt):
        """Retire an older progress job without reporting a Slack delivery or denial."""
        async with self.lock:
            row=self.db.execute('SELECT state,attempt FROM replies WHERE job_id=? AND principal=?',
                                (job_id,self.principal)).fetchone()
            if row!=('inflight',attempt): raise StaleReplyAttempt('Reply attempt is no longer current')
            await self.audit.record('slack_reply_superseded',_encode({'principal':self.principal,
                                                                     'job_id':job_id,'attempt':attempt}))
            self.db.execute('INSERT INTO superseded_jobs(job_id) VALUES(?)',(job_id,))

    async def staged_events(self, worker_event_ids):
        """Find existing jobs among a bounded batch of worker observations."""
        if not isinstance(worker_event_ids,(list,tuple)) or len(worker_event_ids)>101:
            raise ValueError('Invalid worker observation candidates')
        for value in worker_event_ids: identifier(value)
        if not worker_event_ids: return set()
        marks=','.join('?' for _ in worker_event_ids)
        rows=self.db.execute('SELECT DISTINCT worker_event_id FROM replies WHERE principal=? '
                             'AND worker_event_id IN ('+marks+')',(self.principal,*worker_event_ids))
        return {row[0] for row in rows}

    async def begin_next(self):
        """Start the oldest pending or uncertain attempt, or return None."""
        async with self.lock:
            if self.audit.failed or self.rate_limit_failed: raise OSError('Trusted reply state is unavailable')
            blocked=self.db.execute('SELECT not_before_ns FROM method_rate_limit WHERE team_id=?',
                                    (self.team_id,)).fetchone()
            if blocked is not None and blocked[0]>time.time_ns(): return None
            now=time.time_ns()
            active=tuple(self.active_channels)
            excluded=(' AND r.channel NOT IN ('+','.join('?' for _ in active)+')') if active else ''
            row=self.db.execute("SELECT r.job_id,r.payload,r.attempt FROM replies r "
                "LEFT JOIN channel_pacing p ON p.team_id=? AND p.channel=r.channel "
                "WHERE r.principal=? AND r.state IN ('pending','uncertain') AND r.retry_after_ns<=? "
                "AND r.worker_event_id NOT LIKE 'maple-schedule:%' "
                "AND NOT (r.effect_uncertain AND r.worker_event_id LIKE 'maple-managed-reply:%') "
                "AND NOT EXISTS(SELECT 1 FROM superseded_jobs s WHERE s.job_id=r.job_id) "
                "AND NOT EXISTS(SELECT 1 FROM associations a WHERE a.principal=r.principal "
                "AND a.worker_event_id='maple-file-exhausted:'||r.job_id) "
                "AND COALESCE(p.not_before_ns,0)<=?"+excluded+
                " AND (COALESCE(r.stream_kind,'')!='progress' OR NOT EXISTS(SELECT 1 FROM replies n "
                "WHERE n.principal=r.principal AND n.channel=r.channel AND n.thread_ts=r.thread_ts "
                "AND n.stream_turn=r.stream_turn AND n.state IN ('pending','uncertain') AND n.retry_after_ns<=? "
                "AND (n.stream_kind='final' OR (n.stream_kind='progress' AND n.stream_position>r.stream_position)) "
                "AND NOT EXISTS(SELECT 1 FROM superseded_jobs s WHERE s.job_id=n.job_id))) "
                "ORDER BY r.rotation,r.sequence LIMIT 1",(self.team_id,self.principal,now,now,*active,now)).fetchone()
            if row is None: return None
            job_id,payload,previous=row; attempt=previous+1
            await self.audit.record('slack_reply_attempt',_encode({'principal':self.principal,'job_id':job_id,
                                                                   'attempt':attempt}))
            rotation=self.db.execute('SELECT COALESCE(MAX(rotation),0)+1 FROM replies').fetchone()[0]
            changed=self.db.execute("UPDATE replies SET state='inflight',attempt=?,rotation=? WHERE job_id=? AND principal=? "
                "AND state IN ('pending','uncertain') AND attempt=?",(attempt,rotation,job_id,self.principal,previous)).rowcount
            if changed!=1: raise StaleReplyAttempt('Reply attempt is no longer available')
            return {'job_id':job_id,'attempt':attempt,'payload':json.loads(payload)}

    async def pace_channel(self, channel, *, starting, spacing=CHANNEL_SPACING_SECONDS):
        """Retain a one-second channel pause around an approved post attempt."""
        identifier(channel)
        if type(starting) is not bool or type(spacing) is not int or spacing not in (CHANNEL_SPACING_SECONDS,5):
            raise ValueError('A pacing phase and supported spacing are required')
        async with self.lock:
            if self.audit.failed or self.rate_limit_failed: raise OSError('Trusted reply state is unavailable')
            now=time.time_ns()
            if starting:
                if channel in self.active_channels or len(self.active_channels)>=256:
                    raise PacingBusy('Slack reply channel is already in flight')
                method=self.db.execute('SELECT not_before_ns FROM method_rate_limit WHERE team_id=?',
                                       (self.team_id,)).fetchone()
                channel_deadline=self.db.execute('SELECT not_before_ns FROM channel_pacing WHERE team_id=? AND channel=?',
                                                 (self.team_id,channel)).fetchone()
                if (method is not None and method[0]>now or
                        channel_deadline is not None and channel_deadline[0]>now):
                    raise PacingBusy('Slack reply pacing has not elapsed')
            elif channel not in self.active_channels:
                raise ValueError('Slack reply channel has no active attempt')
            # The sender's total HTTP timeout is 30 seconds. If its process
            # dies in flight, keep the channel reserved through that interval
            # plus a second; normal completion replaces it with a one-second
            # pause measured from the end of the attempt.
            hold=spacing+(HTTP_TIMEOUT_SECONDS if starting else 0)
            deadline=min(2**63-1,now+hold*1_000_000_000)
            try:
                await self.audit.record('slack_reply_channel_pacing',_encode({'principal':self.principal,
                    'team_id':self.team_id,'channel':channel,'phase':'start' if starting else 'end',
                    'not_before_ns':deadline}))
                self.db.execute('INSERT INTO channel_pacing(team_id,channel,not_before_ns) VALUES(?,?,?) '
                    'ON CONFLICT(team_id,channel) DO UPDATE SET not_before_ns=excluded.not_before_ns',
                    (self.team_id,channel,deadline))
                if starting: self.active_channels.add(channel)
                else: self.active_channels.remove(channel)
            except BaseException:
                self.rate_limit_failed=True
                raise

    async def observe_rate_limit(self, raw_headers, *, method='chat.postMessage'):
        """Persist Slack's workspace/method cooldown before reading its body."""
        if method not in ('chat.postMessage','chat.update'): raise ValueError('Unsupported Slack method')
        deadline=rate_limit_deadline(raw_headers,time.time_ns())
        async with self.lock:
            if self.audit.failed or self.rate_limit_failed: raise OSError('Trusted reply state is unavailable')
            try:
                await self.audit.record('slack_reply_rate_limit',_encode({'principal':self.principal,
                    'team_id':self.team_id,'method':method,'not_before_ns':deadline,
                    'raw_headers_base64':[[base64.b64encode(n).decode(),base64.b64encode(v).decode()]
                                          for n,v in raw_headers]}))
                self.db.execute('INSERT INTO method_rate_limit(team_id,not_before_ns) VALUES(?,?) '
                    'ON CONFLICT(team_id) DO UPDATE SET not_before_ns=max(not_before_ns,excluded.not_before_ns)',
                    (self.team_id,deadline))
            except BaseException:
                self.rate_limit_failed=True
                raise

    async def finish(self, job_id, attempt, result):
        """Record a confirmed delivery or denial; unconfirmed calls stay retryable."""
        state=outcome_state(job_id,attempt,result)
        outcome=_encode(result)
        async with self.lock:
            row=self.db.execute("SELECT state,attempt FROM replies WHERE job_id=? AND principal=?",
                                (job_id,self.principal)).fetchone()
            if row!=('inflight',attempt): raise StaleReplyAttempt('Reply attempt is no longer current')
            await self.audit.record('slack_reply_attempt_outcome',_encode({'principal':self.principal,
                'job_id':job_id,'attempt':attempt,'result':json.loads(outcome)}))
            changed=self.db.execute('UPDATE replies SET state=?,outcome=? WHERE job_id=? AND principal=? '
                "AND state='inflight' AND attempt=? AND outcome IS NULL",(state,outcome,job_id,self.principal,attempt)).rowcount
            if changed!=1: raise StaleReplyAttempt('Reply attempt is no longer current')

    async def uncertain(self, job_id, attempt, *, retry_delay=0):
        """Retain an unconfirmed attempt for separately governed retry."""
        await self._retry(job_id,attempt,retry_delay,'uncertain')

    async def defer(self, job_id, attempt, *, retry_delay=0):
        """Retry a preflight failure that did not start a Slack delivery."""
        await self._retry(job_id,attempt,retry_delay,'pending')

    async def _retry(self,job_id,attempt,retry_delay,state):
        if (type(retry_delay) not in (int,float) or not math.isfinite(retry_delay)
                or not 0<=retry_delay<=300):
            raise ValueError('Invalid reply retry delay')
        async with self.lock:
            row=self.db.execute('SELECT state,attempt FROM replies WHERE job_id=? AND principal=?',
                                (job_id,self.principal)).fetchone()
            if row!=('inflight',attempt): raise StaleReplyAttempt('Reply attempt is no longer current')
            deadline=time.time_ns()+int(retry_delay*1_000_000_000)
            kind='slack_reply_attempt_uncertain' if state=='uncertain' else 'slack_reply_attempt_deferred'
            await self.audit.record(kind,_encode({'principal':self.principal,
                'job_id':job_id,'attempt':attempt,'retry_after_ns':deadline}))
            changed=self.db.execute("UPDATE replies SET state=?,retry_after_ns=? "
                "WHERE job_id=? AND principal=? AND state='inflight' AND attempt=?",
                (state,deadline,job_id,self.principal,attempt)).rowcount
            if changed!=1: raise StaleReplyAttempt('Reply attempt is no longer current')

    def close(self):
        self.db.close(); os.close(self.owner)
