"""Trusted, durable Slack arrival receipts; no dispatch or authorization.

Adapted from the Maple reference's Receipts. The containing directory must be
InkBox-private and inaccessible to the Sandbox. This is not the full audit
plane or a read-only history API.
"""

import fcntl
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import time
import uuid

from .private_storage import private_directory
from .receipt_storage import (ReceiptConflict, StaleAttempt, RetryExhausted, control_outcome, control_reply_outcome, message_identifier,
                              followup_correlation, followup_turn, is_followup_correlation,
                              UNCERTAIN_ANSWER, UNCERTAIN_MODAL, question_notice_outcome, question_outcome,
                              question_view_source, payload_digest as _payload_digest)
from .slack_ingress import extract
from .slack_interaction import extract_interaction


class SlackReceipts:
    """Append raw observations and retain work until a current attempt confirms."""

    def __init__(self, directory):
        self.directory = private_directory(directory, require_absolute=True)
        try:
            self.boot_id = str(uuid.UUID(Path('/proc/sys/kernel/random/boot_id').read_text().strip()))
        except (OSError,ValueError):
            # An unavailable boot identity resets the inactivity timer on every
            # process start rather than assuming elapsed time across restarts.
            self.boot_id = str(uuid.uuid4())
        self.owner = os.open(self.directory / "owner.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            info = os.fstat(self.owner)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise ValueError("Slack receipt lease must be an owner-only regular file")
            fcntl.flock(self.owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._open_database()
        except BaseException:
            os.close(self.owner)
            raise

    def _open_database(self):
        self.path = self.directory / "slack-receipts.sqlite3"
        descriptor = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise ValueError("Slack receipt database must be an owner-only regular file")
        finally:
            os.close(descriptor)
        self.db = sqlite3.connect(self.path, isolation_level=None, timeout=5)
        try:
            if self.db.execute("PRAGMA journal_mode=WAL").fetchone()[0].lower() != "wal":
                raise RuntimeError("Trusted Slack receipts require SQLite WAL mode")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("PRAGMA foreign_keys=ON")
            had_delivery_pause=self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='delivery_pause'").fetchone()
            self.db.executescript("""
                CREATE TABLE IF NOT EXISTS observations (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT,
                    raw_frame BLOB NOT NULL
                );
                CREATE TABLE IF NOT EXISTS requests (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    payload_sha256 TEXT NOT NULL,
                    first_observation INTEGER NOT NULL REFERENCES observations(sequence),
                    state TEXT NOT NULL CHECK(state IN ('received', 'inflight', 'uncertain', 'confirmed')),
                    attempt INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS message_ids (
                    event_id TEXT PRIMARY KEY REFERENCES requests(event_id),
                    user_id TEXT NOT NULL, user_sequence INTEGER NOT NULL CHECK(user_sequence > 0),
                    legacy INTEGER NOT NULL DEFAULT 0 CHECK(legacy IN (0,1)),
                    UNIQUE(user_id,user_sequence)
                );
                CREATE TABLE IF NOT EXISTS turn_bindings (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL REFERENCES requests(event_id),
                    attempt INTEGER NOT NULL, correlation TEXT NOT NULL,
                    principal TEXT NOT NULL, turn_id TEXT NOT NULL,
                    UNIQUE(event_id, attempt)
                );
                CREATE TABLE IF NOT EXISTS sandbox_inputs (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT, observation_id TEXT NOT NULL,
                    origin_event_id TEXT NOT NULL REFERENCES requests(event_id), principal TEXT NOT NULL,
                    turn_id TEXT NOT NULL, thread_id TEXT NOT NULL, payload_sha256 TEXT NOT NULL,
                    UNIQUE(principal,observation_id));
                CREATE INDEX IF NOT EXISTS sandbox_inputs_turn ON sandbox_inputs(principal,turn_id,sequence);
                CREATE TRIGGER IF NOT EXISTS sandbox_inputs_no_update BEFORE UPDATE ON sandbox_inputs
                    BEGIN SELECT RAISE(ABORT, 'sandbox inputs are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS sandbox_inputs_no_delete BEFORE DELETE ON sandbox_inputs
                    BEGIN SELECT RAISE(ABORT, 'sandbox inputs are immutable'); END;
                CREATE TABLE IF NOT EXISTS interactions (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE, payload_sha256 TEXT NOT NULL,
                    first_observation INTEGER NOT NULL REFERENCES observations(sequence),
                    state TEXT NOT NULL CHECK(state IN ('received','inflight','uncertain','confirmed')),
                    attempt INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS question_views (
                    view_id TEXT PRIMARY KEY, interaction_id TEXT NOT NULL UNIQUE REFERENCES interactions(event_id),
                    worker_event_id TEXT NOT NULL, principal TEXT NOT NULL, user_id TEXT NOT NULL,
                    channel TEXT NOT NULL, thread_ts TEXT NOT NULL, message_ts TEXT NOT NULL, request_id TEXT NOT NULL,
                    view_sha256 TEXT NOT NULL
                );
                CREATE TRIGGER IF NOT EXISTS question_views_immutable_update BEFORE UPDATE ON question_views
                    BEGIN SELECT RAISE(ABORT, 'question views are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS question_views_immutable_delete BEFORE DELETE ON question_views
                    BEGIN SELECT RAISE(ABORT, 'question views are immutable'); END;
                CREATE TABLE IF NOT EXISTS question_outcomes (
                    interaction_id TEXT PRIMARY KEY REFERENCES interactions(event_id),
                    attempt INTEGER NOT NULL, status TEXT NOT NULL, reason TEXT NOT NULL
                );
                CREATE TRIGGER IF NOT EXISTS question_outcomes_immutable_update BEFORE UPDATE ON question_outcomes
                    BEGIN SELECT RAISE(ABORT, 'question outcomes are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS question_outcomes_immutable_delete BEFORE DELETE ON question_outcomes
                    BEGIN SELECT RAISE(ABORT, 'question outcomes are immutable'); END;
                CREATE TABLE IF NOT EXISTS question_notice_delivery (
                    interaction_id TEXT PRIMARY KEY REFERENCES question_outcomes(interaction_id),
                    state TEXT NOT NULL, attempt INTEGER NOT NULL DEFAULT 0,
                    retry_after_ns INTEGER NOT NULL DEFAULT 0, outcome BLOB
                );
                CREATE TABLE IF NOT EXISTS control_outcomes (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE REFERENCES requests(event_id),
                    attempt INTEGER NOT NULL, principal TEXT NOT NULL, operation TEXT NOT NULL,
                    correlation TEXT NOT NULL, status TEXT NOT NULL, result_raw BLOB NOT NULL
                );
                CREATE TABLE IF NOT EXISTS control_reply_delivery (
                    event_id TEXT PRIMARY KEY REFERENCES control_outcomes(event_id),
                    state TEXT NOT NULL CHECK(state IN ('pending','inflight','uncertain','delivered','denied')),
                    attempt INTEGER NOT NULL DEFAULT 0, retry_after_ns INTEGER NOT NULL DEFAULT 0, outcome BLOB
                );
                CREATE TRIGGER IF NOT EXISTS observations_immutable_update
                    BEFORE UPDATE ON observations BEGIN SELECT RAISE(ABORT, 'raw observations are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS observations_immutable_delete
                    BEFORE DELETE ON observations BEGIN SELECT RAISE(ABORT, 'raw observations are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS turn_bindings_immutable_update
                    BEFORE UPDATE ON turn_bindings BEGIN SELECT RAISE(ABORT, 'turn bindings are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS turn_bindings_immutable_delete
                    BEFORE DELETE ON turn_bindings BEGIN SELECT RAISE(ABORT, 'turn bindings are immutable'); END;
                CREATE TABLE IF NOT EXISTS followup_attempts (
                    event_id TEXT NOT NULL REFERENCES requests(event_id),
                    attempt INTEGER NOT NULL CHECK(attempt > 1), principal TEXT NOT NULL,
                    correlation TEXT NOT NULL, PRIMARY KEY(event_id,attempt)
                );
                CREATE TRIGGER IF NOT EXISTS followup_attempts_immutable_update
                    BEFORE UPDATE ON followup_attempts BEGIN SELECT RAISE(ABORT, 'follow-up attempts are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS followup_attempts_immutable_delete
                    BEFORE DELETE ON followup_attempts BEGIN SELECT RAISE(ABORT, 'follow-up attempts are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS control_outcomes_immutable_update
                    BEFORE UPDATE ON control_outcomes BEGIN SELECT RAISE(ABORT, 'control outcomes are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS control_outcomes_immutable_delete
                    BEFORE DELETE ON control_outcomes BEGIN SELECT RAISE(ABORT, 'control outcomes are immutable'); END;
                CREATE TABLE IF NOT EXISTS conversation_activity (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    revision INTEGER NOT NULL, boot_id TEXT NOT NULL, last_ns INTEGER NOT NULL,
                    goal_id TEXT,
                    armed INTEGER NOT NULL CHECK(armed IN (0,1))
                );
                CREATE TABLE IF NOT EXISTS preservation_goals (goal_id TEXT PRIMARY KEY);
                CREATE TABLE IF NOT EXISTS delivery_pause (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    paused INTEGER NOT NULL CHECK(paused IN (0,1))
                );
            """)
            # Preserve IDs already presented to a live worker before upgrading.
            self.db.execute('BEGIN IMMEDIATE')
            try:
                rows=self.db.execute('SELECT r.event_id,r.sequence,o.raw_frame FROM requests r '
                    'JOIN observations o ON o.sequence=r.first_observation '
                    'LEFT JOIN message_ids m ON m.event_id=r.event_id WHERE m.event_id IS NULL').fetchall()
                for event_id,sequence,raw in rows:
                    frame=json.loads(bytes(raw)); payload=frame['payload']
                    user=payload['event']['user'] if frame['type']=='events_api' else payload['user_id']
                    if not isinstance(user,str) or not user: raise ValueError('Legacy message sender is unavailable')
                    self.db.execute('INSERT INTO message_ids VALUES(?,?,?,1)',(event_id,user,sequence))
                self.db.execute('COMMIT')
            except BaseException:
                self.db.execute('ROLLBACK'); raise
            if not had_delivery_pause: self.db.execute('INSERT INTO delivery_pause VALUES (1,0)')
            now=time.monotonic_ns()
            self.db.execute('INSERT OR IGNORE INTO conversation_activity VALUES (1,0,?,?,NULL,0)',
                            (self.boot_id,now))
            self.db.execute('UPDATE conversation_activity SET boot_id=?,last_ns=? '
                            'WHERE singleton=1 AND (boot_id!=? OR last_ns>?)',
                            (self.boot_id,now,self.boot_id,now))
            # The exclusive lease proves the previous owner is gone. An
            # interrupted submission is unconfirmed and must be retried under
            # a fresh governance decision; it may already have taken effect.
            self.db.execute("UPDATE requests SET state = 'uncertain' WHERE state = 'inflight'")
            self.db.execute('BEGIN IMMEDIATE')
            try:
                self.db.execute('INSERT OR IGNORE INTO question_outcomes(interaction_id,attempt,status,reason) '
                    "SELECT event_id,attempt,'uncertain',CASE WHEN event_id LIKE 'interaction:view:%' THEN ? ELSE ? END "
                    "FROM interactions WHERE state IN ('inflight','uncertain')",(UNCERTAIN_ANSWER,UNCERTAIN_MODAL))
                self.db.execute("UPDATE interactions SET state='uncertain' WHERE state='inflight'")
                self.db.execute('COMMIT')
            except BaseException:
                self.db.execute('ROLLBACK'); raise
            self.db.execute("UPDATE question_notice_delivery SET state='uncertain',retry_after_ns=0 WHERE state='inflight'")
            self.db.execute("UPDATE control_reply_delivery SET state='uncertain',retry_after_ns=0 WHERE state='inflight'")
        except BaseException:
            self.db.close()
            raise

    def delivery_paused(self):
        row=self.db.execute('SELECT paused FROM delivery_pause WHERE singleton=1').fetchone()
        if row is None or row[0] not in (0,1): raise RuntimeError('Delivery pause state is unavailable')
        return bool(row[0])

    def set_delivery_paused(self,paused):
        if type(paused) is not bool: raise ValueError('A boolean delivery pause is required')
        changed=self.db.execute('UPDATE delivery_pause SET paused=? WHERE singleton=1',(int(paused),)).rowcount
        if changed!=1: raise RuntimeError('Delivery pause state is unavailable')

    def ingest(self, raw, *, team_id, bot_id):
        """Durably retain a frame before its caller considers acknowledging it.

        Every valid frame is appended, including ignored events and duplicates.
        A conflict is recorded before it is reported. Invalid frames fail before
        this receipt layer; the surrounding audit must capture those separately.
        """
        request = extract(raw, team_id=team_id, bot_id=bot_id)
        interaction=extract_interaction(raw,team_id=team_id,bot_id=bot_id)
        selected=request or interaction
        digest = _payload_digest(raw) if selected else None
        conflict = False
        self.db.execute("BEGIN IMMEDIATE")
        try:
            observation = self.db.execute("INSERT INTO observations(event_id, raw_frame) VALUES (?, ?)",
                                          (selected.event_id if selected else None, raw)).lastrowid
            if request:
                existing = self.db.execute("SELECT payload_sha256 FROM requests WHERE event_id = ?",
                                           (request.event_id,)).fetchone()
                if existing:
                    conflict = existing[0] != digest
                else:
                    self.db.execute("INSERT INTO requests(event_id, payload_sha256, first_observation, state) "
                                    "VALUES (?, ?, ?, 'received')", (request.event_id, digest, observation))
                    self.db.execute('INSERT INTO message_ids(event_id,user_id,user_sequence) '
                        'SELECT ?,?,COALESCE(MAX(user_sequence),0)+1 FROM message_ids WHERE user_id=?',
                        (request.event_id,request.user_id,request.user_id))
                    self.db.execute('UPDATE conversation_activity SET revision=revision+1,boot_id=?,last_ns=?,'
                                    'goal_id=?,armed=0 WHERE singleton=1',
                                    (self.boot_id,time.monotonic_ns(),uuid.uuid4().hex))
            elif interaction:
                existing=self.db.execute('SELECT payload_sha256 FROM interactions WHERE event_id=?',
                                         (interaction.event_id,)).fetchone()
                if existing: conflict=existing[0]!=digest
                else:
                    self.db.execute("INSERT INTO interactions(event_id,payload_sha256,first_observation,state) "
                                    "VALUES(?,?,?,'received')",(interaction.event_id,digest,observation))
                    self.db.execute('UPDATE conversation_activity SET revision=revision+1,boot_id=?,last_ns=?,'
                                    'goal_id=?,armed=0 WHERE singleton=1',
                                    (self.boot_id,time.monotonic_ns(),uuid.uuid4().hex))
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        if conflict:
            raise ReceiptConflict("Slack event ID was reused with different content")
        return request

    def begin_inactive_preservation(self, *, threshold_ns=6*60*60*1_000_000_000):
        """Reserve one stable goal ID only after the configured inactivity period.

        Any retained unconfirmed Slack request prevents scheduling. A reboot or
        monotonic clock regression restarts the timer conservatively. The caller
        must audit and submit the returned request, then confirm its outcome.
        """
        if type(threshold_ns) is not int or threshold_ns<=0:
            raise ValueError('A positive inactivity threshold is required')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            revision,boot,last_ns,goal_id,armed=self.db.execute(
                'SELECT revision,boot_id,last_ns,goal_id,armed '
                'FROM conversation_activity WHERE singleton=1').fetchone()
            now=time.monotonic_ns()
            if boot!=self.boot_id or now<last_ns:
                self.db.execute('UPDATE conversation_activity SET boot_id=?,last_ns=? WHERE singleton=1',
                                (self.boot_id,now))
                result=None
            elif (revision==0 or armed or now-last_ns<=threshold_ns or
                  self.db.execute("SELECT 1 FROM requests WHERE state!='confirmed' LIMIT 1").fetchone() or
                  self.db.execute("SELECT 1 FROM interactions WHERE state!='confirmed' LIMIT 1").fetchone()):
                result=None
            else:
                previous=[row[0] for row in self.db.execute(
                    'SELECT goal_id FROM preservation_goals WHERE goal_id!=? ORDER BY goal_id LIMIT 4097',
                    (goal_id,))]
                if len(previous)>4096:
                    # Never discard uncertain predecessors to fit the transport.
                    result=None
                else:
                    self.db.execute('INSERT OR IGNORE INTO preservation_goals(goal_id) VALUES (?)',(goal_id,))
                    result={'revision':revision,'goal_id':goal_id,'previous_goal_ids':previous}
            self.db.execute('COMMIT')
            return result
        except BaseException:
            self.db.execute('ROLLBACK')
            raise

    def confirm_inactive_preservation(self, *, revision, goal_id):
        """Confirm scheduling without marking a later conversation inactive."""
        self.db.execute('BEGIN IMMEDIATE')
        try:
            changed=self.db.execute('UPDATE conversation_activity SET armed=1 '
                'WHERE singleton=1 AND revision=? AND goal_id=? AND '
                'EXISTS (SELECT 1 FROM preservation_goals WHERE goal_id=?)',
                (revision,goal_id,goal_id)).rowcount
            if changed==1:
                # Confirmed current goal supersedes earlier possible goals.
                self.db.execute('DELETE FROM preservation_goals WHERE goal_id!=?',(goal_id,))
            self.db.execute('COMMIT')
            return changed==1
        except BaseException:
            self.db.execute('ROLLBACK')
            raise

    def current_inactive_preservation(self):
        """Observe the currently armed generation without changing it."""
        row=self.db.execute('SELECT revision,goal_id,armed FROM conversation_activity WHERE singleton=1').fetchone()
        if (row is None or not row[2] or not row[1] or
                self.db.execute("SELECT 1 FROM requests WHERE state!='confirmed' LIMIT 1").fetchone() or
                self.db.execute("SELECT 1 FROM interactions WHERE state!='confirmed' LIMIT 1").fetchone()):
            return None
        return {'revision':row[0],'goal_id':row[1]}

    def received_page(self,*,after=0,limit=100):
        """Read a bounded page of messages awaiting submission."""
        if type(after) is not int or not 0<=after<2**63 or type(limit) is not int or not 1<=limit<=1000:
            raise ValueError('A bounded receipt page is required')
        rows=self.db.execute("SELECT r.sequence,r.event_id,o.raw_frame FROM requests r "
            "JOIN observations o ON o.sequence=r.first_observation "
            "WHERE r.state='received' AND r.sequence>? ORDER BY r.sequence LIMIT ?",(after,limit)).fetchall()
        return [(sequence,event_id,bytes(raw)) for sequence,event_id,raw in rows]

    def pending_interactions(self,*,after=0,limit=100):
        """Read pending or uncertain interactions without resubmitting either."""
        if type(after) is not int or not 0<=after<2**63 or type(limit) is not int or not 1<=limit<=1000:
            raise ValueError('A bounded interaction page is required')
        rows=self.db.execute('SELECT i.sequence,i.event_id,i.state,i.attempt,o.raw_frame FROM interactions i '
            'JOIN observations o ON o.sequence=i.first_observation '
            "WHERE i.sequence>? AND i.state IN ('received','uncertain') ORDER BY i.sequence LIMIT ?",(after,limit))
        return [(sequence,event_id,state,attempt,bytes(raw)) for sequence,event_id,state,attempt,raw in rows]

    def begin_interaction(self,event_id):
        """Start a received interaction once; uncertain attempts require reconciliation."""
        row=self.db.execute("UPDATE interactions SET state='inflight',attempt=attempt+1 "
                            "WHERE event_id=? AND state='received' RETURNING attempt",(event_id,)).fetchone()
        if row is None: raise StaleAttempt('No unattempted interaction is available')
        return row[0]

    def finish_interaction(self,event_id,attempt,*,confirmed):
        if type(attempt) is not int or attempt<1 or type(confirmed) is not bool:
            raise ValueError('A valid interaction attempt and outcome are required')
        state='confirmed' if confirmed else 'uncertain'
        changed=self.db.execute("UPDATE interactions SET state=? WHERE event_id=? AND state='inflight' AND attempt=?",
                                (state,event_id,attempt)).rowcount
        if changed!=1: raise StaleAttempt('Interaction attempt is no longer current')

    def finish_question_outcome(self,event_id,attempt,*,status,reason):
        """Retain a reason atomically with the confirmed interaction."""
        question_outcome(event_id,attempt,status,reason)
        if status=='uncertain': raise ValueError('Use the uncertain outcome operation')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            changed=self.db.execute("UPDATE interactions SET state='confirmed' WHERE event_id=? "
                                    "AND state='inflight' AND attempt=?",(event_id,attempt)).rowcount
            if changed!=1: raise StaleAttempt('Interaction attempt is no longer current')
            self.db.execute('INSERT INTO question_outcomes(interaction_id,attempt,status,reason) VALUES(?,?,?,?)',
                            (event_id,attempt,status,reason))
            self.db.execute('COMMIT')
        except BaseException:
            self.db.execute('ROLLBACK'); raise

    def uncertain_question_outcome(self,event_id,attempt,*,reason):
        """Retain a notice source without allowing the interaction to replay."""
        question_outcome(event_id,attempt,'uncertain',reason)
        self.db.execute('BEGIN IMMEDIATE')
        try:
            changed=self.db.execute("UPDATE interactions SET state='uncertain' WHERE event_id=? "
                                    "AND state='inflight' AND attempt=?",(event_id,attempt)).rowcount
            if changed!=1: raise StaleAttempt('Interaction attempt is no longer current')
            self.db.execute('INSERT INTO question_outcomes(interaction_id,attempt,status,reason) VALUES(?,?,?,?)',
                            (event_id,attempt,'uncertain',reason))
            self.db.execute('COMMIT')
        except BaseException:
            self.db.execute('ROLLBACK'); raise

    def question_outcome(self,event_id):
        row=self.db.execute('SELECT interaction_id,attempt,status,reason FROM question_outcomes '
                            'WHERE interaction_id=?',(event_id,)).fetchone()
        return dict(zip(('interaction_id','attempt','status','reason'),row)) if row else None

    def pending_question_notices(self,*,after=0,limit=100):
        if type(after) is not int or not 0<=after<2**63 or type(limit) is not int or not 1<=limit<=1000:
            raise ValueError('A bounded question notice page is required')
        rows=self.db.execute('SELECT i.sequence,q.interaction_id,q.attempt,q.status,q.reason,o.raw_frame '
            'FROM question_outcomes q JOIN interactions i ON i.event_id=q.interaction_id '
            'JOIN observations o ON o.sequence=i.first_observation '
            'LEFT JOIN question_notice_delivery d ON d.interaction_id=q.interaction_id '
            "WHERE i.sequence>? AND (d.interaction_id IS NULL OR (d.state IN ('pending','uncertain') "
            'AND d.retry_after_ns<=?)) ORDER BY i.sequence LIMIT ?', (after,time.time_ns(),limit)).fetchall()
        return [dict(zip(('sequence','interaction_id','attempt','status','reason','raw_frame'),
                         (*row[:5],bytes(row[5])))) for row in rows]

    def begin_question_notice(self,event_id):
        self.db.execute('BEGIN IMMEDIATE')
        try:
            self.db.execute("INSERT OR IGNORE INTO question_notice_delivery(interaction_id,state) VALUES(?,'pending')",(event_id,))
            row=self.db.execute("UPDATE question_notice_delivery SET state='inflight',attempt=attempt+1 "
                "WHERE interaction_id=? AND state IN ('pending','uncertain') RETURNING attempt",(event_id,)).fetchone()
            if row is None: raise StaleAttempt('No retryable question notice is available')
            self.db.execute('COMMIT'); return row[0]
        except BaseException:
            self.db.execute('ROLLBACK'); raise

    def finish_question_notice(self,event_id,attempt,result):
        state,raw=question_notice_outcome(event_id,attempt,result)
        changed=self.db.execute("UPDATE question_notice_delivery SET state=?,outcome=? "
            "WHERE interaction_id=? AND state='inflight' AND attempt=? AND outcome IS NULL",
            (state,raw,event_id,attempt)).rowcount
        if changed!=1: raise StaleAttempt('Question notice attempt is no longer current')

    def uncertain_question_notice(self,event_id,attempt,*,retry_delay=5):
        if type(retry_delay) is not int or not 0<=retry_delay<=300: raise ValueError('Invalid retry delay')
        changed=self.db.execute("UPDATE question_notice_delivery SET state='uncertain',retry_after_ns=? "
            "WHERE interaction_id=? AND state='inflight' AND attempt=?",
            (time.time_ns()+retry_delay*1_000_000_000,event_id,attempt)).rowcount
        if changed!=1: raise StaleAttempt('Question notice attempt is no longer current')

    def defer_interaction(self,event_id,attempt):
        """Requeue a view submission only when the worker refused before effect."""
        if (not isinstance(event_id,str) or not event_id.startswith('interaction:view:')
                or type(attempt) is not int or attempt<1):
            raise ValueError('A valid view submission attempt is required')
        changed=self.db.execute("UPDATE interactions SET state='received' WHERE event_id=? "
                                "AND state='inflight' AND attempt=?",(event_id,attempt)).rowcount
        if changed!=1: raise StaleAttempt('Interaction attempt is no longer current')

    def reconcile_interaction(self,event_id,attempt):
        """Retire an uncertain attempt only after external reconciliation."""
        if type(attempt) is not int or attempt<1: raise ValueError('A valid interaction attempt is required')
        changed=self.db.execute("UPDATE interactions SET state='confirmed' WHERE event_id=? "
                                "AND state='uncertain' AND attempt=?",(event_id,attempt)).rowcount
        if changed!=1: raise StaleAttempt('Interaction attempt is no longer uncertain')

    def confirm_interaction_view(self,event_id,attempt,*,view_id,worker_event_id,principal,user_id,team_id,bot_id,
                                 channel,thread_ts,message_ts,request_id,view_sha256):
        """Atomically confirm a modal-open attempt and retain its source binding."""
        if type(attempt) is not int or attempt<1: raise ValueError('A valid interaction attempt is required')
        row=self.db.execute('SELECT i.state,i.attempt,o.raw_frame FROM interactions i '
            'JOIN observations o ON o.sequence=i.first_observation WHERE i.event_id=?',(event_id,)).fetchone()
        if row is None or row[:2]!=('inflight',attempt): raise StaleAttempt('Interaction attempt is no longer current')
        question_view_source(bytes(row[2]),interaction_id=event_id,view_id=view_id,worker_event_id=worker_event_id,
            principal=principal,user_id=user_id,team_id=team_id,bot_id=bot_id,channel=channel,
            thread_ts=thread_ts,message_ts=message_ts,request_id=request_id,view_sha256=view_sha256)
        self.db.execute('BEGIN IMMEDIATE')
        try:
            changed=self.db.execute("UPDATE interactions SET state='confirmed' WHERE event_id=? "
                                    "AND state='inflight' AND attempt=?",(event_id,attempt)).rowcount
            if changed!=1: raise StaleAttempt('Interaction attempt is no longer current')
            self.db.execute('INSERT INTO question_views(view_id,interaction_id,worker_event_id,principal,user_id,'
                            'channel,thread_ts,message_ts,request_id,view_sha256) VALUES(?,?,?,?,?,?,?,?,?,?)',
                            (view_id,event_id,worker_event_id,principal,user_id,channel,thread_ts,message_ts,request_id,view_sha256))
            self.db.execute('COMMIT')
        except BaseException:
            self.db.execute('ROLLBACK'); raise

    def question_view(self,view_id):
        if not isinstance(view_id,str) or not re.fullmatch(r'V[A-Z0-9]{1,31}',view_id):
            raise ValueError('A view ID is required')
        row=self.db.execute('SELECT view_id,interaction_id,worker_event_id,principal,user_id,channel,thread_ts,'
                            'message_ts,request_id,view_sha256 FROM question_views WHERE view_id=?',(view_id,)).fetchone()
        return dict(zip(('view_id','interaction_id','worker_event_id','principal','user_id','channel','thread_ts',
                         'message_ts','request_id','view_sha256'),row)) if row is not None else None

    def is_received(self,event_id):
        return self.db.execute("SELECT 1 FROM requests WHERE event_id=? AND state='received'",(event_id,)).fetchone() is not None

    def pending(self):
        """Include interrupted attempts; callers govern retries and serialize per principal."""
        rows = self.db.execute("SELECT r.event_id, o.raw_frame FROM requests r "
                               "JOIN observations o ON o.sequence = r.first_observation "
                               "WHERE r.state IN ('received', 'uncertain') ORDER BY r.sequence").fetchall()
        return [(event_id, bytes(raw)) for event_id, raw in rows]

    def message_id(self,event_id):
        """Look up the immutable identifier assigned when the request arrived."""
        row=self.db.execute('SELECT user_sequence,legacy FROM message_ids WHERE event_id=?',(event_id,)).fetchone()
        if row is None: raise ValueError('Retained Slack message is required')
        return message_identifier(row[0],legacy=bool(row[1]))

    def event_for_message_id(self,message_id):
        """Resolve only an unambiguous retained private ID in this legacy store."""
        if not isinstance(message_id,str) or re.fullmatch(r'u-[0-9]{4,19}',message_id) is None:
            raise ReceiptConflict('A private message ID is required')
        rows=self.db.execute('SELECT event_id,user_sequence,legacy FROM message_ids WHERE user_sequence=?',
                             (int(message_id[2:]),)).fetchall()
        matches=[event for event,number,legacy in rows if message_identifier(number,legacy=bool(legacy))==message_id]
        if len(matches)!=1: raise ReceiptConflict('Private message ID is unavailable or ambiguous')
        return matches[0]

    def retained_request(self,event_id):
        row=self.db.execute('SELECT r.state,o.raw_frame FROM requests r JOIN observations o '
                            'ON o.sequence=r.first_observation WHERE r.event_id=?',(event_id,)).fetchone()
        if row is None: raise ReceiptConflict('Slack receipt is unavailable')
        return {'state':row[0],'raw_frame':bytes(row[1])}

    def bind_sandbox_input(self,observation_id,origin_event_id,*,principal,turn_id,thread_id,payload_sha256):
        """Bind a sandbox-claimed input to an already verified user request."""
        from .worker_events import _observation_id
        if (not all(_observation_id(value) for value in (observation_id,origin_event_id,principal,turn_id,thread_id))
                or not isinstance(payload_sha256,str) or re.fullmatch(r'[0-9a-f]{64}',payload_sha256) is None):
            raise ValueError('A bounded sandbox input claim is required')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            if self.db.execute("SELECT 1 FROM requests WHERE event_id=? AND state='confirmed'",(origin_event_id,)).fetchone() is None:
                raise ReceiptConflict('The original user request is not confirmed')
            if self.db.execute('SELECT 1 FROM turn_bindings WHERE event_id=? AND principal=?',
                               (origin_event_id,principal)).fetchone() is None:
                raise ReceiptConflict('The original user request has no worker binding')
            value=(origin_event_id,principal,turn_id,thread_id,payload_sha256)
            self.db.execute('INSERT OR IGNORE INTO sandbox_inputs '
                '(observation_id,origin_event_id,principal,turn_id,thread_id,payload_sha256) VALUES(?,?,?,?,?,?)',
                (observation_id,*value))
            row=self.db.execute('SELECT origin_event_id,principal,turn_id,thread_id,payload_sha256 '
                'FROM sandbox_inputs WHERE principal=? AND observation_id=?',(principal,observation_id)).fetchone()
            if row!=value: raise ReceiptConflict('Sandbox observation has conflicting content or ownership')
            self.db.execute('COMMIT')
        except BaseException:
            self.db.execute('ROLLBACK'); raise

    def known_message_ids(self,event_id,candidates):
        """Find candidate IDs previously assigned to this message's user."""
        if not candidates: return set()
        row=self.db.execute('SELECT user_id FROM message_ids WHERE event_id=?',(event_id,)).fetchone()
        if row is None: raise ValueError('Retained Slack message ID is required')
        numbers=list({int(value[2:]) for value in candidates}); found=[]
        for offset in range(0,len(numbers),500):
            batch=numbers[offset:offset+500]; marks=','.join('?' for _ in batch)
            found.extend(self.db.execute(f'SELECT user_sequence,legacy FROM message_ids WHERE user_id=? '
                                         f'AND user_sequence IN ({marks})',(row[0],*batch)).fetchall())
        return {message_identifier(number,legacy=bool(legacy)) for number,legacy in found} & set(candidates)

    def has_unconfirmed_submission(self):
        """An accepted worker input can precede its retained turn binding."""
        return self.db.execute("SELECT 1 FROM requests WHERE state IN ('inflight','uncertain') LIMIT 1").fetchone() is not None

    def begin(self, event_id, *, include_previous=False, max_attempts=None):
        """Record an attempt and optionally return its state before the attempt."""
        if type(include_previous) is not bool: raise ValueError('Invalid prior-state option')
        if max_attempts is not None and (type(max_attempts) is not int or max_attempts<1):
            raise ValueError('Invalid attempt limit')
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute("SELECT state, attempt FROM requests WHERE event_id = ?", (event_id,)).fetchone()
            if row is None or row[0] not in {"received", "uncertain"}:
                raise StaleAttempt("No retryable Slack request is available")
            if max_attempts is not None and row[1]>=max_attempts:
                raise RetryExhausted('Slack request retry limit reached')
            attempt = row[1] + 1
            self.db.execute("UPDATE requests SET state = 'inflight', attempt = ? WHERE event_id = ?",
                            (attempt, event_id))
            self.db.execute("COMMIT")
            return (attempt, row[0]) if include_previous else attempt
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def confirm(self, event_id, attempt):
        changed = self.db.execute("UPDATE requests SET state = 'confirmed' "
                                  "WHERE event_id = ? AND state IN ('inflight', 'uncertain') AND attempt = ?",
                                  (event_id, attempt)).rowcount
        if changed != 1:
            raise StaleAttempt("Slack request attempt is no longer current")

    def confirm_control(self,event_id,attempt,*,principal,operation,correlation,status,result):
        """Atomically confirm a control and retain its observed result."""
        raw=control_outcome(event_id,attempt,principal=principal,operation=operation,correlation=correlation,
                            status=status,result=result)
        self.db.execute('BEGIN IMMEDIATE')
        try:
            changed=self.db.execute("UPDATE requests SET state='confirmed' WHERE event_id=? AND state='inflight' AND attempt=?",
                                    (event_id,attempt)).rowcount
            if changed!=1: raise StaleAttempt('Slack request attempt is no longer current')
            self.db.execute('INSERT INTO control_outcomes(event_id,attempt,principal,operation,correlation,status,result_raw) '
                            'VALUES(?,?,?,?,?,?,?)',(event_id,attempt,principal,operation,correlation,status,raw))
            self.db.execute('COMMIT')
        except BaseException:
            self.db.execute('ROLLBACK'); raise

    def control_outcomes(self,*,after=0,limit=100):
        """Read retained outcomes and source frames in outcome-commit order."""
        if type(after) is not int or not 0<=after<2**63 or type(limit) is not int or not 1<=limit<=1000:
            raise ValueError('A bounded control outcome page is required')
        rows=self.db.execute('SELECT c.sequence,c.event_id,c.attempt,c.principal,c.operation,c.correlation,c.status,'
            'c.result_raw,o.raw_frame FROM control_outcomes c JOIN requests r ON r.event_id=c.event_id '
            'JOIN observations o ON o.sequence=r.first_observation WHERE c.sequence>? ORDER BY c.sequence LIMIT ?',
            (after,limit)).fetchall()
        return [dict(zip(('sequence','event_id','attempt','principal','operation','correlation','status','result_raw','raw_frame'),
                         (*row[:7],bytes(row[7]),bytes(row[8])))) for row in rows]

    def pending_control_replies(self,*,after=0,limit=100):
        """Return retained results without a terminal delivery outcome."""
        if type(after) is not int or not 0<=after<2**63 or type(limit) is not int or not 1<=limit<=1000:
            raise ValueError('A bounded control reply page is required')
        rows=self.db.execute('SELECT c.sequence,c.event_id,c.attempt,c.principal,c.operation,c.correlation,'
            'c.status,c.result_raw,o.raw_frame FROM control_outcomes c '
            'JOIN requests r ON r.event_id=c.event_id JOIN observations o ON o.sequence=r.first_observation '
            'LEFT JOIN control_reply_delivery d ON d.event_id=c.event_id '
            "WHERE c.sequence>? AND (d.event_id IS NULL OR (d.state IN ('pending','uncertain') AND d.retry_after_ns<=?)) "
            'ORDER BY c.sequence LIMIT ?', (after,time.time_ns(),limit)).fetchall()
        return [dict(zip(('sequence','event_id','attempt','principal','operation','correlation','status','result_raw','raw_frame'),
                         (*row[:7],bytes(row[7]),bytes(row[8])))) for row in rows]

    def begin_control_reply(self,event_id):
        self.db.execute('BEGIN IMMEDIATE')
        try:
            self.db.execute("INSERT OR IGNORE INTO control_reply_delivery(event_id,state) VALUES(?,'pending')",(event_id,))
            row=self.db.execute("UPDATE control_reply_delivery SET state='inflight',attempt=attempt+1 "
                "WHERE event_id=? AND state IN ('pending','uncertain') RETURNING attempt",(event_id,)).fetchone()
            if row is None: raise StaleAttempt('No retryable control reply is available')
            self.db.execute('COMMIT'); return row[0]
        except BaseException:
            self.db.execute('ROLLBACK'); raise

    def finish_control_reply(self,event_id,attempt,result):
        state,raw=control_reply_outcome(event_id,attempt,result)
        changed=self.db.execute("UPDATE control_reply_delivery SET state=?,outcome=? "
            "WHERE event_id=? AND state='inflight' AND attempt=? AND outcome IS NULL",
            (state,raw,event_id,attempt)).rowcount
        if changed!=1: raise StaleAttempt('Control reply attempt is no longer current')

    def uncertain_control_reply(self,event_id,attempt,*,retry_delay=5):
        if type(retry_delay) is not int or not 0<=retry_delay<=300: raise ValueError('Invalid retry delay')
        changed=self.db.execute("UPDATE control_reply_delivery SET state='uncertain',retry_after_ns=? "
            "WHERE event_id=? AND state='inflight' AND attempt=?",
            (time.time_ns()+retry_delay*1_000_000_000,event_id,attempt)).rowcount
        if changed!=1: raise StaleAttempt('Control reply attempt is no longer current')

    def confirm_bound(self, event_id, attempt, *, principal, correlation, result):
        """Atomically retain an untrusted native turn claim and confirm its attempt."""
        def identifier(value):
            return (isinstance(value, str) and 0 < len(value) <= 256
                    and not any(ord(char) < 33 or ord(char) == 127 for char in value))
        if not isinstance(result, dict): raise ValueError('Native result is invalid')
        start = result.get('turn')
        start_id = start.get('id') if isinstance(start, dict) else None
        steer_id = result.get('turnId')
        if (not identifier(principal) or not identifier(correlation)
                or (('turn' in result) == ('turnId' in result))
                or (identifier(start_id) == identifier(steer_id))):
            raise ValueError('Native result has no unique turn claim')
        turn_id = start_id if identifier(start_id) else steer_id
        self.db.execute('BEGIN IMMEDIATE')
        try:
            changed = self.db.execute("UPDATE requests SET state='confirmed' "
                "WHERE event_id=? AND state='inflight' AND attempt=?", (event_id, attempt)).rowcount
            if changed != 1: raise StaleAttempt('Slack request attempt is no longer current')
            self.db.execute('INSERT INTO turn_bindings(event_id,attempt,correlation,principal,turn_id) VALUES (?,?,?,?,?)',
                            (event_id,attempt,correlation,principal,turn_id))
            self.db.execute('COMMIT')
        except BaseException:
            self.db.execute('ROLLBACK')
            raise
        return turn_id

    def bindings(self, turn_id, *, principal, limit=100):
        """Return retained source frames for a principal and claimed native turn."""
        if (not isinstance(turn_id, str) or not turn_id or not isinstance(principal, str) or not principal
                or type(limit) is not int or not 1 <= limit <= 1000):
            raise ValueError('A principal, turn and bounded limit are required')
        rows = self.db.execute('SELECT b.event_id,b.attempt,b.correlation,o.raw_frame FROM turn_bindings b '
            'JOIN requests r ON r.event_id=b.event_id JOIN observations o ON o.sequence=r.first_observation '
            'WHERE b.principal=? AND b.turn_id=? ORDER BY b.sequence LIMIT ?',
            (principal,turn_id,limit)).fetchall()
        result=[(event_id,attempt,correlation,bytes(raw)) for event_id,attempt,correlation,raw in rows]
        if len(result)<limit:
            extra=self.db.execute('SELECT b.origin_event_id,b.observation_id,o.raw_frame FROM sandbox_inputs b '
                'JOIN requests r ON r.event_id=b.origin_event_id JOIN observations o ON o.sequence=r.first_observation '
                'WHERE b.principal=? AND b.turn_id=? ORDER BY b.sequence LIMIT ?',
                (principal,turn_id,limit-len(result))).fetchall()
            result.extend((event_id,0,'sandbox:'+observation_id,bytes(raw)) for event_id,observation_id,raw in extra)
        return result

    def followup_bound(self,event_id,*,principal,correlation=None):
        correlation=followup_correlation(event_id) if correlation is None else correlation
        if not is_followup_correlation(event_id,correlation): raise ValueError('Invalid follow-up correlation')
        rows=self.db.execute('SELECT turn_id FROM turn_bindings WHERE event_id=? AND principal=? AND correlation=?',
                             (event_id,principal,correlation)).fetchall()
        if len(rows)>1: raise ReceiptConflict('Duplicate follow-up binding')
        return rows[0][0] if rows else None

    def source_turns(self,event_id,*,principal):
        rows=self.db.execute('SELECT turn_id FROM turn_bindings WHERE event_id=? AND principal=? '
                             'ORDER BY sequence LIMIT 1001',(event_id,principal)).fetchall()
        if len(rows)>1000: raise ReceiptConflict('Too many source turn bindings')
        return list(dict.fromkeys(row[0] for row in rows))

    def followup_origin(self,event_id,*,principal,turn_id,allow_same=False):
        """Return the unique original turn for this bound internal follow-up."""
        correlation=followup_correlation(event_id)
        if not isinstance(principal,str) or not principal or not isinstance(turn_id,str) or not turn_id or type(allow_same) is not bool:
            raise ValueError('A principal and follow-up turn are required')
        rows=self.db.execute('SELECT correlation,turn_id FROM turn_bindings '
            'WHERE event_id=? AND principal=? LIMIT 1001',(event_id,principal)).fetchall()
        if len(rows)>1000: return None
        followups={turn for key,turn in rows if is_followup_correlation(event_id,key)}
        origins={turn for key,turn in rows if not is_followup_correlation(event_id,key)}
        if turn_id not in followups or len(origins)!=1: return None
        origin=next(iter(origins))
        return origin if allow_same or origin!=turn_id else None

    def begin_followup(self,event_id,*,principal,correlation=None,max_attempts=None):
        """Durably count a follow-up before it can reach the worker."""
        correlation=followup_correlation(event_id) if correlation is None else correlation
        if not is_followup_correlation(event_id,correlation): raise ValueError('Invalid follow-up correlation')
        if max_attempts is not None and (type(max_attempts) is not int or max_attempts<1):
            raise ValueError('Invalid follow-up attempt limit')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row=self.db.execute("SELECT attempt FROM requests WHERE event_id=? AND state='confirmed'",
                                (event_id,)).fetchone()
            if row is None: raise StaleAttempt('Follow-up has no confirmed user message')
            existing=self.db.execute('SELECT 1 FROM turn_bindings WHERE event_id=? AND principal=? AND correlation=?',
                                     (event_id,principal,correlation)).fetchone()
            if existing is not None:
                self.db.execute('COMMIT'); return None
            if self.db.execute('SELECT 1 FROM turn_bindings WHERE event_id=? AND principal=?',
                               (event_id,principal)).fetchone() is None:
                raise StaleAttempt('Follow-up has no confirmed user message')
            if max_attempts is not None and row[0]>=max_attempts:
                raise RetryExhausted('Slack request retry limit reached')
            attempt=row[0]+1
            self.db.execute('UPDATE requests SET attempt=? WHERE event_id=?',(attempt,event_id))
            self.db.execute('INSERT INTO followup_attempts(event_id,attempt,principal,correlation) VALUES(?,?,?,?)',
                            (event_id,attempt,principal,correlation))
            self.db.execute('COMMIT'); return attempt
        except BaseException:
            self.db.execute('ROLLBACK'); raise

    def retry_exhausted(self,event_id,*,max_attempts):
        if type(max_attempts) is not int or max_attempts<1: raise ValueError('Invalid attempt limit')
        row=self.db.execute('SELECT attempt FROM requests WHERE event_id=?',(event_id,)).fetchone()
        if row is None: raise ReceiptConflict('Slack receipt is unavailable')
        return row[0]>=max_attempts

    def confirm_followup(self,event_id,*,principal,result,correlation=None,attempt=None):
        correlation=followup_correlation(event_id) if correlation is None else correlation
        if not is_followup_correlation(event_id,correlation): raise ValueError('Invalid follow-up correlation')
        turn_id=followup_turn(result)
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row=self.db.execute('SELECT turn_id FROM turn_bindings WHERE event_id=? AND principal=? AND correlation=?',
                                (event_id,principal,correlation)).fetchone()
            if row is not None:
                if row[0]!=turn_id: raise ReceiptConflict('Follow-up turn claim changed')
            else:
                if (type(attempt) is not int or attempt<2 or self.db.execute(
                        'SELECT 1 FROM followup_attempts WHERE event_id=? AND attempt=? AND principal=? AND correlation=?',
                        (event_id,attempt,principal,correlation)).fetchone() is None):
                    raise StaleAttempt('Follow-up attempt was not admitted')
                self.db.execute('INSERT INTO turn_bindings(event_id,attempt,correlation,principal,turn_id) VALUES (?,?,?,?,?)',
                                (event_id,attempt,correlation,principal,turn_id))
            self.db.execute('COMMIT')
        except BaseException:
            self.db.execute('ROLLBACK'); raise
        return turn_id

    def uncertain(self, event_id, attempt):
        """Release a timed-out attempt for a separately governed retry."""
        changed = self.db.execute("UPDATE requests SET state = 'uncertain' "
                                  "WHERE event_id = ? AND state = 'inflight' AND attempt = ?",
                                  (event_id, attempt)).rowcount
        if changed != 1:
            raise StaleAttempt("Slack request attempt is no longer current")

    def defer(self, event_id, attempt, *, previous_state=None):
        """Restore the prior state after a confirmed refusal, or remain conservative."""
        if previous_state not in (None, 'received', 'uncertain'): raise ValueError('Invalid prior receipt state')
        changed = self.db.execute("UPDATE requests SET state = COALESCE(?, CASE WHEN attempt = 1 THEN 'received' "
                                  "ELSE 'uncertain' END) WHERE event_id = ? AND state = 'inflight' AND attempt = ?",
                                  (previous_state, event_id, attempt)).rowcount
        if changed != 1:
            raise StaleAttempt("Slack request attempt is no longer current")

    def close(self):
        if self.owner is None:
            return
        try:
            self.db.close()
        finally:
            os.close(self.owner)
            self.owner = None
