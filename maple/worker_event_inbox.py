"""Trusted local receipt for worker observations before transport acknowledgement.

This SQLite staging store is not a permanent audit plane or deployed boundary.
The Sandbox may forge observations, and events lost before receipt cannot be
recovered here.
"""

import asyncio
import fcntl
import json
import os
from pathlib import Path
import sqlite3
import stat

from .audit_latch import AuditLatch
from .private_storage import private_directory
from .worker_event_contract import (EventConflict, _BATCH_MAX_EVENTS, _BATCH_MAX_RAW_BYTES,
                                    _BATCH_MAX_TEXT_BYTES, _TAIL_MAX_EVENTS,
                                    CommandOutputLimitExceeded, decode_command_tail, decode_output_batch,
                                    first_observed_read, observed_save_revision, _READ_DIAGNOSTIC_WINDOW)
from .worker_events import command_output_progress, is_tool_observation


class WorkerEventInbox:
    """One trusted principal's durable, locally retained worker observations."""

    def __init__(self, directory, audit, *, principal):
        if not isinstance(audit, AuditLatch) or not isinstance(principal, str) or not principal:
            raise ValueError('A latched audit and principal are required')
        self.directory = private_directory(directory, require_absolute=True)
        self.audit, self.principal, self.lock = audit, principal, asyncio.Lock()
        self.owner = os.open(self.directory/'owner.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            self._check_file(self.owner)
            fcntl.flock(self.owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
            path = self.directory/'worker-events.sqlite3'
            descriptor = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try: self._check_file(descriptor)
            finally: os.close(descriptor)
            self.db = sqlite3.connect(path, isolation_level=None, timeout=5)
            try:
                if self.db.execute('PRAGMA journal_mode=WAL').fetchone()[0].lower() != 'wal':
                    raise RuntimeError('Worker inbox requires SQLite WAL mode')
                self.db.execute('PRAGMA synchronous=FULL')
                self.db.executescript('''
                    CREATE TABLE IF NOT EXISTS events (
                        sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                        principal TEXT NOT NULL, event_id TEXT NOT NULL, payload BLOB NOT NULL,
                        processed INTEGER NOT NULL DEFAULT 0 CHECK(processed IN (0, 1)),
                        UNIQUE(principal, event_id));
                    CREATE TRIGGER IF NOT EXISTS no_event_delete BEFORE DELETE ON events
                        BEGIN SELECT RAISE(ABORT, 'worker events are immutable'); END;
                    CREATE TRIGGER IF NOT EXISTS no_event_content_update
                        BEFORE UPDATE OF principal, event_id, payload ON events
                        BEGIN SELECT RAISE(ABORT, 'worker events are immutable'); END;
                    CREATE INDEX IF NOT EXISTS events_turn_kind ON events (
                        principal, json_extract(CAST(payload AS TEXT), '$.event.turn_id'),
                        json_extract(CAST(payload AS TEXT), '$.event.type'));
                    CREATE TABLE IF NOT EXISTS output_batches (
                        principal TEXT NOT NULL, anchor TEXT NOT NULL, PRIMARY KEY(principal,anchor));
                    CREATE TABLE IF NOT EXISTS output_batch_members (
                        principal TEXT NOT NULL, anchor TEXT NOT NULL, ordinal INTEGER NOT NULL,
                        event_id TEXT NOT NULL, PRIMARY KEY(principal,event_id),
                        UNIQUE(principal,anchor,ordinal));
                    CREATE TRIGGER IF NOT EXISTS output_batches_no_update BEFORE UPDATE ON output_batches
                        BEGIN SELECT RAISE(ABORT,'output batches are immutable'); END;
                    CREATE TRIGGER IF NOT EXISTS output_batches_no_delete BEFORE DELETE ON output_batches
                        BEGIN SELECT RAISE(ABORT,'output batches are immutable'); END;
                    CREATE TRIGGER IF NOT EXISTS output_members_no_update BEFORE UPDATE ON output_batch_members
                        BEGIN SELECT RAISE(ABORT,'output batch members are immutable'); END;
                    CREATE TRIGGER IF NOT EXISTS output_members_no_delete BEFORE DELETE ON output_batch_members
                        BEGIN SELECT RAISE(ABORT,'output batch members are immutable'); END;
                ''')
            except BaseException:
                self.db.close()
                raise
        except BaseException:
            os.close(self.owner)
            raise

    @staticmethod
    def _check_file(descriptor):
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError('Worker inbox files must be owner-only regular files')

    async def receive(self, source):
        """Persist an audited observation before acknowledging the source.

        If acknowledgement fails, the receipt remains pending and the source
        may redeliver it. The consumer must handle uncertain external effects.
        """
        if (getattr(source, 'audit', None) is not self.audit or getattr(source, 'principal', None) != self.principal
                or not callable(getattr(source, 'next', None)) or not callable(getattr(source, 'ack', None))):
            raise ValueError('The event source must share this audit and principal')
        async with self.lock:
            observed = await source.next()
            if (not isinstance(observed, dict) or set(observed) != {'id','event'}
                    or not isinstance(observed['id'], str) or not observed['id']
                    or not isinstance(observed['event'], dict)):
                raise ValueError('Invalid worker observation')
            payload = json.dumps(observed, ensure_ascii=True, allow_nan=False, sort_keys=True,
                                 separators=(',', ':')).encode()
            self.db.execute('BEGIN IMMEDIATE')
            try:
                existing = self.db.execute('SELECT payload FROM events WHERE principal=? AND event_id=?',
                                           (self.principal, observed['id'])).fetchone()
                if existing is None:
                    self.db.execute('INSERT INTO events(principal,event_id,payload) VALUES (?,?,?)',
                                    (self.principal, observed['id'], payload))
                elif existing[0] != payload:
                    raise EventConflict('Worker event identifier was reused with different content')
                self.db.execute('COMMIT')
            except BaseException:
                self.db.execute('ROLLBACK')
                raise
            await source.ack(observed['id'])
            return observed

    def pending(self, *, limit=100):
        if type(limit) is not int or not 1 <= limit <= 1000: raise ValueError('Invalid pending event limit')
        rows = self.db.execute('SELECT payload FROM events WHERE principal=? AND processed=0 ORDER BY sequence LIMIT ?',
                               (self.principal, limit)).fetchall()
        return [json.loads(row[0]) for row in rows]

    def get(self, event_id):
        """Read a retained observation, including one already processed."""
        if not isinstance(event_id, str) or not event_id: raise ValueError('Event id required')
        row = self.db.execute('SELECT payload FROM events WHERE principal=? AND event_id=?',
                              (self.principal, event_id)).fetchone()
        return json.loads(row[0]) if row is not None else None

    def position(self, event_id):
        """Return the immutable retention order of this principal's observation."""
        if not isinstance(event_id,str) or not event_id: raise ValueError('Event id required')
        row=self.db.execute('SELECT sequence FROM events WHERE principal=? AND event_id=?',
                            (self.principal,event_id)).fetchone()
        return row[0] if row is not None else None

    def has_final(self, turn_id):
        """Return whether a final event for this principal and turn is retained."""
        if not isinstance(turn_id,str) or not turn_id: raise ValueError('Turn id required')
        return self.db.execute("SELECT 1 FROM events WHERE principal=? "
            "AND json_extract(CAST(payload AS TEXT),'$.event.turn_id')=? "
            "AND json_extract(CAST(payload AS TEXT),'$.event.type')='final_answer' "
            "AND json_type(CAST(payload AS TEXT),'$.event.turn_id')='text' "
            "AND json_type(CAST(payload AS TEXT),'$.event.text')='text' "
            "AND (SELECT COUNT(*) FROM json_each(CAST(payload AS TEXT),'$.event'))=3 LIMIT 1",
            (self.principal,turn_id)).fetchone() is not None

    def has_pending_final(self, turn_id):
        """Avoid re-asking while an observed answer is still being staged."""
        if not isinstance(turn_id,str) or not turn_id: raise ValueError('Turn id required')
        return self.db.execute("SELECT 1 FROM events WHERE principal=? AND processed=0 "
            "AND json_extract(CAST(payload AS TEXT),'$.event.turn_id')=? "
            "AND json_extract(CAST(payload AS TEXT),'$.event.type')='final_answer' LIMIT 1",
            (self.principal,turn_id)).fetchone() is not None

    def has_completion(self, turn_id):
        """A retained completion supersedes a delayed start status."""
        if not isinstance(turn_id,str) or not turn_id: raise ValueError('Turn id required')
        return self.db.execute("SELECT 1 FROM events WHERE principal=? "
            "AND json_extract(CAST(payload AS TEXT),'$.event.turn_id')=? "
            "AND json_extract(CAST(payload AS TEXT),'$.event.type')='turn/completed' "
            "AND json_type(CAST(payload AS TEXT),'$.event.status')='text' LIMIT 1",
            (self.principal,turn_id)).fetchone() is not None

    def observed_web_read_command(self,turn_id,position,url):
        """Look for a retained reader invocation before the reply."""
        rows=self.db.execute("SELECT payload FROM events WHERE principal=? AND sequence>=? AND sequence<? "
            "AND json_extract(CAST(payload AS TEXT),'$.event.turn_id')=? "
            "AND json_extract(CAST(payload AS TEXT),'$.event.method')='item/completed' "
            "AND json_extract(CAST(payload AS TEXT),'$.event.params.item.type')='commandExecution'",
            (self.principal,max(1,position-_READ_DIAGNOSTIC_WINDOW),position,turn_id))
        return first_observed_read((row[0] for row in rows),turn_id,url)

    def observed_workspace_save(self,turn_id,position):
        """Check for a recorded save result before the final response."""
        rows=self.db.execute(
            "SELECT payload FROM events WHERE principal=? AND sequence>=? AND sequence<? "
            "AND json_extract(CAST(payload AS TEXT),'$.event.turn_id')=? "
            "AND json_extract(CAST(payload AS TEXT),'$.event.type')='tool_activity' "
            "AND json_extract(CAST(payload AS TEXT),'$.event.method')='item/completed' ORDER BY sequence DESC",
            (self.principal,max(1,position-_READ_DIAGNOSTIC_WINDOW),position,turn_id))
        return observed_save_revision((row[0] for row in rows),turn_id)

    def get_pending(self, event_id):
        if not isinstance(event_id, str) or not event_id: raise ValueError('Event id required')
        row = self.db.execute('SELECT payload FROM events WHERE principal=? AND event_id=? AND processed=0',
                              (self.principal, event_id)).fetchone()
        return json.loads(row[0]) if row is not None else None

    def output_batch(self, event_id):
        """Return an immutable batch containing a retained output delta, if any."""
        if not isinstance(event_id,str) or not event_id: raise ValueError('Event id required')
        row=self.db.execute('SELECT anchor FROM output_batch_members WHERE principal=? AND event_id=?',
                            (self.principal,event_id)).fetchone()
        if row is None: return None
        anchor=row[0]
        if self.db.execute('SELECT 1 FROM output_batches WHERE principal=? AND anchor=?',
                           (self.principal,anchor)).fetchone() is None:
            raise ValueError('Invalid output batch')
        members=self.db.execute('SELECT m.ordinal,m.event_id,e.payload FROM output_batch_members m '
            'LEFT JOIN events e ON e.principal=m.principal AND e.event_id=m.event_id '
            'WHERE m.principal=? AND m.anchor=? ORDER BY m.ordinal LIMIT 101',(self.principal,anchor))
        return decode_output_batch(anchor,members)

    def output_batch_candidates(self, event_id):
        """Snapshot bounded candidate IDs before checking an asynchronous outbox."""
        if not isinstance(event_id,str) or not event_id: raise ValueError('Event id required')
        row=self.db.execute('SELECT sequence FROM events WHERE principal=? AND event_id=? AND processed=0',
                            (self.principal,event_id)).fetchone()
        if row is None: return ()
        rows=self.db.execute('SELECT event_id FROM events WHERE principal=? AND sequence>=? '
                             'ORDER BY sequence LIMIT 101',(self.principal,row[0]))
        return tuple(item[0] for item in rows)

    def claim_output_batch(self, event_id, can_include):
        """Atomically group consecutive pending deltas without changing their bytes."""
        if not callable(can_include): raise ValueError('Batch eligibility check required')
        existing=self.output_batch(event_id)
        if existing is not None: return existing
        row=self.db.execute('SELECT sequence FROM events WHERE principal=? AND event_id=? AND processed=0',
                            (self.principal,event_id)).fetchone()
        if row is None or not can_include(event_id): return None
        rows=self.db.execute('SELECT sequence,event_id,payload,processed FROM events WHERE principal=? '
                             'AND sequence>=? ORDER BY sequence LIMIT 101',(self.principal,row[0]))
        selected=[]; identity=None; size=0; raw_size=0; fragments=[]
        for _,member_id,raw,processed in rows:
            if len(selected)>=_BATCH_MAX_EVENTS or processed: break
            if selected and raw_size+len(raw)>_BATCH_MAX_RAW_BYTES: break
            event=json.loads(raw); native=event.get('event') if isinstance(event,dict) else None
            projected=command_output_progress(native)
            if projected is None: break
            params=native['params']; method=native['method']
            completion=method=='item/completed' and bool(selected)
            if method=='item/commandExecution/outputDelta': item_id=params['itemId']
            elif completion: item_id=params['item']['id']
            else: break
            current=(native['turn_id'],params['threadId'],item_id)
            if identity is None: identity=current
            if current!=identity: break
            if not can_include(member_id) or self.output_batch(member_id) is not None: break
            try: amount=len(projected['text'].encode('utf-8'))
            except UnicodeError: raise ValueError('Command output is not valid UTF-8') from None
            if completion:
                earlier=self.db.execute("SELECT 1 FROM events WHERE principal=? AND sequence<? "
                    "AND json_extract(CAST(payload AS TEXT),'$.event.type')='tool_activity' "
                    "AND json_extract(CAST(payload AS TEXT),'$.event.turn_id')=? "
                    "AND json_extract(CAST(payload AS TEXT),'$.event.params.threadId')=? "
                    "AND json_extract(CAST(payload AS TEXT),'$.event.method')='item/commandExecution/outputDelta' "
                    "AND json_extract(CAST(payload AS TEXT),'$.event.params.itemId')=? LIMIT 1",
                    (self.principal,row[0],*identity)).fetchone()
                if earlier or ''.join(fragments) not in projected['text'] or amount>_BATCH_MAX_TEXT_BYTES: break
            elif selected and size+amount>_BATCH_MAX_TEXT_BYTES: break
            selected.append(member_id); size+=amount; raw_size+=len(raw)
            if completion: break
            fragments.append(projected['text'])
        if not selected or selected[0]!=event_id: return None
        self.db.execute('BEGIN IMMEDIATE')
        try:
            self.db.execute('INSERT INTO output_batches(principal,anchor) VALUES(?,?)',(self.principal,event_id))
            self.db.executemany('INSERT INTO output_batch_members(principal,anchor,ordinal,event_id) VALUES(?,?,?,?)',
                                [(self.principal,event_id,index,value) for index,value in enumerate(selected)])
            self.db.execute('COMMIT')
        except BaseException:
            self.db.execute('ROLLBACK'); raise
        return self.output_batch(event_id)

    def processed_many(self, event_ids):
        """Atomically mark a bounded immutable batch after all jobs are durable."""
        if (not isinstance(event_ids,(tuple,list)) or not 1<=len(event_ids)<=100
                or any(not isinstance(value,str) or not value for value in event_ids)
                or len(set(event_ids))!=len(event_ids)): raise ValueError('Invalid processed event batch')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            for event_id in event_ids:
                changed=self.db.execute('UPDATE events SET processed=1 WHERE principal=? AND event_id=? AND processed=0',
                                        (self.principal,event_id)).rowcount
                if changed!=1: raise KeyError('Worker event batch is no longer pending')
            self.db.execute('COMMIT')
        except BaseException:
            self.db.execute('ROLLBACK'); raise

    def command_output_tail(self,event_id):
        """Return a bounded, attributable snapshot through one retained delta."""
        if not isinstance(event_id,str) or not event_id: raise ValueError('Event id required')
        row=self.db.execute('SELECT sequence,payload FROM events WHERE principal=? AND event_id=?',
                            (self.principal,event_id)).fetchone()
        if row is None: raise ValueError('Command delta is not retained')
        event=json.loads(row[1]); native=event.get('event') if isinstance(event,dict) else None
        if (not is_tool_observation(native) or native['method']!='item/commandExecution/outputDelta'):
            raise ValueError('A retained command delta is required')
        identity=(native['turn_id'],native['params']['threadId'],native['params']['itemId'])
        rows=self.db.execute("SELECT event_id,payload FROM events WHERE principal=? AND sequence<=? "
            "AND json_extract(CAST(payload AS TEXT),'$.event.type')='tool_activity' "
            "AND json_extract(CAST(payload AS TEXT),'$.event.turn_id')=? "
            "AND json_extract(CAST(payload AS TEXT),'$.event.params.threadId')=? "
            "AND json_extract(CAST(payload AS TEXT),'$.event.method')='item/commandExecution/outputDelta' "
            "AND json_extract(CAST(payload AS TEXT),'$.event.params.itemId')=? ORDER BY sequence DESC LIMIT ?",
            (self.principal,row[0],*identity,_TAIL_MAX_EVENTS+1)).fetchall()
        return decode_command_tail(event_id,identity,reversed(rows[:_TAIL_MAX_EVENTS]),
                                   omitted=len(rows)>_TAIL_MAX_EVENTS)

    def command_output_prefix(self, event_id):
        """Return prior retained deltas and IDs for one completed command.

        Raise CommandOutputLimitExceeded when reconciliation exceeds its bound;
        the caller decides how to handle the retained completion.
        """
        if not isinstance(event_id,str) or not event_id: raise ValueError('Event id required')
        row=self.db.execute('SELECT sequence,payload FROM events WHERE principal=? AND event_id=?',
                            (self.principal,event_id)).fetchone()
        if row is None: raise ValueError('Command completion is not retained')
        event=json.loads(row[1]); native=event.get('event') if isinstance(event,dict) else None
        if (not is_tool_observation(native) or native['method']!='item/completed'
                or native['params']['item']['type']!='commandExecution'):
            raise ValueError('A retained command completion is required')
        item_id=native['params']['item']['id']; turn_id=native['turn_id']; thread_id=native['params']['threadId']
        rows=self.db.execute("SELECT event_id,payload,processed FROM events WHERE principal=? AND sequence<? "
            "AND json_extract(CAST(payload AS TEXT),'$.event.type')='tool_activity' "
            "AND json_extract(CAST(payload AS TEXT),'$.event.turn_id')=? "
            "AND json_extract(CAST(payload AS TEXT),'$.event.params.threadId')=? "
            "AND json_extract(CAST(payload AS TEXT),'$.event.method')='item/commandExecution/outputDelta' "
            "AND json_extract(CAST(payload AS TEXT),'$.event.params.itemId')=? ORDER BY sequence LIMIT 1001",
            (self.principal,row[0],turn_id,thread_id,item_id)).fetchall()
        if len(rows)>1000: raise CommandOutputLimitExceeded('Too many retained command output deltas')
        fragments=[]; ids=[]; processed_ids=[]; size=0
        for prior_id,raw,processed in rows:
            previous=json.loads(raw); source=previous.get('event') if isinstance(previous,dict) else None
            if not is_tool_observation(source): raise ValueError('Invalid retained command output delta')
            fragment=source['params']['delta']
            try: size+=len(fragment.encode('utf-8'))
            except UnicodeError: raise ValueError('Command output delta is not valid UTF-8') from None
            if size>1024*1024: raise CommandOutputLimitExceeded('Retained command output prefix exceeds limit')
            fragments.append(fragment); ids.append(prior_id)
            if processed and fragment: processed_ids.append(prior_id)
        return ''.join(fragments),tuple(ids),tuple(processed_ids)

    def pending_page(self, *, after=0, limit=100):
        """Read a bounded ordered page without hiding later pending events."""
        if type(after) is not int or after<0 or type(limit) is not int or not 1<=limit<=1000:
            raise ValueError('Invalid event page')
        rows=self.db.execute('SELECT sequence,payload FROM events WHERE principal=? AND processed=0 '
                             'AND sequence>? ORDER BY sequence LIMIT ?',
                             (self.principal,after,limit)).fetchall()
        return [(sequence,json.loads(raw)) for sequence,raw in rows]

    def processed(self, event_id):
        """Mark a receipt processed only after the caller has durable evidence."""
        if not isinstance(event_id, str) or not event_id: raise ValueError('Event id required')
        changed = self.db.execute('UPDATE events SET processed=1 WHERE principal=? AND event_id=?',
                                  (self.principal, event_id)).rowcount
        if changed != 1: raise KeyError('Unknown worker event')

    def close(self):
        self.db.close()
        os.close(self.owner)
