"""Retain governed GitHub requests and retry unconfirmed attempts.

This local InkBox queue is not permanent audit storage or deployed isolation.
The caller must authenticate the principal, supervise retries and preserve the
request ID until the result is acknowledged. Retrying may repeat an effect.
"""

import asyncio
import base64
import fcntl
import json
import math
import os
from pathlib import Path
import sqlite3
import stat
import time
import uuid

from .audit_latch import AuditLatch
from .github_outbox_contract import (GitHubOutboxBase, GitHubOutboxConflict, StaleGitHubAttempt,
                                     _ID, _b64, _binding, _encode, _payload, _provenance)
from .github_repository import GitHubRepository, GitHubResponseUncertain
from .github_review_provenance import ProvenanceError, resolve as resolve_provenance
from .private_storage import private_directory


class GitHubOutbox(GitHubOutboxBase):
    """One principal/repository queue with audited at-least-once execution."""

    def __init__(self,directory,repository,audit,*,principal,retry_delay=5.0,ack_timeout=30.0):
        if (not isinstance(repository,GitHubRepository) or not isinstance(audit,AuditLatch)
                or repository.audit is not audit or not isinstance(principal,str) or not principal
                or type(retry_delay) not in (int,float) or not math.isfinite(retry_delay) or not 0<=retry_delay<=300
                or type(ack_timeout) not in (int,float) or not math.isfinite(ack_timeout) or not 0<ack_timeout<=300):
            raise ValueError('A trusted repository, principal, audit and bounded delays are required')
        self.directory=private_directory(directory,require_absolute=True)
        self.repository,self.audit,self.principal=repository,audit,principal
        self.rules_loader,self.checkbox=repository.rules_loader,repository.checkbox
        self.retry_delay,self.ack_timeout=retry_delay,ack_timeout
        self.session=uuid.uuid4().hex; self.lock=asyncio.Lock(); self.dispatch_lock=asyncio.Lock(); self.owner=None
        self.owner=os.open(self.directory/'owner.lock',os.O_CREAT|os.O_RDWR|os.O_NONBLOCK|
                           os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        try:
            self._check(self.owner); fcntl.flock(self.owner,fcntl.LOCK_EX|fcntl.LOCK_NB)
            path=self.directory/'github-outbox.sqlite3'
            descriptor=os.open(path,os.O_CREAT|os.O_RDWR|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
            try: self._check(descriptor)
            finally: os.close(descriptor)
            self.db=sqlite3.connect(path,isolation_level=None,timeout=5)
            try:
                if self.db.execute('PRAGMA journal_mode=WAL').fetchone()[0].lower()!='wal':
                    raise RuntimeError('GitHub outbox requires SQLite WAL mode')
                self.db.execute('PRAGMA synchronous=FULL')
                self.db.executescript('''
                    CREATE TABLE IF NOT EXISTS binding (id INTEGER PRIMARY KEY CHECK(id=1), value BLOB NOT NULL);
                    CREATE TRIGGER IF NOT EXISTS binding_no_update BEFORE UPDATE ON binding
                        BEGIN SELECT RAISE(ABORT,'binding is immutable'); END;
                    CREATE TRIGGER IF NOT EXISTS binding_no_delete BEFORE DELETE ON binding
                        BEGIN SELECT RAISE(ABORT,'binding is immutable'); END;
                    CREATE TABLE IF NOT EXISTS jobs (
                        sequence INTEGER PRIMARY KEY AUTOINCREMENT, request_id TEXT NOT NULL UNIQUE,
                        payload BLOB NOT NULL, state TEXT NOT NULL CHECK(state IN
                            ('pending','inflight','uncertain','awaiting_ack','confirmed')),
                        attempt INTEGER NOT NULL DEFAULT 0, session TEXT NOT NULL DEFAULT '',
                        retry_after_ns INTEGER NOT NULL DEFAULT 0);
                    CREATE TRIGGER IF NOT EXISTS jobs_no_delete BEFORE DELETE ON jobs
                        BEGIN SELECT RAISE(ABORT,'jobs are immutable'); END;
                    CREATE TRIGGER IF NOT EXISTS jobs_no_content_update BEFORE UPDATE OF request_id,payload ON jobs
                        BEGIN SELECT RAISE(ABORT,'job content is immutable'); END;
                    CREATE TABLE IF NOT EXISTS outcomes (
                        request_id TEXT NOT NULL, attempt INTEGER NOT NULL, result BLOB NOT NULL,
                        PRIMARY KEY(request_id,attempt));
                    CREATE TRIGGER IF NOT EXISTS outcomes_no_update BEFORE UPDATE ON outcomes
                        BEGIN SELECT RAISE(ABORT,'outcomes are immutable'); END;
                    CREATE TRIGGER IF NOT EXISTS outcomes_no_delete BEFORE DELETE ON outcomes
                        BEGIN SELECT RAISE(ABORT,'outcomes are immutable'); END;
                ''')
                columns={row[1] for row in self.db.execute('PRAGMA table_info(jobs)')}
                if 'not_before_epoch_ns' not in columns:
                    self.db.execute('ALTER TABLE jobs ADD COLUMN not_before_epoch_ns INTEGER NOT NULL DEFAULT 0')
                binding=self._binding()
                self.db.execute('INSERT OR IGNORE INTO binding(id,value) VALUES(1,?)',(binding,))
                if self.db.execute('SELECT value FROM binding WHERE id=1').fetchone()[0]!=binding:
                    raise ValueError('GitHub outbox binding does not match the configured repository and principal')
            except BaseException:
                self.db.close(); raise
        except BaseException:
            os.close(self.owner); self.owner=None; raise

    @staticmethod
    def _check(descriptor):
        info=os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_nlink!=1
                or info.st_mode & 0o077):
            raise ValueError('GitHub outbox files must be owner-only regular files')

    async def _record(self,kind,**value):
        await self.audit.record(kind,_encode({'principal':self.principal,**value}))

    def _binding(self):
        return _binding(self.principal,self.repository)

    def _check_binding(self):
        if (self.repository.audit is not self.audit or self.repository.rules_loader is not self.rules_loader
                or self.repository.checkbox is not self.checkbox or
                self.db.execute('SELECT value FROM binding WHERE id=1').fetchone()[0]!=self._binding()):
            raise ValueError('GitHub outbox binding changed')

    async def enqueue(self,*,request_id,method,path,body,justification=b'',provenance=None,command_binding=None):
        payload=_payload(request_id,method,path,body,justification,provenance,command_binding)
        async with self.lock:
            self._check_binding()
            await self._record('github_outbox_enqueue',request_id=request_id,payload_base64=_b64(payload))
            self.db.execute('BEGIN IMMEDIATE')
            try:
                row=self.db.execute('SELECT payload FROM jobs WHERE request_id=?',(request_id,)).fetchone()
                if row is None:
                    self.db.execute("INSERT INTO jobs(request_id,payload,state) VALUES(?,?,'pending')",(request_id,payload))
                elif row[0]!=payload: raise GitHubOutboxConflict('GitHub request ID was reused with different content')
                self.db.execute('COMMIT')
            except BaseException:
                self.db.execute('ROLLBACK'); raise
        return request_id

    async def _review_provenance(self, request):
        provenance=_provenance(request.get('provenance'))
        if provenance is None: return None
        async with self.lock:
            self._check_binding()
            sources={}
            for label,request_id in provenance.items():
                row=self.db.execute("SELECT j.payload,o.result FROM jobs j JOIN outcomes o "
                    "ON o.request_id=j.request_id AND o.attempt=j.attempt "
                    "WHERE j.request_id=? AND j.state='confirmed'",(request_id,)).fetchone()
                if row is None: raise ProvenanceError('Retained GitHub source is unavailable')
                try: sources[label]={'id':request_id,'request':json.loads(row[0]),'result':json.loads(row[1])}
                except (ValueError,TypeError,UnicodeError): raise ProvenanceError('Retained GitHub source is invalid') from None
        try: body=base64.b64decode(request['body_base64'],validate=True)
        except (KeyError,ValueError,TypeError): raise ProvenanceError('GitHub request is invalid') from None
        return resolve_provenance(method=request['method'],path=request['path'],body=body,sources=sources,
                                  owner=self.repository.owner,repository=self.repository.repository,
                                  command_binding=request.get('command_binding'))

    async def attempt_one(self):
        """Execute one due request; each attempt obtains a fresh decision."""
        async with self.dispatch_lock:
            async with self.lock:
                self._check_binding()
                if self.audit.failed: raise OSError('GitHub outbox audit is unavailable')
                now=time.monotonic_ns(); wall_now=time.time_ns()
                row=self.db.execute("SELECT request_id,payload,state,attempt FROM jobs WHERE "
                    "not_before_epoch_ns<=? AND ((state IN ('pending','uncertain') AND retry_after_ns<=?) OR "
                    "(state IN ('inflight','uncertain','awaiting_ack') AND session!=?) OR "
                    "(state='awaiting_ack' AND retry_after_ns<=?)) ORDER BY sequence LIMIT 1",
                    (wall_now,now,self.session,now)).fetchone()
                if row is None: return None
                request_id,payload,previous,old_attempt=row; attempt=old_attempt+1
                await self._record('github_outbox_attempt',request_id=request_id,attempt=attempt,previous_state=previous)
                changed=self.db.execute("UPDATE jobs SET state='inflight',attempt=?,session=?,retry_after_ns=0,not_before_epoch_ns=0 "
                    "WHERE request_id=? AND state=? AND attempt=?",(attempt,self.session,request_id,previous,old_attempt)).rowcount
                if changed!=1: raise StaleGitHubAttempt('GitHub attempt is no longer current')
            request=json.loads(payload)
            async def retain_retry_hint(mediation_id,not_before):
                async with self.lock:
                    self._check_binding()
                    await self._record('github_outbox_retry_hint',request_id=request_id,attempt=attempt,
                                       mediation_id=mediation_id,not_before_epoch_ns=not_before)
                    changed=self.db.execute("UPDATE jobs SET not_before_epoch_ns=MAX(not_before_epoch_ns,?) "
                        "WHERE request_id=? AND state='inflight' AND attempt=? AND session=?",
                        (not_before,request_id,attempt,self.session)).rowcount
                    if changed!=1: raise StaleGitHubAttempt('GitHub attempt is no longer current')
            try:
                try:
                    evidence=await self._review_provenance(request)
                except ProvenanceError:
                    await self._record('github_review_provenance_refused',request_id=request_id,
                                       provenance=request.get('provenance'))
                    result={'decision':False,'reason':'GitHub review provenance is unavailable or inconsistent'}
                else:
                    if evidence is not None:
                        await self._record('github_review_provenance_resolved',request_id=request_id,
                                           provenance=evidence.metadata)
                    result=await self.repository.request(principal=self.principal,method=request['method'],path=request['path'],
                        body=base64.b64decode(request['body_base64'],validate=True),
                        justification=base64.b64decode(request['justification_base64'],validate=True),
                        on_retry_hint=retain_retry_hint,review_provenance=evidence)
                raw=_encode(result)
                async with self.lock:
                    self._check_binding()
                    await self._record('github_outbox_result',request_id=request_id,attempt=attempt,result_base64=_b64(raw))
                    self.db.execute('BEGIN IMMEDIATE')
                    try:
                        self.db.execute('INSERT INTO outcomes(request_id,attempt,result) VALUES(?,?,?)',(request_id,attempt,raw))
                        changed=self.db.execute("UPDATE jobs SET state='awaiting_ack',retry_after_ns=? "
                            "WHERE request_id=? AND state='inflight' AND attempt=? AND session=?",
                            (time.monotonic_ns()+int(self.ack_timeout*1e9),request_id,attempt,self.session)).rowcount
                        if changed!=1: raise StaleGitHubAttempt('GitHub attempt is no longer current')
                        self.db.execute('COMMIT')
                    except BaseException:
                        self.db.execute('ROLLBACK'); raise
                return {'request_id':request_id,'attempt':attempt,'result':result}
            except BaseException as error:
                async with self.lock:
                    if not self.audit.failed:
                        await self._record('github_outbox_uncertain',request_id=request_id,attempt=attempt,
                                           type=type(error).__name__)
                        stored=self.db.execute('SELECT not_before_epoch_ns FROM jobs WHERE request_id=?',
                                               (request_id,)).fetchone()
                        not_before=max(stored[0] if stored else 0,
                                       error.retry_not_before_ns if isinstance(error,GitHubResponseUncertain) else 0)
                        delay=max(int(self.retry_delay*1e9),max(0,not_before-time.time_ns()))
                        deadline=min((1<<63)-1,time.monotonic_ns()+delay)
                        self.db.execute("UPDATE jobs SET state='uncertain',retry_after_ns=?,not_before_epoch_ns=? WHERE request_id=? "
                            "AND state='inflight' AND attempt=? AND session=?",
                            (deadline,not_before,request_id,attempt,self.session))
                raise

    async def result(self,request_id):
        if not isinstance(request_id,str) or not _ID.fullmatch(request_id): raise ValueError('Invalid request ID')
        self._check_binding()
        row=self.db.execute("SELECT j.attempt,o.result FROM jobs j JOIN outcomes o "
            "ON o.request_id=j.request_id AND o.attempt=j.attempt WHERE j.request_id=? "
            "AND (j.state='confirmed' OR (j.state='awaiting_ack' AND j.session=? AND j.retry_after_ns>?))",
            (request_id,self.session,time.monotonic_ns())).fetchone()
        return {'request_id':request_id,'attempt':row[0],'result':json.loads(row[1])} if row else None

    async def acknowledge(self,request_id,attempt):
        if not isinstance(request_id,str) or not _ID.fullmatch(request_id) or type(attempt) is not int or attempt<1:
            raise ValueError('Invalid GitHub acknowledgement')
        async with self.lock:
            self._check_binding()
            row=self.db.execute('SELECT state,attempt,session,retry_after_ns FROM jobs WHERE request_id=?',
                                (request_id,)).fetchone()
            if row is not None and row[:2]==('confirmed',attempt):
                await self._record('github_outbox_acknowledgement',request_id=request_id,attempt=attempt,
                                   outcome='already_confirmed')
                return
            if (row is None or row[:3]!=('awaiting_ack',attempt,self.session) or row[3]<=time.monotonic_ns()):
                raise StaleGitHubAttempt('GitHub acknowledgement is stale')
            await self._record('github_outbox_acknowledgement',request_id=request_id,attempt=attempt,outcome='intent')
            changed=self.db.execute("UPDATE jobs SET state='confirmed' WHERE request_id=? "
                "AND state='awaiting_ack' AND attempt=? AND session=? AND retry_after_ns>?",
                (request_id,attempt,self.session,time.monotonic_ns())).rowcount
            if changed!=1: raise StaleGitHubAttempt('GitHub acknowledgement is stale')
            await self._record('github_outbox_acknowledgement',request_id=request_id,attempt=attempt,outcome='confirmed')

    def close(self):
        if self.owner is None: return
        try: self.db.close()
        finally: os.close(self.owner); self.owner=None
