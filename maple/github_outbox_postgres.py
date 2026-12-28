"""PostgreSQL-backed retained GitHub operations for trusted InkBox."""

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
from .github_outbox_contract import (GitHubOutboxBase, GitHubOutboxConflict, StaleGitHubAttempt,
                            _ID, _attempt_mediation_id, _b64, _binding, _encode, _payload, _provenance)
from .github_repository import GitHubRepository, GitHubResponseUncertain, REPOSITORY_ROOT
from .github_review_provenance import ProvenanceError, resolve as resolve_provenance
from .mediation import EffectUncertain
from .postgres_config import postgres_dsn
from .postgres_permissions import require_transaction_role
from .trusted_secret import read_secret


_QUEUE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')


def _owner_lock(queue, principal):
    return int.from_bytes(hashlib.sha256(_encode(['github-outbox-owner',queue,principal])).digest()[:8],
                          byteorder='big',signed=True)


class GitHubOutboxUnavailable(OSError):
    """Trusted retained state is unavailable or an operation is uncertain."""


async def _check_role(connection):
    await require_transaction_role(connection,schema='maple_github_outbox',
        tables={'principal_bindings','jobs','outcomes'},updates={'jobs':{
            'state','attempt','session','retry_after_ns','not_before_epoch_ns','updated_at'}},
        deletes=set(),sequences={'jobs_sequence_seq'})


class PostgresGitHubOutbox(GitHubOutboxBase):
    """One principal's exclusively owned queue in shared PostgreSQL state."""

    def __init__(self,connection,repository,audit,*,principal,queue,retry_delay,ack_timeout,session_resolver=None):
        self.connection,self.repository,self.audit=connection,repository,audit
        self.principal,self.queue=principal,queue
        self.rules_loader,self.checkbox=repository.rules_loader,repository.checkbox
        self.session_resolver=session_resolver
        self.binding=_binding(principal,repository,session_scoped=session_resolver is not None)
        self.retry_delay,self.ack_timeout=retry_delay,ack_timeout
        self.session=uuid.uuid4().hex
        self.lock,self.dispatch_lock=asyncio.Lock(),asyncio.Lock()
        self.failed=False

    @classmethod
    async def open(cls,secret_path,repository,audit,*,principal,queue,retry_delay=5.0,ack_timeout=30.0,
                   allow_insecure_loopback_fixture=False,session_resolver=None,paired_queue=None):
        import asyncpg
        if (not isinstance(repository,GitHubRepository) or not isinstance(audit,AuditLatch)
                or repository.audit is not audit or not isinstance(principal,str) or not principal
                or not isinstance(queue,str) or not _QUEUE.fullmatch(queue)
                or paired_queue is not None and (not isinstance(paired_queue,str)
                    or not _QUEUE.fullmatch(paired_queue) or paired_queue==queue)
                or session_resolver is not None and not callable(session_resolver)
                or type(retry_delay) not in (int,float) or not math.isfinite(retry_delay) or not 0<=retry_delay<=300
                or type(ack_timeout) not in (int,float) or not math.isfinite(ack_timeout) or not 0<ack_timeout<=300):
            raise ValueError('A trusted repository, principal, queue and bounded delays are required')
        dsn=postgres_dsn(read_secret(secret_path),allow_insecure_loopback_fixture=allow_insecure_loopback_fixture)
        connection=await asyncpg.connect(dsn,timeout=10,command_timeout=15,
            server_settings={'application_name':'maple-github-outbox','synchronous_commit':'on'})
        try:
            await _check_role(connection)
            for name in sorted({queue} | ({paired_queue} if paired_queue is not None else set())):
                if not await connection.fetchval('SELECT pg_try_advisory_lock($1::bigint)',_owner_lock(name,principal)):
                    raise BlockingIOError('Another GitHub outbox owner is active for this principal')
            binding=_binding(principal,repository,session_scoped=session_resolver is not None)
            async with connection.transaction():
                if paired_queue is not None and await connection.fetchval(
                        "SELECT EXISTS(SELECT 1 FROM maple_github_outbox.jobs "
                        "WHERE queue=$1 AND principal=$2 AND state<>'confirmed')",paired_queue,principal):
                    raise ValueError('Previous GitHub actor has unconfirmed work; reconcile it first')
                current=await connection.fetchval('SELECT value FROM maple_github_outbox.principal_bindings '
                                                  'WHERE queue=$1 AND principal=$2',queue,principal)
                if current is None:
                    if await connection.fetchval('SELECT EXISTS(SELECT 1 FROM maple_github_outbox.jobs '
                                                 'WHERE queue=$1 AND principal=$2)',queue,principal):
                        raise ValueError('Unbound GitHub outbox requires reconciliation')
                    await connection.execute('INSERT INTO maple_github_outbox.principal_bindings(queue,principal,value) '
                                             'VALUES($1,$2,$3)',queue,principal,binding)
                elif bytes(current)!=binding:
                    raise ValueError('GitHub outbox binding does not match the configured repository and principal')
            return cls(connection,repository,audit,principal=principal,queue=queue,
                       retry_delay=retry_delay,ack_timeout=ack_timeout,session_resolver=session_resolver)
        except BaseException:
            await connection.close()
            raise

    async def _record(self,kind,**value):
        await self.audit.record(kind,_encode({'principal':self.principal,**value}))

    @asynccontextmanager
    async def _operation(self,*,started=None):
        async with self.lock:
            if started is not None: started.set()
            if self.failed or self.connection is None or self.audit.failed:
                raise GitHubOutboxUnavailable('Trusted GitHub state is unavailable')
            try:
                if (self.repository.audit is not self.audit or self.repository.rules_loader is not self.rules_loader
                        or self.repository.checkbox is not self.checkbox
                        or _binding(self.principal,self.repository,session_scoped=self.session_resolver is not None)!=self.binding):
                    raise ValueError('GitHub outbox binding changed')
                bound=await self.connection.fetchval('SELECT value FROM maple_github_outbox.principal_bindings '
                                                     'WHERE queue=$1 AND principal=$2',self.queue,self.principal)
                if bound is None or bytes(bound)!=self.binding: raise ValueError('GitHub outbox binding changed')
                yield self.connection
            except (GitHubOutboxConflict,StaleGitHubAttempt,ProvenanceError,ValueError):
                raise
            except asyncio.CancelledError:
                self.failed=True
                raise
            except Exception:
                self.failed=True
                raise GitHubOutboxUnavailable('PostgreSQL GitHub operation was not confirmed') from None
            except BaseException:
                self.failed=True
                raise

    async def _session(self,expected=None):
        try:
            value=await self.session_resolver()
            if str(uuid.UUID(value))!=value or expected is not None and value!=expected: raise ValueError
            return value
        except asyncio.CancelledError:
            raise
        except Exception:
            raise EffectUncertain('The trusted GitHub session binding was not confirmed') from None

    async def enqueue(self,*,request_id,method,path,body,justification=b'',provenance=None,command_binding=None):
        if not isinstance(request_id,str) or not _ID.fullmatch(request_id): raise ValueError('Invalid request ID')
        try:
            native_session=await self._session() if self.session_resolver is not None else None
        except EffectUncertain:
            await self._record('github_outbox_session_refused',request_id=request_id,reason='unavailable_or_changed')
            raise
        payload=_payload(request_id,method,path,body,justification,provenance,command_binding,
                         native_session_id=native_session)
        async with self._operation() as db:
            await self._record('github_outbox_enqueue',request_id=request_id,payload_base64=_b64(payload),
                               **({'native_session_id':native_session} if native_session is not None else {}))
            async with db.transaction():
                row=await db.fetchval('SELECT payload FROM maple_github_outbox.jobs '
                                      'WHERE queue=$1 AND principal=$2 AND request_id=$3',
                                      self.queue,self.principal,request_id)
                if row is None:
                    await db.execute('INSERT INTO maple_github_outbox.jobs(queue,principal,request_id,payload,state) '
                                     "VALUES($1,$2,$3,$4,'pending')",self.queue,self.principal,request_id,payload)
                elif bytes(row)!=payload:
                    raise GitHubOutboxConflict('GitHub request ID was reused with different content')
        return request_id

    async def _review_provenance(self,request):
        provenance=_provenance(request.get('provenance'))
        if provenance is None: return None
        async with self._operation() as db:
            sources={}
            for label,request_id in provenance.items():
                row=await db.fetchrow('SELECT j.payload,o.result FROM maple_github_outbox.jobs j '
                    'JOIN maple_github_outbox.outcomes o ON o.queue=j.queue AND o.principal=j.principal '
                    "AND o.request_id=j.request_id AND o.attempt=j.attempt WHERE j.queue=$1 AND j.principal=$2 "
                    "AND j.request_id=$3 AND j.state='confirmed'",self.queue,self.principal,request_id)
                if row is None: raise ProvenanceError('Retained GitHub source is unavailable')
                try: sources[label]={'id':request_id,'request':json.loads(bytes(row['payload'])),
                                     'result':json.loads(bytes(row['result']))}
                except (ValueError,TypeError,UnicodeError):
                    raise ProvenanceError('Retained GitHub source is invalid') from None
                source_request=sources[label]['request']
                if (not isinstance(source_request,dict)
                        or source_request.get('native_session_id')!=request.get('native_session_id')):
                    raise ProvenanceError('GitHub provenance belongs to a different native session')
        try: body=base64.b64decode(request['body_base64'],validate=True)
        except (KeyError,ValueError,TypeError): raise ProvenanceError('GitHub request is invalid') from None
        return resolve_provenance(method=request['method'],path=request['path'],body=body,sources=sources,
                                  owner=self.repository.owner,repository=self.repository.repository,
                                  command_binding=request.get('command_binding'))

    async def attempt_one(self):
        async with self.dispatch_lock:
            async with self._operation() as db:
                now=time.monotonic_ns(); wall_now=time.time_ns()
                row=await db.fetchrow('SELECT request_id,payload,state,attempt FROM maple_github_outbox.jobs '
                    "WHERE queue=$1 AND principal=$2 AND not_before_epoch_ns<=$3 AND ((state IN ('pending','uncertain') "
                    "AND retry_after_ns<=$4) OR (state IN ('inflight','uncertain','awaiting_ack') AND session<>$5) "
                    "OR (state='awaiting_ack' AND retry_after_ns<=$4)) ORDER BY sequence LIMIT 1",
                    self.queue,self.principal,wall_now,now,self.session)
                if row is None: return None
                request_id,payload,previous,old_attempt=(row['request_id'],bytes(row['payload']),row['state'],row['attempt'])
                attempt=old_attempt+1
                await self._record('github_outbox_attempt',request_id=request_id,attempt=attempt,previous_state=previous)
                changed=await db.fetchval("UPDATE maple_github_outbox.jobs SET state='inflight',attempt=$1,session=$2, "
                    'retry_after_ns=0,not_before_epoch_ns=0,updated_at=clock_timestamp() '
                    'WHERE queue=$3 AND principal=$4 AND request_id=$5 AND state=$6 '
                    'AND attempt=$7 RETURNING request_id',attempt,self.session,self.queue,self.principal,
                    request_id,previous,old_attempt)
                if changed!=request_id: raise StaleGitHubAttempt('GitHub attempt is no longer current')
            request=json.loads(payload)
            async def retain_retry_hint(mediation_id,not_before):
                async with self._operation() as db:
                    await self._record('github_outbox_retry_hint',request_id=request_id,attempt=attempt,
                                       mediation_id=mediation_id,not_before_epoch_ns=not_before)
                    changed=await db.fetchval('UPDATE maple_github_outbox.jobs SET '
                        'not_before_epoch_ns=GREATEST(not_before_epoch_ns,$1),updated_at=clock_timestamp() '
                        'WHERE queue=$2 AND principal=$3 AND request_id=$4 '
                        "AND state='inflight' AND attempt=$5 AND session=$6 RETURNING request_id",
                        not_before,self.queue,self.principal,request_id,attempt,self.session)
                    if changed!=request_id: raise StaleGitHubAttempt('GitHub attempt is no longer current')
            try:
                expected=request.get('native_session_id')
                if self.session_resolver is not None:
                    if expected is None:
                        await self._record('github_outbox_session_refused',request_id=request_id,attempt=attempt,
                                           reason='unbound')
                        raise EffectUncertain('Retained GitHub work has no native session binding')
                    try:
                        native_session=await self._session(expected)
                    except EffectUncertain:
                        await self._record('github_outbox_session_refused',request_id=request_id,attempt=attempt,
                                           reason='unavailable_or_changed')
                        raise
                    await self._record('github_outbox_session',request_id=request_id,attempt=attempt,
                                       native_session_id=native_session)
                elif expected is not None:
                    await self._record('github_outbox_session_refused',request_id=request_id,attempt=attempt,
                                       reason='scope_required')
                    raise EffectUncertain('Retained GitHub work requires a native session binding')
                try: evidence=await self._review_provenance(request)
                except ProvenanceError:
                    await self._record('github_review_provenance_refused',request_id=request_id,
                                       provenance=request.get('provenance'))
                    result={'decision':False,'reason':'GitHub review provenance is unavailable or inconsistent'}
                else:
                    if evidence is not None:
                        await self._record('github_review_provenance_resolved',request_id=request_id,
                                           provenance=evidence.metadata)
                    async def session_guard(): await self._session(expected)
                    result=await self.repository.request(principal=self.principal,method=request['method'],path=request['path'],
                        body=base64.b64decode(request['body_base64'],validate=True),
                        justification=base64.b64decode(request['justification_base64'],validate=True),
                        on_retry_hint=retain_retry_hint,review_provenance=evidence,
                        **({'native_session_id':expected,'session_guard':session_guard,
                            'mediation_request_id':_attempt_mediation_id(
                                self.principal,self.queue,expected,request_id,attempt)} if expected is not None else {}))
                raw=_encode(result)
                async with self._operation() as db:
                    await self._record('github_outbox_result',request_id=request_id,attempt=attempt,result_base64=_b64(raw))
                    async with db.transaction():
                        await db.execute('INSERT INTO maple_github_outbox.outcomes(queue,principal,request_id,attempt,result) '
                                         'VALUES($1,$2,$3,$4,$5)',self.queue,self.principal,request_id,attempt,raw)
                        changed=await db.fetchval("UPDATE maple_github_outbox.jobs SET state='awaiting_ack',retry_after_ns=$1, "
                            'updated_at=clock_timestamp() '
                            "WHERE queue=$2 AND principal=$3 AND request_id=$4 AND state='inflight' AND attempt=$5 AND session=$6 "
                            'RETURNING request_id',time.monotonic_ns()+int(self.ack_timeout*1e9),
                            self.queue,self.principal,request_id,attempt,self.session)
                        if changed!=request_id: raise StaleGitHubAttempt('GitHub attempt is no longer current')
                return {'request_id':request_id,'attempt':attempt,'result':result}
            except BaseException as error:
                if not self.audit.failed and not self.failed:
                    async with self._operation() as db:
                        await self._record('github_outbox_uncertain',request_id=request_id,attempt=attempt,
                                           type=type(error).__name__)
                        stored=await db.fetchval('SELECT not_before_epoch_ns FROM maple_github_outbox.jobs '
                                                 'WHERE queue=$1 AND principal=$2 AND request_id=$3',
                                                 self.queue,self.principal,request_id)
                        not_before=max(stored or 0,error.retry_not_before_ns
                                       if isinstance(error,GitHubResponseUncertain) else 0)
                        delay=max(int(self.retry_delay*1e9),max(0,not_before-time.time_ns()))
                        deadline=min((1<<63)-1,time.monotonic_ns()+delay)
                        await db.execute("UPDATE maple_github_outbox.jobs SET state='uncertain',retry_after_ns=$1, "
                            "not_before_epoch_ns=$2,updated_at=clock_timestamp() WHERE queue=$3 AND principal=$4 "
                            "AND request_id=$5 AND state='inflight' AND attempt=$6 AND session=$7",
                            deadline,not_before,self.queue,self.principal,request_id,attempt,self.session)
                raise

    async def result(self,request_id):
        if not isinstance(request_id,str) or not _ID.fullmatch(request_id): raise ValueError('Invalid request ID')
        return await self._bounded_read(self._result,request_id)

    async def _bounded_read(self,operation,*args):
        started=asyncio.Event()
        task=asyncio.create_task(operation(*args,started))
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            if not started.is_set():
                task.cancel()
                await asyncio.gather(task,return_exceptions=True)
                raise
            # A relay caller can disappear during a read. Finish that bounded
            # database query before propagating cancellation so a harmless
            # disconnected peer does not poison the shared queue connection.
            while not task.done():
                try: await asyncio.shield(task)
                except asyncio.CancelledError: continue
                except Exception: break
            try: task.result()
            except BaseException: pass
            raise

    async def _result(self,request_id,started):
        async with self._operation(started=started) as db:
            row=await db.fetchrow('SELECT j.attempt,o.result FROM maple_github_outbox.jobs j '
                'JOIN maple_github_outbox.outcomes o ON o.queue=j.queue AND o.principal=j.principal '
                'AND o.request_id=j.request_id AND o.attempt=j.attempt '
                'WHERE j.queue=$1 AND j.principal=$2 AND j.request_id=$3 '
                "AND (j.state='confirmed' OR (j.state='awaiting_ack' AND j.session=$4 AND j.retry_after_ns>$5))",
                self.queue,self.principal,request_id,self.session,time.monotonic_ns())
            return {'request_id':request_id,'attempt':row['attempt'],'result':json.loads(bytes(row['result']))} if row else None

    async def audit_link(self,request_id,native_session_id):
        """Read retained attempt links only for this principal and native session."""
        if not isinstance(request_id,str) or not _ID.fullmatch(request_id): raise ValueError('Invalid request ID')
        try:
            if (not isinstance(native_session_id,str)
                    or str(uuid.UUID(native_session_id))!=native_session_id): raise ValueError
        except (ValueError,AttributeError,TypeError):
            raise ValueError('Invalid native session ID') from None
        if self.session_resolver is None: return None
        await self._session(native_session_id)
        result=await self._bounded_read(self._audit_link,request_id,native_session_id)
        await self._session(native_session_id)
        return result

    async def _audit_link(self,request_id,native_session_id,started):
        async with self._operation(started=started) as db:
            async with db.transaction(isolation='repeatable_read',readonly=True):
                job=await db.fetchrow('SELECT payload,state,attempt FROM maple_github_outbox.jobs '
                    'WHERE queue=$1 AND principal=$2 AND request_id=$3',self.queue,self.principal,request_id)
                if job is None: return None
                payload_raw=bytes(job['payload']); payload=json.loads(payload_raw)
                if not isinstance(payload,dict): raise ValueError('Invalid retained GitHub request')
                if payload.get('native_session_id')!=native_session_id: return None
                try:
                    canonical=_payload(request_id,payload['method'],payload['path'],
                        base64.b64decode(payload['body_base64'],validate=True),
                        base64.b64decode(payload['justification_base64'],validate=True),
                        payload.get('provenance'),payload.get('command_binding'),native_session_id=native_session_id)
                except (KeyError,TypeError,ValueError):
                    raise ValueError('Invalid retained GitHub request') from None
                if canonical!=payload_raw: raise ValueError('Invalid retained GitHub request')
                sizes=await db.fetch('SELECT attempt,octet_length(result) AS size FROM maple_github_outbox.outcomes '
                    'WHERE queue=$1 AND principal=$2 AND request_id=$3 ORDER BY attempt LIMIT 129',
                    self.queue,self.principal,request_id)
                if job['attempt']>128 or len(sizes)>128 or sum(row['size'] for row in sizes)>8*1024*1024:
                    raise ValueError('Retained GitHub attempts exceed the lookup limit')
                attempts=await db.fetch('SELECT attempt,result FROM maple_github_outbox.outcomes '
                    'WHERE queue=$1 AND principal=$2 AND request_id=$3 ORDER BY attempt',
                    self.queue,self.principal,request_id)
                retained=[]
                for row in attempts:
                    raw=bytes(row['result']); value=json.loads(raw); number=row['attempt']
                    if (type(number) is not int or not 1<=number<=job['attempt'] or not isinstance(value,dict)
                            or _encode(value)!=raw or type(value.get('decision')) is not bool):
                        raise ValueError('Invalid retained GitHub result')
                    if value['decision']:
                        identifier=value.get('request_id')
                        try:
                            if (set(value)!={'decision','request_id','response'} or not isinstance(identifier,str)
                                    or str(uuid.UUID(identifier))!=identifier or not isinstance(value['response'],dict)):
                                raise ValueError
                        except (ValueError,AttributeError,TypeError):
                            raise ValueError('Invalid retained GitHub result') from None
                    elif (set(value)!={'decision','reason'} or not isinstance(value['reason'],str)
                          or not value['reason']):
                        raise ValueError('Invalid retained GitHub result')
                    retained.append({'attempt':number,'result':value})
                return {'request_id':request_id,'queue':self.queue,'state':job['state'],'attempt_count':job['attempt'],
                        'attempts':retained,'payload':payload,
                        'destination':(f'{self.repository.origin}/graphql' if payload['path']=='graphql' else
                            f'{self.repository.origin}/repos/{self.repository.owner}/{self.repository.repository}' +
                            ('' if payload['path']==REPOSITORY_ROOT else '/'+payload['path']))}

    async def acknowledge(self,request_id,attempt):
        if not isinstance(request_id,str) or not _ID.fullmatch(request_id) or type(attempt) is not int or attempt<1:
            raise ValueError('Invalid GitHub acknowledgement')
        async with self._operation() as db:
            row=await db.fetchrow('SELECT state,attempt,session,retry_after_ns FROM maple_github_outbox.jobs '
                                  'WHERE queue=$1 AND principal=$2 AND request_id=$3',
                                  self.queue,self.principal,request_id)
            if row is not None and (row['state'],row['attempt'])==('confirmed',attempt):
                await self._record('github_outbox_acknowledgement',request_id=request_id,attempt=attempt,
                                   outcome='already_confirmed')
                return
            if (row is None or (row['state'],row['attempt'],row['session'])!=('awaiting_ack',attempt,self.session)
                    or row['retry_after_ns']<=time.monotonic_ns()):
                raise StaleGitHubAttempt('GitHub acknowledgement is stale')
            await self._record('github_outbox_acknowledgement',request_id=request_id,attempt=attempt,outcome='intent')
            changed=await db.fetchval("UPDATE maple_github_outbox.jobs SET state='confirmed',updated_at=clock_timestamp() "
                "WHERE queue=$1 AND principal=$2 AND request_id=$3 AND state='awaiting_ack' "
                "AND attempt=$4 AND session=$5 AND retry_after_ns>$6 "
                'RETURNING request_id',self.queue,self.principal,request_id,attempt,self.session,time.monotonic_ns())
            if changed!=request_id: raise StaleGitHubAttempt('GitHub acknowledgement is stale')
            await self._record('github_outbox_acknowledgement',request_id=request_id,attempt=attempt,outcome='confirmed')

    async def close(self):
        async with self.lock:
            if self.connection is not None:
                connection,self.connection=self.connection,None
                try: await connection.close(timeout=10)
                except BaseException:
                    connection.terminate()
                    raise
