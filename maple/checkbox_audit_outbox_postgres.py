"""Durably queue trusted audit observations in PostgreSQL before delivery."""

import asyncio

from .checkbox_audit import CheckBoxAuditClient, CheckBoxAuditUnavailable, _KIND
from .postgres_config import postgres_dsn
from .postgres_permissions import require_transaction_role
from .trusted_secret import read_secret


_LOCK=0x4D41504C454F4258


async def _check_role(connection):
    await require_transaction_role(connection,schema='maple_audit_outbox',
        tables={'binding','observations'},updates={'observations':{'state','remote_sequence'}},
        deletes=set(),sequences={'observations_sequence_seq'})


class PostgresAuditOutbox:
    """One actor's immutable observations and retryable audit deliveries."""

    def __init__(self,connection,client):
        self.connection,self.client=connection,client
        self.binding=(client.path,client.peer_uid)
        self.lock=asyncio.Lock(); self.failed=False

    @classmethod
    async def open(cls,secret_path,client,*,allow_insecure_loopback_fixture=False):
        import asyncpg
        if not isinstance(client,CheckBoxAuditClient): raise ValueError('A trusted audit client is required')
        dsn=postgres_dsn(read_secret(secret_path),allow_insecure_loopback_fixture=allow_insecure_loopback_fixture)
        connection=await asyncpg.connect(dsn,timeout=10,command_timeout=15,
            server_settings={'application_name':'maple-audit-outbox','synchronous_commit':'on'})
        try:
            await _check_role(connection)
            if not await connection.fetchval('SELECT pg_try_advisory_lock($1::bigint)',_LOCK):
                raise BlockingIOError('Another audit outbox owner is active')
            async with connection.transaction():
                await connection.execute("SET LOCAL synchronous_commit = 'on'")
                binding=await connection.fetchrow('SELECT socket_path,peer_uid FROM maple_audit_outbox.binding '
                                                  'WHERE singleton=true')
                if binding is None:
                    if await connection.fetchval('SELECT EXISTS(SELECT 1 FROM maple_audit_outbox.observations)'):
                        raise ValueError('Unbound audit outbox requires reconciliation')
                    await connection.execute('INSERT INTO maple_audit_outbox.binding(singleton,socket_path,peer_uid) '
                                             'VALUES(true,$1,$2)',client.path,client.peer_uid)
                elif tuple(binding)!=(client.path,client.peer_uid):
                    raise ValueError('Audit outbox belongs to a different trusted endpoint')
            return cls(connection,client)
        except BaseException:
            await connection.close()
            raise

    async def _insert(self,kind,raw):
        return await self.connection.fetchval('INSERT INTO maple_audit_outbox.observations(kind,raw,state) '
                                               "VALUES($1,$2,'pending') RETURNING sequence",kind,raw)

    async def _flush(self):
        if (self.client.path,self.client.peer_uid)!=self.binding:
            raise ValueError('Audit outbox endpoint changed')
        # Use the bound endpoint even if the supplied client object is changed
        # while this coroutine is waiting on the socket.
        client=CheckBoxAuditClient(self.binding[0],peer_uid=self.binding[1])
        delivered=0
        while True:
            row=await self.connection.fetchrow('SELECT sequence,kind,raw FROM maple_audit_outbox.observations '
                                                "WHERE state='pending' ORDER BY sequence LIMIT 1")
            if row is None: return delivered
            try:
                remote=await client.record(row['kind'],bytes(row['raw']))
            except (CheckBoxAuditUnavailable,asyncio.CancelledError) as error:
                partial=getattr(error,'partial',b'')
                if partial: await self._insert('checkbox_audit_ack_unconfirmed',partial)
                raise
            changed=await self.connection.fetchval("UPDATE maple_audit_outbox.observations SET state='delivered', "
                "remote_sequence=$1 WHERE sequence=$2 AND state='pending' RETURNING sequence",remote,row['sequence'])
            if changed!=row['sequence']: raise OSError('Audit outbox state changed')
            delivered+=1

    async def flush(self):
        async with self.lock:
            if self.failed or self.connection is None: raise OSError('Audit outbox is unavailable')
            try: return await self._flush()
            except BaseException:
                self.failed=True
                raise

    async def record(self,kind,raw):
        if not isinstance(kind,str) or not _KIND.fullmatch(kind) or not isinstance(raw,bytes):
            raise ValueError('Audit kind and original bytes are required')
        async with self.lock:
            if self.failed or self.connection is None: raise OSError('Audit outbox is unavailable')
            try:
                sequence=await self._insert(kind,raw)
                await self._flush()
                remote=await self.connection.fetchval('SELECT remote_sequence FROM maple_audit_outbox.observations '
                                                      'WHERE sequence=$1',sequence)
                if type(remote) is not int or remote<=0: raise OSError('Audit acknowledgement is unavailable')
                return remote
            except BaseException:
                self.failed=True
                raise

    async def record_local_git_recovery(self,raw):
        """Reuse exact evidence after a second interrupted recovery.

        Remote audit acknowledgement loss can repeat an observation under the
        existing outbox retry contract. Its stable recovery ID identifies the
        same proven effect; this operation never repeats a Git action.
        """
        if not isinstance(raw,bytes) or not 1<=len(raw)<=8192:
            raise ValueError('Bounded exact recovery evidence is required')
        async with self.lock:
            if self.failed or self.connection is None: raise OSError('Audit outbox is unavailable')
            try:
                rows=await self.connection.fetch(
                    "SELECT sequence FROM maple_audit_outbox.observations "
                    "WHERE kind='local_git_merge_recovered' AND raw=$1 ORDER BY sequence LIMIT 2",raw)
                if len(rows)>1: raise ValueError('Recovery has conflicting duplicate outbox records')
                sequence=rows[0]['sequence'] if rows else await self._insert('local_git_merge_recovered',raw)
                await self._flush()
                remote=await self.connection.fetchval(
                    'SELECT remote_sequence FROM maple_audit_outbox.observations WHERE sequence=$1',sequence)
                if type(remote) is not int or remote<=0: raise OSError('Recovery audit acknowledgement is unavailable')
                return remote
            except BaseException:
                self.failed=True
                raise

    async def slack_reply_evidence(self,request_id):
        """Read the acknowledged, original HTTP observations for one reply."""
        if not isinstance(request_id,str) or not request_id or len(request_id)>256:
            raise ValueError('Invalid reply request identifier')
        async with self.lock:
            if self.failed or self.connection is None: raise OSError('Audit outbox is unavailable')
            rows=await self.connection.fetch(
                "SELECT kind,raw,remote_sequence FROM maple_audit_outbox.observations "
                "WHERE kind IN ('slack_reply_http_request','slack_reply_http_response',"
                "'slack_reply_http_response_partial') AND position($1::bytea in raw)>0 ORDER BY sequence LIMIT 65",
                request_id.encode())
            if len(rows)>64: return None
            return [(row['kind'],bytes(row['raw']),row['remote_sequence']) for row in rows]

    async def close(self):
        async with self.lock:
            if self.connection is not None:
                connection,self.connection=self.connection,None
                try: await connection.close(timeout=10)
                except BaseException:
                    connection.terminate()
                    raise
