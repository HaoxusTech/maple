"""Supervise one trusted worker-event collector without starting Slack.

The host must isolate the audit and inbox directories, bind the correct
principal to the worker socket, and stop the worker when audit is unavailable.
This is local staging, not permanent audit or complete activity capture.
"""

import asyncio
from contextlib import AsyncExitStack
from pathlib import Path

from .audit_journal import AuditJournal
from .audit_latch import AuditLatch
from .checkbox_audit import CheckBoxAuditClient
from .checkbox_audit_outbox_postgres import PostgresAuditOutbox
from .collector_health import serve as serve_health
from .slack_ingress import canonical_principal
from .worker_event_collector import WorkerEventCollector
from .worker_event_inbox import WorkerEventInbox
from .worker_event_inbox_postgres import PostgresWorkerEventInbox
from .worker_events import WorkerEventClient


async def serve(*, event_socket, principal, stop, ready=None, retry_delay=1.0,
                audit_directory=None, postgres_audit_socket=None, audit_peer_uid=None,
                audit_outbox_postgres_secret_file=None,
                inbox_postgres_secret_file=None, inbox_directory=None, allow_loopback_fixture=False,
                health_socket=None, health_state_directory=None, sandbox_uid=None, sandbox_gid=None, health_interval=1.0):
    """Retain and audit worker events until stopped or a collector fails."""
    if inbox_directory is not None and not allow_loopback_fixture:
        raise ValueError('Import retained SQLite events with scripts.migrate_sqlite_worker_inbox, '
                         'then remove --inbox-directory and configure --inbox-postgres-secret-file.')
    if (inbox_postgres_secret_file is None)==(inbox_directory is None):
        raise ValueError('Configure --inbox-postgres-secret-file for worker events.')
    audit_settings=(postgres_audit_socket,audit_peer_uid,audit_outbox_postgres_secret_file)
    use_fixture_journal=allow_loopback_fixture and inbox_directory is not None and audit_directory is not None
    if use_fixture_journal:
        if any(value is not None for value in audit_settings):
            raise ValueError('Choose one collector audit backend')
        audit_paths=(audit_directory,)
    else:
        if audit_directory is not None:
            raise ValueError('Reconcile and archive the legacy audit directory before removing --audit-directory')
        if (postgres_audit_socket is None or audit_outbox_postgres_secret_file is None
                or type(audit_peer_uid) is not int or audit_peer_uid<0):
            raise ValueError('Configure the trusted audit socket, peer UID and PostgreSQL audit outbox')
        audit_paths=(postgres_audit_socket,audit_outbox_postgres_secret_file)
    storage=inbox_postgres_secret_file if inbox_postgres_secret_file is not None else inbox_directory
    try: paths=[Path(value) for value in (event_socket,storage,*audit_paths)]
    except (TypeError,ValueError): raise ValueError('Absolute collector paths are required') from None
    shared_secret=not use_fixture_journal and paths[1]==paths[-1]
    distinct_paths=len(paths)-int(shared_secret)
    if (any(not path.is_absolute() or '..' in path.parts for path in paths)
            or len(set(paths))!=distinct_paths or not isinstance(stop,asyncio.Event)
            or (ready is not None and (not isinstance(ready,asyncio.Event) or ready.is_set() or ready is stop))):
        raise ValueError('Distinct absolute collector paths and lifecycle events are required')
    health_values=(health_socket,health_state_directory,sandbox_uid,sandbox_gid)
    if any(value is not None for value in health_values) and not all(value is not None for value in health_values):
        raise ValueError('Collector health settings must be supplied together')
    if health_socket is not None:
        try: health_paths=[Path(health_socket),Path(health_state_directory)]
        except (TypeError,ValueError): raise ValueError('Absolute health paths are required') from None
        if (any(not path.is_absolute() or '..' in path.parts for path in health_paths)
                or len(set(paths+health_paths))!=distinct_paths+2 or type(sandbox_uid) is not int or sandbox_uid<0
                or type(sandbox_gid) is not int or sandbox_gid<0):
            raise ValueError('Distinct collector health paths and peer UID are required')
    principal=canonical_principal(principal)
    if stop.is_set(): return
    async with AsyncExitStack() as stack:
        if use_fixture_journal:
            journal=AuditJournal(audit_directory)
            stack.push_async_callback(journal.close)
            audit=AuditLatch(journal)
        else:
            client=CheckBoxAuditClient(postgres_audit_socket,peer_uid=audit_peer_uid)
            outbox=await PostgresAuditOutbox.open(audit_outbox_postgres_secret_file,client,
                                                allow_insecure_loopback_fixture=allow_loopback_fixture)
            stack.push_async_callback(outbox.close)
            await outbox.flush()
            audit=AuditLatch(outbox)
        if inbox_postgres_secret_file is not None:
            inbox=await PostgresWorkerEventInbox.open(storage,audit,principal=principal,
                allow_insecure_loopback_fixture=allow_loopback_fixture)
            stack.push_async_callback(inbox.close)
        else:
            inbox=WorkerEventInbox(storage,audit,principal=principal); stack.callback(inbox.close)
        source=WorkerEventClient(paths[0],audit,principal=principal)
        collector=WorkerEventCollector(inbox,source,audit,retry_delay=retry_delay)
        collecting=asyncio.create_task(collector.run()); stopping=asyncio.create_task(stop.wait())
        health=None; health_stop=asyncio.Event(); health_ready=asyncio.Event(); ready_wait=None
        try:
            if health_socket is not None:
                health=asyncio.create_task(serve_health(source,audit,path=health_socket,
                    state_directory=health_state_directory,peer_uid=sandbox_uid,socket_gid=sandbox_gid,stop=health_stop,
                    ready=health_ready,interval=health_interval))
                ready_wait=asyncio.create_task(health_ready.wait())
                done,_=await asyncio.wait((collecting,health,stopping,ready_wait),return_when=asyncio.FIRST_COMPLETED)
                for task in (collecting,health):
                    if task in done:
                        await task
                        raise RuntimeError('Worker event collector stopped during startup')
                if stopping in done: return
            if ready is not None: ready.set()
            components=[collecting]+([health] if health is not None else [])
            done,_=await asyncio.wait((*components,stopping),return_when=asyncio.FIRST_COMPLETED)
            for task in components:
                if task in done:
                    await task
                    raise RuntimeError('Worker event collector stopped unexpectedly')
        finally:
            health_stop.set(); collecting.cancel(); stopping.cancel()
            if ready_wait is not None: ready_wait.cancel()
            tasks=[collecting,stopping]+([health] if health is not None else [])+([ready_wait] if ready_wait else [])
            outcomes=await asyncio.gather(*tasks,return_exceptions=True)
            for outcome in outcomes:
                if isinstance(outcome,Exception): raise RuntimeError('Worker event collector failed') from outcome
