"""Migrate the existing single-user PostgreSQL state for shared Slack."""

import hashlib
import json
from pathlib import Path
import re

from .checkbox_audit_outbox_postgres import _check_role as _check_audit_role
from .github_outbox_postgres import _check_role as _check_github_role
from .postgres_bootstrap import plugin_grants, reminder_grants, queue_grants
from .native_user_sessions import _check_role as _check_native_role, _identity, _thread
from .session_audit_history import _event
from .session_ledger_postgres import _check_role as _check_ledger_role
from .slack_ingress import extract, identifier
from .slack_receipts_postgres import _check_role as _check_receipt_role
from .slack_reply_outbox_postgres import _check_role as _check_reply_role
from .worker_event_inbox_postgres import _check_role as _check_worker_role


_CONFIG = Path(__file__).resolve().parents[1] / 'config'
_RECEIPT_LOCK = 0x4D41504C45534C4B
_AUDIT_LOCK = 0x4D41504C454F4258


def _migration(name):
    """Use each existing migration inside the caller's one transaction."""
    lines = (_CONFIG / name).read_text(encoding='utf-8').splitlines(keepends=True)
    starts = [index for index, line in enumerate(lines) if line.strip() == 'BEGIN;']
    ends = [index for index, line in enumerate(lines) if line.strip() == 'COMMIT;']
    if len(starts) != 1 or len(ends) != 1 or starts[0] >= ends[0]:
        raise ValueError('Migration must contain exactly one transaction wrapper')
    return ''.join(line for index, line in enumerate(lines) if index not in (starts[0], ends[0]))


async def _native_evidence(db, *, principal, team_id, bot_id, user_id, thread_id):
    # Corroborate the saved thread with retained worker and Slack observations.
    row = await db.fetchrow('SELECT sequence,payload FROM maple_worker_events.events '
        "WHERE convert_from(payload,'UTF8')::jsonb #>> '{event,type}'='native_user_input' "
        'ORDER BY sequence DESC LIMIT 1')
    if row is None:
        raise ValueError('A retained native input is required to establish session evidence')
    event = json.loads(bytes(row['payload']))['event']
    if event.get('params',{}).get('threadId') != thread_id:
        raise ValueError('The latest retained native input belongs to a different session')
    bindings = db.cursor('SELECT b.event_id,o.raw_frame FROM maple_slack_receipts.turn_bindings b '
        'JOIN maple_slack_receipts.requests r ON r.event_id=b.event_id '
        'JOIN maple_slack_receipts.observations o ON o.sequence=r.first_observation '
        "WHERE b.principal=$1 AND b.turn_id=$2 AND r.state='confirmed' ORDER BY b.sequence DESC",
        principal, event.get('turn_id'),prefetch=32)
    async for binding in bindings:
        request = extract(bytes(binding['raw_frame']), team_id=team_id, bot_id=bot_id)
        if request is not None and request.event_id == binding['event_id'] and request.user_id == user_id:
            return row['sequence']
    raise ValueError('The latest native input has no matching verified Slack receipt')


async def migrate(db, *, principal, team_id, bot_id, user_id, thread_id, runtime_role,
                  github_owner, github_repository, github_origin, evidence,
                  legacy_audit_session=None, legacy_audit_evidence=None):
    """Apply existing migrations atomically after a stopped, idle-owner handoff.

    The caller must independently verify the running native thread and idle
    state before stopping the old service. The retained event check below is
    corroborating evidence, not an atomic guarantee of that live observation.
    """
    principal, team_id, user_id = _identity(principal, team_id, user_id)
    thread_id = _thread(thread_id)
    identifier(bot_id)
    if (not isinstance(runtime_role, str) or not re.fullmatch(r'[a-z_][a-z0-9_]{0,62}', runtime_role)
            or any(not isinstance(value, str) or not value for value in
                   (github_owner, github_repository, github_origin, evidence))
            or len(evidence.encode('utf-8')) > 1024
            or (legacy_audit_session is None) != (legacy_audit_evidence is None)):
        raise ValueError('A trusted runtime role, repository and evidence are required')
    migrations = {name: _migration(name) for name in (
        'session-ledger-native-scope-postgres.sql', 'worker-events-principals-postgres.sql',
        'worker-events-conversations-postgres.sql',
        'slack-replies-effect-uncertainty-postgres.sql', 'slack-replies-chat-reactions-postgres.sql',
        'slack-replies-conversations-postgres.sql',
        'github-outbox-principals-postgres.sql',
        'github-outbox-session-scope-postgres.sql')}
    native_sql = (_CONFIG / 'native-user-sessions-postgres.sql').read_text(encoding='utf-8')
    native_guard_sql = (_CONFIG / 'native-session-immutable-postgres.sql').read_text(encoding='utf-8')
    user_pause_sql = (_CONFIG / 'slack-receipts-user-pause-postgres.sql').read_text(encoding='utf-8')
    user_activity_sql = _migration('slack-receipts-user-activity-postgres.sql')

    async with db.transaction():
        await db.execute("SET LOCAL lock_timeout='5s'")
        for lease in (_RECEIPT_LOCK, _AUDIT_LOCK):
            if not await db.fetchval('SELECT pg_try_advisory_xact_lock($1::bigint)', lease):
                raise BlockingIOError('Stop the existing Slack and audit owners before migration')
        if (await db.fetchval("SELECT to_regclass('maple_github_outbox.binding')") is None
                or await db.fetchval("SELECT to_regclass('maple_github_outbox.principal_bindings')") is not None):
            raise ValueError('Legacy state is absent or partially migrated; inspect the migration audit before retrying')
        receipt = await db.fetchrow('SELECT principal,team_id,bot_id FROM maple_slack_receipts.identity '
                                    'WHERE singleton=true')
        reply = await db.fetchrow('SELECT principal,team_id,bot_id FROM maple_slack_replies.identity '
                                  'WHERE singleton=true')
        worker = await db.fetchval('SELECT principal FROM maple_worker_events.identity WHERE singleton=true')
        if (receipt is None or tuple(receipt) != (principal, team_id, bot_id)
                or reply is None or tuple(reply) != (principal, team_id, bot_id) or worker != principal):
            raise ValueError('The existing Slack and worker identities do not match')
        if not await db.fetchval('SELECT paused FROM maple_slack_receipts.delivery_pause WHERE singleton=true'):
            raise ValueError('Pause Slack delivery before stopping the existing owner')
        pending = await db.fetchval("SELECT EXISTS(SELECT 1 FROM maple_slack_receipts.requests WHERE state<>'confirmed') "
            "OR EXISTS(SELECT 1 FROM maple_slack_receipts.interactions WHERE state<>'confirmed') "
            "OR EXISTS(SELECT 1 FROM maple_slack_receipts.control_reply_delivery WHERE state IN ('pending','inflight','uncertain')) "
            "OR EXISTS(SELECT 1 FROM maple_slack_receipts.question_notice_delivery WHERE state IN ('pending','inflight','uncertain')) "
            "OR EXISTS(SELECT 1 FROM maple_slack_replies.replies r WHERE r.state IN ('pending','inflight','uncertain') "
            'AND NOT EXISTS(SELECT 1 FROM maple_slack_replies.superseded_jobs s WHERE s.job_id=r.job_id)) '
            "OR EXISTS(SELECT 1 FROM maple_github_outbox.jobs WHERE state<>'confirmed') "
            "OR EXISTS(SELECT 1 FROM maple_audit_outbox.observations WHERE state<>'delivered')")
        if pending:
            raise ValueError('Existing Slack, GitHub or audit work requires reconciliation')
        if await db.fetchval("SELECT EXISTS(SELECT 1 FROM maple_session_ledger.events WHERE state<>'delivered')"):
            raise ValueError('Existing session audit work requires reconciliation')
        legacy = await db.fetchrow('SELECT i.principal,s.session_id FROM maple_session_ledger.identity i '
            'JOIN maple_session_ledger.current_session c ON c.singleton=true '
            'JOIN maple_session_ledger.sessions s ON s.session_id=c.session_id WHERE i.singleton=true')
        if legacy is not None:
            marker = await db.fetchrow('SELECT kind,raw,state FROM maple_session_ledger.events WHERE event_key=$1',
                                       'start:' + legacy['session_id'])
            event = (_event(1,marker['kind'],bytes(marker['raw']),principal=principal,session_id=legacy['session_id'])
                     if marker is not None else None)
            if (legacy['principal'] != principal or marker is None or marker['state'] != 'delivered'
                    or event is None or event.category != 'start'):
                raise ValueError('The existing session audit scope requires reconciliation')
        event_sequence = await _native_evidence(db, principal=principal, team_id=team_id, bot_id=bot_id,
                                                user_id=user_id, thread_id=thread_id)
        old_binding = await db.fetchval("SELECT value FROM maple_github_outbox.binding WHERE queue='workspace'")
        if old_binding is None:
            raise ValueError('The existing workspace GitHub binding is required')
        old_binding = bytes(old_binding)
        binding = json.loads(old_binding)
        if any(binding.get(key) != value for key, value in {'principal':principal, 'origin':github_origin,
                   'owner':github_owner, 'repository':github_repository}.items()):
            raise ValueError('The existing GitHub repository binding does not match')
        role = await db.fetchrow('SELECT rolcanlogin,rolsuper,rolcreatedb,rolcreaterole,rolbypassrls,rolreplication '
                                 'FROM pg_roles WHERE rolname=$1', runtime_role)
        if role is None or not role['rolcanlogin'] or any(role[key] for key in
                ('rolsuper', 'rolcreatedb', 'rolcreaterole', 'rolbypassrls', 'rolreplication')):
            raise ValueError('A restricted existing runtime role is required')

        if await db.fetchval("SELECT to_regclass('maple_session_ledger.native_user_sessions')") is None:
            await db.execute(native_sql)
        await db.execute('ALTER TABLE maple_session_ledger.native_user_sessions ALTER COLUMN thread_id DROP NOT NULL')
        await db.execute('INSERT INTO maple_session_ledger.native_user_sessions(email,team_id,user_id,thread_id) '
                         'VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING', principal, team_id, user_id, thread_id)
        rows = await db.fetch('SELECT email,team_id,user_id,thread_id FROM maple_session_ledger.native_user_sessions '
            'WHERE email=$1 OR (team_id=$2 AND user_id=$3) OR thread_id=$4 FOR UPDATE',
            principal, team_id, user_id, thread_id)
        if len(rows) != 1 or tuple(rows[0])[:3] != (principal, team_id, user_id) or rows[0]['thread_id'] not in (None,thread_id):
            raise ValueError('The existing native-session mapping conflicts with the verified user')
        if rows[0]['thread_id'] is None:
            await db.execute('UPDATE maple_session_ledger.native_user_sessions SET thread_id=$2 WHERE email=$1',
                             principal,thread_id)
        await db.execute(native_guard_sql)
        quoted_role = await db.fetchval('SELECT quote_ident($1)', runtime_role)
        await db.execute((_CONFIG / 'plugins-postgres.sql').read_text(encoding='utf-8'))
        await db.execute((_CONFIG / 'slack-queue-postgres.sql').read_text().replace(':"inkbox_role"', quoted_role))
        await db.execute(plugin_grants(quoted_role))
        await db.execute((_CONFIG / 'action-log-postgres.sql').read_text(encoding='utf-8'))
        await db.execute(f'GRANT SELECT,INSERT ON maple_slack_receipts.actions TO {quoted_role}; '
                         f'GRANT USAGE ON SEQUENCE maple_slack_receipts.actions_sequence_seq TO {quoted_role}')
        await db.execute((_CONFIG / 'managed-schedule-occurrences-postgres.sql').read_text(encoding='utf-8'))
        await db.execute(reminder_grants(quoted_role))
        await db.execute((_CONFIG / 'task-queue-postgres.sql').read_text(encoding='utf-8'))
        await db.execute(queue_grants(quoted_role))
        if await db.fetchval("SELECT to_regclass('maple_slack_receipts.user_delivery_pause')") is None:
            await db.execute(user_pause_sql)
            await db.execute(f'GRANT SELECT,INSERT ON maple_slack_receipts.user_delivery_pause TO {quoted_role}; '
                             f'GRANT UPDATE(paused) ON maple_slack_receipts.user_delivery_pause TO {quoted_role}')
        if await db.fetchval("SELECT to_regclass('maple_slack_receipts.user_conversation_activity')") is None:
            await db.execute(user_activity_sql)
            await db.execute(f'GRANT SELECT,INSERT ON maple_slack_receipts.user_conversation_activity, '
                f'maple_slack_receipts.user_preservation_goals TO {quoted_role}; '
                f'GRANT UPDATE(revision,boot_id,last_ns,last_wall_ns,goal_id,armed) '
                f'ON maple_slack_receipts.user_conversation_activity TO {quoted_role}; '
                f'GRANT DELETE ON maple_slack_receipts.user_preservation_goals TO {quoted_role}')
        if await db.fetchval("SELECT to_regprocedure('maple_slack_receipts.invalidate_stale_activity_wall_time()')") is None:
            await db.execute(_migration('slack-receipts-reboot-clock-postgres.sql'))
            await db.execute(f'GRANT UPDATE(last_wall_ns) ON maple_slack_receipts.conversation_activity, '
                             f'maple_slack_receipts.user_conversation_activity TO {quoted_role}')
        elif not await db.fetchval("SELECT EXISTS(SELECT 1 FROM pg_trigger WHERE NOT tgisinternal "
                "AND tgname='user_conversation_activity_wall_time' "
                "AND tgrelid='maple_slack_receipts.user_conversation_activity'::regclass)"):
            await db.execute('CREATE TRIGGER user_conversation_activity_wall_time BEFORE UPDATE '
                'ON maple_slack_receipts.user_conversation_activity FOR EACH ROW '
                'EXECUTE FUNCTION maple_slack_receipts.invalidate_stale_activity_wall_time()')
        # The stopped legacy owner and retained native input above establish
        # which verified Slack user owns the old singleton generations.
        await db.execute('INSERT INTO maple_slack_receipts.user_conversation_activity '
            '(user_id,revision,boot_id,last_ns,goal_id,armed) '
            'SELECT $1,revision,boot_id,last_ns,goal_id,armed FROM maple_slack_receipts.conversation_activity '
            'WHERE singleton=true ON CONFLICT DO NOTHING',user_id)
        scoped_activity=await db.fetchval("SELECT EXISTS(SELECT 1 FROM information_schema.columns "
            "WHERE table_schema='maple_slack_receipts' AND table_name='user_preservation_goals' "
            "AND column_name='conversation_key')")
        if not scoped_activity:
            await db.execute(_migration('slack-receipts-conversation-activity-postgres.sql'))
        await db.execute('INSERT INTO maple_slack_receipts.user_preservation_goals(user_id,goal_id) '
            'SELECT $1,goal_id FROM maple_slack_receipts.preservation_goals ON CONFLICT DO NOTHING',user_id)
        await db.execute(f'GRANT SELECT,INSERT ON maple_session_ledger.native_user_sessions TO {quoted_role}; '
                         f'GRANT UPDATE(thread_id) ON maple_session_ledger.native_user_sessions TO {quoted_role}')
        if legacy_audit_session is not None:
            await db.execute("SELECT set_config('maple.legacy_scope_confirmation',$1,true)",
                             json.dumps([principal, legacy_audit_session, thread_id]))
            await db.execute("SELECT set_config('maple.legacy_scope_evidence',$1,true)", legacy_audit_evidence)
        await db.execute(migrations['worker-events-principals-postgres.sql'])
        await db.execute(migrations['worker-events-conversations-postgres.sql'])
        await db.execute(migrations['slack-replies-effect-uncertainty-postgres.sql'])
        await db.execute(migrations['slack-replies-chat-reactions-postgres.sql'])
        await db.execute(migrations['slack-replies-conversations-postgres.sql'])
        await db.execute(f'GRANT SELECT,INSERT ON maple_slack_replies.chat_reaction_steps TO {quoted_role}')
        await db.execute(migrations['github-outbox-principals-postgres.sql'])
        confirmation = ['workspace', principal, team_id, user_id, thread_id,
                        github_origin, github_owner, github_repository]
        await db.execute("SELECT set_config('maple.github_scope_confirmation',$1,true)", json.dumps(confirmation))
        await db.execute("SELECT set_config('maple.github_scope_old_binding',$1,true)", old_binding.decode('utf-8'))
        await db.execute("SELECT set_config('maple.github_scope_evidence',$1,true)", evidence)
        await db.execute(migrations['github-outbox-session-scope-postgres.sql'])
        await db.execute(migrations['session-ledger-native-scope-postgres.sql'])
        # Exercise the same restricted-role checks used by the shared service
        # before committing a schema its old owner can no longer open.
        await db.execute(f'SET LOCAL ROLE {quoted_role}')
        for check in (_check_audit_role, _check_receipt_role, _check_worker_role,
                      _check_reply_role, _check_github_role, _check_native_role, _check_ledger_role):
            await check(db)
        await db.execute('RESET ROLE')
        record = {'principal':principal, 'team_id':team_id, 'bot_id':bot_id, 'user_id':user_id,
            'thread_id':thread_id, 'worker_event_sequence':event_sequence,
            'github_binding_sha256':hashlib.sha256(old_binding).hexdigest(), 'evidence':evidence,
            'github_origin':github_origin, 'github_owner':github_owner, 'github_repository':github_repository,
            'delivery_paused':True}
        if legacy_audit_session is not None:
            record.update(legacy_audit_session=legacy_audit_session,legacy_audit_evidence=legacy_audit_evidence)
        raw = json.dumps(record,ensure_ascii=True,sort_keys=True,separators=(',', ':')).encode()
        sequence = await db.fetchval('INSERT INTO maple_audit_outbox.observations(kind,raw,state) '
                                     "VALUES('shared_slack_migration', $1, 'pending') RETURNING sequence", raw)
    return sequence
