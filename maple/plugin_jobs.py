"""Install the enabled profile's pinned worker tasks on the shared job timeline."""

import json
from copy import copy
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from .action_log import ActionLog
from .scheduled_actions import _OPEN, next_due
from .slack_ingress import extract


def schedules(path=Path(__file__).resolve().parents[1] / "config/plugin-manifest.json"):
    tasks = {}
    for module in json.loads(path.read_bytes()):
        for item in module.get("schedules", []):
            key = (module["id"], item["id"])
            if (key in tasks or not item["id"] or not item["task"].strip()
                    or type(item["silent"]) is not bool):
                raise ValueError("Invalid plugin job")
            next_due(item["cron"], "UTC", datetime.now(timezone.utc))
            tasks[key] = item
    return tasks


async def active(service, scope):
    factory = service.factory
    profiles = await factory.optional_plugin_for(scope.principal) if factory.optional_plugin_for else None
    if profiles:
        return profiles.base | await profiles.current(scope)
    return set(await factory.initial_modules_for(scope.principal) or ())


async def sync(service, request, principal, zone):
    """Use a verified DM as the destination. Reconcile without resetting existing deadlines."""
    if not zone:
        return
    scope = service.receipts.scope(principal=principal, user_id=request.user_id)
    profiles = await service.factory.optional_plugin_for(principal)
    if not profiles:
        enabled = set(await service.factory.initial_modules_for(principal) or ())
    log = ActionLog(scope, request, principal, service.audit)
    writes = []
    async with scope._operation() as db, db.transaction():
        await db.execute("SELECT pg_advisory_xact_lock(hashtext($1))", json.dumps(log.scope[:3]))
        if profiles:
            enabled = profiles.base | await profiles.selected(db, scope)
        desired = {k: v for k, v in service.plugin_manifest.items() if k[0] in enabled}
        rows = await db.fetch(f"""
            SELECT a.sequence,a.thread,a.source,a.payload FROM maple_slack_receipts.actions a
            WHERE (a.team,a.person,a.principal,a.channel)=($1,$2,$3,$4)
              AND a.kind IN ('schedule','advance') AND a.payload ? 'plugin' AND {_OPEN}
        """, *log.scope[:4])
        for row in rows:
            old = json.loads(row["payload"])
            key = old["plugin"], old["job_id"]
            if desired.get(key) == old["definition"] and old.get("zone", zone) == zone:
                desired.pop(key)
                continue
            original = copy(log)
            original.scope = (*log.scope[:4], row["thread"])
            original.source = row["source"]
            writes.append((original, "advance", str(row["sequence"]), {}))
        for (plugin, job), spec in desired.items():
            due = next_due(spec["cron"], zone, datetime.now(timezone.utc))
            args = dict(task=spec["task"], cron=spec["cron"], repeat=True)
            record = dict(action="delegate", args=args, zone=zone, due=due.isoformat(),
                          plugin=plugin, job_id=job, definition=spec)
            writes.append((log, "schedule", uuid4().hex, record))
        changes = [(await owner.insert(db, kind, key, payload), owner, kind, key, payload)
                   for owner, kind, key, payload in writes]
        if profiles:
            choice = await db.fetchval("""
                SELECT max(sequence) FROM maple_slack_receipts.actions
                WHERE (team,person,principal,channel,thread,source)=($1,$2,$3,$4,$5,$6)
                  AND kind='plugin_choice'
            """, *log.scope, log.source)
            if choice:
                marker = "plugin_synced", str(choice), {}
                changes.append((await log.insert(db, *marker), log, *marker))
    for seq, owner, kind, key, payload in changes:
        if seq:
            await owner.record(seq, kind, key, payload)


async def restore(service):
    """Recover interrupted activation only. Persistent schedules already survive restart."""
    if not service.plugin_manifest:
        return
    cursor = 0
    while True:
        async with service.receipts._operation() as db:
            rows = await db.fetch("""
                SELECT a.sequence,a.principal,o.raw_frame
                FROM maple_slack_receipts.actions a
                JOIN maple_slack_receipts.requests r ON r.event_id=a.source AND r.state='confirmed'
                JOIN maple_slack_receipts.observations o ON o.sequence=r.first_observation
                WHERE a.team=$1 AND a.kind='plugin_choice' AND a.sequence>$2
                  AND NOT EXISTS (
                    SELECT FROM maple_slack_receipts.actions m
                    WHERE (m.team,m.person,m.principal,m.channel,m.thread,m.source)=
                          (a.team,a.person,a.principal,a.channel,a.thread,a.source)
                      AND m.kind='plugin_synced' AND m.sequence>a.sequence)
                ORDER BY a.sequence LIMIT 32
            """, service.team_id, cursor)
        if not rows:
            return
        cursor = rows[-1]["sequence"]
        for row in rows:
            request = extract(bytes(row["raw_frame"]), team_id=service.team_id, bot_id=service.bot_id)
            try:
                principal, zone = await service.identity.resolve_chat(request)
                if principal == row["principal"]:
                    await sync(service, request, principal, zone)
            except Exception as error:
                await service._record("plugin_restore_failed", user_id=request.user_id, error=error)
