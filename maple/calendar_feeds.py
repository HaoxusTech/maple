"""Deployment-published reference calendars. No user-supplied paths or URLs."""

from datetime import date
import json
import os
from pathlib import Path

from .action_log import ActionLog
from .calendar_store import publish_reference
from .slack_ingress import extract
from .plugin_jobs import active


def snapshots():
    path = os.environ.get("MAPLE_CALENDAR_FEEDS")
    if not path:
        return {}
    data = json.loads(Path(path).read_bytes())
    if not isinstance(data, dict) or any(not isinstance(items, list) for items in data.values()):
        raise ValueError("Expected reference calendars keyed by installed plugin")
    return data


async def publish(log, feeds, enabled):
    for plugin in enabled:
        for item in feeds.get(plugin, []):
            result = await publish_reference(
                log, calendar=plugin + "/" + item["name"], title=item["title"],
                zone=item["timezone"], source=item["source"],
                start=date.fromisoformat(item["covered_from"]),
                through=date.fromisoformat(item["covered_through"]), sessions=item["sessions"])
            if "error" in result:
                raise ValueError(result["error"])


async def refresh_subscribers(service, feeds):
    """Refresh before the next due scan, even without another user message."""
    async with service.receipts._operation() as db:
        rows = await db.fetch("""
            SELECT DISTINCT ON (a.person,a.principal) a.person,a.principal,o.raw_frame
            FROM maple_slack_receipts.actions a
            JOIN maple_slack_receipts.requests r ON r.event_id=a.source
            JOIN maple_slack_receipts.observations o ON o.sequence=r.first_observation
            WHERE a.team=$1 AND a.kind='calendar' AND a.payload ? 'sessions'
            ORDER BY a.person,a.principal,a.sequence DESC
        """, service.team_id)
    for row in rows:
        request = extract(bytes(row["raw_frame"]), team_id=service.team_id, bot_id=service.bot_id)
        scope = service.receipts.scope(principal=row["principal"], user_id=row["person"])
        enabled = service.installed_modules.intersection(await active(service, scope))
        await publish(ActionLog(scope, request, scope.principal, service.audit), feeds, enabled)
