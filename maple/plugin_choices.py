"""Account selections over the operator's immutable, verified profiles."""

from dataclasses import dataclass
import json
from pathlib import Path

from .plugin_manifest import load_plugin_manifest, plugin_inventory


@dataclass(frozen=True)
class Profiles:
    base: frozenset
    # Exact optional module sets mapped to trusted snapshot digests.
    selections: dict
    metadata: tuple = ()

    @property
    def optional(self):
        return frozenset().union(*self.selections)

    async def selected(self, db, scope):
        rows = await db.fetch("""
            SELECT DISTINCT ON (key) key, payload->>'enabled' AS enabled
            FROM maple_slack_receipts.actions
            WHERE team=$1 AND person=$2 AND principal=$3 AND kind='plugin_choice'
            ORDER BY key, sequence DESC
        """, scope.team_id, scope.user_id, scope.principal)
        chosen = self.optional.intersection(row["key"] for row in rows if row["enabled"] == "true")
        if chosen not in self.selections:
            raise ValueError("Saved plugin combination has no approved profile")
        return chosen

    async def current(self, scope):
        async with scope._operation() as db:
            return await self.selected(db, scope)


def inventory(installed, active, profiles, chosen):
    catalog = load_plugin_manifest(Path(__file__).resolve().parents[1] / "config/plugin-manifest.json")
    selected = profiles.base | chosen if profiles else active
    visible = {item["id"] for item in catalog}
    if profiles:
        catalog.extend(profiles.metadata)
        visible.update(profiles.optional)
    items = plugin_inventory(catalog, visible.intersection(installed), active)
    for item in items:
        name = item["id"]
        item["selected"] = name in selected
        item["switchable"] = bool(profiles and name in profiles.optional)
        if not item["switchable"]:
            item["reason"] = "Managed by deployment" if item["installed"] else "Not installed"
    return items


async def manage(log, profiles, active, installed, action, plugins=()):
    """Serialize with schedule reconciliation. No caller-selected principal or volume."""
    if action not in ("list", "enable", "disable") or (action == "list") != (not plugins):
        raise ValueError("Invalid plugin request")
    requested = frozenset(plugins)
    changes = []
    error = None
    chosen = frozenset()
    if profiles:
        async with log.receipts._operation() as db, db.transaction():
            await db.execute("SELECT pg_advisory_xact_lock(hashtext($1))", json.dumps(log.scope[:3]))
            chosen = await profiles.selected(db, log.receipts)
            if action != "list":
                target = chosen | requested if action == "enable" else chosen - requested
                if not requested <= profiles.optional or target not in profiles.selections:
                    error = "That plugin selection is unavailable for this account."
                else:
                    try:
                        async with db.transaction():
                            for name in sorted(chosen ^ target):
                                data = {"enabled": name in target}
                                seq = await log.insert(db, "plugin_choice", name, data)
                                if not seq:
                                    raise DuplicateChoice
                                changes.append((seq, name, data))
                    except DuplicateChoice:
                        changes.clear()
                        error = "This message already changed a requested plugin."
                    else:
                        chosen = target
    elif action != "list":
        error = "No plugins can be changed for this account."
    for seq, name, data in changes:
        await log.record(seq, "plugin_choice", name, data)
    result = {"plugins": inventory(installed, active, profiles, chosen)}
    if action != "list":
        result.update(applied=not error, changed=[name for _, name, _ in changes])
        if error:
            result["error"] = error
        elif any(item["enabled"] != item["selected"] for item in result["plugins"]):
            result["applies_to"] = "next_runtime"
    return result


class DuplicateChoice(Exception):
    """Roll back the entire batch on a duplicate action-log key."""
