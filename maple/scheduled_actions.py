"""Delayed MCP actions. Only the trusted host records and claims occurrences."""

from copy import copy
from datetime import datetime, timedelta, timezone
import json
import re
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


def _field(spec, low, high, names=()):
    values = set()
    for item in spec.split(","):
        match = re.fullmatch(r"(\*|[a-z]{3}|[0-9]+)(?:-([a-z]{3}|[0-9]+))?(?:/([0-9]+))?", item)
        if not match:
            raise ValueError("Invalid cron field")
        start, end, step = match.groups()
        if start == "*":
            if end:
                raise ValueError("Invalid range")
            first, last = low, high
        else:
            if step and not end:
                raise ValueError("Steps require ranges")
            first = low + names.index(start) if start in names else int(start)
            last = low + names.index(end) if end in names else int(end or first)
        stride = int(step or 1)
        if not low <= first <= last <= high or not 1 <= stride <= high-low:
            raise ValueError("Invalid cron range")
        values.update(range(first, last+1, stride))
    return values


def next_due(expression, zone, after):
    """First real local minute after the given instant, once per wall-clock minute."""
    if not re.fullmatch(r"[a-zA-Z0-9*,/ \t-]{1,256}", expression) or after.tzinfo is None:
        raise ValueError("Expected five cron fields and an aware clock")
    minute, hour, day, month, weekday = expression.lower().split()
    minutes = sorted(_field(minute, 0, 59))
    hours = sorted(_field(hour, 0, 23))
    days = _field(day, 1, 31)
    months = _field(month, 1, 12, "jan feb mar apr may jun jul aug sep oct nov dec".split())
    weekdays = {n % 7 for n in _field(weekday, 0, 7, "sun mon tue wed thu fri sat".split())}
    both = day.startswith("*") or weekday.startswith("*")
    tz = ZoneInfo(zone)
    local = after.astimezone(tz)
    # Eight years covers the longest gap between leap days.
    for offset in range(8*366):
        date = local.date() + timedelta(days=offset)
        if date.month not in months:
            continue
        dom, dow = date.day in days, date.isoweekday() % 7 in weekdays
        if not ((dom and dow) if both else (dom or dow)):
            continue
        for h in hours:
            if not offset and h < local.hour:
                continue
            for m in minutes:
                wall = datetime(date.year, date.month, date.day, h, m, tzinfo=tz)
                utc = wall.astimezone(timezone.utc)
                if utc > after and utc.astimezone(tz) == wall:
                    return utc
    raise ValueError("No matching time")


def _schedule(name, args, zone):
    zone = args.get("timezone") or zone
    if not zone:
        return {"error": "A time zone is needed to schedule this action."}
    now = datetime.now(timezone.utc)
    try:
        ZoneInfo(zone)
        due = (now + timedelta(seconds=args["delay_seconds"]) if "delay_seconds" in args
               else next_due(args["cron"], zone, now))
    except (ValueError, ZoneInfoNotFoundError, OverflowError):
        return {"error": "Invalid schedule or time zone. No action registered."}
    return dict(action=name, args=args, zone=zone, due=due.isoformat())


async def register(log, key, name, args, zone):
    # Different model calls may retry an identical reservation on the same user request.
    for previous, result in log.results.items():
        if result.get("scheduled") and not result.get("applied"):
            call = log.calls[previous]
            parameters = json.loads(call["arguments"])
            parameters.pop("confirmation", None)
            if call["name"] == name and parameters == args:
                return {"applied": False, "error": "Already registered on this request. Check jobs before changing it."}
    if "event" in args:
        from .calendar_store import register_link
        return await register_link(log, key, name, args, datetime.now(timezone.utc))
    record = _schedule(name, args, zone)
    if "error" in record:
        return record
    if not await log.append("schedule", key, record):
        return {"uncertain": True}
    return _receipt(record)


def _receipt(record):
    return {"scheduled": True, "due": record["due"], "zone": record["zone"],
            "local": _local(record), "repeat": record["args"].get("repeat", False)}


def _local(record):
    return datetime.fromisoformat(record["due"]).astimezone(ZoneInfo(record["zone"])).isoformat()


PAGE_SIZE = 32
_OPEN = """NOT EXISTS (
                SELECT 1 FROM maple_slack_receipts.actions b
                WHERE (b.team,b.person,b.principal,b.channel,b.thread,b.source) =
                      (a.team,a.person,a.principal,a.channel,a.thread,a.source)
                  AND b.kind='advance' AND b.key=a.sequence::text)"""


async def due_actions(receipts, now, after=("", 0)):
    # Each head is consumed by exactly one successor. A terminal successor has no due time.
    async with receipts._operation() as db:
        rows = await db.fetch(f"""
            SELECT a.sequence,a.source,a.principal,a.person,a.channel,a.thread,a.payload,o.raw_frame
            FROM maple_slack_receipts.actions a
            JOIN maple_slack_receipts.requests r ON r.event_id=a.source
            JOIN maple_slack_receipts.observations o ON o.sequence=r.first_observation
            WHERE a.team=$1 AND a.kind IN ('schedule','advance') AND a.payload->>'due' <= $2
              AND (a.payload->>'due',a.sequence) > ($3::text,$4::bigint)
              AND {_OPEN}
            ORDER BY a.payload->>'due',a.sequence LIMIT $5
        """, receipts.team_id, now.astimezone(timezone.utc).isoformat(), *after, PAGE_SIZE)
    return [dict(dict(row), payload=json.loads(row["payload"])) for row in rows]


async def claim(log, row, now):
    job = row["payload"]
    if (*log.scope[1:],log.source) != tuple(row[k] for k in ("person","principal","channel","thread","source")):
        raise ValueError("Scheduled action owner changed")
    due = datetime.fromisoformat(job["due"])
    if due > now:
        return False
    if "link" in job:
        from .calendar_store import claim_link
        return await claim_link(log, row, now)
    following = {}
    if job["args"].get("repeat"):
        instant = next_due(job["args"]["cron"],job["zone"],now)
        following = dict(job, due=instant.isoformat())
    elif job["action"] == "delegate":
        following = {"completed_occurrence": "occurrence:" + str(row["sequence"])}
    return await log.append("advance", str(row["sequence"]), following)


async def continue_job(origin, occurrence, args, zone):
    """Only a consumed one-time worker job can acquire one successor."""
    async with origin.receipts._operation() as db:
        head = await db.fetchval("""
            SELECT sequence FROM maple_slack_receipts.actions
            WHERE (team,person,principal,channel,thread,source)=($1,$2,$3,$4,$5,$6)
              AND kind='advance' AND payload->>'completed_occurrence'=$7
        """, *origin.scope, origin.source, occurrence)
    if not head:
        return {"error": "Check existing jobs and edit the pending schedule instead."}
    record = _schedule("delegate", args, zone)
    if "error" in record:
        return record
    if not await origin.append("advance", str(head), record):
        return {"error": "A follow-up was already scheduled. Check jobs."}
    return _receipt(record)


async def _pending(log, *, job=None, after=0):
    # Only the same verified person in this direct conversation can manage its schedules.
    async with log.receipts._operation() as db:
        return await db.fetch(f'''
            SELECT a.sequence,a.thread,a.source,a.payload FROM maple_slack_receipts.actions a
            WHERE (a.team,a.person,a.principal,a.channel)=($1,$2,$3,$4)
              AND a.kind IN ('schedule','advance') AND (a.payload ? 'due' OR a.payload ? 'waiting_for_coverage')
              AND ($5::bigint IS NULL OR a.sequence=$5) AND a.sequence>$6
              AND {_OPEN}
            ORDER BY a.sequence LIMIT $7
        ''', *log.scope[:4], job, after, PAGE_SIZE+1)


async def jobs(log, after=0):
    rows = await _pending(log, after=after)
    items = [dict(job=r["sequence"], **json.loads(r["payload"])) for r in rows[:PAGE_SIZE]]
    for item in items:
        if "due" in item:
            item["local"] = _local(item)
    return {"jobs": items, "next": items[-1]["job"] if len(rows)>PAGE_SIZE else None}


async def steer_job(log, args):
    stale = {"applied": False, "error": "Job unavailable or changed. Check jobs again."}
    rows = await _pending(log, job=args["job"])
    if not rows:
        return stale
    row, = rows
    prior = json.loads(row["payload"])
    origin = copy(log)
    origin.scope = (*log.scope[:4], row["thread"])
    origin.source = row["source"]
    if args.get("skip_next"):
        if "due" not in prior or not ("link" in prior or prior["args"].get("repeat")):
            return {"applied": False, "error": "No next recurring delivery to skip."}
        due = datetime.fromisoformat(prior["due"])
        if "link" in prior:
            from .calendar_store import claim_link
            applied = await claim_link(origin, dict(row, payload=prior), due)
        else:
            following = next_due(prior["args"]["cron"], prior["zone"], due)
            applied = await origin.append("advance", str(row["sequence"]), dict(prior, due=following.isoformat()))
        return {"applied": True, "skipped_due": prior["due"]} if applied else stale
    replacement = {}
    if not args.get("cancel"):
        updated = dict(prior["args"])
        action = prior["action"]
        if "task" in args or "content" in args:
            updated.pop("content", None)
            updated.pop("task", None)
            action, field = ("delegate", "task") if "task" in args else ("say", "content")
            updated[field] = args[field]
        if "cron" in args or "delay_seconds" in args:
            if "link" in prior:
                return {"applied": False, "error": "Change the event or cancel and relink at a new offset."}
            updated.pop("delay_seconds", None)
            updated.pop("cron", None)
            updated.update({k:v for k,v in args.items() if k != "job"})
            if "delay_seconds" in updated:
                updated.pop("repeat", None)
            replacement = _schedule(action, updated, prior["zone"])
            if "error" in replacement:
                return dict(replacement, applied=False)
        else:
            # Editing content alone preserves even a running countdown's absolute deadline.
            replacement = dict(prior, action=action, args=updated)
    if "plugin" in prior:
        # Keep the package binding even on a move or a user cancellation.
        # Reconciliation must neither revive a cancellation nor orphan a moved job.
        replacement.update({k: prior[k] for k in ("plugin", "job_id", "definition")})
    # Compare-and-swap with the exact same successor key as dispatch. Preserve the destination.
    if not await origin.append("advance", str(row["sequence"]), replacement):
        return stale
    return {"applied": True, "cancelled": bool(args.get("cancel")), "due": replacement.get("due"),
            "local": _local(replacement) if "due" in replacement else None}
