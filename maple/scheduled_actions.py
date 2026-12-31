"""Delayed MCP actions. Only the trusted host records and claims occurrences."""

from contextvars import ContextVar
from copy import copy
from datetime import datetime, timedelta, timezone
import json
import re
import sys
import time
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


scheduled_send = ContextVar('scheduled_send', default=None)


def timing(stage, job=None, **fields):
    """Operational timing only. Never include Slack content, credentials or identities."""
    if job is not None:
        fields["sequence"] = job["sequence"]
    try:
        print(json.dumps(dict(schedule=stage, at_ms=time.time_ns() // 1_000_000, **fields)),
              file=sys.stderr, flush=True)
    except OSError:
        pass  # A broken diagnostics stream must not interrupt delivery.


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


LAST_ATTEMPT = 4


def _recovery(record, attempt, deadline=None, notice=None):
    """Bind a one-shot retry to the first attempt's deadline and host counter."""
    args = record["args"]
    if attempt > LAST_ATTEMPT:
        return {"error": "No retries remain. Apologize and explain what still needs attention."}
    if "delay_seconds" not in args or args.get("repeat") or "cron" in args or "event" in args:
        return {"error": "Choose a single retry delay."}
    try:
        dates = []
        for stamp in (deadline, args.get("expires_at")):
            if stamp is not None:
                instant = datetime.fromisoformat(stamp)
                if instant.tzinfo is None:
                    raise ValueError
                dates.append(instant.astimezone(timezone.utc))
    except (ValueError, OverflowError):
        return {"error": "Use an expiry with a timezone offset."}
    if dates:
        if datetime.fromisoformat(record["due"]) >= min(dates):
            return {"error": "Retry would be too late. No new work scheduled."}
        record["expires_at"] = min(dates).isoformat()
        record["expiry_notice"] = args.get("expiry_notice") or notice
        if not record["expiry_notice"]:
            return {"error": "Include an explanation to send if this task expires."}
    record["attempt"] = attempt
    return record


async def lock_schedules(db, log):
    # Calendar links, edits, claims and stop-all serialize on the same private owner.
    await db.execute("SELECT pg_advisory_xact_lock(hashtextextended($1,0))", json.dumps(log.scope[:3]))


async def _advance(log, row, replacement):
    key = str(row["sequence"])
    async with log.receipts._operation() as db, db.transaction():
        await lock_schedules(db, log)
        sequence = await log.insert(db, "advance", key, replacement)
    if sequence:
        await log.record(sequence, "advance", key, replacement)
    return bool(sequence)


async def stopped(db, log, source=None):
    return await db.fetchval("""
        SELECT EXISTS (
          SELECT FROM maple_slack_receipts.actions s JOIN maple_slack_receipts.actions u
            USING (team,person,principal,channel)
          WHERE (s.team,s.person,s.principal,s.channel)=($1,$2,$3,$4)
            AND s.kind='cancel_all' AND u.thread=$5 AND u.source=$6 AND u.kind='user'
            AND s.sequence>u.sequence)
        """, *log.scope, source or log.source)


async def _reserve(log, kind, key, record):
    # Serialize registration with a private stop-all fence, including late worker replies.
    async with log.receipts._operation() as db, db.transaction():
        await lock_schedules(db, log)
        if await stopped(db, log):
            return {"error": "Previous work was stopped. Do not reschedule it."}
        if kind == "schedule" and "attempt" in record and await db.fetchval("""
            SELECT EXISTS (SELECT FROM maple_slack_receipts.actions
                WHERE (team,person,principal,channel,thread,source)=($1,$2,$3,$4,$5,$6)
                  AND kind='schedule' AND payload ? 'attempt')
            """, *log.scope, log.source):
            return {"error": "Recovery already registered. Check jobs."}
        sequence = await log.insert(db, kind, key, record)
    if not sequence:
        return {"error": "Already handled. Check jobs before making changes."}
    await log.record(sequence, kind, key, record)
    return _receipt(record)


async def register(log, key, name, args, zone):
    # Different model calls may retry an identical reservation on the same user request.
    for previous, result in log.results.items():
        if result.get("scheduled") and not result.get("applied"):
            call = log.calls[previous]
            parameters = json.loads(call["arguments"])
            parameters.pop("confirmation", None)
            if call["name"] == name and parameters == args:
                return {"applied": False, "error": "Already registered on this request. Check jobs before changing it."}
    if args.get("retry"):
        if name != "delegate" or "event" in args or not (log.observations or any(
                r.get("error") or r.get("uncertain") or r.get("saved") is False for r in log.results.values())):
            return {"error": "Try immediately before scheduling recovery."}
        record = _schedule(name, args, zone or "UTC")
        if "error" not in record:
            record = _recovery(record, 2)
        if "error" in record:
            return record
        return await _reserve(log, "schedule", key, record)
    if "event" in args:
        from .calendar_store import register_link
        return await register_link(log, key, name, args, datetime.now(timezone.utc))
    record = _schedule(name, args, zone)
    if "error" in record:
        return record
    return await _reserve(log, "schedule", key, record)


def _receipt(record):
    return {"scheduled": True, **({"attempt": record["attempt"]} if "attempt" in record else {}), "due": record["due"], "zone": record["zone"],
            "local": _local(record), "repeat": record["args"].get("repeat", False)}


def _local(record):
    return datetime.fromisoformat(record["due"]).astimezone(ZoneInfo(record["zone"])).isoformat()


PAGE_SIZE = 32
_OPEN = """NOT EXISTS (
                SELECT 1 FROM maple_slack_receipts.actions b
                WHERE (b.team,b.person,b.principal,b.channel,b.thread,b.source) =
                      (a.team,a.person,a.principal,a.channel,a.thread,a.source)
                  AND b.kind='advance' AND b.key=a.sequence::text)"""


async def due_actions(receipts, now, after=("", 0), *, fixed=None):
    # Each head is consumed by exactly one successor. A terminal successor has no due time.
    async with receipts._operation() as db:
        rows = await db.fetch(f"""
            SELECT a.sequence,a.source,a.principal,a.person,a.channel,a.thread,a.payload,o.raw_frame
            FROM maple_slack_receipts.actions a
            JOIN maple_slack_receipts.requests r ON r.event_id=a.source
            JOIN maple_slack_receipts.observations o ON o.sequence=r.first_observation
            WHERE a.team=$1 AND a.kind IN ('schedule','advance') AND a.payload->>'due' <= $2
              AND ($6::boolean IS NULL OR NOT EXISTS (
                  SELECT 1 FROM maple_slack_receipts.user_delivery_pause u
                  WHERE u.user_id=a.person AND u.paused))
              AND ($6::boolean IS NULL OR (a.payload->>'action' = 'say') = $6)
              AND (a.payload->>'due',a.sequence) > ($3::text,$4::bigint)
              AND {_OPEN}
            ORDER BY a.payload->>'due',a.sequence LIMIT $5
        """, receipts.team_id, now.astimezone(timezone.utc).isoformat(), *after, PAGE_SIZE, fixed)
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
    if job.get("expires_at") and now >= datetime.fromisoformat(job["expires_at"]):
        # Replace the stale work with a single durable message. The normal
        # delivery lane claims it even if we restart after this transaction.
        await _advance(log, row, dict(
            expired=True, action="say", zone=job["zone"], due=now.astimezone(timezone.utc).isoformat(),
            args={"content": job["expiry_notice"]}))
        return False
    following = {}
    if job["args"].get("repeat"):
        instant = next_due(job["args"]["cron"],job["zone"],now)
        following = dict(job, due=instant.isoformat())
    elif job["action"] == "delegate":
        following = {"completed_occurrence": "occurrence:" + str(row["sequence"])}
        if "attempt" in job:
            following.update(attempt=job["attempt"], expires_at=job.get("expires_at"),
                             expiry_notice=job.get("expiry_notice"))
    return await _advance(log, row, following)


async def continue_job(origin, occurrence, args, zone):
    """Only a consumed one-time worker job can acquire one successor."""
    async with origin.receipts._operation() as db:
        head = await db.fetchrow("""
            SELECT sequence,payload FROM maple_slack_receipts.actions
            WHERE (team,person,principal,channel,thread,source)=($1,$2,$3,$4,$5,$6)
              AND kind='advance' AND payload->>'completed_occurrence'=$7
        """, *origin.scope, origin.source, occurrence)
    if not head:
        return {"error": "Check existing jobs and edit the pending schedule instead."}
    prior = json.loads(head["payload"])
    if "attempt" in prior and not args.get("retry"):
        return {"error": "Only a bounded retry may continue this task."}
    record = _schedule("delegate", args, zone or "UTC")
    if args.get("retry") and "error" not in record:
        record = _recovery(record, prior.get("attempt", 1) + 1, prior.get("expires_at"), prior.get("expiry_notice"))
    if "error" in record:
        return record
    return await _reserve(origin, "advance", str(head["sequence"]), record)


async def cancel_pending(log, key):
    """Fence delayed replies first, then consume pre-existing non-plugin jobs."""
    async with log.receipts._operation() as db, db.transaction():
        await lock_schedules(db, log)
        cutoff = await log.insert(db, "cancel_all", key, {})
        if not cutoff:
            return {"uncertain": True}
        cancelled = await db.fetch(f"""
            INSERT INTO maple_slack_receipts.actions
                (team, person, principal, channel, thread, source, kind, key, payload)
            SELECT team, person, principal, channel, thread, source, 'advance', sequence::text, '{{}}'::jsonb
            FROM maple_slack_receipts.actions a
            WHERE (team,person,principal,channel)=($1,$2,$3,$4)
              AND kind IN ('schedule','advance') AND sequence<$5 AND NOT payload ? 'plugin'
              AND (payload ? 'due' OR payload ? 'waiting_for_coverage') AND {_OPEN}
            ON CONFLICT DO NOTHING RETURNING sequence,thread,source,key
            """, *log.scope[:4], cutoff)
    await log.record(cutoff, "cancel_all", key, {})
    origin = copy(log)
    for row in cancelled:
        origin.scope = (*log.scope[:4], row["thread"])
        origin.source = row["source"]
        await origin.record(row["sequence"], "advance", row["key"], {})
    return {"cancelled_jobs": len(cancelled)}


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
            applied = await _advance(origin, row, dict(prior, due=following.isoformat()))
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
    if "attempt" in prior and replacement:
        if action != "delegate":
            return {"error": "Edit the task or cancel this retry."}
        replacement = _recovery(replacement, prior["attempt"], prior.get("expires_at"), prior.get("expiry_notice"))
        if "error" in replacement:
            return replacement
    if "plugin" in prior:
        # Keep the package binding even on a move or a user cancellation.
        # Reconciliation must neither revive a cancellation nor orphan a moved job.
        replacement.update({k: prior[k] for k in ("plugin", "job_id", "definition")})
    # Compare-and-swap with the exact same successor key as dispatch. Preserve the destination.
    if not await _advance(origin, row, replacement):
        return stale
    return {"applied": True, "cancelled": bool(args.get("cancel")), "due": replacement.get("due"),
            "local": _local(replacement) if "due" in replacement else None}
