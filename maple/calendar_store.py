"""Calendar operations on the verified person's existing PostgreSQL action log."""

from copy import copy
from datetime import datetime, time, timedelta, timezone
import json
from uuid import uuid4
from zoneinfo import ZoneInfo

from .calendar_events import edit_event, event_window, local_time, next_link
from .scheduled_actions import _OPEN, _local, lock_schedules, stopped


async def _events(db, owner, event_id=None):
    rows = await db.fetch("""
        SELECT DISTINCT ON (payload->>'id') sequence,payload
        FROM maple_slack_receipts.actions
        WHERE (team,person,principal)=($1,$2,$3) AND kind='calendar'
          AND ($4::text IS NULL OR payload->>'id'=$4)
        ORDER BY payload->>'id',sequence DESC
    """, *owner, event_id)
    return [dict(json.loads(row["payload"]), revision=row["sequence"]) for row in rows]


async def _transaction(log, operation, *args):
    """Serialize a person's event edits, subscriptions and claims. Publish audit after commit."""
    records = []

    async def append(origin, kind, key, payload):
        sequence = await origin.insert(db, kind, key, payload)
        if sequence:
            records.append((origin, sequence, kind, key, payload))
        return sequence

    async with log.receipts._operation() as db:
        try:
            async with db.transaction():
                await lock_schedules(db, log)
                result = await operation(db, append, log, *args)
        except (ValueError, KeyError, OverflowError) as exc:
            return {"applied": False, "error": str(exc)}
    for origin, sequence, kind, key, payload in records:
        await origin.record(sequence, kind, key, payload)
    return result


def _find(events, key):
    for event in events:
        if event["id"] == key and not event.get("deleted"):
            return event
    raise ValueError("Event unavailable. Check the calendar again.")


async def _sent(db, origin, job):
    rows = await db.fetch("""
        SELECT payload->>'occurrence' AS day FROM maple_slack_receipts.actions
        WHERE (team,person,principal,channel,thread,source)=($1,$2,$3,$4,$5,$6)
        AND kind='calendar_claim' AND payload->>'link'=$7
    """, *origin.scope, origin.source, job["link"])
    return {r["day"] for r in rows}


async def _save(db, append, log, key, event, now):
    event.pop("revision", None)
    if "sessions" in event:
        previous = await _events(db, log.scope[:3], event["id"])
        if previous and previous[0] == dict(event, revision=previous[0]["revision"]):
            return {"event": event["id"], "revision": previous[0]["revision"], "unchanged": True}
    revision = await append(log, "calendar", key, event)
    if not revision:
        raise ValueError("This change was already recorded")
    rows = await db.fetch(f"""
        SELECT a.* FROM maple_slack_receipts.actions a
        WHERE (a.team,a.person,a.principal)=($1,$2,$3)
          AND a.kind IN ('schedule','advance') AND a.payload->'args'->>'event'=$4
          AND {_OPEN}
    """, *log.scope[:3], event["id"])
    changes = []
    for row in rows:
        origin = copy(log)
        origin.source = row["source"]
        origin.scope = (*log.scope[:3], row["channel"], row["thread"])
        job = json.loads(row["payload"])
        # A different edit must not swallow a late reminder still waiting for dispatch.
        anchor = now
        if "due" in job:
            anchor = min(now, datetime.fromisoformat(job["due"]) - timedelta(microseconds=1))
        new = next_link(event, job, anchor, await _sent(db, origin, job))
        if new == job:
            continue
        if not await append(origin, "advance", str(row["sequence"]), new):
            raise ValueError("A reminder changed. Refresh the event before retrying.")
        changes.append({"due": new.get("due"), "waiting_for_coverage": bool(new.get("waiting_for_coverage"))})
    return dict(event=event["id"], revision=revision, saved=True, reminders_changed=changes)


async def _calendar(db, append, log, key, name, args, zone, now):
    args = dict(args)
    event_id = args.pop("event", None)
    events = await _events(db, log.scope[:3], event_id)
    if name in ("calendar_list", "calendar_query"):
        calendars = {"personal": {"calendar": "personal", "busy": True}}
        for entry in events:
            if entry["calendar"] != "personal":
                calendars[entry["calendar"]] = dict(event=entry["id"], **{
                    k: v for k, v in entry.items() if k not in ("sessions", "id")})
        if name == "calendar_list":
            return {"calendars": list(calendars.values())}
        tz = ZoneInfo(args.get("timezone") or zone or "UTC")
        start, end = (local_time(value + "T00:00" if len(value) == 10 else value, tz).astimezone(timezone.utc)
                      for value in (args["start"], args["end"]))
        if not 0 < (end-start).total_seconds() <= 366*86400:
            raise ValueError("Choose a positive range of up to 366 days")
        selection = args.get("calendar")
        if selection and selection not in calendars:
            raise ValueError("Calendar unavailable")
        found = []
        gaps = []
        for event in events:
            if event.get("deleted") or selection and event["calendar"] != selection:
                continue
            if event["calendar"] != "personal":
                zone = ZoneInfo(event["timezone"])
                if (start.astimezone(zone).date().isoformat() < event["covered_from"]
                        or datetime.fromisoformat(event["coverage_end"]) < end):
                    gaps.append(event["calendar"])
            found.extend(event_window(event, start, end))
        found.sort(key=lambda item: datetime.fromisoformat(item["start"]))
        offset = args.get("offset", 0)
        return {"events": found[offset:offset+100], "incomplete_coverage": gaps,
                "next_offset": offset+100 if len(found)>offset+100 else None}

    previous = _find(events, event_id) if event_id else None
    if previous and args.pop("revision", None) != previous["revision"]:
        raise ValueError("Event changed. Read the current version first.")
    event = edit_event(previous, args, zone, name == "calendar_delete")
    event["id"] = event_id or str(uuid4())
    return await _save(db, append, log, key, event, now)


async def calendar_action(log, key, name, args, zone, *, now=None):
    return await _transaction(log, _calendar, key, name, args, zone, now or datetime.now(timezone.utc))


async def _register(db, append, log, key, name, args, now):
    if await stopped(db, log):
        return {"error": "Previous work was stopped. Do not reschedule it."}
    args = {k: v for k, v in args.items() if k != "repeat"}
    event = _find(await _events(db, log.scope[:3], args["event"]), args["event"])
    job = next_link(event, dict(action=name, args=args, link=str(uuid4()), zone=event["timezone"]), now, set())
    if not job or "due" not in job:
        raise ValueError("No confirmed upcoming occurrence for that offset. Check the date or calendar coverage.")
    if not await append(log, "schedule", key, job):
        return {"uncertain": True}
    return dict(scheduled=True, due=job["due"], zone=job["zone"], local=_local(job),
                repeat=bool(event.get("frequency") or event["calendar"] != "personal"),
                covered_through=event.get("covered_through"))


async def register_link(log, key, name, args, now):
    return await _transaction(log, _register, key, name, args, now)


async def _claim(db, append, log, row, now):
    job = row["payload"]
    event_id = job["args"]["event"]
    event, = await _events(db, log.scope[:3], event_id)
    sent = await _sent(db, log, job)
    day = job["occurrence"]
    following = next_link(event, job, now, sent | {day})
    if not await append(log, "advance", str(row["sequence"]), following):
        return False
    return bool(await append(log, "calendar_claim", job["link"]+":"+day,
                             {"link": job["link"], "occurrence": day}))


async def claim_link(log, row, now):
    return await _transaction(log, _claim, row, now) is True


async def publish_reference(log, *, calendar, title, zone, source, start, through, sessions, now=None):
    """Trusted plugin adapter only. Model actions cannot publish or edit a reference feed."""
    tz = ZoneInfo(zone)
    if not calendar or calendar == "personal" or not source or not title or start > through:
        raise ValueError("Expected a named calendar, a source and a valid coverage range")
    for day, stamp in sessions.items():
        instant = local_time(stamp, tz)
        if not start <= instant.date() <= through or day != instant.date().isoformat():
            raise ValueError("Session outside published coverage")
    end = datetime.combine(through+timedelta(days=1), time.min, tz)
    event = dict(calendar=calendar, id="reference:"+calendar, title=title, timezone=zone,
                 source=source, covered_from=start.isoformat(), covered_through=through.isoformat(),
                 coverage_end=end.isoformat(), sessions=dict(sorted(sessions.items())), busy=False)
    return await _transaction(log, _save, str(uuid4()), event, now or datetime.now(timezone.utc))
