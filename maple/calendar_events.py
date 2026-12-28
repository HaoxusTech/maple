"""Calendar events have stable identities. A moved instance keeps its original date."""

from datetime import date, datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo

from dateutil import rrule


def local_time(value, zone):
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is not None:
        return dt.astimezone(zone)
    if "T" not in value:
        raise ValueError("Expected a local date and time")
    dt = dt.replace(tzinfo=zone)
    if not valid_time(dt):
        raise ValueError("That local time does not exist")
    return dt


def valid_time(instant):
    return instant.astimezone(timezone.utc).astimezone(instant.tzinfo) == instant


def rule(event):
    start = datetime.fromisoformat(event["start"]).replace(tzinfo=ZoneInfo(event["timezone"]))
    freq = event.get("frequency")
    weekdays = event.get("weekdays")
    if weekdays and freq != "weekly":
        raise ValueError("Weekdays apply only to weekly series")
    if not freq and ("until" in event or "interval" in event):
        raise ValueError("Specify a recurrence")
    end = event.get("until")
    until = datetime.combine(date.fromisoformat(end), time.max, start.tzinfo) if end else None
    if until and until < start:
        raise ValueError("The end date precedes the start")
    return rrule.rrule({"daily": rrule.DAILY, "weekly": rrule.WEEKLY, "monthly": rrule.MONTHLY,
                        "yearly": rrule.YEARLY, None: rrule.DAILY}[freq],
                       dtstart=start, interval=event.get("interval", 1),
                       byweekday=[getattr(rrule, day) for day in weekdays] if weekdays else None,
                       until=until, count=None if freq else 1)


def occurrences(event, lower, upper=None):
    """Yield (start, original date, duration in minutes) in chronological order."""
    zone = ZoneInfo(event["timezone"])
    if event["calendar"] != "personal":
        for day, value in event["sessions"].items():
            dt = local_time(value, zone)
            if dt >= lower and (not upper or dt < upper):
                yield dt, day, 0
        return
    exceptions = event.get("exceptions", {})
    duration = event.get("duration_minutes", 0)
    moved = []
    for day, item in exceptions.items():
        if item:
            dt = local_time(item["start"], zone)
            if dt >= lower and (not upper or dt < upper):
                moved.append((dt, day, item.get("duration_minutes", duration)))
    moved.sort(reverse=True)
    for dt in rule(event).xafter(lower, inc=True):
        if upper and dt >= upper:
            break
        day = dt.date().isoformat()
        if day in exceptions or not valid_time(dt):
            continue
        while moved and moved[-1][0] <= dt:
            yield moved.pop()
        yield dt, day, duration
    yield from reversed(moved)


def edit_event(prior, changes, zone, deleting):
    if prior and prior["calendar"] != "personal":
        raise ValueError("Only the publisher can edit reference events")
    if not prior:
        if not changes.get("title", "").strip() or "start" not in changes:
            raise ValueError("Include the title and local start time")
        prior = {"calendar": "personal", "timezone": zone}
    event = dict(prior)
    day = changes.pop("occurrence", None)
    if day:
        changes = {k: v for k, v in changes.items() if k in ("start", "duration_minutes") or event.get(k) != v}
        if set(changes) - {"start", "duration_minutes"} or not event.get("frequency"):
            raise ValueError("Only a recurring start and duration can change for one date")
        tz = ZoneInfo(event["timezone"])
        midnight = datetime.combine(date.fromisoformat(day), time.min, tz)
        original = rule(event).after(midnight, inc=True)
        if not original or original.date() != midnight.date():
            raise ValueError("Unknown occurrence date")
        if not deleting:
            if "start" not in changes:
                raise ValueError("Include the new start for this date")
            changes["start"] = local_time(changes["start"], tz).replace(tzinfo=None).isoformat()
        event["exceptions"] = {**event.get("exceptions", {}), day: None if deleting else changes}
    elif deleting:
        event["deleted"] = True
    else:
        event.update(changes)
        if not event["timezone"] or not event["title"].strip():
            raise ValueError("Expected a title and time zone")
        start = local_time(event["start"], ZoneInfo(event["timezone"]))
        event["start"] = start.replace(tzinfo=None).isoformat()
        series = rule(event)
        if series.after(start, inc=True) is None:
            raise ValueError("No matching occurrence before the end date")
        # Exceptions belong to original dates. Keep only dates still in the edited series.
        if event.get("exceptions"):
            remaining = {}
            for day, override in event["exceptions"].items():
                midnight = datetime.combine(date.fromisoformat(day), time.min, start.tzinfo)
                match = series.after(midnight, inc=True)
                if match and match.date() == midnight.date():
                    remaining[day] = override
            event["exceptions"] = remaining
    return event


def event_window(event, start, end):
    """Include events in progress at the start of the requested period."""
    minutes = max([event.get("duration_minutes", 0)] +
                  [x.get("duration_minutes", 0) for x in event.get("exceptions", {}).values() if x])
    for dt, day, duration in occurrences(event, start - timedelta(minutes=minutes), end):
        finish = dt.astimezone(timezone.utc) + timedelta(minutes=duration)
        if dt < start and finish <= start:
            continue
        yield dict(event=event["id"], calendar=event["calendar"], title=event["title"],
                   occurrence=day, start=dt.isoformat(), end=finish.astimezone(dt.tzinfo).isoformat(),
                   busy=event["calendar"] == "personal", revision=event["revision"],
                   frequency=event.get("frequency"), timezone=event["timezone"])


def next_link(event, job, now, sent):
    """Resolve a relative action against the latest calendar, never a weekday approximation."""
    if event.get("deleted"):
        return {}
    offset = timedelta(minutes=job["args"].get("offset_minutes", 0))
    for dt, day, _ in occurrences(event, now - offset):
        due = dt.astimezone(timezone.utc) + offset
        if due > now and day not in sent:
            updated = dict(job, zone=event["timezone"], due=due.isoformat(),
                           occurrence=day, event_start=dt.isoformat())
            updated.pop("waiting_for_coverage", None)
            return updated
    if event["calendar"] != "personal":
        return {**{k: v for k, v in job.items() if k not in ("due", "occurrence", "event_start")},
                "waiting_for_coverage": True}
    return {}
