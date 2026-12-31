"""InkBox scope for a single retained message, including its worker callbacks."""

import json
from datetime import date, datetime, time, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from .action_session import LIMIT, is_immediate_reply


_SCOPE = "team=$1 AND person=$2 AND principal=$3 AND channel=$4 AND thread=$5"
_TABLE = "maple_slack_receipts.actions"


class ActionLog:
    on_render = None

    def __init__(self, receipts, request, principal, audit):
        if not (request.user_id == receipts.user_id and request.team_id == receipts.team_id
                and principal == receipts.principal and request.thread_ts):
            raise ValueError("A verified thread is required")
        self.scope = (request.team_id, request.user_id, principal, request.channel_id, request.thread_ts)
        self.source = request.event_id
        self.audit = audit
        self.receipts = receipts
        self.remaining = LIMIT
        self.active = {}
        self.calls = {}
        self.results = {}
        self.dispositions = set()
        self.observations = {}
        self.occurrence = {}
        self.request_order = 0

    async def append(self, kind, key, payload):
        async with self.receipts._operation() as db:
            inserted = await self.insert(db, kind, key, payload)
        if inserted:
            await self.record(inserted, kind, key, payload)
        return bool(inserted)

    async def insert(self, db, kind, key, payload):
        raw = json.dumps(payload, ensure_ascii=False, allow_nan=False)
        return await db.fetchval(
                f"INSERT INTO {_TABLE} (team,person,principal,channel,thread,source,kind,key,payload) "
                "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT DO NOTHING RETURNING sequence",
                *self.scope, self.source, kind, key, raw)

    async def record(self, sequence, kind, key, payload):
        if kind in ("schedule", "advance") and payload.get("due"):
            self.receipts.schedule_changed.set()
        await self.audit.record("maple_action_" + kind, json.dumps({
            "scope": self.scope, "source": self.source, "sequence": sequence,
            "key": key, "payload": payload}, ensure_ascii=False).encode())

    async def history(self):
        async with self.receipts._operation() as db:
            rows = await db.fetch(
                f"SELECT sequence,source,kind,key,payload FROM {_TABLE} WHERE {_SCOPE} AND "
                f"(source=$6 OR sequence IN (SELECT sequence FROM {_TABLE} WHERE {_SCOPE} "
                "ORDER BY sequence DESC LIMIT 60)) ORDER BY sequence", *self.scope, self.source)
        self._context = {}
        self._received = {}
        for row in rows:
            data = json.loads(row["payload"])
            kind, key = row["kind"], row["key"]
            if row["source"] == self.source:
                if kind in ("user", "occurrence"):
                    self.request_order = row["sequence"]
                if kind in ("maple", "silent", "undelivered"):
                    self.dispositions.add(data.get("observation"))
                if kind == "worker":
                    self.observations[key] = data
                if kind == "occurrence":
                    self.occurrence = data
                if kind == "action":
                    self.calls[key] = data
                elif kind == "result":
                    self.results[key] = data
            if kind == "forwarded" and data.get("accepted") and data.get("session"):
                self._received.setdefault(data["session"], set()).update(data["context"])
            if kind in ("user", "worker", "maple", "result", "action"):
                self._context[row["sequence"]] = {"source": row["source"], kind: data}
        # Join the later native turn to its durable admission without rewriting history.
        for row in rows:
            if row["kind"] == "forwarded" and row["source"] == self.source:
                result = self.results.get(row["key"], {})
                if result.get("queued"):
                    result.update(json.loads(row["payload"]))
        self.remaining = LIMIT - len(self.calls)
        return list(self._context.values())

    def worker_context(self, session):
        """Only omit rows acknowledged by this native session in the scoped history."""
        received = self._received.get(session, ())
        return {seq: item for seq, item in self._context.items() if seq not in received}

    async def activity(self, zone, start, end, before=None):
        """Read outcomes in this private conversation, without importing other threads into every turn."""
        try:
            tz = ZoneInfo(zone or "UTC")
            first = datetime.combine(date.fromisoformat(start), time.min, tz)
            stop = datetime.combine(date.fromisoformat(end) + timedelta(days=1), time.min, tz)
            if first >= stop:
                raise ValueError
        except (ZoneInfoNotFoundError, ValueError, OverflowError):
            return {"error": "Check the date range and time zone."}
        async with self.receipts._operation() as db:
            rows = await db.fetch(f"""
                SELECT sequence, recorded_at, source, kind, payload,
                       CASE WHEN kind IN ('view_published','view_revision') THEN (
                           SELECT jsonb_build_object('title', r.payload->'report'->>'title',
                                                     'summary', r.payload->'report'->>'summary')
                           FROM {_TABLE} r
                           WHERE (r.team,r.person,r.principal,r.channel,r.thread,r.source)
                               = (a.team,a.person,a.principal,a.channel,a.thread,a.source)
                             AND r.kind='result' AND r.key=a.payload->>'render'
                       ) END AS board_description
                FROM {_TABLE} a
                WHERE (team,person,principal,channel)=($1,$2,$3,$4)
                  AND recorded_at >= $5 AND recorded_at < $6
                  AND ($7::bigint IS NULL OR sequence < $7)
                  AND (kind IN ('user','schedule','occurrence','maple','undelivered','advance',
                                  'view_published','view_revision')
                       OR (kind='worker' AND payload ? 'saved_result')
                       OR (kind='result' AND (payload @> '{{"cancelled":true}}' OR payload ? 'skipped_due')))
                ORDER BY sequence DESC LIMIT 33
            """, *self.scope[:4], first, stop, before)
        items = []
        for row in rows[:32]:
            kind = row["kind"]
            body = json.loads(row["payload"])
            item = dict(at=row["recorded_at"].astimezone(tz).isoformat(), source=row["source"],
                        kind="delivered" if kind == "maple" else kind)
            if kind in ("view_published", "view_revision"):
                item["kind"] = "board_updated"
                if row["board_description"]:
                    item.update(json.loads(row["board_description"]))
            elif kind == "worker":
                item.update(kind="saved_result", check=body["saved_result"])
            elif kind == "result":
                item.update({k: body[k] for k in ("cancelled", "skipped_due") if k in body})
            elif kind in ("schedule", "advance"):
                item.update({k: body[k] for k in ("attempt", "expired", "expires_at") if k in body})
                item.update(action=body.get("action"), due=body.get("due"),
                            text=body.get("args", {}).get("content") or body.get("args", {}).get("task"))
            else:
                item.update({k: body[k] for k in ("text", "origin", "due", "fidelity", "file_type", "uncertain", "attempt", "final_attempt") if k in body})
            items.append(item)
        return {"activity": items, "next": rows[31]["sequence"] if len(rows) > 32 else None}

    async def kanban(self):
        """Project work from the same scoped SQL receipts used for replay.

        A worker ending its turn proves no external effect. Keep the outcome
        open for verification even if a separate chat delivery succeeded.
        """
        async with self.receipts._operation() as db:
            rows = await db.fetch(f"""
                WITH RECURSIVE recent AS (
                    SELECT source FROM {_TABLE} WHERE {_SCOPE} AND kind='user'
                    ORDER BY sequence DESC LIMIT 10
                ), events AS (
                    SELECT sequence,source,kind,key,payload FROM {_TABLE}
                    WHERE {_SCOPE} AND (source=$6 OR source IN (SELECT source FROM recent))
                ), revisions AS (
                    SELECT source,key,sequence,payload FROM events WHERE kind='schedule'
                    UNION ALL
                    SELECT r.source,r.key,b.sequence,b.payload
                    FROM revisions r CROSS JOIN LATERAL (
                        SELECT sequence,payload FROM {_TABLE}
                        WHERE {_SCOPE} AND source=r.source AND kind='advance'
                          AND key=r.sequence::text AND sequence>r.sequence
                        LIMIT 1
                    ) b
                ), latest AS (
                    SELECT DISTINCT ON (source,key) source,key,sequence,payload->>'due' AS due, payload ? 'waiting_for_coverage' AS paused,
                        payload->>'action' AS scheduled_action,
                        payload->'args'->>'task' AS task, payload->'args'->>'content' AS content
                    FROM revisions ORDER BY source,key,sequence DESC
                ), work AS (
                    SELECT a.source,a.sequence,coalesce(s.scheduled_action,a.payload->>'name') AS action,
                        s.due,s.task,s.content,CASE WHEN s.due IS NOT NULL THEN s.sequence END AS job,
                        CASE
                          WHEN w.payload->'turn'->>'status' IN ('failed','interrupted')
                            THEN 'failed'
                          WHEN w.sequence IS NOT NULL THEN 'needs_verification'
                          WHEN q.state='queued' THEN 'waiting'
                          WHEN q.state IN ('cancelled','dead') THEN 'failed'
                          WHEN q.state IN ('uncertain','done') THEN 'needs_verification'
                          WHEN r.payload @> '{{"delivery_failed":true}}'
                            OR r.payload @> '{{"uncertain":true}}' THEN 'needs_verification'
                          WHEN r.payload @> '{{"skipped":true}}' THEN 'skipped'
                          WHEN s.paused THEN 'waiting'
                          WHEN s.due IS NOT NULL THEN 'scheduled'
                          WHEN s.sequence IS NOT NULL THEN 'closed'
                          WHEN r.payload @> '{{"scheduled":true}}' THEN 'needs_verification'
                          WHEN r.payload @> '{{"accepted":true}}' THEN 'working'
                          WHEN r.payload @> '{{"pending":true}}' AND EXISTS
                            (SELECT 1 FROM events b WHERE b.source=a.source AND b.kind='retro')
                            THEN 'working'
                          WHEN r.payload @> '{{"pending":true}}' THEN 'waiting'
                          WHEN r.payload ? 'error' OR r.payload @> '{{"applied":false}}'
                            OR r.payload @> '{{"saved":false}}' THEN 'failed'
                          WHEN r.payload @> '{{"delivered":true}}' OR r.payload @> '{{"silent":true}}'
                            OR r.payload @> '{{"saved":true}}' OR r.payload ? 'document_result'
                            OR r.payload @> '{{"applied":true}}' OR r.payload ? 'jobs'
                            OR r.payload ? 'calendars' OR r.payload ? 'events' OR r.payload ? 'activity' THEN 'done'
                          WHEN r.sequence IS NULL THEN 'working'
                          ELSE 'needs_verification'
                        END AS status
                    FROM events a
                    LEFT JOIN latest s ON s.source=a.source AND s.key=a.key
                    LEFT JOIN events r ON r.source=a.source AND r.kind='result' AND r.key=a.key
                    LEFT JOIN maple_task_queue.tasks q
                      ON (q.team,q.person,q.principal,q.channel,q.thread,q.source)
                       = ($1,$2,$3,$4,$5,a.source)
                      AND q.id = CASE WHEN jsonb_typeof(r.payload->'queued')='number'
                                      THEN (r.payload->>'queued')::bigint END
                    LEFT JOIN events f ON f.source=a.source AND f.kind='forwarded'
                        AND ((f.key=a.source AND r.payload @> '{{"pending":true}}') OR
                             f.key=q.key)
                    LEFT JOIN LATERAL (
                        SELECT sequence,payload FROM {_TABLE}
                        WHERE {_SCOPE} AND kind='worker' AND sequence>a.sequence
                          AND ((r.payload @> '{{"accepted":true}}'
                                AND payload->'turn'->>'turn_id'=r.payload->>'turn')
                               OR payload->'turn'->>'turn_id'=f.payload->>'turn')
                        ORDER BY sequence DESC LIMIT 1
                    ) w ON true
                    WHERE a.kind='action'
                )
                SELECT u.source,
                    CASE WHEN EXISTS (SELECT 1 FROM events e WHERE e.source=u.source
                                      AND e.kind='subscription_limit') THEN 'failed'
                         WHEN bool_or(status='working') THEN 'working'
                         WHEN bool_or(status='failed') THEN 'failed'
                         WHEN bool_or(status='needs_verification') THEN 'needs_verification'
                         WHEN bool_or(status='waiting') THEN 'waiting'
                         WHEN bool_or(status='scheduled') THEN 'scheduled'
                         WHEN bool_or(status='closed') THEN 'closed'
                         WHEN bool_or(action <> 'say') THEN 'done'
                         WHEN count(action)>0 THEN 'replied' ELSE 'waiting' END AS status,
                    coalesce(jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
                        'action',action,'status',status,'job',job,'due',due,'scheduled_task',task,'scheduled_message',content))
                        ORDER BY w.sequence) FILTER (WHERE action IS NOT NULL),'[]') AS actions
                FROM events u LEFT JOIN work w USING(source)
                WHERE u.kind='user'
                GROUP BY u.source,u.sequence
                ORDER BY (u.source=$6) DESC,u.sequence DESC LIMIT 10
            """, *self.scope, self.source)
        return [dict(source=row["source"], status=row["status"], actions=json.loads(row["actions"]))
                for row in rows]

    async def reserve(self, call):
        key = call["call_id"]
        if not isinstance(key, str) or not 1 <= len(key) <= 256:
            raise ValueError("Invalid model call identifier")
        identity = {"name": call["name"], "arguments": call["arguments"]}
        if key in self.calls:
            if identity != self.calls[key]:
                raise ValueError("Call identifier reused for different arguments")
            return self.results.get(key, {"uncertain": True})
        if self.remaining < 1 or (self.remaining == 1 and not is_immediate_reply(call)):
            return {"error": "Action budget reserved for the final reply", "applied": False}
        if not await self.append("action", key, identity):
            return {"uncertain": True}
        self.remaining -= 1
        self.active[key] = self.calls[key] = identity
        return None

    async def finish(self, key, result):
        if key not in self.active:
            raise ValueError("Unreserved action")
        if not await self.append("result", key, result):
            raise RuntimeError("Already recorded an outcome")
        call = self.active.pop(key)
        self.results[key] = result
        if self.on_render and call["name"] == "view_render" and result.get("report"):
            return await self.on_render(key)


async def saved_completions(receipts):
    """At startup, locate captured completions using only confirmed, scoped handoffs."""
    async with receipts._operation() as db:
        return await db.fetch("""
            WITH pending AS MATERIALIZED (
                SELECT sequence,principal,conversation_key,event_id,convert_from(payload,'UTF8')::json AS item
                FROM maple_worker_events.events
                WHERE NOT processed AND position('turn/completed'::bytea IN payload)>0
            )
            SELECT DISTINCT ON (e.sequence) r.event_id AS source, a.principal, a.person, o.raw_frame,
                   e.event_id, a.payload->>'turn' AS turn, occurrence.source AS occurrence
            FROM pending e
            JOIN maple_slack_receipts.actions a
              ON a.team=$1 AND a.principal=e.principal AND a.channel||':'||a.thread=e.conversation_key
             AND a.kind='forwarded' AND a.payload->>'accepted'='true'
             AND a.payload->>'turn'=e.item #>> '{event,turn_id}'
            LEFT JOIN maple_slack_receipts.actions occurrence
              ON (occurrence.team,occurrence.person,occurrence.principal,occurrence.channel,occurrence.thread,occurrence.source)
               = (a.team,a.person,a.principal,a.channel,a.thread,a.source) AND occurrence.kind='occurrence'
            JOIN maple_slack_receipts.requests r
              ON r.event_id=coalesce(occurrence.payload->>'origin',a.source) AND r.state='confirmed'
            JOIN maple_slack_receipts.observations o ON o.sequence=r.first_observation
            WHERE e.item #>> '{event,type}'='turn/completed'
            ORDER BY e.sequence,a.sequence DESC
        """,receipts.team_id)


async def quiet_requests(receipts):
    """Only the latest unowned wait in a quiet thread can start a retrospective."""
    async with receipts._operation() as db:
        rows = await db.fetch("""
            SELECT a.source, o.raw_frame
            FROM maple_slack_receipts.actions a
            JOIN maple_slack_receipts.requests r ON r.event_id=a.source
            JOIN maple_slack_receipts.observations o ON o.sequence=r.first_observation
            WHERE a.team=$1 AND a.kind='pending' AND r.state='confirmed'
              AND a.recorded_at <= now() - interval '10 minutes'
              AND NOT EXISTS (
                  SELECT 1 FROM maple_slack_receipts.actions b
                  WHERE (a.team,a.person,a.principal,a.channel,a.thread) =
                        (b.team,b.person,b.principal,b.channel,b.thread)
                    AND b.sequence>a.sequence AND b.kind IN ('user','retro','forwarded'))
            ORDER BY a.sequence LIMIT 100
        """, receipts.team_id)
    return [(row["source"], bytes(row["raw_frame"])) for row in rows]
