"""Small publication receipts. The chart itself stays in the original action result."""

import json
import secrets


async def latest(receipts, scope, *, description_only=False):
    """Recover the DM board but bind each message to its own original thread."""
    async with receipts._operation(cancel_safe=True) as db:
        row = await db.fetchrow("""
            WITH events AS (
                SELECT sequence, thread, source, key, payload, kind
                FROM maple_slack_receipts.actions
                WHERE (team,person,principal,channel)=($1,$2,$3,$4)
                  AND kind IN ('view_published','view_revision','view_card')
            ), latest AS (
                SELECT * FROM events WHERE kind != 'view_card' ORDER BY sequence DESC LIMIT 1
            )
            SELECT p.payload->>'board' AS board, CASE WHEN $5 THEN
                       jsonb_build_object('title', r.payload->'report'->>'title',
                                          'summary', r.payload->'report'->>'summary')
                   ELSE r.payload->'report' END AS report,
                   p.thread, p.payload->>'request_order' AS request_order,
                   p.payload->>'revision' AS revision,
                   CASE WHEN NOT $5 THEN ARRAY(SELECT ARRAY[key,thread] FROM (
                       SELECT key,thread,sequence FROM events
                       WHERE kind IN ('view_published','view_card') AND payload->>'board'=p.payload->>'board'
                       ORDER BY sequence DESC LIMIT 32
                   ) cards ORDER BY sequence) END AS messages
            FROM latest p
            JOIN maple_slack_receipts.actions r
              ON (r.team,r.person,r.principal,r.channel)=($1,$2,$3,$4)
             AND r.thread=p.thread AND r.source=p.source
             AND r.kind='result' AND r.key=p.payload->>'render'
            WHERE NOT EXISTS (
              SELECT 1 FROM maple_slack_receipts.actions v
              WHERE (v.team,v.person,v.principal,v.channel)=($1,$2,$3,$4)
                AND v.kind='view_revoked' AND v.sequence > r.sequence
                AND (v.key='' OR v.key=p.payload->>'board')
            )
            """, *scope[:-1], description_only)
    if row and row["report"]:
        if description_only:
            return json.loads(row["report"])
        return (row["board"], json.loads(row["report"]), row["messages"], row["thread"],
                int(row["revision"] or len(row["messages"])), int(row["request_order"] or 0))


async def revoke(receipts, team, *, principal=None, key=None):
    """Match persisted publications even after all live sessions are gone."""
    if not (bool(principal) ^ bool(key)):
        raise ValueError("Specify either a board or its owner")
    async with receipts._operation() as db:
        await db.execute("""
            INSERT INTO maple_slack_receipts.actions
                (team,person,principal,channel,thread,source,kind,key,payload)
            SELECT DISTINCT team,person,principal,channel,thread,$3,'view_revoked',COALESCE($4::text,''),'{}'::jsonb
            FROM maple_slack_receipts.actions
            WHERE team=$1 AND ($2::text IS NULL OR principal=$2) AND kind='view_published'
              AND ($4::text IS NULL OR payload->>'board'=$4)
            """, team, principal, secrets.token_hex(16), key)
