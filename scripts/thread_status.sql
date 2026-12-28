-- Run with psql on the deployment transaction database. No message contents.
WITH messages AS (
  SELECT m.user_id, m.user_sequence, r.event_id, r.state, b->>'team' AS team,
         (b->>'channel')||':'||COALESCE(b->>'thread_ts', b->>'ts') AS thread,
         to_timestamp((b->>'ts')::numeric) AS sent
    FROM maple_slack_receipts.requests r JOIN maple_slack_receipts.message_ids m USING(event_id)
    JOIN maple_slack_receipts.observations o ON o.sequence=r.first_observation
    CROSS JOIN LATERAL (SELECT convert_from(o.raw_frame,'UTF8')::jsonb#>'{payload,event}' b) x
   WHERE b->>'ts' IS NOT NULL
), latest AS (
  SELECT DISTINCT ON (user_id, thread) * FROM messages ORDER BY user_id,thread,user_sequence DESC
), attempts AS (
  SELECT event_id, turn_id, principal, 'CW' AS kind, 0 AS phase, attempt AS ordinal FROM maple_slack_receipts.turn_bindings
  UNION ALL
  SELECT origin_event_id, turn_id, principal,
         CASE WHEN starts_with(observation_id,'idle-') THEN 'Retroactive' ELSE 'Background' END, 1, sequence
    FROM maple_slack_receipts.sandbox_inputs
), bindings AS (
  -- Sandbox submissions require a confirmed original request. Pick the last
  -- follow-up or, in its absence, the highest original request attempt.
  SELECT DISTINCT ON (event_id) * FROM attempts ORDER BY event_id,phase DESC,ordinal DESC
), turns AS (
  SELECT e.principal, e.conversation_key, ev->>'turn_id' AS turn_id,
         min(received_at) FILTER (WHERE ev->>'type'='turn/started') AS started,
         max(received_at) FILTER (WHERE ev->>'type'='turn/completed') AS finished,
         max(ev->>'status') FILTER (WHERE ev->>'type'='turn/completed') AS status
    FROM maple_worker_events.events e
    CROSS JOIN LATERAL (SELECT convert_from(payload,'UTF8')::jsonb->'event' ev) q
   WHERE ev->>'type' IN ('turn/started','turn/completed')
   GROUP BY 1,2,3
)
SELECT m.user_id, m.user_sequence, m.thread, m.sent, b.kind,
       CASE WHEN task.state IN ('failed','expired') OR t.status='failed' THEN 'Failed'
            WHEN task.state IN ('needs_input','pending') THEN 'Waiting'
            WHEN task.state IN ('running','checking') OR m.state<>'confirmed'
                 OR (t.started IS NOT NULL AND t.finished IS NULL) THEN 'Processing'
            WHEN b.turn_id IS NOT NULL AND t.started IS NULL THEN 'Unknown'
            WHEN b.turn_id IS NULL AND pending.worker_event_id IS NOT NULL THEN 'Pending'
            WHEN b.turn_id IS NULL AND route.result->>'route'='delegate' THEN 'Processing'
            ELSE 'Done' END AS state,
       t.started, t.finished, round(extract(epoch FROM t.started-m.sent),3) AS request_to_start_s,
       round(extract(epoch FROM t.finished-t.started),3) AS active_s
  FROM latest m
  LEFT JOIN bindings b ON b.event_id=m.event_id
  LEFT JOIN turns t ON t.principal=b.principal AND t.conversation_key=m.thread AND t.turn_id=b.turn_id
  LEFT JOIN maple_slack_receipts.user_conversation_activity a ON a.user_id=m.user_id AND a.conversation_key=m.thread
  LEFT JOIN maple_slack_replies.associations pending ON pending.conversation_key=m.thread
       AND pending.worker_event_id='maple-pending:'||a.goal_id
  LEFT JOIN maple_managed_schedules.tasks task ON task.source_event=m.event_id AND task.user_id=m.user_id
  LEFT JOIN LATERAL (
    SELECT convert_from(payload,'UTF8')::jsonb->'result' AS result
      FROM maple_slack_replies.associations WHERE conversation_key=m.thread
       AND worker_event_id='maple-chat:'||encode(sha256(convert_to(m.event_id,'UTF8')),'hex')||':initial-route'
  ) route ON true
 ORDER BY m.sent DESC;
