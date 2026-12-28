-- Apply as the database owner while the receipt owner is stopped. Existing
-- identifiers remain unchanged in retained worker sessions and reply plans.
BEGIN;
CREATE TABLE maple_slack_receipts.message_ids (
    event_id text PRIMARY KEY REFERENCES maple_slack_receipts.requests(event_id),
    user_id text NOT NULL,
    user_sequence bigint NOT NULL CHECK(user_sequence > 0),
    legacy boolean NOT NULL DEFAULT false,
    UNIQUE(user_id,user_sequence)
);
INSERT INTO maple_slack_receipts.message_ids(event_id,user_id,user_sequence,legacy)
SELECT r.event_id,
       CASE f.frame->>'type'
         WHEN 'events_api' THEN f.frame#>>'{payload,event,user}'
         WHEN 'slash_commands' THEN f.frame#>>'{payload,user_id}'
       END,
       r.sequence,true
FROM maple_slack_receipts.requests r
JOIN maple_slack_receipts.observations o ON o.sequence=r.first_observation
CROSS JOIN LATERAL (SELECT convert_from(o.raw_frame,'UTF8')::jsonb AS frame) f;
COMMIT;
