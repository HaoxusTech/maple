-- Stop all Slack reply owners before applying as schema owner.
-- Existing jobs, associations and effects remain in the legacy conversation.
BEGIN;
DO $$
BEGIN
    IF NOT pg_try_advisory_xact_lock(5566818902917402700::bigint) THEN
        RAISE EXCEPTION 'A Slack reply owner is still active';
    END IF;
END $$;
LOCK TABLE maple_slack_replies.replies, maple_slack_replies.associations IN ACCESS EXCLUSIVE MODE;
ALTER TABLE maple_slack_replies.replies
    ADD COLUMN conversation_key text NOT NULL DEFAULT '',
    DROP CONSTRAINT replies_principal_worker_event_id_channel_thread_ts_key,
    ADD UNIQUE(principal,conversation_key,worker_event_id,channel,thread_ts),
    ADD CHECK (conversation_key='' OR conversation_key=channel||':'||thread_ts);
ALTER TABLE maple_slack_replies.associations
    ADD COLUMN conversation_key text NOT NULL DEFAULT '',
    DROP CONSTRAINT associations_pkey,
    ADD PRIMARY KEY(principal,conversation_key,worker_event_id);
DROP INDEX maple_slack_replies.slack_replies_pending;
DROP INDEX maple_slack_replies.slack_replies_stream;
CREATE INDEX slack_replies_pending ON maple_slack_replies.replies(principal,conversation_key,rotation,sequence)
    WHERE state IN ('pending','uncertain');
CREATE INDEX slack_replies_stream
    ON maple_slack_replies.replies(principal,conversation_key,channel,thread_ts,stream_turn,stream_position);
COMMIT;
