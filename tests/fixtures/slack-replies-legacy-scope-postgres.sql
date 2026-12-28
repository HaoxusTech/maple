-- Reconstruct the principal-only reply tables for the migration fixture.
ALTER TABLE maple_slack_replies.replies
    DROP COLUMN conversation_key,
    ADD UNIQUE(principal,worker_event_id,channel,thread_ts);
ALTER TABLE maple_slack_replies.associations
    DROP COLUMN conversation_key,
    ADD PRIMARY KEY(principal,worker_event_id);
CREATE INDEX slack_replies_pending ON maple_slack_replies.replies(rotation,sequence)
    WHERE state IN ('pending','uncertain');
CREATE INDEX slack_replies_stream
    ON maple_slack_replies.replies(principal,channel,thread_ts,stream_turn,stream_position);
