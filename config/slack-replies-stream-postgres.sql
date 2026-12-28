-- Apply as the schema owner to an existing reply database before upgrading.
ALTER TABLE maple_slack_replies.replies ADD COLUMN IF NOT EXISTS stream_turn text;
ALTER TABLE maple_slack_replies.replies ADD COLUMN IF NOT EXISTS stream_position bigint;
ALTER TABLE maple_slack_replies.replies ADD COLUMN IF NOT EXISTS stream_kind text;
CREATE INDEX IF NOT EXISTS slack_replies_stream
    ON maple_slack_replies.replies(principal,channel,thread_ts,stream_turn,stream_position);
CREATE TABLE IF NOT EXISTS maple_slack_replies.superseded_jobs (
    job_id text PRIMARY KEY REFERENCES maple_slack_replies.replies(job_id)
);
REVOKE ALL ON maple_slack_replies.superseded_jobs FROM PUBLIC;
-- Grant SELECT, INSERT on this table to the existing restricted runtime role.
