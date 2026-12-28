-- Apply as the trusted owner after the interactions migration.
CREATE TABLE IF NOT EXISTS maple_slack_receipts.question_views (
    view_id text PRIMARY KEY,
    interaction_id text NOT NULL UNIQUE REFERENCES maple_slack_receipts.interactions(event_id),
    worker_event_id text NOT NULL, principal text NOT NULL, user_id text NOT NULL,
    channel text NOT NULL, thread_ts text NOT NULL, message_ts text NOT NULL, request_id text NOT NULL,
    view_sha256 text NOT NULL
);
REVOKE ALL ON maple_slack_receipts.question_views FROM PUBLIC;
