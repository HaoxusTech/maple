-- Apply after the interactions migration, as the trusted owner.
CREATE TABLE IF NOT EXISTS maple_slack_receipts.question_outcomes (
    interaction_id text PRIMARY KEY REFERENCES maple_slack_receipts.interactions(event_id),
    attempt bigint NOT NULL CHECK(attempt > 0),
    status text NOT NULL CHECK(status IN ('expired','denied','rejected','refused','uncertain')),
    reason_raw bytea NOT NULL CHECK(octet_length(reason_raw) > 0)
);
REVOKE ALL ON maple_slack_receipts.question_outcomes FROM PUBLIC;
