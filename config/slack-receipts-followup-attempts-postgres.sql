-- Apply as the trusted owner before starting the new receipt service.
CREATE TABLE IF NOT EXISTS maple_slack_receipts.followup_attempts (
    event_id text NOT NULL REFERENCES maple_slack_receipts.requests(event_id),
    attempt bigint NOT NULL CHECK(attempt > 1),
    principal text NOT NULL,
    correlation text NOT NULL,
    PRIMARY KEY (event_id,attempt)
);
REVOKE ALL ON maple_slack_receipts.followup_attempts FROM PUBLIC;
