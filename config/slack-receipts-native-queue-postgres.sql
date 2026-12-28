-- Apply as the trusted schema owner before admitting native queued input.
CREATE TABLE IF NOT EXISTS maple_slack_receipts.native_queue_inputs (
    event_id text NOT NULL REFERENCES maple_slack_receipts.requests(event_id),
    attempt bigint NOT NULL CHECK(attempt > 0),
    correlation text NOT NULL UNIQUE CHECK(correlation ~ '^queued:[0-9a-f]{32}$'),
    principal text NOT NULL,
    thread_id text NOT NULL,
    refused boolean NOT NULL DEFAULT false,
    PRIMARY KEY (event_id,attempt)
);
ALTER TABLE maple_slack_receipts.native_queue_inputs
    ADD COLUMN IF NOT EXISTS refused boolean NOT NULL DEFAULT false;
REVOKE ALL ON maple_slack_receipts.native_queue_inputs FROM PUBLIC;
