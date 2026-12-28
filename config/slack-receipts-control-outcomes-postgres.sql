-- Apply as the schema owner before starting a version that records control outcomes.
-- Grant SELECT, INSERT on this table and USAGE on its sequence to the state-writer role.
CREATE TABLE IF NOT EXISTS maple_slack_receipts.control_outcomes (
    sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_id text NOT NULL UNIQUE REFERENCES maple_slack_receipts.requests(event_id),
    attempt bigint NOT NULL CHECK(attempt > 0), principal text NOT NULL,
    operation text NOT NULL CHECK(operation IN ('clear','stop')), correlation text NOT NULL,
    status text NOT NULL CHECK(status IN ('completed','refused')), result_raw bytea NOT NULL
);
REVOKE ALL ON maple_slack_receipts.control_outcomes FROM PUBLIC;
