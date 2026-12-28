-- Apply as the trusted schema owner before enabling sandbox session input.
CREATE TABLE IF NOT EXISTS maple_slack_receipts.sandbox_inputs (
    sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    observation_id text NOT NULL,
    origin_event_id text NOT NULL REFERENCES maple_slack_receipts.requests(event_id),
    principal text NOT NULL,
    turn_id text NOT NULL,
    thread_id text NOT NULL,
    payload_sha256 text NOT NULL CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
    UNIQUE (principal,observation_id)
);
CREATE INDEX IF NOT EXISTS slack_receipts_sandbox_turn
    ON maple_slack_receipts.sandbox_inputs(principal,turn_id,sequence);
REVOKE ALL ON maple_slack_receipts.sandbox_inputs FROM PUBLIC;
REVOKE ALL ON SEQUENCE maple_slack_receipts.sandbox_inputs_sequence_seq FROM PUBLIC;
