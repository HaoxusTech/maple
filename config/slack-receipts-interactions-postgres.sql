-- Apply as the trusted owner before enabling question interactions.
CREATE TABLE IF NOT EXISTS maple_slack_receipts.interactions (
    sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_id text NOT NULL UNIQUE,
    payload_sha256 text NOT NULL,
    first_observation bigint NOT NULL REFERENCES maple_slack_receipts.observations(sequence),
    state text NOT NULL CHECK(state IN ('received','inflight','uncertain','confirmed')),
    attempt bigint NOT NULL DEFAULT 0 CHECK(attempt >= 0)
);
REVOKE ALL ON maple_slack_receipts.interactions FROM PUBLIC;
REVOKE ALL ON SEQUENCE maple_slack_receipts.interactions_sequence_seq FROM PUBLIC;
