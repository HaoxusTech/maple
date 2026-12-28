-- Apply as the trusted owner before starting the upgraded receipt service.
CREATE TABLE IF NOT EXISTS maple_slack_receipts.control_reply_delivery (
    event_id text PRIMARY KEY REFERENCES maple_slack_receipts.control_outcomes(event_id),
    state text NOT NULL CHECK(state IN ('pending','inflight','uncertain','delivered','denied')),
    attempt bigint NOT NULL DEFAULT 0 CHECK(attempt >= 0),
    retry_after_ns bigint NOT NULL DEFAULT 0 CHECK(retry_after_ns >= 0),
    outcome bytea
);
REVOKE ALL ON maple_slack_receipts.control_reply_delivery FROM PUBLIC;
