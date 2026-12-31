-- Apply once as a trusted administrator in the principal's state database.
-- Provision a separate non-owner InkBox role with the grants in the receipt
-- documentation; do not grant that role access to the CheckBox audit store.
CREATE SCHEMA maple_slack_receipts;
REVOKE ALL ON SCHEMA maple_slack_receipts FROM PUBLIC;

CREATE TABLE maple_slack_receipts.identity (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    team_id text NOT NULL,
    bot_id text NOT NULL,
    principal text NOT NULL
);
CREATE TABLE maple_slack_receipts.observations (
    sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_id text,
    raw_frame bytea NOT NULL
);
CREATE TABLE maple_slack_receipts.requests (
    sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_id text NOT NULL UNIQUE,
    payload_sha256 text NOT NULL,
    first_observation bigint NOT NULL REFERENCES maple_slack_receipts.observations(sequence),
    state text NOT NULL CHECK (state IN ('received','inflight','uncertain','confirmed')),
    attempt bigint NOT NULL DEFAULT 0 CHECK (attempt >= 0)
);
CREATE INDEX slack_receipts_pending ON maple_slack_receipts.requests(sequence)
    WHERE state IN ('received','uncertain');
CREATE TABLE maple_slack_receipts.message_ids (
    event_id text PRIMARY KEY REFERENCES maple_slack_receipts.requests(event_id),
    user_id text NOT NULL,
    user_sequence bigint NOT NULL CHECK(user_sequence > 0),
    legacy boolean NOT NULL DEFAULT false,
    UNIQUE(user_id,user_sequence)
);
CREATE TABLE maple_slack_receipts.interactions (
    sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_id text NOT NULL UNIQUE,
    payload_sha256 text NOT NULL,
    first_observation bigint NOT NULL REFERENCES maple_slack_receipts.observations(sequence),
    state text NOT NULL CHECK(state IN ('received','inflight','uncertain','confirmed')),
    attempt bigint NOT NULL DEFAULT 0 CHECK(attempt >= 0)
);
CREATE TABLE maple_slack_receipts.question_views (
    view_id text PRIMARY KEY,
    interaction_id text NOT NULL UNIQUE REFERENCES maple_slack_receipts.interactions(event_id),
    worker_event_id text NOT NULL, principal text NOT NULL, user_id text NOT NULL,
    channel text NOT NULL, thread_ts text NOT NULL, message_ts text NOT NULL, request_id text NOT NULL,
    view_sha256 text NOT NULL
);
CREATE TABLE maple_slack_receipts.question_outcomes (
    interaction_id text PRIMARY KEY REFERENCES maple_slack_receipts.interactions(event_id),
    attempt bigint NOT NULL CHECK(attempt > 0),
    status text NOT NULL CHECK(status IN ('expired','denied','rejected','refused','uncertain')),
    reason_raw bytea NOT NULL CHECK(octet_length(reason_raw) > 0)
);
-- Immutable recovery evidence; the original uncertain outcome is preserved.
CREATE TABLE maple_slack_receipts.local_git_recoveries (
    interaction_id text PRIMARY KEY REFERENCES maple_slack_receipts.interactions(event_id),
    attempt bigint NOT NULL CHECK(attempt > 0),
    recovery_id text NOT NULL UNIQUE CHECK(recovery_id ~ '^[0-9a-f]{64}$'),
    proof_raw bytea NOT NULL CHECK(octet_length(proof_raw) BETWEEN 1 AND 8192),
    audit_sequence bigint NOT NULL CHECK(audit_sequence > 0)
);
CREATE TABLE maple_slack_receipts.question_notice_delivery (
    interaction_id text PRIMARY KEY REFERENCES maple_slack_receipts.question_outcomes(interaction_id),
    state text NOT NULL CHECK(state IN ('pending','inflight','uncertain','delivered','denied')),
    attempt bigint NOT NULL DEFAULT 0 CHECK(attempt >= 0),
    retry_after_ns bigint NOT NULL DEFAULT 0 CHECK(retry_after_ns >= 0), outcome bytea
);
CREATE TABLE IF NOT EXISTS maple_slack_receipts.native_queue_inputs (
    event_id text NOT NULL REFERENCES maple_slack_receipts.requests(event_id),
    attempt bigint NOT NULL CHECK(attempt > 0),
    correlation text NOT NULL UNIQUE CHECK(correlation ~ '^queued:[0-9a-f]{32}$'),
    principal text NOT NULL,
    thread_id text NOT NULL,
    refused boolean NOT NULL DEFAULT false,
    PRIMARY KEY (event_id,attempt)
);
CREATE TABLE maple_slack_receipts.turn_bindings (
    sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_id text NOT NULL REFERENCES maple_slack_receipts.requests(event_id),
    attempt bigint NOT NULL,
    correlation text NOT NULL,
    principal text NOT NULL,
    turn_id text NOT NULL,
    UNIQUE (event_id,attempt)
);
CREATE INDEX slack_receipts_turn ON maple_slack_receipts.turn_bindings(principal,turn_id,sequence);
CREATE TABLE maple_slack_receipts.sandbox_inputs (
    sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    observation_id text NOT NULL,
    origin_event_id text NOT NULL REFERENCES maple_slack_receipts.requests(event_id),
    principal text NOT NULL,
    turn_id text NOT NULL,
    thread_id text NOT NULL,
    payload_sha256 text NOT NULL CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
    UNIQUE (principal,observation_id)
);
CREATE INDEX slack_receipts_sandbox_turn ON maple_slack_receipts.sandbox_inputs(principal,turn_id,sequence);
CREATE TABLE maple_slack_receipts.followup_attempts (
    event_id text NOT NULL REFERENCES maple_slack_receipts.requests(event_id),
    attempt bigint NOT NULL CHECK(attempt > 1),
    principal text NOT NULL,
    correlation text NOT NULL,
    PRIMARY KEY (event_id,attempt)
);
CREATE TABLE maple_slack_receipts.control_outcomes (
    sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_id text NOT NULL UNIQUE REFERENCES maple_slack_receipts.requests(event_id),
    attempt bigint NOT NULL CHECK(attempt > 0), principal text NOT NULL,
    operation text NOT NULL CHECK(operation IN ('clear','stop')), correlation text NOT NULL,
    status text NOT NULL CHECK(status IN ('completed','refused')), result_raw bytea NOT NULL
);
CREATE TABLE maple_slack_receipts.control_reply_delivery (
    event_id text PRIMARY KEY REFERENCES maple_slack_receipts.control_outcomes(event_id),
    state text NOT NULL CHECK(state IN ('pending','inflight','uncertain','delivered','denied')),
    attempt bigint NOT NULL DEFAULT 0 CHECK(attempt >= 0),
    retry_after_ns bigint NOT NULL DEFAULT 0 CHECK(retry_after_ns >= 0),
    outcome bytea
);
CREATE TABLE maple_slack_receipts.conversation_activity (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    revision bigint NOT NULL CHECK (revision >= 0),
    boot_id text NOT NULL,
    last_ns bigint NOT NULL,
    goal_id text,
    armed boolean NOT NULL,
    last_wall_ns bigint
);
CREATE TABLE maple_slack_receipts.preservation_goals (
    goal_id text PRIMARY KEY
);
CREATE TABLE maple_slack_receipts.user_conversation_activity (
    user_id text NOT NULL,
    conversation_key text NOT NULL DEFAULT '',
    revision bigint NOT NULL CHECK (revision >= 0),
    boot_id text NOT NULL,
    last_ns bigint NOT NULL,
    goal_id text,
    armed boolean NOT NULL,
    last_wall_ns bigint,
    PRIMARY KEY (user_id,conversation_key)
);
-- Older coordinators do not update the wall clock. Never reuse a timestamp
-- from before an activity revision written by such a coordinator.
CREATE FUNCTION maple_slack_receipts.invalidate_stale_activity_wall_time() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.revision IS DISTINCT FROM OLD.revision
       AND NEW.last_wall_ns IS NOT DISTINCT FROM OLD.last_wall_ns THEN
        NEW.last_wall_ns := NULL;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER conversation_activity_wall_time BEFORE UPDATE ON maple_slack_receipts.conversation_activity
FOR EACH ROW EXECUTE FUNCTION maple_slack_receipts.invalidate_stale_activity_wall_time();
CREATE TRIGGER user_conversation_activity_wall_time BEFORE UPDATE ON maple_slack_receipts.user_conversation_activity
FOR EACH ROW EXECUTE FUNCTION maple_slack_receipts.invalidate_stale_activity_wall_time();
CREATE TABLE maple_slack_receipts.user_preservation_goals (
    user_id text NOT NULL,
    conversation_key text NOT NULL DEFAULT '',
    goal_id text NOT NULL,
    PRIMARY KEY (user_id,conversation_key,goal_id)
);
CREATE TABLE maple_slack_receipts.delivery_pause (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    paused boolean NOT NULL
);
INSERT INTO maple_slack_receipts.delivery_pause VALUES (true, false);
CREATE TABLE maple_slack_receipts.user_delivery_pause (
    user_id text PRIMARY KEY,
    paused boolean NOT NULL
);

REVOKE ALL ON ALL TABLES IN SCHEMA maple_slack_receipts FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA maple_slack_receipts FROM PUBLIC;

ALTER TABLE maple_slack_receipts.delivery_pause
    ADD COLUMN IF NOT EXISTS queue_id uuid NOT NULL DEFAULT gen_random_uuid();
ALTER TABLE maple_slack_receipts.requests
    ADD COLUMN IF NOT EXISTS lease_until timestamptz,
    ADD COLUMN IF NOT EXISTS failure_due timestamptz;
CREATE INDEX IF NOT EXISTS slack_expiring ON maple_slack_receipts.requests(lease_until,sequence)
    WHERE state='inflight' AND lease_until IS NOT NULL;
CREATE INDEX IF NOT EXISTS slack_exhausted ON maple_slack_receipts.requests(failure_due,sequence)
    WHERE state='uncertain' AND failure_due IS NOT NULL;
