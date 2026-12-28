-- Apply as a trusted owner in the deployment's transaction database.
-- Queue state is not the authoritative CheckBox audit history.
CREATE SCHEMA maple_github_outbox;
REVOKE ALL ON SCHEMA maple_github_outbox FROM PUBLIC;

CREATE TABLE maple_github_outbox.principal_bindings (
    queue text NOT NULL,
    principal text NOT NULL,
    value bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (queue,principal)
);
CREATE TABLE maple_github_outbox.jobs (
    sequence bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    queue text NOT NULL,
    principal text NOT NULL,
    request_id text NOT NULL,
    payload bytea NOT NULL,
    state text NOT NULL CHECK (state IN ('pending','inflight','uncertain','awaiting_ack','confirmed')),
    attempt bigint NOT NULL DEFAULT 0 CHECK (attempt >= 0),
    session text NOT NULL DEFAULT '',
    retry_after_ns bigint NOT NULL DEFAULT 0 CHECK (retry_after_ns >= 0),
    not_before_epoch_ns bigint NOT NULL DEFAULT 0 CHECK (not_before_epoch_ns >= 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (queue,principal,request_id),
    FOREIGN KEY (queue,principal) REFERENCES maple_github_outbox.principal_bindings(queue,principal)
);
CREATE INDEX github_outbox_due ON maple_github_outbox.jobs(queue,principal,sequence)
    WHERE state <> 'confirmed';
CREATE TABLE maple_github_outbox.outcomes (
    queue text NOT NULL,
    principal text NOT NULL,
    request_id text NOT NULL,
    attempt bigint NOT NULL CHECK (attempt > 0),
    result bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (queue,principal,request_id,attempt),
    FOREIGN KEY (queue,principal,request_id) REFERENCES maple_github_outbox.jobs(queue,principal,request_id)
);
REVOKE ALL ON ALL TABLES IN SCHEMA maple_github_outbox FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA maple_github_outbox FROM PUBLIC;
