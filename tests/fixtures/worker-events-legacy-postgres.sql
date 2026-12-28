-- Apply once as a trusted owner in the principal's transaction database.
CREATE SCHEMA maple_worker_events;
REVOKE ALL ON SCHEMA maple_worker_events FROM PUBLIC;

CREATE TABLE maple_worker_events.identity (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    principal text NOT NULL
);
CREATE TABLE maple_worker_events.events (
    sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_key bytea NOT NULL UNIQUE CHECK (octet_length(event_key)=32),
    event_id bytea NOT NULL,
    payload bytea NOT NULL,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    processed boolean NOT NULL DEFAULT false,
    final_turn_key bytea,
    final_turn bytea,
    command_key bytea,
    command_identity bytea,
    CHECK ((final_turn_key IS NULL AND final_turn IS NULL) OR
           (final_turn_key IS NOT NULL AND octet_length(final_turn_key)=32 AND final_turn IS NOT NULL)),
    CHECK ((command_key IS NULL AND command_identity IS NULL) OR
           (command_key IS NOT NULL AND octet_length(command_key)=32 AND command_identity IS NOT NULL))
);
CREATE INDEX worker_events_pending ON maple_worker_events.events(sequence) WHERE NOT processed;
CREATE INDEX worker_events_final ON maple_worker_events.events(final_turn_key) WHERE final_turn_key IS NOT NULL;
CREATE INDEX worker_events_command ON maple_worker_events.events(command_key,sequence) WHERE command_key IS NOT NULL;
CREATE TABLE maple_worker_events.output_batches (
    anchor_key bytea PRIMARY KEY REFERENCES maple_worker_events.events(event_key),
    anchor bytea NOT NULL
);
CREATE TABLE maple_worker_events.output_batch_members (
    event_key bytea PRIMARY KEY REFERENCES maple_worker_events.events(event_key),
    event_id bytea NOT NULL,
    anchor_key bytea NOT NULL REFERENCES maple_worker_events.output_batches(anchor_key),
    ordinal integer NOT NULL CHECK (ordinal >= 0),
    UNIQUE(anchor_key,ordinal)
);
REVOKE ALL ON ALL TABLES IN SCHEMA maple_worker_events FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA maple_worker_events FROM PUBLIC;
