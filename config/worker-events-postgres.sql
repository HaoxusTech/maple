-- Apply once as a trusted owner in the deployment's transaction database.
CREATE SCHEMA maple_worker_events;
REVOKE ALL ON SCHEMA maple_worker_events FROM PUBLIC;

CREATE TABLE maple_worker_events.identity (
    principal text PRIMARY KEY
);
CREATE TABLE maple_worker_events.events (
    sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    principal text NOT NULL REFERENCES maple_worker_events.identity(principal),
    conversation_key text NOT NULL DEFAULT '',
    event_key bytea NOT NULL CHECK (octet_length(event_key)=32),
    event_id bytea NOT NULL,
    payload bytea NOT NULL,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    processed boolean NOT NULL DEFAULT false,
    final_turn_key bytea,
    final_turn bytea,
    command_key bytea,
    command_identity bytea,
    UNIQUE(principal,conversation_key,event_key),
    CHECK ((final_turn_key IS NULL AND final_turn IS NULL) OR
           (final_turn_key IS NOT NULL AND octet_length(final_turn_key)=32 AND final_turn IS NOT NULL)),
    CHECK ((command_key IS NULL AND command_identity IS NULL) OR
           (command_key IS NOT NULL AND octet_length(command_key)=32 AND command_identity IS NOT NULL))
);
CREATE INDEX worker_events_pending ON maple_worker_events.events(principal,conversation_key,sequence) WHERE NOT processed;
CREATE INDEX worker_events_final ON maple_worker_events.events(principal,conversation_key,final_turn_key) WHERE final_turn_key IS NOT NULL;
CREATE INDEX worker_events_command ON maple_worker_events.events(principal,conversation_key,command_key,sequence) WHERE command_key IS NOT NULL;
CREATE TABLE maple_worker_events.output_batches (
    principal text NOT NULL,
    conversation_key text NOT NULL DEFAULT '',
    anchor_key bytea NOT NULL,
    anchor bytea NOT NULL,
    PRIMARY KEY(principal,conversation_key,anchor_key),
    FOREIGN KEY(principal,conversation_key,anchor_key) REFERENCES maple_worker_events.events(principal,conversation_key,event_key)
);
CREATE TABLE maple_worker_events.output_batch_members (
    principal text NOT NULL,
    conversation_key text NOT NULL DEFAULT '',
    event_key bytea NOT NULL,
    event_id bytea NOT NULL,
    anchor_key bytea NOT NULL,
    ordinal integer NOT NULL CHECK (ordinal >= 0),
    PRIMARY KEY(principal,conversation_key,event_key),
    FOREIGN KEY(principal,conversation_key,event_key) REFERENCES maple_worker_events.events(principal,conversation_key,event_key),
    FOREIGN KEY(principal,conversation_key,anchor_key) REFERENCES maple_worker_events.output_batches(principal,conversation_key,anchor_key),
    UNIQUE(principal,conversation_key,anchor_key,ordinal)
);
REVOKE ALL ON ALL TABLES IN SCHEMA maple_worker_events FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA maple_worker_events FROM PUBLIC;
