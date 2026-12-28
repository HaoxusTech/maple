-- Apply once as a trusted database administrator, not the CheckBox writer.
-- Grant the runtime role only USAGE on this schema, INSERT on observations,
-- SELECT on observations(sequence), and USAGE on the identity sequence.
CREATE SCHEMA maple_checkbox_audit;
REVOKE ALL ON SCHEMA maple_checkbox_audit FROM PUBLIC;

CREATE TABLE maple_checkbox_audit.observations (
    sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    observed_ns bigint NOT NULL,
    kind text NOT NULL CHECK (kind ~ '^[a-z][a-z0-9_]{0,63}$'),
    raw bytea NOT NULL
);
REVOKE ALL ON maple_checkbox_audit.observations FROM PUBLIC;
