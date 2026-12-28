-- Apply once as a trusted administrator in one actor's outbox database.
-- Provision the non-owner role separately; see CHECKBOX_AUDIT.md.
CREATE SCHEMA maple_audit_outbox;
REVOKE ALL ON SCHEMA maple_audit_outbox FROM PUBLIC;

CREATE TABLE maple_audit_outbox.binding (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    socket_path text NOT NULL,
    peer_uid bigint NOT NULL CHECK (peer_uid >= 0)
);
CREATE TABLE maple_audit_outbox.observations (
    sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind text NOT NULL CHECK (kind ~ '^[a-z][a-z0-9_]{0,63}$'),
    raw bytea NOT NULL,
    state text NOT NULL CHECK (state IN ('pending','delivered')),
    remote_sequence bigint,
    CHECK ((state='pending' AND remote_sequence IS NULL) OR
           (state='delivered' AND remote_sequence IS NOT NULL AND remote_sequence > 0))
);
CREATE INDEX audit_outbox_pending ON maple_audit_outbox.observations(sequence) WHERE state='pending';
REVOKE ALL ON ALL TABLES IN SCHEMA maple_audit_outbox FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA maple_audit_outbox FROM PUBLIC;
