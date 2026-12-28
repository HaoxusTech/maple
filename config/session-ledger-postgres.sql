-- Apply as a trusted administrator in InkBox's transaction database.
-- This state is not the authoritative CheckBox audit store.
CREATE SCHEMA maple_session_ledger;
REVOKE ALL ON SCHEMA maple_session_ledger FROM PUBLIC;

CREATE TABLE maple_session_ledger.audit_scopes (
    principal text PRIMARY KEY,
    native_thread text NOT NULL UNIQUE,
    session_id text NOT NULL,
    started_ns bigint NOT NULL CHECK (started_ns > 0),
    legacy_evidence text,
    UNIQUE (principal,session_id),
    CHECK ((session_id=native_thread AND legacy_evidence IS NULL) OR
           (session_id<>native_thread AND legacy_evidence IS NOT NULL AND
            length(btrim(legacy_evidence))>0 AND octet_length(legacy_evidence)<=1024))
);
CREATE TABLE maple_session_ledger.events (
    sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    principal text NOT NULL,
    event_key text NOT NULL,
    session_id text NOT NULL,
    kind text NOT NULL,
    raw bytea NOT NULL,
    state text NOT NULL CHECK (state IN ('pending','delivered')),
    audit_sequence bigint,
    UNIQUE (principal,event_key),
    FOREIGN KEY (principal,session_id) REFERENCES maple_session_ledger.audit_scopes(principal,session_id)
);
CREATE INDEX session_ledger_pending ON maple_session_ledger.events(principal,sequence) WHERE state='pending';
REVOKE ALL ON ALL TABLES IN SCHEMA maple_session_ledger FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA maple_session_ledger FROM PUBLIC;
