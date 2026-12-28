-- Previous single-principal schema, used only to verify migration.
CREATE SCHEMA maple_session_ledger;
REVOKE ALL ON SCHEMA maple_session_ledger FROM PUBLIC;
CREATE TABLE maple_session_ledger.identity (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    principal text NOT NULL
);
CREATE TABLE maple_session_ledger.sessions (
    session_id text PRIMARY KEY,
    started_ns bigint NOT NULL CHECK (started_ns > 0)
);
CREATE TABLE maple_session_ledger.current_session (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    session_id text NOT NULL UNIQUE REFERENCES maple_session_ledger.sessions(session_id)
);
CREATE TABLE maple_session_ledger.events (
    sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_key text NOT NULL UNIQUE,
    session_id text NOT NULL REFERENCES maple_session_ledger.sessions(session_id),
    kind text NOT NULL,
    raw bytea NOT NULL,
    state text NOT NULL CHECK (state IN ('pending','delivered')),
    audit_sequence bigint
);
REVOKE ALL ON ALL TABLES IN SCHEMA maple_session_ledger FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA maple_session_ledger FROM PUBLIC;
