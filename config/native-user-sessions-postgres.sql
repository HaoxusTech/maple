-- Apply after session-ledger-postgres.sql in InkBox's trusted state database.
CREATE TABLE maple_session_ledger.native_user_sessions (
    email text PRIMARY KEY,
    team_id text NOT NULL,
    user_id text NOT NULL,
    thread_id text UNIQUE,
    UNIQUE (team_id, user_id)
);
REVOKE ALL ON maple_session_ledger.native_user_sessions FROM PUBLIC;
