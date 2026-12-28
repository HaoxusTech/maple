-- Apply with Slack worker owners stopped, after native-session-immutable-postgres.sql.
-- Retain audit rows and their existing composite foreign key. A principal can
-- now have a scope for each independently bound native session.
ALTER TABLE maple_session_ledger.audit_scopes
    DROP CONSTRAINT audit_scopes_pkey,
    DROP CONSTRAINT audit_scopes_native_thread_key,
    ADD PRIMARY KEY (native_thread);

CREATE TABLE maple_session_ledger.native_slack_thread_sessions (
    email text NOT NULL REFERENCES maple_session_ledger.native_user_sessions(email),
    channel_id text NOT NULL,
    thread_ts text NOT NULL,
    thread_id text UNIQUE,
    PRIMARY KEY (email, channel_id, thread_ts)
);
REVOKE ALL ON maple_session_ledger.native_slack_thread_sessions FROM PUBLIC;

CREATE TRIGGER prevent_native_slack_thread_rebind
    BEFORE UPDATE OF thread_id ON maple_session_ledger.native_slack_thread_sessions
    FOR EACH ROW EXECUTE FUNCTION maple_session_ledger.prevent_native_session_rebind();

-- The unique constraints guard each table. Serialize claims for the same
-- native ID before checking it against the other table, including at cutover.
CREATE FUNCTION maple_session_ledger.prevent_shared_native_thread()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $maple$
BEGIN
    IF NEW.thread_id IS NULL THEN
        RETURN NEW;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('maple-native-thread:' || NEW.thread_id, 0));
    IF TG_TABLE_NAME = 'native_slack_thread_sessions' THEN
        IF EXISTS (SELECT 1 FROM maple_session_ledger.native_user_sessions
                   WHERE thread_id = NEW.thread_id) THEN
            RAISE unique_violation USING MESSAGE = 'Native session is already bound to a legacy identity';
        END IF;
    ELSIF EXISTS (SELECT 1 FROM maple_session_ledger.native_slack_thread_sessions
                  WHERE thread_id = NEW.thread_id) THEN
        RAISE unique_violation USING MESSAGE = 'Native session is already bound to a Slack thread';
    END IF;
    RETURN NEW;
END
$maple$;

CREATE TRIGGER prevent_legacy_native_thread_reuse
    BEFORE INSERT OR UPDATE OF thread_id ON maple_session_ledger.native_user_sessions
    FOR EACH ROW EXECUTE FUNCTION maple_session_ledger.prevent_shared_native_thread();

CREATE TRIGGER prevent_slack_native_thread_reuse
    BEFORE INSERT OR UPDATE OF thread_id ON maple_session_ledger.native_slack_thread_sessions
    FOR EACH ROW EXECUTE FUNCTION maple_session_ledger.prevent_shared_native_thread();
