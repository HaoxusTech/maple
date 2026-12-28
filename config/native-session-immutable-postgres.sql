-- Apply as the schema owner in one transaction with the session owners stopped.
-- A reserved identity may be bound once; a saved native session is permanent.
CREATE OR REPLACE FUNCTION maple_session_ledger.prevent_native_session_rebind()
RETURNS trigger LANGUAGE plpgsql AS $maple$
BEGIN
    IF OLD.thread_id IS NOT NULL AND NEW.thread_id IS DISTINCT FROM OLD.thread_id THEN
        RAISE EXCEPTION 'A bound native session cannot be changed';
    END IF;
    RETURN NEW;
END
$maple$;

DROP TRIGGER IF EXISTS prevent_native_session_rebind ON maple_session_ledger.native_user_sessions;
CREATE TRIGGER prevent_native_session_rebind
    BEFORE UPDATE OF thread_id ON maple_session_ledger.native_user_sessions
    FOR EACH ROW EXECUTE FUNCTION maple_session_ledger.prevent_native_session_rebind();
