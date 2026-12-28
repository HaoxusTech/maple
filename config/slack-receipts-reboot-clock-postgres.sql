-- Apply once as schema owner with the coordinator stopped. Existing activity
-- has no trustworthy wall timestamp and conservatively starts a fresh wait.
BEGIN;
ALTER TABLE maple_slack_receipts.conversation_activity ADD COLUMN last_wall_ns bigint;
ALTER TABLE maple_slack_receipts.user_conversation_activity ADD COLUMN IF NOT EXISTS last_wall_ns bigint;
CREATE FUNCTION maple_slack_receipts.invalidate_stale_activity_wall_time() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.revision IS DISTINCT FROM OLD.revision
       AND NEW.last_wall_ns IS NOT DISTINCT FROM OLD.last_wall_ns THEN
        NEW.last_wall_ns := NULL;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER conversation_activity_wall_time BEFORE UPDATE ON maple_slack_receipts.conversation_activity
FOR EACH ROW EXECUTE FUNCTION maple_slack_receipts.invalidate_stale_activity_wall_time();
CREATE TRIGGER user_conversation_activity_wall_time BEFORE UPDATE ON maple_slack_receipts.user_conversation_activity
FOR EACH ROW EXECUTE FUNCTION maple_slack_receipts.invalidate_stale_activity_wall_time();
COMMIT;
