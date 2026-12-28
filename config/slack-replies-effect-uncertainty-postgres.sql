-- Apply as schema owner while all Slack reply owners are stopped.
BEGIN;
DO $$
BEGIN
    IF NOT pg_try_advisory_xact_lock(5566818902917402700) THEN
        RAISE EXCEPTION 'Stop Slack reply owners before migrating uncertainty';
    END IF;
END $$;
ALTER TABLE maple_slack_replies.replies ADD COLUMN IF NOT EXISTS effect_uncertain boolean;
-- An old retry may have reached Slack even if its later attempt was superseded.
UPDATE maple_slack_replies.replies r SET effect_uncertain =
    r.attempt > 1 OR (r.state IN ('inflight','uncertain') AND NOT EXISTS
        (SELECT 1 FROM maple_slack_replies.superseded_jobs s WHERE s.job_id=r.job_id))
    WHERE effect_uncertain IS NULL;
ALTER TABLE maple_slack_replies.replies ALTER COLUMN effect_uncertain SET DEFAULT false;
ALTER TABLE maple_slack_replies.replies ALTER COLUMN effect_uncertain SET NOT NULL;
CREATE OR REPLACE FUNCTION maple_slack_replies.mark_reply_uncertain() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.state = 'uncertain' THEN NEW.effect_uncertain := true; END IF;
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS replies_mark_uncertain ON maple_slack_replies.replies;
CREATE TRIGGER replies_mark_uncertain BEFORE UPDATE OF state ON maple_slack_replies.replies
    FOR EACH ROW EXECUTE FUNCTION maple_slack_replies.mark_reply_uncertain();
COMMIT;
