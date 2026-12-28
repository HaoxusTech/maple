-- Apply as schema owner. The previous runtime ignores these records.
BEGIN;
CREATE TABLE IF NOT EXISTS maple_slack_replies.chat_reaction_steps (
    job_id text NOT NULL REFERENCES maple_slack_replies.replies(job_id),
    step text NOT NULL CHECK (step IN ('check_added','complete')),
    PRIMARY KEY(job_id,step)
);
REVOKE ALL ON maple_slack_replies.chat_reaction_steps FROM PUBLIC;
COMMIT;
