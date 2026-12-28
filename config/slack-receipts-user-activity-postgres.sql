-- Apply as schema owner before starting code that uses scoped preservation.
BEGIN;
CREATE TABLE maple_slack_receipts.user_conversation_activity (
    user_id text PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision >= 0),
    boot_id text NOT NULL,
    last_ns bigint NOT NULL,
    goal_id text,
    armed boolean NOT NULL,
    last_wall_ns bigint
);
CREATE TABLE maple_slack_receipts.user_preservation_goals (
    user_id text NOT NULL,
    goal_id text NOT NULL,
    PRIMARY KEY (user_id, goal_id)
);
REVOKE ALL ON maple_slack_receipts.user_conversation_activity, maple_slack_receipts.user_preservation_goals FROM PUBLIC;
COMMIT;
