-- Apply as schema owner after draining the legacy Slack intake and workers.
-- Keep user-wide inactivity records under the empty legacy conversation key.
BEGIN;
LOCK TABLE maple_slack_receipts.user_conversation_activity,
    maple_slack_receipts.user_preservation_goals IN ACCESS EXCLUSIVE MODE;
ALTER TABLE maple_slack_receipts.user_conversation_activity
    ADD COLUMN conversation_key text NOT NULL DEFAULT '',
    DROP CONSTRAINT user_conversation_activity_pkey,
    ADD PRIMARY KEY(user_id,conversation_key);
ALTER TABLE maple_slack_receipts.user_preservation_goals
    ADD COLUMN conversation_key text NOT NULL DEFAULT '',
    DROP CONSTRAINT user_preservation_goals_pkey,
    ADD PRIMARY KEY(user_id,conversation_key,goal_id);
COMMIT;
