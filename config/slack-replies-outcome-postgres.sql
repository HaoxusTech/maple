-- Apply as the schema owner to an existing reply database before upgrading Maple.
ALTER TABLE maple_slack_replies.replies ADD COLUMN IF NOT EXISTS outcome bytea;
-- Grant UPDATE(outcome) on this table to the existing restricted runtime role.
