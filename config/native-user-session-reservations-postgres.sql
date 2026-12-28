-- Allow a verified Slack identity to be reserved before its native thread starts.
-- Apply as the schema owner, then grant the InkBox role UPDATE(thread_id).
ALTER TABLE maple_session_ledger.native_user_sessions ALTER COLUMN thread_id DROP NOT NULL;
