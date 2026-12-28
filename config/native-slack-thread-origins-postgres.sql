-- Apply after native-slack-thread-sessions-postgres.sql with the Slack owner stopped.
ALTER TABLE maple_session_ledger.native_slack_thread_sessions
    ADD COLUMN IF NOT EXISTS origin_event_id text,
    ADD COLUMN IF NOT EXISTS bound_at timestamptz;
UPDATE maple_session_ledger.native_slack_thread_sessions
    SET bound_at=clock_timestamp() WHERE thread_id IS NOT NULL AND bound_at IS NULL;

ALTER TABLE maple_session_ledger.audit_scopes ADD COLUMN IF NOT EXISTS conversation_key text;
UPDATE maple_session_ledger.audit_scopes a SET conversation_key=s.channel_id||':'||s.thread_ts
    FROM maple_session_ledger.native_slack_thread_sessions s
    WHERE a.native_thread=s.thread_id AND a.principal=s.email AND a.conversation_key IS NULL;

CREATE INDEX IF NOT EXISTS native_slack_thread_expiry ON maple_session_ledger.native_slack_thread_sessions
    (bound_at,email,channel_id,thread_ts) WHERE bound_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS audit_scopes_conversation ON maple_session_ledger.audit_scopes
    (principal,conversation_key,session_id) WHERE conversation_key IS NOT NULL;
