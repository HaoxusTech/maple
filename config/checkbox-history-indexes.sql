CREATE INDEX maple_audit_history_envelope_v1 ON maple_checkbox_audit.observations
    (maple_checkbox_audit.history_key_v1(raw), sequence)
    WHERE kind='checkbox_observation' AND maple_checkbox_audit.history_key_v1(raw) IS NOT NULL;

CREATE INDEX maple_audit_history_not_applied_v1 ON maple_checkbox_audit.observations
    (maple_checkbox_audit.history_not_applied_key_v1(raw), sequence)
    WHERE kind='checkbox_observation' AND maple_checkbox_audit.history_not_applied_key_v1(raw) IS NOT NULL;

CREATE INDEX maple_audit_history_direct_v1 ON maple_checkbox_audit.observations (sequence)
    WHERE kind IN ('session_context_started','agent_session_note','session_chat_message',
                   'session_activity','checkbox_session_context_bound');
