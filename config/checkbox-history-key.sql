-- Versioned index key. Never replace its implementation while an index uses it.
-- Invalid envelopes remain candidates so history cannot silently omit them.
CREATE FUNCTION maple_checkbox_audit.history_key_v1(raw bytea)
RETURNS text
LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE STRICT
SET search_path = pg_catalog
AS $maple_history_key$
DECLARE
    envelope json;
    inner_value json;
    event_kind text;
    producer_uid text;
    native_thread text;
BEGIN
    envelope := convert_from(raw, 'UTF8')::json;
    IF json_typeof(envelope) IS DISTINCT FROM 'object' THEN
        RETURN 'invalid';
    END IF;
    IF COALESCE((SELECT array_agg(key ORDER BY key)
                 FROM json_object_keys(envelope) AS keys(key)), ARRAY[]::text[])
           <> ARRAY['id','kind','raw_base64','uid']::text[]
       OR json_typeof(envelope->'id') IS DISTINCT FROM 'string'
       OR COALESCE(envelope->>'id','') !~ '^[0-9a-f]{32}$'
       OR json_typeof(envelope->'uid') IS DISTINCT FROM 'number'
       OR COALESCE(envelope->>'uid','') !~ '^(0|[1-9][0-9]*)$'
       OR json_typeof(envelope->'kind') IS DISTINCT FROM 'string'
       OR json_typeof(envelope->'raw_base64') IS DISTINCT FROM 'string' THEN
        RETURN 'invalid';
    END IF;
    event_kind := envelope->>'kind';
    IF event_kind IN ('session_context_started','agent_session_note','session_chat_message',
                      'session_activity','checkbox_session_context_bound') THEN
        RETURN 'scope';
    END IF;
    IF event_kind NOT IN ('agent_request','checkbox_decision','effect_result',
                          'effect_uncertain','mediation_denial') THEN
        RETURN NULL;
    END IF;
    producer_uid := envelope->>'uid';
    BEGIN
        inner_value := convert_from(decode(envelope->>'raw_base64','base64'),'UTF8')::json;
        native_thread := inner_value->>'native_session_id';
        IF native_thread IS NULL THEN
            RETURN NULL;
        END IF;
        -- Hashes bound index-key size. The original values are checked again by
        -- the query and decoder; a collision can only add a candidate.
        RETURN 'mediation:' || md5(producer_uid) || ':' || md5(native_thread);
    EXCEPTION WHEN OTHERS THEN
        -- The original mediation query fails for malformed payloads from the
        -- selected producer. Preserve that behavior for every native thread.
        RETURN 'mediation-error:' || md5(producer_uid);
    END;
EXCEPTION WHEN OTHERS THEN
    RETURN 'invalid';
END;
$maple_history_key$;

-- Audit writers and read-only history users need this pure function. Schema
-- USAGE remains restricted by checkbox-postgres.sql.
GRANT EXECUTE ON FUNCTION maple_checkbox_audit.history_key_v1(bytea) TO PUBLIC;
