-- A separate versioned key keeps the existing online history index intact.
CREATE FUNCTION maple_checkbox_audit.history_not_applied_key_v1(raw bytea)
RETURNS text
LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE STRICT
SET search_path = pg_catalog
AS $maple_not_applied_key$
DECLARE
    envelope json;
    inner_value json;
    producer_uid text;
    native_thread text;
BEGIN
    envelope := convert_from(raw, 'UTF8')::json;
    IF json_typeof(envelope) IS DISTINCT FROM 'object'
       OR envelope->>'kind' IS DISTINCT FROM 'effect_not_applied'
       OR json_typeof(envelope->'uid') IS DISTINCT FROM 'number'
       OR COALESCE(envelope->>'uid','') !~ '^(0|[1-9][0-9]*)$' THEN
        RETURN NULL;
    END IF;
    producer_uid := envelope->>'uid';
    BEGIN
        inner_value := convert_from(decode(envelope->>'raw_base64','base64'),'UTF8')::json;
        IF json_typeof(inner_value) IS DISTINCT FROM 'object' THEN
            RETURN 'mediation-error:' || md5(producer_uid);
        END IF;
        native_thread := inner_value->>'native_session_id';
        IF native_thread IS NULL THEN RETURN NULL; END IF;
        RETURN 'mediation:' || md5(producer_uid) || ':' || md5(native_thread);
    EXCEPTION WHEN OTHERS THEN
        RETURN 'mediation-error:' || md5(producer_uid);
    END;
EXCEPTION WHEN OTHERS THEN
    -- Existing invalid-envelope candidates are handled by history_key_v1.
    RETURN NULL;
END;
$maple_not_applied_key$;

GRANT EXECUTE ON FUNCTION maple_checkbox_audit.history_not_applied_key_v1(bytea) TO PUBLIC;
