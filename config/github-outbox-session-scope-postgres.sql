-- Apply as the schema owner after the principal migration and stopping owners.
-- The operator must verify the live native thread and reconcile in-flight work.
BEGIN;

DO $$
DECLARE
    confirmation jsonb := current_setting('maple.github_scope_confirmation', true)::jsonb;
    expected_old text := current_setting('maple.github_scope_old_binding', true);
    evidence text := current_setting('maple.github_scope_evidence', true);
    queue_name text;
    principal_name text;
    old_value bytea;
    old_json jsonb;
    lease bigint;
BEGIN
    -- [queue, principal, Slack team, Slack user, native thread, origin, owner, repository].
    IF jsonb_typeof(confirmation) IS DISTINCT FROM 'array' OR jsonb_array_length(confirmation) <> 8
       OR EXISTS (SELECT 1 FROM jsonb_array_elements(confirmation) AS items(value)
                  WHERE jsonb_typeof(value) IS DISTINCT FROM 'string')
       OR evidence IS NULL OR length(btrim(evidence)) = 0 OR octet_length(evidence) > 1024 THEN
        RAISE EXCEPTION 'A verified session confirmation and evidence reference are required';
    END IF;
    queue_name := confirmation->>0;
    principal_name := confirmation->>1;
    IF queue_name !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' OR principal_name = ''
       OR octet_length(principal_name) <> char_length(principal_name)
       OR confirmation->>2 !~ '^T[A-Z0-9]{1,31}$' OR confirmation->>3 !~ '^[UW][A-Z0-9]{1,31}$'
       OR confirmation->>4 !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
        RAISE EXCEPTION 'The queue or session confirmation is invalid';
    END IF;

    -- Fence both the retired single-owner and the current principal-scoped owner.
    lease := ('x' || encode(substring(sha256(convert_to('maple-github-outbox:' || queue_name, 'UTF8'))
                                         FROM 1 FOR 8), 'hex'))::bit(64)::bigint;
    IF NOT pg_try_advisory_xact_lock(lease) THEN RAISE EXCEPTION 'A legacy GitHub owner is active'; END IF;
    lease := ('x' || encode(substring(sha256(convert_to(
        '["github-outbox-owner",' || to_json(queue_name)::text || ',' || to_json(principal_name)::text || ']',
        'UTF8')) FROM 1 FOR 8), 'hex'))::bit(64)::bigint;
    IF NOT pg_try_advisory_xact_lock(lease) THEN RAISE EXCEPTION 'A GitHub owner is active'; END IF;

    IF NOT EXISTS (SELECT 1 FROM maple_session_ledger.native_user_sessions
                   WHERE email = principal_name AND team_id = confirmation->>2
                     AND user_id = confirmation->>3 AND thread_id = confirmation->>4 FOR SHARE) THEN
        RAISE EXCEPTION 'The trusted native session does not match';
    END IF;
    SELECT value INTO old_value FROM maple_github_outbox.principal_bindings
        WHERE queue = queue_name AND principal = principal_name FOR UPDATE;
    IF old_value IS NULL OR expected_old IS NULL
       OR old_value <> convert_to(expected_old, 'UTF8') THEN
        RAISE EXCEPTION 'The existing GitHub binding does not match';
    END IF;
    old_json := expected_old::jsonb;
    IF jsonb_typeof(old_json) IS DISTINCT FROM 'object' OR old_json ? 'session_scoped'
       OR old_json->>'principal' IS DISTINCT FROM principal_name
       OR old_json->>'origin' IS DISTINCT FROM confirmation->>5
       OR old_json->>'owner' IS DISTINCT FROM confirmation->>6
       OR old_json->>'repository' IS DISTINCT FROM confirmation->>7
       OR right(expected_old, 1) <> '}' THEN
        RAISE EXCEPTION 'The expected scoped binding is invalid';
    END IF;
    IF EXISTS (SELECT 1 FROM maple_github_outbox.jobs
               WHERE queue = queue_name AND principal = principal_name AND state <> 'confirmed') THEN
        RAISE EXCEPTION 'Unconfirmed GitHub work requires reconciliation';
    END IF;
    UPDATE maple_github_outbox.principal_bindings
        SET value = convert_to(left(expected_old, length(expected_old)-1) || ',"session_scoped":true}', 'UTF8')
        WHERE queue = queue_name AND principal = principal_name;
    RAISE NOTICE 'GitHub scope upgraded; evidence reference: %', evidence;
END $$;

COMMIT;
