-- Apply once as schema owner after stopping legacy ledger owners.
-- The trusted native-session mapping must already contain the old owner.
BEGIN;
LOCK TABLE maple_session_ledger.identity, maple_session_ledger.sessions,
    maple_session_ledger.current_session, maple_session_ledger.events,
    maple_session_ledger.native_user_sessions IN ACCESS EXCLUSIVE MODE;

CREATE TEMP TABLE session_ledger_migration_binding (
    principal text NOT NULL,
    native_thread text NOT NULL,
    legacy_evidence text
) ON COMMIT DROP;

DO $$
DECLARE
    old_principal text;
    native_thread text;
    old_session text;
    confirmation text;
    evidence text;
    matches bigint;
    session_count bigint;
    current_count bigint;
BEGIN
    IF NOT pg_try_advisory_xact_lock(5566818902917465427::bigint) THEN
        RAISE EXCEPTION 'A legacy session ledger owner is still active';
    END IF;
    SELECT principal INTO old_principal FROM maple_session_ledger.identity WHERE singleton=true;
    SELECT count(*) INTO session_count FROM maple_session_ledger.sessions;
    SELECT count(*) INTO current_count FROM maple_session_ledger.current_session;
    IF session_count > 1 OR current_count <> session_count
       OR (old_principal IS NULL AND (session_count <> 0 OR EXISTS (SELECT 1 FROM maple_session_ledger.events))) THEN
        RAISE EXCEPTION 'Legacy session scope requires reconciliation';
    END IF;
    IF session_count = 1 THEN
        SELECT session_id INTO old_session FROM maple_session_ledger.sessions;
        SELECT count(*),min(thread_id) INTO matches,native_thread FROM maple_session_ledger.native_user_sessions
        WHERE email=lower(old_principal) OR ('slack:' || team_id || ':' || user_id)=old_principal;
        IF matches <> 1 OR native_thread IS NULL OR native_thread !~
                '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
            RAISE EXCEPTION 'A confirmed native thread is required for legacy audit history';
        END IF;
        IF old_session <> native_thread THEN
            confirmation := current_setting('maple.legacy_scope_confirmation',true);
            evidence := current_setting('maple.legacy_scope_evidence',true);
            IF confirmation IS NULL OR confirmation::jsonb IS DISTINCT FROM
                    jsonb_build_array(old_principal,old_session,native_thread)
               OR evidence IS NULL OR length(btrim(evidence))=0 OR octet_length(evidence)>1024 THEN
                RAISE EXCEPTION 'Verified legacy scope and evidence reference are required';
            END IF;
        END IF;
        INSERT INTO session_ledger_migration_binding VALUES(old_principal,native_thread,evidence);
    END IF;
END $$;

ALTER TABLE maple_session_ledger.sessions ADD COLUMN principal text;
ALTER TABLE maple_session_ledger.sessions ADD COLUMN native_thread text;
ALTER TABLE maple_session_ledger.sessions ADD COLUMN legacy_evidence text;
ALTER TABLE maple_session_ledger.events ADD COLUMN principal text;
UPDATE maple_session_ledger.sessions
    SET principal=b.principal,native_thread=b.native_thread,legacy_evidence=b.legacy_evidence
    FROM session_ledger_migration_binding AS b;
UPDATE maple_session_ledger.events SET principal=b.principal FROM session_ledger_migration_binding AS b;
ALTER TABLE maple_session_ledger.sessions ALTER COLUMN principal SET NOT NULL;
ALTER TABLE maple_session_ledger.sessions ALTER COLUMN native_thread SET NOT NULL;
ALTER TABLE maple_session_ledger.events ALTER COLUMN principal SET NOT NULL;

DROP TABLE maple_session_ledger.current_session;
ALTER TABLE maple_session_ledger.events DROP CONSTRAINT events_session_id_fkey;
ALTER TABLE maple_session_ledger.events DROP CONSTRAINT events_event_key_key;
ALTER TABLE maple_session_ledger.sessions DROP CONSTRAINT sessions_pkey;
ALTER TABLE maple_session_ledger.sessions RENAME TO audit_scopes;
ALTER TABLE maple_session_ledger.audit_scopes ADD PRIMARY KEY (principal),
    ADD UNIQUE (native_thread), ADD UNIQUE (principal,session_id),
    ADD CHECK ((session_id=native_thread AND legacy_evidence IS NULL) OR
        (session_id<>native_thread AND legacy_evidence IS NOT NULL AND
         length(btrim(legacy_evidence))>0 AND octet_length(legacy_evidence)<=1024));
ALTER TABLE maple_session_ledger.events ADD UNIQUE (principal,event_key),
    ADD FOREIGN KEY (principal,session_id) REFERENCES maple_session_ledger.audit_scopes(principal,session_id);
CREATE INDEX session_ledger_pending ON maple_session_ledger.events(principal,sequence) WHERE state='pending';
DROP TABLE maple_session_ledger.identity;
COMMIT;
