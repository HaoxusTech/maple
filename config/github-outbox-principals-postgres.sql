-- Apply once as the schema owner after stopping legacy GitHub outbox owners.
-- The legacy lease check prevents migration while an existing queue is active.
BEGIN;
LOCK TABLE maple_github_outbox.binding, maple_github_outbox.jobs,
    maple_github_outbox.outcomes IN ACCESS EXCLUSIVE MODE;

DO $$
DECLARE
    item record;
    lease bigint;
BEGIN
    FOR item IN SELECT queue FROM maple_github_outbox.binding ORDER BY queue LOOP
        lease := ('x' || encode(substring(
            sha256(convert_to('maple-github-outbox:' || item.queue, 'UTF8')) FROM 1 FOR 8),
            'hex'))::bit(64)::bigint;
        IF NOT pg_try_advisory_xact_lock(lease) THEN
            RAISE EXCEPTION 'A legacy GitHub outbox owner is still active';
        END IF;
    END LOOP;
    IF EXISTS (
        SELECT 1 FROM maple_github_outbox.binding
        WHERE jsonb_typeof(convert_from(value, 'UTF8')::jsonb -> 'principal')
                  IS DISTINCT FROM 'string'
           OR convert_from(value, 'UTF8')::jsonb ->> 'principal' = ''
    ) THEN
        RAISE EXCEPTION 'GitHub outbox binding has no valid principal';
    END IF;
END $$;

ALTER TABLE maple_github_outbox.binding ADD COLUMN principal text;
ALTER TABLE maple_github_outbox.jobs ADD COLUMN principal text;
ALTER TABLE maple_github_outbox.outcomes ADD COLUMN principal text;
UPDATE maple_github_outbox.binding
    SET principal = convert_from(value, 'UTF8')::jsonb ->> 'principal';
UPDATE maple_github_outbox.jobs AS j SET principal = b.principal
    FROM maple_github_outbox.binding AS b WHERE j.queue = b.queue;
UPDATE maple_github_outbox.outcomes AS o SET principal = b.principal
    FROM maple_github_outbox.binding AS b WHERE o.queue = b.queue;
ALTER TABLE maple_github_outbox.binding ALTER COLUMN principal SET NOT NULL;
ALTER TABLE maple_github_outbox.jobs ALTER COLUMN principal SET NOT NULL;
ALTER TABLE maple_github_outbox.outcomes ALTER COLUMN principal SET NOT NULL;

ALTER TABLE maple_github_outbox.outcomes DROP CONSTRAINT outcomes_queue_request_id_fkey;
ALTER TABLE maple_github_outbox.jobs DROP CONSTRAINT jobs_queue_fkey;
ALTER TABLE maple_github_outbox.outcomes DROP CONSTRAINT outcomes_pkey;
ALTER TABLE maple_github_outbox.jobs DROP CONSTRAINT jobs_pkey;
ALTER TABLE maple_github_outbox.binding DROP CONSTRAINT binding_pkey;
ALTER TABLE maple_github_outbox.binding ADD PRIMARY KEY (queue,principal);
ALTER TABLE maple_github_outbox.binding RENAME TO principal_bindings;
ALTER TABLE maple_github_outbox.jobs ADD PRIMARY KEY (queue,principal,request_id),
    ADD FOREIGN KEY (queue,principal) REFERENCES maple_github_outbox.principal_bindings(queue,principal);
ALTER TABLE maple_github_outbox.outcomes ADD PRIMARY KEY (queue,principal,request_id,attempt),
    ADD FOREIGN KEY (queue,principal,request_id) REFERENCES maple_github_outbox.jobs(queue,principal,request_id);
DROP INDEX maple_github_outbox.github_outbox_due;
CREATE INDEX github_outbox_due ON maple_github_outbox.jobs(queue,principal,sequence)
    WHERE state <> 'confirmed';
COMMIT;
