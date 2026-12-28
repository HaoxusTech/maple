-- Stop old worker-event owners before applying as the schema owner.
-- A held legacy lease refuses migration; this does not drain other services.
BEGIN;
DO $$
BEGIN
    IF NOT pg_try_advisory_xact_lock(5566818902917727574::bigint) THEN
        RAISE EXCEPTION 'A legacy worker-event owner is still active';
    END IF;
END $$;
LOCK TABLE maple_worker_events.identity, maple_worker_events.events,
    maple_worker_events.output_batches, maple_worker_events.output_batch_members IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM maple_worker_events.identity)
       AND (EXISTS (SELECT 1 FROM maple_worker_events.events)
            OR EXISTS (SELECT 1 FROM maple_worker_events.output_batches)
            OR EXISTS (SELECT 1 FROM maple_worker_events.output_batch_members)) THEN
        RAISE EXCEPTION 'Unbound worker events require reconciliation';
    END IF;
END $$;

ALTER TABLE maple_worker_events.output_batch_members
    DROP CONSTRAINT output_batch_members_event_key_fkey,
    DROP CONSTRAINT output_batch_members_anchor_key_fkey;
ALTER TABLE maple_worker_events.output_batches DROP CONSTRAINT output_batches_anchor_key_fkey;
ALTER TABLE maple_worker_events.identity DROP CONSTRAINT identity_pkey, DROP COLUMN singleton;
ALTER TABLE maple_worker_events.identity ADD PRIMARY KEY(principal);

ALTER TABLE maple_worker_events.events ADD COLUMN principal text;
ALTER TABLE maple_worker_events.output_batches ADD COLUMN principal text;
ALTER TABLE maple_worker_events.output_batch_members ADD COLUMN principal text;
UPDATE maple_worker_events.events SET principal=(SELECT principal FROM maple_worker_events.identity);
UPDATE maple_worker_events.output_batches SET principal=(SELECT principal FROM maple_worker_events.identity);
UPDATE maple_worker_events.output_batch_members SET principal=(SELECT principal FROM maple_worker_events.identity);
ALTER TABLE maple_worker_events.events ALTER COLUMN principal SET NOT NULL;
ALTER TABLE maple_worker_events.output_batches ALTER COLUMN principal SET NOT NULL;
ALTER TABLE maple_worker_events.output_batch_members ALTER COLUMN principal SET NOT NULL;

ALTER TABLE maple_worker_events.events DROP CONSTRAINT events_event_key_key;
ALTER TABLE maple_worker_events.events ADD UNIQUE(principal,event_key),
    ADD FOREIGN KEY(principal) REFERENCES maple_worker_events.identity(principal);
ALTER TABLE maple_worker_events.output_batches DROP CONSTRAINT output_batches_pkey;
ALTER TABLE maple_worker_events.output_batches ADD PRIMARY KEY(principal,anchor_key),
    ADD FOREIGN KEY(principal,anchor_key) REFERENCES maple_worker_events.events(principal,event_key);
ALTER TABLE maple_worker_events.output_batch_members DROP CONSTRAINT output_batch_members_pkey,
    DROP CONSTRAINT output_batch_members_anchor_key_ordinal_key;
ALTER TABLE maple_worker_events.output_batch_members ADD PRIMARY KEY(principal,event_key),
    ADD UNIQUE(principal,anchor_key,ordinal),
    ADD FOREIGN KEY(principal,event_key) REFERENCES maple_worker_events.events(principal,event_key),
    ADD FOREIGN KEY(principal,anchor_key) REFERENCES maple_worker_events.output_batches(principal,anchor_key);
DROP INDEX maple_worker_events.worker_events_pending;
DROP INDEX maple_worker_events.worker_events_final;
DROP INDEX maple_worker_events.worker_events_command;
CREATE INDEX worker_events_pending ON maple_worker_events.events(principal,sequence) WHERE NOT processed;
CREATE INDEX worker_events_final ON maple_worker_events.events(principal,final_turn_key) WHERE final_turn_key IS NOT NULL;
CREATE INDEX worker_events_command ON maple_worker_events.events(principal,command_key,sequence) WHERE command_key IS NOT NULL;
COMMIT;
