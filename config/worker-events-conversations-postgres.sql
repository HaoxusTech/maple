-- Stop worker-event collectors before applying as the schema owner.
-- Existing events keep their original principal and the empty legacy conversation key.
BEGIN;
LOCK TABLE maple_worker_events.identity, maple_worker_events.events,
    maple_worker_events.output_batches, maple_worker_events.output_batch_members IN ACCESS EXCLUSIVE MODE;

ALTER TABLE maple_worker_events.output_batch_members
    DROP CONSTRAINT output_batch_members_principal_event_key_fkey,
    DROP CONSTRAINT output_batch_members_principal_anchor_key_fkey,
    DROP CONSTRAINT output_batch_members_pkey,
    DROP CONSTRAINT output_batch_members_principal_anchor_key_ordinal_key,
    ADD COLUMN conversation_key text NOT NULL DEFAULT '';
ALTER TABLE maple_worker_events.output_batches
    DROP CONSTRAINT output_batches_principal_anchor_key_fkey,
    DROP CONSTRAINT output_batches_pkey,
    ADD COLUMN conversation_key text NOT NULL DEFAULT '';
ALTER TABLE maple_worker_events.events
    DROP CONSTRAINT events_principal_event_key_key,
    ADD COLUMN conversation_key text NOT NULL DEFAULT '',
    ADD UNIQUE(principal,conversation_key,event_key);
ALTER TABLE maple_worker_events.output_batches
    ADD PRIMARY KEY(principal,conversation_key,anchor_key),
    ADD FOREIGN KEY(principal,conversation_key,anchor_key)
        REFERENCES maple_worker_events.events(principal,conversation_key,event_key);
ALTER TABLE maple_worker_events.output_batch_members
    ADD PRIMARY KEY(principal,conversation_key,event_key),
    ADD UNIQUE(principal,conversation_key,anchor_key,ordinal),
    ADD FOREIGN KEY(principal,conversation_key,event_key)
        REFERENCES maple_worker_events.events(principal,conversation_key,event_key),
    ADD FOREIGN KEY(principal,conversation_key,anchor_key)
        REFERENCES maple_worker_events.output_batches(principal,conversation_key,anchor_key);

DROP INDEX maple_worker_events.worker_events_pending;
DROP INDEX maple_worker_events.worker_events_final;
DROP INDEX maple_worker_events.worker_events_command;
CREATE INDEX worker_events_pending ON maple_worker_events.events(principal,conversation_key,sequence) WHERE NOT processed;
CREATE INDEX worker_events_final ON maple_worker_events.events(principal,conversation_key,final_turn_key) WHERE final_turn_key IS NOT NULL;
CREATE INDEX worker_events_command ON maple_worker_events.events(principal,conversation_key,command_key,sequence)
    WHERE command_key IS NOT NULL;
COMMIT;
