-- Apply with task-queue-grants-postgres.sql in one transaction on existing installations.
CREATE SCHEMA IF NOT EXISTS maple_task_queue;
REVOKE ALL ON SCHEMA maple_task_queue FROM PUBLIC;

CREATE TABLE IF NOT EXISTS maple_task_queue.tasks (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    team text NOT NULL, person text NOT NULL, principal text NOT NULL,
    channel text NOT NULL, thread text NOT NULL,
    source text NOT NULL REFERENCES maple_slack_receipts.requests(event_id),
    key text NOT NULL, name text NOT NULL, args jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    due timestamptz NOT NULL DEFAULT now(),
    state text NOT NULL DEFAULT 'queued'
      CHECK (state IN ('queued','running','dispatching','cancelled','done','dead','uncertain')),
    attempt integer NOT NULL DEFAULT 0,
    lease uuid, lease_until timestamptz,
    CHECK ((state IN ('running','dispatching')) = (lease IS NOT NULL AND lease_until IS NOT NULL)),
    UNIQUE(team,person,principal,channel,thread,source,key)
);
CREATE INDEX IF NOT EXISTS task_ready ON maple_task_queue.tasks(team,person,id) WHERE state='queued';
CREATE INDEX IF NOT EXISTS task_thread ON maple_task_queue.tasks(team,person,channel,thread,id)
    WHERE state IN ('queued','running','dispatching');
CREATE INDEX IF NOT EXISTS task_live ON maple_task_queue.tasks(team,lease_until)
    WHERE state IN ('running','dispatching');
CREATE INDEX IF NOT EXISTS task_source ON maple_task_queue.tasks(source) WHERE attempt>0;

-- One row per submitting account. The oldest eligible owner gets the next claim.
CREATE TABLE IF NOT EXISTS maple_task_queue.owners (
    team text NOT NULL, person text NOT NULL,
    last_claim timestamptz,
    next_slot timestamptz NOT NULL DEFAULT now(),
    eligible timestamptz NOT NULL DEFAULT now(),
    pending boolean NOT NULL DEFAULT true,
    PRIMARY KEY(team,person)
);
CREATE INDEX IF NOT EXISTS task_rotation ON maple_task_queue.owners(team,last_claim NULLS FIRST,person)
    WHERE pending;

-- A scheduled job can borrow idle interactive slots. Its lease is shared by all consumers.
CREATE TABLE IF NOT EXISTS maple_task_queue.scheduled_slots (
    team text NOT NULL, sequence bigint NOT NULL, lease uuid NOT NULL,
    lease_until timestamptz NOT NULL,
    PRIMARY KEY (team,sequence)
);
-- Only the journal pointer needs to survive until the audit relay has acknowledged it.
CREATE TABLE IF NOT EXISTS maple_task_queue.audit_pending (
    sequence bigint PRIMARY KEY
);
