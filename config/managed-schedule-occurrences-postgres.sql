CREATE SCHEMA IF NOT EXISTS maple_managed_schedules;
REVOKE ALL ON SCHEMA maple_managed_schedules FROM PUBLIC;

CREATE TABLE IF NOT EXISTS maple_managed_schedules.occurrences (
    team_id text NOT NULL,
    user_id text NOT NULL,
    principal text NOT NULL,
    job_id text NOT NULL,
    slot text NOT NULL,
    revision text NOT NULL,
    due_at timestamptz NOT NULL,
    claimed_at timestamptz NOT NULL,
    correlation uuid NOT NULL UNIQUE,
    attempts integer NOT NULL CHECK (attempts > 0),
    state text NOT NULL CHECK (state IN ('running','accepted','completed','deferred','failed','uncertain')),
    finished_at timestamptz,
    PRIMARY KEY (team_id,user_id,job_id,slot),
    CHECK ((state='running') = (finished_at IS NULL))
);

-- Scripts have independent admission. Keep the existing serialized lane for
-- managed worker jobs and notices, including during an upgrade.
CREATE UNIQUE INDEX IF NOT EXISTS schedule_managed_active
    ON maple_managed_schedules.occurrences(team_id,user_id)
    WHERE state='running' AND job_id NOT LIKE 'script-%';
CREATE UNIQUE INDEX IF NOT EXISTS schedule_script_active
    ON maple_managed_schedules.occurrences(team_id,user_id,job_id)
    WHERE state='running' AND job_id LIKE 'script-%';
DROP INDEX IF EXISTS maple_managed_schedules.schedule_one_active_per_user;

-- User-authored reminder data is separate from deployment-managed scripts.
CREATE TABLE IF NOT EXISTS maple_managed_schedules.reminders (
    team_id text NOT NULL,
    user_id text NOT NULL,
    principal text NOT NULL,
    job_id text NOT NULL,
    origin text NOT NULL,
    text text NOT NULL,
    timezone_name text NOT NULL,
    local_time time NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    extra text,
    PRIMARY KEY (team_id,user_id,principal,job_id)
);

-- NULL preserves the existing recurring local-time schedule.
ALTER TABLE maple_managed_schedules.reminders ADD COLUMN IF NOT EXISTS due_at timestamptz;
CREATE INDEX IF NOT EXISTS pending_reminder_due ON maple_managed_schedules.reminders(team_id,due_at)
    WHERE due_at IS NOT NULL;

-- Only the worker socket can register executable jobs.
ALTER TABLE maple_managed_schedules.reminders ADD COLUMN IF NOT EXISTS script jsonb;

-- ISO weekday in the reminder's own time zone. NULL keeps existing cadences.
ALTER TABLE maple_managed_schedules.reminders ADD COLUMN IF NOT EXISTS weekday smallint
    CHECK (weekday BETWEEN 1 AND 7 AND due_at IS NULL OR weekday IS NULL);

-- One action budget per verified request. Slack delivery has its own outbox.
CREATE TABLE IF NOT EXISTS maple_managed_schedules.tasks (
    team_id text NOT NULL,
    user_id text NOT NULL,
    principal text NOT NULL,
    origin text NOT NULL,
    source_event text NOT NULL,
    conversation text NOT NULL,
    original text NOT NULL,
    correction text,
    attempts integer NOT NULL CHECK (attempts BETWEEN 1 AND 4),
    state text NOT NULL CHECK (state IN ('pending','checking','running','completed','cancelled','expired','needs_input','failed')),
    next_at timestamptz,
    claimed_at timestamptz,
    turn_id text,
    native_session text,
    input_digest text,
    last_result text,
    reply text,
    PRIMARY KEY (team_id,user_id,principal,origin),
    CHECK ((state='pending') = (next_at IS NOT NULL)),
    CHECK (attempts < 4 OR state <> 'pending')
);
CREATE INDEX IF NOT EXISTS scheduled_tasks_due ON maple_managed_schedules.tasks(team_id,next_at)
    WHERE state='pending';

-- Existing reminders continue to deliver their saved text without a worker.
ALTER TABLE maple_managed_schedules.reminders ADD COLUMN IF NOT EXISTS lookup text;
