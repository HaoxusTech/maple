-- Append-only receipt log, owned by the existing InkBox receipt database.
CREATE TABLE IF NOT EXISTS maple_slack_receipts.actions (
    sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    team text NOT NULL, person text NOT NULL, principal text NOT NULL,
    channel text NOT NULL, thread text NOT NULL, source text NOT NULL,
    kind text NOT NULL, key text NOT NULL, payload jsonb NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (team, person, principal, channel, thread, source, kind, key)
);
CREATE INDEX IF NOT EXISTS action_thread ON maple_slack_receipts.actions
    (team,person,principal,channel,thread,sequence);
CREATE INDEX IF NOT EXISTS action_activity ON maple_slack_receipts.actions
    (team,person,principal,channel,recorded_at);
CREATE INDEX IF NOT EXISTS action_due ON maple_slack_receipts.actions
    (team,(payload->>'due'),sequence) WHERE kind IN ('schedule','advance');
CREATE INDEX IF NOT EXISTS action_subscription_limit ON maple_slack_receipts.actions
    (source) WHERE kind='subscription_limit';
CREATE INDEX IF NOT EXISTS plugin_choice_pending ON maple_slack_receipts.actions
    (team,sequence) WHERE kind='plugin_choice';
CREATE INDEX IF NOT EXISTS action_calendar ON maple_slack_receipts.actions
    (team,person,principal,(payload->>'id'),sequence DESC) WHERE kind='calendar';
CREATE INDEX IF NOT EXISTS action_event_link ON maple_slack_receipts.actions
    (team,person,principal,(payload->'args'->>'event')) WHERE kind IN ('schedule','advance');
