-- Run against the private InkBox database with psql -v inkbox_role=...
\set ON_ERROR_STOP on
BEGIN;
CREATE SCHEMA IF NOT EXISTS maple_upgrades;
CREATE TABLE IF NOT EXISTS maple_upgrades.requests (
    team_id text NOT NULL,
    event_id text NOT NULL,
    user_id text NOT NULL,
    principal text NOT NULL,
    previous text NOT NULL,
    target text NOT NULL,
    success text NOT NULL,
    failure text NOT NULL,
    state text NOT NULL DEFAULT 'pending',
    PRIMARY KEY(team_id,event_id)
);
ALTER TABLE maple_upgrades.requests DROP CONSTRAINT IF EXISTS requests_state_check;
ALTER TABLE maple_upgrades.requests ADD CONSTRAINT requests_state_check
    CHECK (state IN ('pending','sending','delivered','uncertain','cancelled'));
CREATE UNIQUE INDEX IF NOT EXISTS active_upgrade ON maple_upgrades.requests(team_id)
    WHERE state IN ('pending','sending');
REVOKE ALL ON SCHEMA maple_upgrades FROM PUBLIC;
REVOKE ALL ON maple_upgrades.requests FROM PUBLIC;
GRANT USAGE ON SCHEMA maple_upgrades TO :"inkbox_role";
GRANT SELECT, INSERT, UPDATE(state) ON maple_upgrades.requests TO :"inkbox_role";
COMMIT;
