-- Trusted administrator only, in the existing InkBox state database. Stop
-- receipt/notice writers first; preserve all existing tables and records.
-- Apply once, then grant SELECT, INSERT on this table to the existing InkBox
-- role. Never grant UPDATE/DELETE or CheckBox audit access to that role.
BEGIN;
CREATE TABLE maple_slack_receipts.local_git_recoveries (
    interaction_id text PRIMARY KEY REFERENCES maple_slack_receipts.interactions(event_id),
    attempt bigint NOT NULL CHECK(attempt > 0),
    recovery_id text NOT NULL UNIQUE CHECK(recovery_id ~ '^[0-9a-f]{64}$'),
    proof_raw bytea NOT NULL CHECK(octet_length(proof_raw) BETWEEN 1 AND 8192),
    audit_sequence bigint NOT NULL CHECK(audit_sequence > 0)
);
REVOKE ALL ON maple_slack_receipts.local_git_recoveries FROM PUBLIC;
COMMIT;
