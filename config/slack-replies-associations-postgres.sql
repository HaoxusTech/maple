-- Apply once to an existing reply database as its trusted owner.
CREATE TABLE maple_slack_replies.associations (
    principal text NOT NULL,
    worker_event_id text NOT NULL,
    payload bytea NOT NULL,
    PRIMARY KEY (principal,worker_event_id)
);
REVOKE ALL ON maple_slack_replies.associations FROM PUBLIC;
-- Grant SELECT and INSERT on the table to the existing InkBox reply role.
