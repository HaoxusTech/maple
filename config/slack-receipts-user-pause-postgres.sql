-- Apply as the schema owner and grant the receipt role SELECT, INSERT and
-- UPDATE(paused) before starting code that uses scoped delivery pauses.
CREATE TABLE maple_slack_receipts.user_delivery_pause (
    user_id text PRIMARY KEY,
    paused boolean NOT NULL
);
REVOKE ALL ON maple_slack_receipts.user_delivery_pause FROM PUBLIC;
