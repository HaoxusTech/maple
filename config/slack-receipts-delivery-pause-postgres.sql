-- Apply once as schema owner before upgrading the Slack receipt service.
CREATE TABLE maple_slack_receipts.delivery_pause (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    paused boolean NOT NULL
);
INSERT INTO maple_slack_receipts.delivery_pause VALUES (true, false);
REVOKE ALL ON maple_slack_receipts.delivery_pause FROM PUBLIC;
