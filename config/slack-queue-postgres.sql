ALTER TABLE maple_slack_receipts.delivery_pause
    ADD COLUMN IF NOT EXISTS queue_id uuid NOT NULL DEFAULT gen_random_uuid();
ALTER TABLE maple_slack_receipts.requests
    ADD COLUMN IF NOT EXISTS lease_until timestamptz,
    ADD COLUMN IF NOT EXISTS failure_due timestamptz;
CREATE INDEX IF NOT EXISTS slack_expiring ON maple_slack_receipts.requests(lease_until,sequence)
    WHERE state='inflight' AND lease_until IS NOT NULL;
CREATE INDEX IF NOT EXISTS slack_exhausted ON maple_slack_receipts.requests(failure_due,sequence)
    WHERE state='uncertain' AND failure_due IS NOT NULL;
GRANT UPDATE(lease_until,failure_due) ON maple_slack_receipts.requests TO :"inkbox_role";
