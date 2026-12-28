-- Apply after the question-outcomes migration, as the trusted owner.
ALTER TABLE maple_slack_receipts.question_outcomes DROP CONSTRAINT IF EXISTS question_outcomes_status_check;
ALTER TABLE maple_slack_receipts.question_outcomes ADD CONSTRAINT question_outcomes_status_check
    CHECK(status IN ('expired','denied','rejected','refused','uncertain'));
