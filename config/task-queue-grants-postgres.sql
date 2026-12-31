GRANT USAGE ON SCHEMA maple_task_queue TO :"inkbox_role";
GRANT USAGE ON SEQUENCE maple_task_queue.tasks_id_seq TO :"inkbox_role";
GRANT SELECT, INSERT, UPDATE(state,attempt,lease,lease_until,due)
    ON maple_task_queue.tasks TO :"inkbox_role";
GRANT SELECT, INSERT, UPDATE(last_claim,next_slot,eligible,pending)
    ON maple_task_queue.owners TO :"inkbox_role";

GRANT SELECT, INSERT, DELETE, UPDATE(lease_until) ON maple_task_queue.scheduled_slots TO :"inkbox_role";
GRANT SELECT, INSERT, DELETE ON maple_task_queue.audit_pending TO :"inkbox_role";
