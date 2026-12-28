GRANT USAGE ON SCHEMA maple_managed_schedules TO :"inkbox_role";
GRANT SELECT, INSERT, UPDATE(state,claimed_at,finished_at,attempts)
    ON maple_managed_schedules.occurrences TO :"inkbox_role";
GRANT SELECT, INSERT, DELETE, UPDATE(text,timezone_name,local_time,due_at,weekday,lookup,script,changed_at,extra)
    ON maple_managed_schedules.reminders TO :"inkbox_role";
GRANT SELECT, INSERT, UPDATE(correction,attempts,state,next_at,claimed_at,turn_id,native_session,input_digest,last_result,reply)
    ON maple_managed_schedules.tasks TO :"inkbox_role";
