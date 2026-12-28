-- Run as the schema owner on install and upgrade with psql -v inkbox_role=...
\set ON_ERROR_STOP on
BEGIN;
\ir managed-schedule-occurrences-postgres.sql
\ir reminder-grants-postgres.sql
COMMIT;
