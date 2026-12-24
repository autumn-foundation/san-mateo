-- The OCSF export pages in the order in which the calls enter the log
-- (ADR 0022, issue 164). `at` is the start of a call, but the row comes
-- after the provider replied. In the order of `at`, a row can appear before
-- a cursor that a collector already holds.
ALTER TABLE sm_grant_calls ADD COLUMN seq INTEGER;
-- The old rows keep the order of the old export, so a cursor from before
-- this migration still points at the same place.
UPDATE sm_grant_calls SET seq = n.seq
    FROM (SELECT id, row_number() OVER (PARTITION BY environment ORDER BY at, id) AS seq
          FROM sm_grant_calls) AS n
    WHERE n.id = sm_grant_calls.id;
CREATE UNIQUE INDEX IF NOT EXISTS sm_grant_calls_env_seq ON sm_grant_calls (environment, seq);
-- Only the old export read this index.
DROP INDEX IF EXISTS sm_grant_calls_env_at;
