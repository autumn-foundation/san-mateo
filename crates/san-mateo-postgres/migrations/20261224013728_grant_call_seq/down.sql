-- Puts the export back in the order (at, id).
CREATE INDEX IF NOT EXISTS sm_grant_calls_env_at ON sm_grant_calls (environment, at, id);
DROP INDEX IF EXISTS sm_grant_calls_env_seq;
DROP TRIGGER IF EXISTS sm_grant_calls_seq ON sm_grant_calls;
DROP FUNCTION IF EXISTS sm_grant_call_seq();
DROP TABLE IF EXISTS sm_grant_call_seqs;
ALTER TABLE sm_grant_calls DROP COLUMN IF EXISTS seq;
