-- Version 9: the OCSF export reads the grant call log of an environment in
-- the order (at, id) (ADR 0022).
CREATE INDEX IF NOT EXISTS sm_grant_calls_env_at ON sm_grant_calls (environment, at, id);
