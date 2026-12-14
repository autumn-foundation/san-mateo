-- Version 13: the index of the connection list of an environment, in the
-- order (created_at, id). SQLite reads the list from it and does not sort.
-- Postgres has the same index, so that all stores have one schema
-- (docs/perf/ledger/env-list-after).
CREATE INDEX IF NOT EXISTS sm_connections_env_list
    ON sm_connections (environment, created_at, id);
