-- Version 12: the index of the connection list of an integration, in the
-- order (created_at, id). SQLite reads the list from it and does not sort.
-- Postgres has the same index, so that all stores have one schema
-- (docs/perf/ledger/list-index-after).
CREATE INDEX IF NOT EXISTS sm_connections_list
    ON sm_connections (environment, provider_config_key, created_at, id);
