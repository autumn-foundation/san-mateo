-- Version 12: the connection list of an integration reads the rows in the
-- order (created_at, id) from this index. Without it, SQLite sorts the rows
-- in a temporary B-tree for each list (docs/perf/ledger).
CREATE INDEX IF NOT EXISTS sm_connections_list
    ON sm_connections (environment, provider_config_key, created_at, id);
