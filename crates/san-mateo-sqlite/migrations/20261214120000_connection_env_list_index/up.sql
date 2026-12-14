-- Version 13: the connection list of an environment (no other filter)
-- reads the rows in the order (created_at, id) from this index. Without
-- it, SQLite sorts all rows of the environment in a temporary B-tree for
-- each list (docs/perf/ledger/env-list-after).
CREATE INDEX IF NOT EXISTS sm_connections_env_list
    ON sm_connections (environment, created_at, id);
