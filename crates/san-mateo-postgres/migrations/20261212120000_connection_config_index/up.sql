-- Version 11: inbound webhook routing finds a connection by one value of
-- its connection config (ADR 0010). The GIN index finds the rows that
-- contain the key and the value, so the lookup does not read all
-- connections of the integration. `jsonb_path_ops` indexes only `@>`.
-- With `fastupdate = off`, a write puts its entries in the index at once.
-- With the default pending list, each lookup reads all pending entries
-- until a vacuum, and a burst of new connections makes the lookups slow.
CREATE INDEX IF NOT EXISTS sm_connections_config
    ON sm_connections USING gin (connection_config jsonb_path_ops)
    WITH (fastupdate = off);
