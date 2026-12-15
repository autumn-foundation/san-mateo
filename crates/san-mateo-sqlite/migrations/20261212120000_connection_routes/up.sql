-- Version 11: the route table of inbound webhook routing (ADR 0037).
-- A provider finds the connections of a webhook by one top-level value of
-- their connection config (ADR 0010). The table has one row for each
-- top-level text or number value of each connection config, with the text
-- of `CAST(value AS TEXT)`. Triggers keep it the same as `sm_connections`,
-- in the transaction of each write. Only an object config has rows:
-- `json_each` of an array gives index keys, which the lookup never matched.
CREATE TABLE IF NOT EXISTS sm_connection_routes (
    connection TEXT NOT NULL REFERENCES sm_connections (id) ON DELETE CASCADE,
    key TEXT NOT NULL,
    value TEXT NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS sm_connection_routes_lookup
    ON sm_connection_routes (key, value);
CREATE INDEX IF NOT EXISTS sm_connection_routes_connection
    ON sm_connection_routes (connection);

CREATE TRIGGER IF NOT EXISTS sm_connection_routes_insert
AFTER INSERT ON sm_connections
WHEN json_type(NEW.connection_config) = 'object'
BEGIN
    INSERT INTO sm_connection_routes (connection, key, value)
    SELECT DISTINCT NEW.id, j.key, CAST(j.value AS TEXT)
    FROM json_each(NEW.connection_config) AS j
    WHERE j.type IN ('text', 'integer', 'real');
END;

-- A write that keeps the connection config (a token refresh, a read time)
-- does not touch the table.
CREATE TRIGGER IF NOT EXISTS sm_connection_routes_update
AFTER UPDATE OF connection_config ON sm_connections
WHEN OLD.connection_config IS NOT NEW.connection_config
BEGIN
    DELETE FROM sm_connection_routes WHERE connection = OLD.id;
    INSERT INTO sm_connection_routes (connection, key, value)
    SELECT DISTINCT NEW.id, j.key, CAST(j.value AS TEXT)
    FROM json_each(NEW.connection_config) AS j
    WHERE json_type(NEW.connection_config) = 'object'
        AND j.type IN ('text', 'integer', 'real');
END;

-- The rows of the connections that exist now.
INSERT INTO sm_connection_routes (connection, key, value)
SELECT DISTINCT c.id, j.key, CAST(j.value AS TEXT)
FROM sm_connections AS c, json_each(c.connection_config) AS j
WHERE json_type(c.connection_config) = 'object'
    AND j.type IN ('text', 'integer', 'real')
    AND NOT EXISTS (SELECT 1 FROM sm_connection_routes AS r WHERE r.connection = c.id);
