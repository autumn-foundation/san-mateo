-- Version 11: the route table of inbound webhook routing (ADR 0037).
-- A provider finds the connections of a webhook by one top-level value of
-- their connection config (ADR 0010). The table has one row for each
-- top-level string or number value of each connection config, with the
-- text that `->>` gives. Triggers keep it the same as `sm_connections`, in
-- the transaction of each write. The lookup index holds the first 200
-- characters of the key and of the value, so a long value fits in a
-- B-tree entry. The lookup also compares the full text.
CREATE TABLE IF NOT EXISTS sm_connection_routes (
    connection UUID NOT NULL REFERENCES sm_connections (id) ON DELETE CASCADE,
    key TEXT NOT NULL,
    value TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS sm_connection_routes_lookup
    ON sm_connection_routes (left(key, 200), left(value, 200));
CREATE INDEX IF NOT EXISTS sm_connection_routes_connection
    ON sm_connection_routes (connection);

CREATE OR REPLACE FUNCTION sm_connection_routes_write() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        DELETE FROM sm_connection_routes WHERE connection = OLD.id;
    END IF;
    IF jsonb_typeof(NEW.connection_config) = 'object' THEN
        INSERT INTO sm_connection_routes (connection, key, value)
        SELECT NEW.id, e.key, e.value #>> '{}'
        FROM jsonb_each(NEW.connection_config) AS e
        WHERE jsonb_typeof(e.value) IN ('string', 'number');
    END IF;
    RETURN NULL;
END
$$;

DROP TRIGGER IF EXISTS sm_connection_routes_insert ON sm_connections;
CREATE TRIGGER sm_connection_routes_insert
    AFTER INSERT ON sm_connections
    FOR EACH ROW EXECUTE FUNCTION sm_connection_routes_write();

-- A write that keeps the connection config (a token refresh, a read time)
-- does not touch the table.
DROP TRIGGER IF EXISTS sm_connection_routes_update ON sm_connections;
CREATE TRIGGER sm_connection_routes_update
    AFTER UPDATE OF connection_config ON sm_connections
    FOR EACH ROW
    WHEN (OLD.connection_config IS DISTINCT FROM NEW.connection_config)
    EXECUTE FUNCTION sm_connection_routes_write();

-- The rows of the connections that exist now.
INSERT INTO sm_connection_routes (connection, key, value)
SELECT c.id, e.key, e.value #>> '{}'
FROM sm_connections AS c, jsonb_each(c.connection_config) AS e
WHERE jsonb_typeof(c.connection_config) = 'object'
    AND jsonb_typeof(e.value) IN ('string', 'number')
    AND NOT EXISTS (SELECT 1 FROM sm_connection_routes AS r WHERE r.connection = c.id);
