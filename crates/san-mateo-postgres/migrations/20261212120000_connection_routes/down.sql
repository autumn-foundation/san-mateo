-- Removes version 11.
DROP TRIGGER IF EXISTS sm_connection_routes_update ON sm_connections;
DROP TRIGGER IF EXISTS sm_connection_routes_insert ON sm_connections;
DROP FUNCTION IF EXISTS sm_connection_routes_write();
DROP TABLE IF EXISTS sm_connection_routes;
