-- Removes version 7.
DROP TABLE IF EXISTS sm_mcp_refresh_tokens;
DROP TABLE IF EXISTS sm_mcp_refresh_families;
ALTER TABLE sm_mcp_auth_requests DROP COLUMN IF EXISTS client_refresh;
