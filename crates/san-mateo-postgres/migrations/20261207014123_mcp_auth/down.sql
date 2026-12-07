-- Removes version 6.
DROP TABLE IF EXISTS sm_mcp_auth_requests;
ALTER TABLE sm_api_keys DROP COLUMN IF EXISTS expires_at;
