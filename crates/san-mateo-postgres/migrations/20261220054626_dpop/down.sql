-- Removes the DPoP columns.
ALTER TABLE sm_mcp_refresh_families DROP COLUMN IF EXISTS dpop_jkt;
ALTER TABLE sm_api_keys DROP COLUMN IF EXISTS dpop_jkt;
ALTER TABLE sm_grants DROP COLUMN IF EXISTS dpop_jkt;
ALTER TABLE sm_grants DROP COLUMN IF EXISTS require_dpop;
