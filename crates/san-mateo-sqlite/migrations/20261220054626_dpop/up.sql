-- DPoP (ADR 0046). A grant can take only DPoP requests.
-- dpop_jkt is the JWK SHA-256 thumbprint of the key of the holder. NULL
-- with require_dpop: the first good proof binds the grant.
ALTER TABLE sm_grants ADD COLUMN require_dpop INTEGER NOT NULL DEFAULT 0 CHECK (require_dpop IN (0, 1));
ALTER TABLE sm_grants ADD COLUMN dpop_jkt TEXT;
-- An MCP sign-in can bind its tokens to a DPoP key: the API key of /mcp
-- and the refresh token family keep the thumbprint.
ALTER TABLE sm_api_keys ADD COLUMN dpop_jkt TEXT;
ALTER TABLE sm_mcp_refresh_families ADD COLUMN dpop_jkt TEXT;
