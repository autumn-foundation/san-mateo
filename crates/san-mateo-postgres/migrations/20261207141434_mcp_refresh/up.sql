-- Version 7: refresh tokens of MCP sign-in (ADR 0018). A family is one
-- sign-in. A refresh rotates its token. The store keeps only the lookup
-- hash of each refresh token.
ALTER TABLE sm_mcp_auth_requests ADD COLUMN IF NOT EXISTS client_refresh BOOLEAN NOT NULL DEFAULT false;
CREATE TABLE IF NOT EXISTS sm_mcp_refresh_families (
    id UUID PRIMARY KEY,
    environment TEXT NOT NULL,
    client_id TEXT NOT NULL,
    client_name TEXT NOT NULL,
    resource TEXT NOT NULL,
    approval JSONB NOT NULL,
    access_id UUID,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS sm_mcp_refresh_families_expiry ON sm_mcp_refresh_families (expires_at);
CREATE TABLE IF NOT EXISTS sm_mcp_refresh_tokens (
    token_hash TEXT PRIMARY KEY,
    family_id UUID NOT NULL REFERENCES sm_mcp_refresh_families (id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS sm_mcp_refresh_tokens_family ON sm_mcp_refresh_tokens (family_id);
