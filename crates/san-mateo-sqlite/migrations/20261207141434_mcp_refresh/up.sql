-- Version 7: refresh tokens of MCP sign-in (ADR 0018). A family is one
-- sign-in. A refresh rotates its token. The store keeps only the lookup
-- hash of each refresh token. Times are in microseconds.
ALTER TABLE sm_mcp_auth_requests ADD COLUMN client_refresh INTEGER NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS sm_mcp_refresh_families (
    id TEXT PRIMARY KEY NOT NULL,
    environment TEXT NOT NULL,
    client_id TEXT NOT NULL,
    client_name TEXT NOT NULL,
    resource TEXT NOT NULL,
    approval TEXT NOT NULL,
    access_id TEXT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS sm_mcp_refresh_families_expiry ON sm_mcp_refresh_families (expires_at);
CREATE TABLE IF NOT EXISTS sm_mcp_refresh_tokens (
    token_hash TEXT PRIMARY KEY NOT NULL,
    family_id TEXT NOT NULL REFERENCES sm_mcp_refresh_families (id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    used_at INTEGER
);
CREATE INDEX IF NOT EXISTS sm_mcp_refresh_tokens_family ON sm_mcp_refresh_tokens (family_id);
