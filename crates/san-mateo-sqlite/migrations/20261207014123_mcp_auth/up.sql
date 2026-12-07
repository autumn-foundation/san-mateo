-- Version 6: MCP sign-in (ADR 0018). A pending request of an MCP client
-- waits for the decision of the app. The store keeps only the lookup hash
-- of the authorization code. API keys get an optional expiry. Times are in
-- microseconds.
ALTER TABLE sm_api_keys ADD COLUMN expires_at INTEGER;
CREATE TABLE IF NOT EXISTS sm_mcp_auth_requests (
    id TEXT PRIMARY KEY NOT NULL,
    environment TEXT NOT NULL,
    client_id TEXT NOT NULL,
    client_name TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    resource TEXT NOT NULL,
    scope TEXT,
    state TEXT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    decided_at INTEGER,
    approval TEXT,
    code_hash TEXT UNIQUE,
    code_expires_at INTEGER,
    code_used_at INTEGER
);
CREATE INDEX IF NOT EXISTS sm_mcp_auth_requests_expiry ON sm_mcp_auth_requests (expires_at);
