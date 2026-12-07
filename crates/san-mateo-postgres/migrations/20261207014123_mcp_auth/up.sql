-- Version 6: MCP sign-in (ADR 0018). A pending request of an MCP client
-- waits for the decision of the app. The store keeps only the lookup hash
-- of the authorization code. API keys get an optional expiry.
ALTER TABLE sm_api_keys ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;
CREATE TABLE IF NOT EXISTS sm_mcp_auth_requests (
    id UUID PRIMARY KEY,
    environment TEXT NOT NULL,
    client_id TEXT NOT NULL,
    client_name TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    resource TEXT NOT NULL,
    scope TEXT,
    state TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    decided_at TIMESTAMPTZ,
    approval JSONB,
    code_hash TEXT UNIQUE,
    code_expires_at TIMESTAMPTZ,
    code_used_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS sm_mcp_auth_requests_expiry ON sm_mcp_auth_requests (expires_at);
