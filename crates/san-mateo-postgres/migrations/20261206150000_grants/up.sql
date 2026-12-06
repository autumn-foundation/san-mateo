-- Version 5: grants. A grant gives one agent the connections of one end
-- user, for the listed integrations, until it expires, runs out of calls or
-- is revoked. The store keeps only the lookup hash of a grant token.
CREATE TABLE IF NOT EXISTS sm_grants (
    id UUID PRIMARY KEY,
    environment TEXT NOT NULL,
    parent_id UUID REFERENCES sm_grants (id),
    display_name TEXT NOT NULL,
    end_user_id TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    integrations JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    max_uses BIGINT,
    uses BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS sm_grants_environment ON sm_grants (environment, created_at, id);
-- The call log of the grants. Rows are only added. No body, header or
-- query string is kept.
CREATE TABLE IF NOT EXISTS sm_grant_calls (
    id UUID PRIMARY KEY,
    environment TEXT NOT NULL,
    grant_id UUID NOT NULL,
    integration TEXT NOT NULL,
    connection_id TEXT,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    status INTEGER,
    verdict SMALLINT NOT NULL,
    at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS sm_grant_calls_grant ON sm_grant_calls (environment, grant_id, at, id);
