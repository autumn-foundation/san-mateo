-- Version 14: approval-gated grants (ADR 0044). A grant can hold a call
-- until a person approves it. A held call makes a row here. The row has no
-- body, header or query string: call_hash binds the approval to the call.
ALTER TABLE sm_grants ADD COLUMN IF NOT EXISTS approval TEXT NOT NULL DEFAULT 'none'
    CHECK (approval IN ('none', 'writes', 'all'));

CREATE TABLE IF NOT EXISTS sm_grant_approvals (
    id UUID PRIMARY KEY,
    environment TEXT NOT NULL,
    grant_id UUID NOT NULL REFERENCES sm_grants (id) ON DELETE CASCADE,
    integration TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    call_hash TEXT NOT NULL,
    goal TEXT,
    intent TEXT,
    state TEXT NOT NULL CHECK (state IN ('pending', 'approved', 'denied')),
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    decided_at TIMESTAMPTZ,
    used_at TIMESTAMPTZ
);

-- The proxy finds the newest request of one call.
CREATE INDEX IF NOT EXISTS sm_grant_approvals_call
    ON sm_grant_approvals (environment, grant_id, call_hash, created_at, id);
-- The owner lists the requests of an environment, newest first.
CREATE INDEX IF NOT EXISTS sm_grant_approvals_env_list
    ON sm_grant_approvals (environment, created_at, id);
