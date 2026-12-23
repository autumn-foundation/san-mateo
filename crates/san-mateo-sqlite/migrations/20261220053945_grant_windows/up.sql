-- Version 14: the rate windows of the grants (ADR 0044). One row for each
-- grant and integration with a rate window. A charge moves the row in the
-- write transaction that charges the grant.
CREATE TABLE IF NOT EXISTS sm_grant_windows (
    grant_id TEXT NOT NULL REFERENCES sm_grants (id) ON DELETE CASCADE,
    integration TEXT NOT NULL,
    window_start INTEGER NOT NULL,
    uses INTEGER NOT NULL,
    PRIMARY KEY (grant_id, integration)
);
