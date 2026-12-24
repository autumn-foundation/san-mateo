-- The grants of one end user, in the order (created_at, id): the grant
-- tree, runway, fit and release, and a security event, read them from this
-- index. Without it, each read walks all grants of the environment, and
-- the store never deletes a grant (docs/perf/ledger/grant-index-after).
CREATE INDEX IF NOT EXISTS sm_grants_end_user
    ON sm_grants (environment, end_user_id, created_at, id);
