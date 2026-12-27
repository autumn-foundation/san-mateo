-- `refreshable` is `false` for credentials that no refresh can renew, such
-- as an OAuth2 token with no refresh token. The refresh sweep reads only
-- the refreshable rows. Without it, each expired token of this kind stays
-- in the range of the sweep, and each tick reads all of them
-- (docs/perf/ledger/sweep-refreshable-after).
--
-- The credentials are sealed, so SQL cannot tell for the rows that exist
-- now. They start as `true`, and the sweep corrects them as it reads them.
ALTER TABLE sm_connections
    ADD COLUMN refreshable INTEGER NOT NULL DEFAULT 1 CHECK (refreshable IN (0, 1));
DROP INDEX IF EXISTS sm_connections_expiry;
CREATE INDEX sm_connections_expiry
    ON sm_connections (credentials_expires_at, id)
    WHERE refreshable = 1 AND refresh_exhausted = 0 AND credentials_expires_at IS NOT NULL;
