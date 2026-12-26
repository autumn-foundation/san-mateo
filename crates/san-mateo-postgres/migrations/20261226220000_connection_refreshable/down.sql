-- Puts back the index of the refresh sweep with no `refreshable` column.
DROP INDEX IF EXISTS sm_connections_expiry;
CREATE INDEX sm_connections_expiry
    ON sm_connections (credentials_expires_at, id)
    WHERE NOT refresh_exhausted AND credentials_expires_at IS NOT NULL;
ALTER TABLE sm_connections DROP COLUMN IF EXISTS refreshable;
