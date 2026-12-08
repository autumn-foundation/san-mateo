-- Version 8: the used JWT assertions (ADR 0021). An ID-JAG or a client
-- assertion works one time. The key is the lookup hash of the environment,
-- the issuer and the jti. A row is kept until the assertion expires. Times
-- are in microseconds.
CREATE TABLE IF NOT EXISTS sm_assertion_uses (
    key_hash TEXT PRIMARY KEY NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sm_assertion_uses_expiry ON sm_assertion_uses (expires_at);
