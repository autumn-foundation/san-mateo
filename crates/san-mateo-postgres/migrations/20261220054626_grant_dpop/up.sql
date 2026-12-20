-- DPoP on grant tokens (ADR 0046). A grant can take only DPoP requests.
-- dpop_jkt is the JWK SHA-256 thumbprint of the key of the holder. NULL
-- with require_dpop: the first good proof binds the grant.
ALTER TABLE sm_grants ADD COLUMN IF NOT EXISTS require_dpop BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE sm_grants ADD COLUMN IF NOT EXISTS dpop_jkt TEXT;
