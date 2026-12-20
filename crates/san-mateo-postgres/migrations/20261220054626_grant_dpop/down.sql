-- Removes the DPoP columns of the grants.
ALTER TABLE sm_grants DROP COLUMN IF EXISTS dpop_jkt;
ALTER TABLE sm_grants DROP COLUMN IF EXISTS require_dpop;
