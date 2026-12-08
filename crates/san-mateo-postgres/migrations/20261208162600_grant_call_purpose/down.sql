-- Removes version 10.
ALTER TABLE sm_grant_calls DROP COLUMN IF EXISTS intent;
ALTER TABLE sm_grant_calls DROP COLUMN IF EXISTS goal;
ALTER TABLE sm_grants DROP COLUMN IF EXISTS require_purpose;
