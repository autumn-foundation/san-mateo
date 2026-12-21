-- Removes version 14.
ALTER TABLE sm_grants DROP CONSTRAINT IF EXISTS sm_grants_actor_both;
ALTER TABLE sm_grants DROP COLUMN IF EXISTS actor_subject;
ALTER TABLE sm_grants DROP COLUMN IF EXISTS actor_issuer;
