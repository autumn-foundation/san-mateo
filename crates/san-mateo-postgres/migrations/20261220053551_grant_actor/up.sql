-- Version 14: the workload that holds a grant (ADR 0048). A token exchange
-- or a workload assertion records the iss and the sub of the workload.
ALTER TABLE sm_grants ADD COLUMN IF NOT EXISTS actor_issuer TEXT;
ALTER TABLE sm_grants ADD COLUMN IF NOT EXISTS actor_subject TEXT;
ALTER TABLE sm_grants DROP CONSTRAINT IF EXISTS sm_grants_actor_both;
ALTER TABLE sm_grants ADD CONSTRAINT sm_grants_actor_both
    CHECK ((actor_issuer IS NULL) = (actor_subject IS NULL));
