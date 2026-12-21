-- Version 14: the workload that holds a grant (ADR 0045). A token exchange
-- or a workload assertion records the iss and the sub of the workload.
-- Both columns are set, or neither.
ALTER TABLE sm_grants ADD COLUMN actor_issuer TEXT;
ALTER TABLE sm_grants ADD COLUMN actor_subject TEXT;
