-- Removes version 14.
DROP TABLE IF EXISTS sm_grant_approvals;
ALTER TABLE sm_grants DROP COLUMN IF EXISTS approval;
