-- Removes version 2.
ALTER TABLE sm_records DROP COLUMN IF EXISTS pruned_at;
