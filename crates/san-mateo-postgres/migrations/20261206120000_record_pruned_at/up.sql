-- Version 2: the time when `prune_records` emptied the data of a record.
ALTER TABLE sm_records ADD COLUMN IF NOT EXISTS pruned_at TIMESTAMPTZ;
