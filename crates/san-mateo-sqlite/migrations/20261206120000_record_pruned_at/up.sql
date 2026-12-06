-- Version 2: the time when `prune_records` emptied the data of a record, in
-- microseconds.
ALTER TABLE sm_records ADD COLUMN pruned_at INTEGER;
