### Changed

- **The sync status makes no JSON value for each state, and the scheduler
  asks each sync for its description one time.** `GET /sync/status` writes
  each item from its state. The reply keeps its bytes. The scheduler and
  the status called `SyncFunction::spec` again for each connection; now the
  search for due syncs and the status read call it a fixed number of times
  for each sync. `cargo xtask bench sync_schedule` (one tick and one status
  read for 500 connections with three syncs): instructions -65.8 %, heap
  blocks -85.1 %, heap bytes -41.0 % (`docs/perf/sync_schedule/README.md`).
