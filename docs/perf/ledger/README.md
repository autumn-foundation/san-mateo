# Ledger: database profiles

`cargo xtask ledger` writes these profiles. See `docs/xtask.md` and the
`ledger` bench in `crates/san-mateo-server/benches/ledger.rs`.

Each file is one store at one fixture size. A file has:

1. The fixture: `prod` connections for each integration (a Zipf share of 12
   integrations), the sync states, the paused and due syncs, and the
   connections with no end user.
2. The plans of the statements that the workloads repeat
   (`EXPLAIN QUERY PLAN` on SQLite, `EXPLAIN (ANALYZE, BUFFERS)` on
   Postgres).
3. For each workload: a digest of its result, the statement count, the total
   cost, the WAL bytes (Postgres only), and the top 10 statements by cost and
   by calls.

The cost unit is VM steps on SQLite (`SQLITE_STMTSTATUS_VM_STEP`) and shared
buffers (hit + read) on Postgres (`pg_stat_statements`). These counters do
not use the clock. The SQLite counts are the same on each run. The Postgres
buffer counts can change by about 0.2 % between runs.

The SQLite store of the bench is a `with_connector` store. So each store
operation opens a connection and runs `PRAGMA foreign_keys=1`: that
statement count is the count of store operations.

| Directory | Commit |
|---|---|
| `baseline/` | Before the batched sync state read. |
| `after/` | After `Store::list_integration_sync_states`: one read of the sync states of an integration in place of one read for each connection. |
| `scheduler-baseline/` | Before the change to the sync scheduler: it reads the integration two times and lists its connections one time for each auto-start sync. |
| `scheduler-after/` | After the change: the scheduler reads each integration and lists its connections one time in each environment, for all its auto-start syncs. |
| `proxy-baseline/` | Before the change to the read time: each proxy call and each connection read writes `last_fetched_at` (100 writes for 100 proxy calls). |
| `proxy-after/` | After the change: a read writes the read time only when the stored time is 60 seconds old or more (`policy::read_time_due`). 20 writes for 100 proxy calls. |
| `records-baseline/` | Before the change to the record batches on Postgres: two statements for each record of a save batch (read and lock, then write) and for each id of a delete batch. 4,922 statements for 40 batches. |
| `records-after/` | After the change: Postgres reads and locks the records of a batch in one statement, and writes them with one statement for each class of change. 462 statements for 40 batches. SQLite does not change. `postgres-8000-batch-read-plan.txt` is the plan of the batch read (`psql`, 100 ids). |
| `webhooks-baseline/` | Before the route table: each routed webhook reads all connections of the integration and checks the `installation_id` of each (SQLite: `SEARCH` by integration, `json_each` for each row; Postgres: `Bitmap Heap Scan` on `sm_connections_key`, 397 buffers at 8,000 connections). Adds the `webhooks` and `imports` workloads. |
| `webhooks-after/` | After the route table `sm_connection_routes` (ADR 0037), in both stores: the lookup reads the route index, then each connection by its primary key. 6 buffers for one webhook on Postgres at 8,000 connections; about 144 VM steps on SQLite at each size. `write-cost.md`: the WAL of the triggers. |
| `list-index-baseline/` | Before the index for the connection list of an integration: SQLite reads the rows of the integration with the key index, then sorts them in a temporary B-tree (`USE TEMP B-TREE FOR ORDER BY`), 63.6 % of the VM steps of the tick at 8000 connections. Postgres reads the full table (`Seq Scan`) and sorts. Profiled again on main after the route table (PR 76). |
| `list-index-after/` | After the SQLite index `sm_connections_list` (environment, provider_config_key, created_at, id): `SEARCH ... USING INDEX sm_connections_list`, no sort. The list statement does 50 % fewer VM steps and the tick 34 % fewer, at each size. Postgres gets the same index for one schema in all stores; its reads do not change and an insert writes more: `postgres-index.md`. `sqlite-write-cost.md` has the index size and the page writes of an insert and a delete. |
| `env-list-baseline/` | Before the index for the connection list of an environment (`GET /connections` with no filter): SQLite reads the rows with `sm_connections_end_user` (environment=?), then sorts them in a temporary B-tree (`USE TEMP B-TREE FOR ORDER BY`), 399,962 VM steps, 99.6 % of the `connections` workload at 8000 connections. Profiled on main after PR 80. |
| `env-list-after/` | After the index `sm_connections_env_list` (environment, created_at, id) in both stores: SQLite reads the list of an environment in index order (`SEARCH ... USING COVERING INDEX sm_connections_env_list`), no sort. The list statement does 50 % fewer VM steps at each size (399,962 to 199,985 at 8000). Postgres reads do not change. `write-cost.md` has the index size and the write cost of both stores. The bench now prints the plan of the environment list. |
| `pool-check-baseline/` | Before the change to the pool check (issue 91): `PgStore::connect` uses the diesel-async default `RecyclingMethod::Verified`, so the pool sends `SELECT 1` (`SELECT $1` in `pg_stat_statements`) before each store call. Postgres only. |
| `pool-check-after/` | After the change: `PgStore::connect` uses `RecyclingMethod::Fast` and a `pre_recycle` hook that sends the check query only to a connection idle for 30 seconds or more (`policy::pool_check_due`). No `SELECT $1` in the workloads. Statements at 8000: 3,742 to 2,346 (-37.3 %). Buffers do not change. |
| `sync-write-baseline/` | Before the change to the sync state write on Postgres: each write is four statements (`BEGIN`, `SELECT ... FOR KEY SHARE` on the connection row, the upsert, `COMMIT`). 784 of the 1,213 statements of the tick at 8000 connections. Profiled on main after PR 96. |
| `sync-write-after/` | After the change: a sync state write is the upsert only, one statement with no transaction. The foreign key refuses an unknown connection (`UnknownConnection`). Tick statements at 500/2000/8000: 121/285/1,213 to 77/161/623. No row lock on the connection for a change of a stored state. `write-cost.md`: the WAL of one write. |
| `record-restore-baseline/` | Before the change to the record save on SQLite: for each record that has the same data, the store sends `UPDATE ... AND data = ''` to put back pruned data. The update changes no row for a record that is not pruned. 1,200 of the 4,880 statements of the `records` workload (60 for each save batch; 10 records of each batch are pruned) and 22.5 % of its VM steps (26,925 of 119,405 at 8000), at each size. That is 14.0 % of all SQLite statements of the bench at 8000 (1,200 of 8,545). Profiled on main after PR 104. |
| `record-restore-after/` | After the change: the record read of the save also reads `data = ''` (as `record_states` of `PgStore` does), and the store sends the restore statement only for a pruned record. `records` workload at 500/2000/8000: statements 4,880 to 3,791/3,786/3,795 (-22 %), VM steps 119,345/119,270/119,405 to 107,488/107,314/107,628 (-9.9 %). The restore statement: 1,200 to 115 calls, 26,925 to 4,140 VM steps at 8000. The record read gets 4 more VM steps (40,200 to 51,208 for 2,400 reads). Same result and record state digests. `write-cost.md`: the removed statements wrote no page. The same change is in `DoStore`. |
| `record-read-baseline/` | Before the change to the record state read on SQLite: a save or delete batch reads the state of each record with its own `SELECT ... WHERE connection = ?1 AND model = ?2 AND id = ?3`. 2,400 of the 3,795 statements of the `records` workload (63.2 %) and 51,208 of its 107,628 VM steps (47.6 %) at 8000, at each size. Profiled on main after PR 111. The bench now checks one state read for each batch, in both stores: this baseline fails that check. |
| `record-read-after/` | After the change: `SqliteStore` and `DoStore` read the states of a batch with one statement (`json_each(?3) CROSS JOIN sm_records`: one primary key search for each id), as `record_states` of `PgStore` does. A batch with a repeated id still reads one record at a time. `records` workload at 500/2000/8000: statements 3,791/3,786/3,795 to 1,431/1,426/1,435 (-62 %), VM steps 107,488/107,314/107,628 to 97,968/97,794/98,108 (-8.8 %). The state reads: 2,400 to 40 statements, 51,208 to 41,688 VM steps at 8000. The writes do not change. Same result and record state digests. `plans.md`: the plans. |
| `scheduler-keys-baseline/` | Before the change to the connection list of the sync scheduler and the sync status: each reads the full rows of all connections of the integration (credentials, connection config, metadata, tags and more), but uses only the id and the connection id of most rows. The tick reads the full rows to find 98 due syncs in 13,716 sync states. SQLite at 8000: the 6 lists of the tick are 130,053 of 267,579 VM steps (48.6 %); the list of `GET /sync/status` is 64,463 of 148,622 (43.4 %). Together 194,516 of 799,966 VM steps of all workloads (24.3 %). Postgres: 1,320 of 14,573 buffers of the tick (9.1 %). The bench prints the count of lists that read full rows. Profiled on main after PR 114. |
| `scheduler-keys-after/` | After `Store::list_connection_keys` and `Store::get_connections`, in all stores: the scheduler and the sync status list only `id, connection_id` (`SEARCH ... USING INDEX sm_connections_list`, no sort). The scheduler then reads the full rows of the due connections in one statement for each environment (SQLite: `SCAN json_each`, then `SEARCH sm_connections USING INDEX sqlite_autoindex_sm_connections_1 (id=?)`; Postgres: `id = ANY($2)`). SQLite tick VM steps at 500/2000/8000: 17,480/66,435/267,579 to 11,522/42,426/171,674 (-34.1/-36.1/-35.8 %). The list statement at 8000: 130,053 to 31,272 (-76 %); the due-row read: 2 statements, 2,866 VM steps. `GET /sync/status` at 500/2000/8000: 9,392/37,212/148,622 to 6,343/24,966/99,640 (-32.5/-32.9/-33.0 %). Tick statements +4 or +5 (the due-row reads). Postgres tick buffers do not change beyond run noise (the list still reads the heap for `connection_id`: 1,320 to 1,336 at 8000; the sync state join moves by a few percent between runs), statements 623 to 625. Same result digests in all workloads at all sizes. No schema change, no write. |
