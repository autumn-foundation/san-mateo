# Write cost of the SQLite sync state write

The measurement uses Python `sqlite3` (SQLite 3.53.1) on a copy of the
bench database at 8000 connections (`target/ledger/ledger.db` after
`cargo xtask ledger --store sqlite`). The copy is in WAL mode with
`wal_autocheckpoint=0`. The script empties the WAL
(`wal_checkpoint(TRUNCATE)`), then writes 200 stored sync states (the
first 200 by `connection, sync_name`) with a new `status` and `last_error`.
Page writes = WAL growth / (page size + 24).

| Write | Statements for each write | WAL bytes | Page writes |
|---|---|---|---|
| Before: `BEGIN IMMEDIATE`, `SELECT 1 FROM sm_connections`, `SELECT data FROM sm_sync_states`, upsert, `COMMIT` | 5 | 824,032 | 200 |
| After: one upsert, `INSERT ... SELECT ... WHERE EXISTS (...) ON CONFLICT ... DO UPDATE SET data = json_set(...)` | 1 | 824,032 | 200 |

The page writes do not change: one page for each write in both forms.

The stored text after the write is byte-identical in both forms for all
200 rows: `json_set` keeps the key order and the text of the values of
`excluded.data`.
