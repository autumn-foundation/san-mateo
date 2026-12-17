# Write cost of the removed statements (SQLite)

Tool: Python `sqlite3` on a copy of the 8000 fixture of `cargo xtask ledger`
(`ledger.db`), WAL mode, `wal_autocheckpoint=0`, WAL checkpointed and
truncated before the run.

1,000 calls of the old restore statement for records that are not pruned
(`UPDATE sm_records SET data = ?, pruned_at = NULL WHERE connection = ?
AND model = ? AND id = ? AND data = ''`), in one write transaction: the WAL
grows by **0 bytes**. The statement changes no row and writes no page.

So the change removes reads (VM steps) and statements only. It does not
change the page writes of a save. A pruned record gets the same write as
before.
