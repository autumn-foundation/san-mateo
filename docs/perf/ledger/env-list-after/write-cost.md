# The cost of `sm_connections_env_list`

## SQLite: page writes

Measured on a copy of the 8,000 fixture of the ledger bench (8,839
connections in `prod` and `dev`), in WAL mode with the automatic checkpoint
off. Each operation is its own transaction, as in `SqliteStore`. The
counter is the bytes that the operations add to the WAL file: one frame is
one page write (4,096 bytes + a 24-byte header). The script was a one-off
outside the repo (Python `sqlite3` 3.53.1). The new rows copy 200 random
rows with a new id and a `created_at` one to 200 seconds later, so each
insert goes to a random place in the index. A real new connection has the
time of now and goes to the end of the index, so this is the worst case.

| Operation (200 rows, 200 transactions) | Page writes without the index | with | Change |
|---|---:|---:|---:|
| Insert a connection | 1,631 | 1,806 | +10.7 % (+0.9 page per insert) |
| Refresh update (credentials) | 321 | 321 | +0.0 % |
| Delete a connection | 1,135 | 1,338 | +17.9 % (+1.0 page per delete) |

A refresh, a read time write and a metadata write do not change an indexed
column, so they write no index page.

Index size at 8,839 connections: 146 pages (584 KiB).

Migration on the copy: `CREATE INDEX` took 6.5 ms (wall clock, one run, for
information only). It runs in the migration transaction, which holds the
write lock of the file for that time. Reads go on in WAL mode.

## Postgres: reads and WAL

Postgres gets the same index, so that all stores have one schema. Its reads
do not change: the planner reads the table and sorts the 8,039 rows of
`prod` in memory (`Seq Scan`, quicksort, 438 buffers), and uses
`sm_connections_end_user` as a bitmap index for the 800 rows of `dev`
(`psql`, `EXPLAIN (ANALYZE, BUFFERS)` after `ANALYZE`, 8,000 fixture). The
`connections` workload of the bench stays at 669 to 671 buffers.

WAL of 200 inserts and one delete of the 200 rows, in one function call
after `CHECKPOINT` and a warm-up `UPDATE` of the source rows
(`pg_current_wal_insert_lsn()` difference), two rounds each:

| Operation | WAL bytes without the index | with | Change |
|---|---:|---:|---:|
| 200 inserts | 465,072 / 458,144 | 484,248 / 482,888 | +4.7 % (about 110 bytes per insert) |
| Delete of the 200 rows | 15,784 / 15,672 | 15,672 / 22,424 | no change (a delete writes no index entry) |

Index size at 8,839 connections: 60 pages (480 KiB).
