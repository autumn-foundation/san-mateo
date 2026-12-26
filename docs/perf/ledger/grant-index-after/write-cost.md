# The cost of `sm_grants_end_user`

Measured on the 8,000 fixture of the ledger bench (25,967 grants in the
SQLite file, 25,467 in `prod` on Postgres). The scripts were one-offs
outside the repo.

## SQLite: page writes

500 operations, each its own transaction, in WAL mode with the automatic
checkpoint off (Python `sqlite3`). The counter is the bytes that the
operations add to the WAL file: one frame is one page write.

| Operation | Pages without the index | with | Change |
|---|---:|---:|---:|
| Insert a grant | 5.12 | 6.60 | +29 % (+1.5 pages) |
| Charge a call (`uses + 1`, `last_used_at`) | 1.19 | 1.16 | no change |

Index size: 471 pages. A charge changes no indexed column.

## Postgres: WAL

`pg_current_wal_insert_lsn()` difference in `psql`, three rounds each, after
`CHECKPOINT` and a warm-up. A round is 1,000 inserts and 500 charges.

| Operation | WAL bytes without the index | with | Change (median) |
|---|---:|---:|---:|
| Insert a grant | 753 / 701 / 704 | 903 / 812 / 823 | +17 % |
| Charge a call | 2,352 / 2,346 / 2,354 | 2,449 / 2,440 / 2,522 | +4 % |

A charge changes no indexed column, so a heap-only update writes no index
entry. An update that finds no free space in its page is not heap-only: it
writes an entry in each index. The likely source of the 4 % is these
updates.

Index size: 1.7 MB, for a table of 15.5 MB after the rounds.

## The migration

`CREATE INDEX` on the same data. The times are wall clock, one run, for
information only.

| Store | Time | Lock |
|---|---:|---|
| SQLite | 30 ms | The write lock of the file. Reads go on in WAL mode. |
| Postgres | 143 ms | `ShareLock` on `sm_grants`: reads go on, writes to the grants (new grants, call charges) wait. |
