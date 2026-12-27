# Migration and write cost of `refreshable` on Postgres

Measured with `psql` on the fixture of the `ledger` bench at 8,000 `prod`
connections (9,799 rows), and on 21 copies of its rows (205,779 rows).

| Item | 9,799 rows | 205,779 rows |
|---|---|---|
| `ADD COLUMN` (no table rewrite: the file node is the same) | 1.0 ms | 1.2 ms |
| `CREATE INDEX sm_connections_expiry` | 6.3 ms | 106 ms |

The times are from one run on a shared machine: use them only as an order
of size. The migration holds an `ACCESS EXCLUSIVE` lock on
`sm_connections` until it commits, so reads and writes of connections wait
for that time.

| Item | Value |
|---|---|
| Size of `sm_connections_expiry` after `REINDEX`, before | 270,336 bytes |
| The same, after the sweep marked 800 rows | 237,568 bytes |
| WAL to mark 800 rows, one time after the upgrade | 714,528 bytes (893 for each row) |

An insert or a refresh writes the same count of index entries as before,
or one less for a row that is not refreshable.
