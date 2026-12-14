# SQLite: the write cost of `sm_connections_list`

Measured on a copy of the 8,000 fixture of the ledger bench (8,799
connections in `prod` and `dev`), in WAL mode with the automatic checkpoint
off. Each operation is its own transaction, as in `SqliteStore`. The
counter is the bytes that the operations add to the WAL file: one frame is
one page write (4,096 bytes + a 24-byte header). The script was a one-off
outside the repo (Python `sqlite3`).

| Operation (200 rows, 200 transactions) | Page writes without the index | with | Change |
|---|---:|---:|---:|
| Insert a connection (12 integrations) | 1,046 | 1,343 | +28.4 % (+1.5 pages per insert) |
| Refresh update (credentials, expiry, refresh time) | 548 | 548 | +0.0 % |
| Delete a connection | 1,075 | 1,278 | +18.9 % (+1.0 page per delete) |

A refresh, a read time write and a metadata write do not change an indexed
column, so they write no index page. Only a new connection and a deleted
connection write to the index.

Index size at 8,799 connections: 144 pages (576 KiB).

Migration on the copy: `CREATE INDEX` took 9.3 ms (wall clock, one run,
for information only). It runs in the migration transaction, which holds
the write lock of the file for that time. Reads go on in WAL mode.
