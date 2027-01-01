# The write cost of a pause of the syncs of an integration

The fixtures of the profiles in this directory: the largest integration has
561/2,196/8,814 sync states at 500/2,000/8,000 `prod` connections. Each row
of the tables changes `paused` of all these states one time.

## Postgres: the rows of a statement must be far from each other

Postgres reuses the space of an old row version only after its transaction
ends. About 17 sync states fit in a page, and the states of connections that
are near each other in the list are in the same page. A statement that
changes all of them finds no space in the page. Each new version then goes to
another page, and each index gets a new entry: the update is not a HOT
update.

`psql`, `full_page_writes = off`, no other work. The table is written again in
the order of the connection list, then a pause and a start run. The numbers
are the start (the second run). "Buffers" are the hits on `sm_sync_states` and
its index. "Pages" is the size of the table after the two runs.

| Size | Form | Statements | Buffers | WAL bytes | HOT updates | Pages |
|---|---|---|---|---|---|---|
| 500 | One row (before) | 561 | 3,436 | 129,056 | 557 | 57 |
| 500 | 1,000 rows, in order | 1 | 6,517 | 365,584 | 0 | 111 |
| 500 | 50 rows, in order | 12 | 5,945 | 310,696 | 110 | 103 |
| 500 | 50 rows, far from each other (after) | 12 | 3,698 | 127,600 | 506 | 61 |
| 2000 | One row (before) | 2,196 | 13,455 | 507,248 | 2,178 | 224 |
| 2000 | 1,000 rows, in order | 3 | 25,282 | 1,412,272 | 41 | 435 |
| 2000 | 50 rows, in order | 44 | 23,507 | 1,246,592 | 369 | 412 |
| 2000 | 50 rows, far from each other (after) | 44 | 14,243 | 480,376 | 2,024 | 234 |
| 8000 | One row (before) | 8,814 | 53,933 | 2,321,144 | 8,758 | 899 |
| 8000 | 1,000 rows, in order | 9 | 101,512 | 5,711,592 | 152 | 1,749 |
| 8000 | 50 rows, in order | 177 | 94,772 | 5,092,272 | 1,525 | 1,651 |
| 8000 | 50 rows, far from each other (after) | 177 | 56,226 | 1,996,976 | 8,255 | 928 |

The two forms "in order" are not included. They send few statements, but they
double the WAL and the table. The sync scheduler reads that table in each
tick, so it would pay for the pause until a vacuum and long after it.

Each statement is one commit: 8,814 commits become 177.

## SQLite: many rows in one statement

A commit writes each changed page one time, so more rows in a commit is
less work. The Python `sqlite3` module (3.55.0) on a copy of the database of
the bench, WAL mode, `wal_autocheckpoint = 0`: the growth of the WAL file in
pages. The table is the same after each form, byte for byte.

| Size | One row (before) | 1,000 rows (after) |
|---|---|---|
| 500 | 561 | 85 |
| 2000 | 2,196 | 326 |
| 8000 | 8,814 | 1,332 |

The plan of the statement. SQLite looks for a connection that does not exist
one time, not for each row:

```
SCAN j VIRTUAL TABLE INDEX 1:
SCALAR SUBQUERY 1
SCAN k VIRTUAL TABLE INDEX 1:
SEARCH sm_connections USING COVERING INDEX sqlite_autoindex_sm_connections_1 (id=?) LEFT-JOIN
```
