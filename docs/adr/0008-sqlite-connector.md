# ADR 0008: A SQLite store that opens a connection for each operation

- Status: Accepted
- Date: 2026-11-30

## Context

ADR 0007 gives `SqliteStore` one connection for the life of the store. An
autumn-web fleet database that replicates its WAL has two rules (autumn ADR
0019, section 5): each connection runs with `wal_autocheckpoint = 0`, and
the replicator closes last. A long-lived store connection breaks both
rules. So an app cannot keep its San Mateo tables in its replicated file.

## Decision

- `SqliteStore::with_connector(connect)` takes a factory
  `Fn() -> rusqlite::Result<Connection>`. The constructor opens no
  connection.
- Each operation, `migrate` too, calls `connect` on the tokio blocking pool.
  The store drops the connection at the end of the operation.
- The app sets the pragmas in `connect`, for example
  `wal_autocheckpoint = 0`. The store sets only the busy timeout and
  `foreign_keys = ON`. `PRAGMA foreign_keys` has no effect in a
  transaction, so the store refuses a connection that is in a transaction.
  It also refuses a connection with no database file, for example
  `:memory:`.
- The store sets `SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE` on each connection. So
  the close of a store connection never checkpoints, also when no
  replicator is open, for example at startup.
- The store does not set the journal mode. The app sets WAL mode.
- `connect` refuses a connection when the app has no fleet lease. While the
  app has the lease, the replicator holds the file open. Note: a connection
  holds the WAL open only after its first read. So the replicator must read
  the file once before the store opens a connection.
- `SqliteStore::wait_idle` waits until no operation runs. A dropped future
  does not stop an operation that has started. So the app calls
  `wait_idle` before it gives up its lease.
- The crate re-exports `rusqlite`, so the app uses the same `Connection`
  type.
- `open` and `open_in_memory` do not change.

## Atomicity and concurrency

There is no connection mutex in this mode. Each write with more than one
statement runs in `BEGIN IMMEDIATE`, and each read is one statement. So
each operation is atomic on its own connection. The concurrency tests run
on both kinds of store.

Reads run at the same time. Writes wait for each other on an async mutex of
the store, before they get a connection. Without it, many writers wait in
SQLite. SQLite does not queue them, and in a test some of 200 writes timed
out after 5 s. `BEGIN IMMEDIATE` still orders the writes of other stores
and processes.

## Results

- Good: the store can live in a replicated fleet file. A host takeover
  keeps the tokens.
- Good: the change is in `run`, `setup` and the two prepare functions. The
  SQL does not change.
- Bad: each operation opens a connection and parses the schema.
- Bad: the public API names `rusqlite::Connection`. A new major version of
  `rusqlite` is a breaking change of this crate.
