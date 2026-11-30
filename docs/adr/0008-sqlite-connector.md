# ADR 0008: A SQLite store that opens a connection for each operation

- Status: Accepted
- Date: 2026-11-30

## Context

ADR 0007 gives `SqliteStore` one connection for the life of the store. An
autumn-web fleet database that replicates its WAL has two rules: each
connection runs with `wal_autocheckpoint = 0`, and the replicator closes
last. A long-lived store connection breaks both rules. So an app cannot
keep its San Mateo tables in its replicated file.

## Decision

- `SqliteStore::with_connector(connect)` takes a factory
  `Fn() -> rusqlite::Result<Connection>`. The constructor opens no
  connection.
- Each operation, `migrate` too, calls `connect` on the tokio blocking pool.
  It drops the connection at the end of that task.
- The app sets the pragmas in `connect`, for example
  `wal_autocheckpoint = 0`. The store sets only the busy timeout and
  `foreign_keys = ON`. That pragma has no effect in a transaction, so the
  store refuses a connection that is in a transaction.
- The app calls `connect` only while it holds its fleet lease. So a store
  connection is never the last connection. Note: a connection holds the WAL
  open only after its first read. A replicator that has not read yet does
  not stop the last-close checkpoint.
- The crate re-exports `rusqlite`, so the app uses the same `Connection`
  type.
- `open` and `open_in_memory` do not change.

## Atomicity

There is no mutex in this mode, so the operations of one store can run at
the same time. That is safe: each write with more than one statement runs
in `BEGIN IMMEDIATE`, and each read is one statement. The concurrency tests
run on both kinds of store.

## Results

- Good: the store can live in a replicated fleet file. A host takeover
  keeps the tokens.
- Good: one change in `run`. The SQL does not change.
- Bad: each operation opens a connection and parses the schema.
- Bad: the public API names `rusqlite::Connection`. A `rusqlite` upgrade is
  a breaking change of this crate.
- Bad: a dropped future does not stop an operation that started. The app
  keeps its lease until the operation ends.
