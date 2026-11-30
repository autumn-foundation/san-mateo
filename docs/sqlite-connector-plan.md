# Plan: SQLite store with a connection factory

## 1. Problem

`SqliteStore::open` keeps one connection for the life of the store. A
replicated autumn-web fleet database has two rules (autumn ADR 0019,
section 5):

- Each connection runs with `wal_autocheckpoint = 0`. Only the replicator
  checkpoints.
- The replicator closes last. So the last-connection checkpoint of SQLite
  never folds a frame into the file before the replicator ships it.

A long-lived store connection breaks both rules. So littleguy keeps its
OAuth tokens in a separate file, and a host takeover loses them.

## 2. Facts (white hat)

- Each `Store` method of `SqliteStore` goes through one private function,
  `run`.
- Each write with more than one statement runs in `BEGIN IMMEDIATE`. Each
  read is one statement. So no operation needs the mutex for atomicity.
  Two stores on one file already pass the concurrency tests.
- SQLite runs a checkpoint when a commit makes the WAL longer than
  `wal_autocheckpoint` pages (default 1000). `0` stops this.
- SQLite also runs a checkpoint when the last connection to a file closes.
  `wal_autocheckpoint = 0` does not stop this.
- `PRAGMA foreign_keys` and the busy timeout apply to one connection only.
  `PRAGMA foreign_keys` has no effect inside a transaction.
- `rusqlite::Connection::open` sets a busy timeout of 5 s.

## 3. Brainstorming

| Idea | Decision |
|---|---|
| A constructor that takes a closure `Fn() -> rusqlite::Result<Connection>` | Yes. `SqliteStore::with_connector`. |
| Take `Arc<dyn Fn ..>` | No. A generic `impl Fn` is easier to call. The store keeps it in an `Arc`. |
| Return `Result<Self>` | No. The constructor opens no connection, so it cannot fail. The first error comes from `migrate`. |
| A pool (r2d2, deadpool) | No. A pool keeps connections open between operations. |
| The store sets `wal_autocheckpoint = 0` | No. The app owns all pragmas of the file. |
| The store sets `journal_mode = WAL` on each connection | No. The app owns it. The fleet file is already in WAL mode. |
| Re-export `rusqlite` | Yes. The app then builds the same `Connection` type. |
| One enum for the two sources of a connection | Yes. `run` is the only place that changes. |
| Count factory calls in a test | Yes. One call for each operation. |
| A "replicator" connection in the tests | Yes. It holds the file open, as the fleet does. |

## 4. Reverse brainstorming (how to make it fail)

| How to break it | Guard |
|---|---|
| The store keeps a connection after an operation. Its close is then the last close, which checkpoints. | `run` drops the connection at the end of the blocking task. A test closes the replicator and sees the WAL go: no store connection was open. |
| The store runs a checkpoint, or sets a checkpoint pragma. | The store sets only `foreign_keys` and the busy timeout. A test writes more than 1000 pages and sees the main file stay the same. A control test with the default pragma sees it change. |
| The factory gives a connection in an open transaction, so `foreign_keys = ON` has no effect. | The store refuses a connection that is not in autocommit mode. |
| The replicator has opened the file but has not read it. It does not hold the WAL open, so a store close is the last close. | Found by a test. The docs tell the app. |
| The factory sets a busy timeout of 0. | The store sets `BUSY_TIMEOUT` after the factory. A test holds the write lock and sees the store wait. |
| The factory fails or panics. | The operation gives `Error::Store`. Tests for both. |
| The factory blocks, for example to wait for a lease. | The factory runs on the blocking pool, not on an async worker. A test checks the thread. |
| No mutex, so operations of one store run at the same time. | The concurrency tests run on both kinds of store. A test sees two reads run at the same time. |
| Many writers wait in SQLite, which does not queue them. Some time out. | Found by review: 29 of 200 writes failed. Writes wait on an async mutex of the store. A test sends 200 writes at once. |
| No replicator is open, for example at startup. A store connection closes last and checkpoints. | Found by review. The store sets `SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE`. A test writes with no replicator. |
| The factory opens `:memory:`. Each operation sees a new, empty database. | The store refuses a connection with no database file. A test. |
| The app links a second rusqlite. | `pub use rusqlite`. |
| A dropped future does not stop a started operation. The app gives up its lease too early. | Found by review. `wait_idle` waits for all operations. A test drops a future in the middle of an operation. |
| The store changes a pragma of the app, or the journal mode. | A temporary trigger in a test reads the pragmas at each insert. A test keeps a file in `delete` mode. |

## 5. Six thinking hats

- White: see section 2.
- Red: a host takeover that loses a Google connection feels like data loss
  to the user. The fix must be safe by default.
- Black: each operation opens a file and parses the schema. That costs
  more than one shared connection. The public API now names a `rusqlite`
  type.
- Yellow: the tokens join the replicated file. A takeover keeps them. `open`
  and `open_in_memory` do not change.
- Green: the factory can check the fleet lease and refuse a connection
  with an error. The docs show this.
- Blue: write the plan and ADR 0008. Then red tests, green code, refactor,
  review, evidence.

## 6. Design

```mermaid
flowchart LR
    op[Store method] --> run
    run -->|open, open_in_memory| shared[One connection behind a mutex]
    shared --> sql
    run -->|with_connector| w[writes: wait on the store mutex]
    w --> f[connect on the blocking pool]
    f --> prep[check autocommit and file, busy timeout, foreign_keys ON, no checkpoint on close]
    prep --> sql[SQL of the operation]
    sql --> drop[drop the connection]
```

See [ADR 0008](adr/0008-sqlite-connector.md).

## 7. Acceptance criteria

| AC | Text |
|---|---|
| SC1 | `SqliteStore::with_connector` makes a store from a factory. It opens no connection. |
| SC2 | Each operation gets one new connection from the factory, on the blocking pool, and drops it at the end. |
| SC3 | `migrate` runs through the factory. |
| SC4 | The store turns on `foreign_keys` and sets the busy timeout on each connection. It does not change other pragmas. |
| SC5 | `store::conformance::run_all` passes on a factory store. |
| SC6 | A test shows that the store never checkpoints a WAL file whose connections have `wal_autocheckpoint = 0`. |
| SC7 | A factory error or panic gives `Error::Store`. |
| SC8 | The concurrency tests pass on a factory store. |
| SC9 | Docs: crate docs, README, ADR 0008, CLAUDE.md. |
| SC10 | `wait_idle` waits for each operation, also one whose future was dropped. |

Evidence: [ac-evidence.md](ac-evidence.md), section "SQLite connector".

## 8. Out of scope

- A connection pool.
- The journal mode and other pragmas of the app.
