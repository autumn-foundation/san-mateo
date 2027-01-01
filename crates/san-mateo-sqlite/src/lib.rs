//! A SQLite store for San Mateo. It keeps all data in one file, so an app
//! can embed San Mateo with no database server.
//!
//! ```no_run
//! use std::sync::Arc;
//! use san_mateo_sqlite::SqliteStore;
//!
//! # async fn demo() -> san_mateo::Result<()> {
//! let store = SqliteStore::open("sanmateo.db")?;
//! store.migrate().await?;
//! let san = san_mateo::SanMateo::builder()
//!     .store(Arc::new(store))
//!     # .environment(san_mateo::EnvironmentConfig::new("dev", "sk"))
//!     # .key_ring(san_mateo::KeyRing::new("k1", [1; 32])?)
//!     .build()?;
//! # let _ = san;
//! # Ok(())
//! # }
//! ```
//!
//! # Connections
//!
//! [`SqliteStore::open`] keeps one connection for the life of the store.
//! Each operation runs on the blocking thread pool of tokio and holds the
//! connection from start to end. So the operations of one store run one
//! after the other.
//!
//! [`SqliteStore::with_connector`] gets a new connection from a factory of
//! the app for each operation, and drops it at the end. Use it when the app
//! owns the file and its pragmas, for example a replicated fleet file with
//! `wal_autocheckpoint = 0`. The reads of one store can then run at the
//! same time. The writes wait for each other in the store, not in SQLite.
//!
//! # Concurrency
//!
//! Each read is one statement, so it sees one snapshot. Each write that has
//! more than one statement runs in `BEGIN IMMEDIATE`. That takes the write
//! lock of the file at the start. So each operation is atomic, also when
//! operations run at the same time on different connections. A store waits
//! up to [`BUSY_TIMEOUT`] for the lock. [`SqliteStore::open`] puts the file
//! in WAL mode, so a read does not wait for a write. With
//! [`SqliteStore::with_connector`], the app sets the journal mode.
//!
//! # Format
//!
//! The tables are the tables of the Postgres store, with the `sm_` prefix.
//! A time is an integer count of microseconds since the Unix epoch, as in
//! Postgres. A UUID is hyphenated lower-case text, so text order is the
//! byte order that Postgres uses. A JSON value is text.
//!
//! # Features
//!
//! The default feature `store` holds [`SqliteStore`] on `rusqlite`. The
//! feature `exec` holds `DoStore`, the same store on another SQLite, such as
//! a Durable Object. It has no `rusqlite` and no Tokio. Without the two, the
//! crate holds only the schema ([`MIGRATIONS`]). ADR 0028 and ADR 0036.

pub mod schema;
pub use schema::{MIGRATIONS, full_migrations_sql};

#[cfg(feature = "exec")]
mod do_store;
#[cfg(feature = "exec")]
pub mod exec;
#[cfg(feature = "exec")]
pub use do_store::DoStore;

#[cfg(feature = "store")]
mod sqlite_store;
#[cfg(feature = "store")]
pub use sqlite_store::*;
