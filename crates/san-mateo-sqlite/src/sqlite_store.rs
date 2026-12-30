//! [`SqliteStore`]: the store on `rusqlite` (feature `store`). It opens and
//! holds the connections. The statements are in the body, `store.rs`.

use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use chrono::{DateTime, Utc};
use rusqlite::config::DbConfig;
use rusqlite::{Connection, Transaction, TransactionBehavior};
use san_mateo::Result;

/// The `rusqlite` crate that this crate uses. Make the connections for
/// [`SqliteStore::with_connector`] with it. A new major version of
/// `rusqlite` is a breaking change of this crate.
pub use rusqlite;
// The names that the body of the store reads from its parent module.
use SqliteStore as Db;
use rusqlite as sql;

/// The body of the store. `do_store.rs` compiles the same file.
#[path = "store.rs"]
#[allow(
    clippy::duplicate_mod,
    reason = "one body for the two stores on SQLite (ADR 0036)"
)]
mod body;

use body::db;

mod read_only;

/// The longest wait for the write lock of the file.
pub const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// A San Mateo store in SQLite.
///
/// A clone shares the connection, or the factory, of the original.
#[derive(Clone)]
pub struct SqliteStore {
    source: Source,
    /// Each operation holds a read guard until its connection is free. See
    /// [`SqliteStore::wait_idle`].
    busy: Arc<tokio::sync::RwLock<()>>,
}

/// A factory of connections. See [`SqliteStore::with_connector`].
type Connector = Arc<dyn Fn() -> rusqlite::Result<Connection> + Send + Sync>;

/// Where an operation gets its connection.
#[derive(Clone)]
enum Source {
    /// One connection for the life of the store.
    Shared(Arc<Mutex<Connection>>),
    /// A new connection for each operation.
    Connector {
        connect: Connector,
        /// Lets one write at a time wait for the file lock. Without it, many
        /// writers wait in SQLite, which does not queue them, and some time
        /// out.
        writer: Arc<tokio::sync::Mutex<()>>,
    },
}

/// What an operation does to the file.
#[derive(Clone, Copy)]
enum Access {
    /// One `SELECT` statement.
    Read,
    /// Any other operation.
    Write,
}

impl std::fmt::Debug for SqliteStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let source = match self.source {
            Source::Shared(_) => "shared",
            Source::Connector { .. } => "connector",
        };
        f.debug_struct("SqliteStore")
            .field("source", &source)
            .finish_non_exhaustive()
    }
}

/// Returns a time as microseconds since the Unix epoch.
const fn us(t: DateTime<Utc>) -> i64 {
    t.timestamp_micros()
}

/// Sets the busy timeout and turns on foreign keys. SQLite keeps both for
/// one connection only, so the store calls this on each connection. It
/// refuses a connection that is in a transaction.
fn prepare(c: &Connection) -> Result<()> {
    // `PRAGMA foreign_keys` has no effect in a transaction.
    if !c.is_autocommit() {
        return Err(db("the connection is in a transaction"));
    }
    c.busy_timeout(BUSY_TIMEOUT).map_err(db)?;
    c.pragma_update(None, "foreign_keys", true).map_err(db)
}

/// Runs [`prepare`] on a connection from the factory of the app. Also stops
/// the checkpoint that SQLite runs when the last connection closes. So a
/// store connection never folds the WAL into the file.
fn prepare_connected(c: &Connection) -> Result<()> {
    // Each connection to `:memory:` or to a temporary file is a new, empty
    // database.
    if c.path().is_none_or(str::is_empty) {
        return Err(db("the connection has no database file"));
    }
    prepare(c)?;
    c.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
        .map_err(db)?;
    Ok(())
}

/// Opens a transaction that takes the write lock at the start.
fn write_tx(c: &mut Connection) -> rusqlite::Result<Transaction<'_>> {
    c.transaction_with_behavior(TransactionBehavior::Immediate)
}

impl SqliteStore {
    /// Opens or makes the database file at `path`. Call
    /// [`SqliteStore::migrate`] before the first use.
    ///
    /// # Errors
    ///
    /// [`san_mateo::Error::Store`] when SQLite cannot open the file, for
    /// example because its directory does not exist.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let conn = Connection::open(path).map_err(db)?;
        Self::setup(conn, true)
    }

    /// Makes a database in memory. Data is lost when the last clone of the
    /// store drops. Use it for tests.
    ///
    /// # Errors
    ///
    /// [`san_mateo::Error::Store`] when SQLite fails.
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().map_err(db)?;
        Self::setup(conn, false)
    }

    /// Makes a store that gets a new connection from `connect` for each
    /// operation, [`SqliteStore::migrate`] too. It drops the connection at
    /// the end of the operation. This call opens no connection.
    ///
    /// Use it when the app owns the database file, for example a replicated
    /// fleet file. The app sets the pragmas in `connect`, for example
    /// `wal_autocheckpoint = 0`. After `connect`, the store does these steps
    /// on each connection:
    ///
    /// - It refuses a connection that is in a transaction or that has no
    ///   database file, for example `:memory:`.
    /// - It sets the busy timeout to [`BUSY_TIMEOUT`]. This replaces the
    ///   busy timeout or busy handler from `connect`.
    /// - It turns on `foreign_keys`.
    /// - It sets `SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE`. So the close of a store
    ///   connection never checkpoints, also when it is the last connection.
    ///
    /// The store does not change the journal mode and does not start a
    /// checkpoint. With the default `wal_autocheckpoint`, SQLite still
    /// checkpoints after a commit.
    ///
    /// `connect` runs on the blocking thread pool of tokio. It can refuse a
    /// connection with an error, for example when the app has no lease. The
    /// operation then gives [`san_mateo::Error::Store`] with the text of
    /// that error, so do not put a secret in it. The caller can retry a
    /// store error.
    ///
    /// Reads run at the same time, on different connections. Writes wait
    /// for each other in the store. A dropped future does not stop an
    /// operation that has started. Use [`SqliteStore::wait_idle`] before the
    /// app gives up its lease.
    ///
    /// To use a factory `f` of type `Arc<dyn Fn() -> ..>`, give
    /// `move || f()`.
    ///
    /// ```no_run
    /// use san_mateo_sqlite::SqliteStore;
    /// use san_mateo_sqlite::rusqlite::Connection;
    ///
    /// # async fn demo() -> san_mateo::Result<()> {
    /// let store = SqliteStore::with_connector(|| {
    ///     let c = Connection::open("fleet.db")?;
    ///     c.pragma_update(None, "wal_autocheckpoint", 0)?;
    ///     Ok(c)
    /// });
    /// store.migrate().await?;
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn with_connector(
        connect: impl Fn() -> rusqlite::Result<Connection> + Send + Sync + 'static,
    ) -> Self {
        Self {
            source: Source::Connector {
                connect: Arc::new(connect),
                writer: Arc::default(),
            },
            busy: Arc::default(),
        }
    }

    /// Waits until no operation of this store, or of a clone, runs. This
    /// includes an operation whose future was dropped: it still runs to its
    /// end on the blocking pool. When this returns, the store holds no
    /// connection from [`SqliteStore::with_connector`].
    ///
    /// Call it before the app gives up its fleet lease. It does not stop new
    /// operations, so stop them first, for example with a factory that
    /// refuses.
    pub async fn wait_idle(&self) {
        drop(self.busy.write().await);
    }

    fn setup(conn: Connection, wal: bool) -> Result<Self> {
        prepare(&conn)?;
        if wal {
            let mode: String = conn
                .pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get(0))
                .map_err(db)?;
            if !mode.eq_ignore_ascii_case("wal") {
                return Err(db(format!("the journal mode is {mode}, not wal")));
            }
        }
        Ok(Self {
            source: Source::Shared(Arc::new(Mutex::new(conn))),
            busy: Arc::default(),
        })
    }

    /// Runs `f`, one `SELECT` statement, with a connection.
    async fn read<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> rusqlite::Result<T> + Send + 'static,
    {
        self.run(Access::Read, f).await
    }

    /// Runs `f`, which can write, with a connection.
    async fn write<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> rusqlite::Result<T> + Send + 'static,
    {
        self.run(Access::Write, f).await
    }

    /// Runs `f` with a connection, on the blocking thread pool.
    async fn run<T, F>(&self, access: Access, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> rusqlite::Result<T> + Send + 'static,
    {
        let busy = Arc::clone(&self.busy).read_owned().await;
        let writer = match (&self.source, access) {
            (Source::Connector { writer, .. }, Access::Write) => {
                Some(Arc::clone(writer).lock_owned().await)
            }
            _ => None,
        };
        let source = self.source.clone();
        tokio::task::spawn_blocking(move || {
            // The guards drop last, after the connection.
            let _guards = (busy, writer);
            match source {
                Source::Shared(conn) => {
                    // A panic in `f` drops its transaction, which rolls back.
                    // So the connection is still good after a poison.
                    let mut c = conn.lock().unwrap_or_else(PoisonError::into_inner);
                    f(&mut c).map_err(db)
                }
                Source::Connector { connect, .. } => {
                    let mut c = connect().map_err(db)?;
                    prepare_connected(&c)?;
                    f(&mut c).map_err(db)
                    // `c` drops here, before the guards.
                }
            }
        })
        .await
        .map_err(db)?
    }

    /// Returns `true` when [`SqliteStore::migrate`] ran on the database, also
    /// when it ran in an older version. `false` means that the database has
    /// no San Mateo tables. It writes nothing.
    ///
    /// # Errors
    ///
    /// [`san_mateo::Error::Store`] when SQLite cannot read the file.
    pub async fn is_migrated(&self) -> Result<bool> {
        self.read(|c| {
            c.query_row(
                "SELECT EXISTS (SELECT 1 FROM sqlite_schema \
                 WHERE type = 'table' AND name = 'sm_schema_migrations')",
                [],
                |r| r.get(0),
            )
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use san_mateo::Error;
    use san_mateo::records::{Cursor, RecordQuery};
    use san_mateo::store::ConnectionFilter;
    use uuid::Uuid;

    use super::body::{
        CONNECTION_COLUMNS, connection_list_sql, end_user_grants_sql, grants_by_id_sql,
        record_list_sql, rows, time_of,
    };
    use super::*;
    use crate::schema::{MIGRATIONS, full_migrations_sql};

    #[test]
    fn migrations_are_ordered_and_embedded() {
        assert!(!MIGRATIONS.is_empty());
        for w in MIGRATIONS.windows(2) {
            assert!(w[0].0 < w[1].0);
        }
        let sql = full_migrations_sql();
        for table in [
            "sm_integrations",
            "sm_connections",
            "sm_leases",
            "sm_connect_sessions",
            "sm_oauth_sessions",
            "sm_records",
            "sm_sync_states",
        ] {
            assert!(
                sql.contains(&format!("CREATE TABLE IF NOT EXISTS {table}")),
                "{table}"
            );
        }
    }

    /// The webhook routing lookup reads the route table through its index,
    /// then each connection by its primary key: no scan of the integration.
    #[test]
    fn the_config_lookup_reads_the_route_index() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(&full_migrations_sql()).unwrap();
        let filter = ConnectionFilter {
            provider_config_key: Some("hooks".to_owned()),
            connection_config: Some(("installation_id".to_owned(), "42".to_owned())),
            ..ConnectionFilter::default()
        };
        let (sql, args) = connection_list_sql("prod", &filter);
        let plan: Vec<String> = c
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap()
            .query_map(rusqlite::params_from_iter(args), |r| r.get(3))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        let text = plan.join("\n");
        assert!(
            text.contains(
                "SEARCH r USING COVERING INDEX sm_connection_routes_lookup (key=? AND value=?)"
            ) || text
                .contains("SEARCH r USING INDEX sm_connection_routes_lookup (key=? AND value=?)"),
            "{text}"
        );
        assert!(
            text.contains(
                "SEARCH sm_connections USING INDEX sqlite_autoindex_sm_connections_1 (id=?)"
            ),
            "{text}"
        );
        assert!(!text.contains("SCAN sm_connections"), "{text}");
    }

    /// The connections of an end user (the grant calls, `GET /grant` and
    /// `GET /connections?endUserId=`) come from `sm_connections_end_user`:
    /// a few rows. The list indexes give the order of the list, but they
    /// read each connection of the integration or of the environment.
    #[test]
    fn the_end_user_lookup_reads_the_end_user_index() {
        for key in [None, Some("crm".to_owned())] {
            let filter = ConnectionFilter {
                provider_config_key: key,
                end_user_id: Some("user-1".to_owned()),
                ..ConnectionFilter::default()
            };
            let text = list_plan(&filter).join("\n");
            assert!(
                text.contains(
                    "SEARCH sm_connections USING INDEX sm_connections_end_user \
                     (environment=? AND end_user_id=?)"
                ),
                "{text}"
            );
        }
        // A connection id with its integration is one row of the unique key.
        let filter = ConnectionFilter {
            provider_config_key: Some("crm".to_owned()),
            connection_id: Some("acct-1".to_owned()),
            end_user_id: Some("user-1".to_owned()),
            ..ConnectionFilter::default()
        };
        let text = list_plan(&filter).join("\n");
        assert!(
            text.contains(
                "SEARCH sm_connections USING INDEX sqlite_autoindex_sm_connections_2 \
                 (environment=? AND provider_config_key=? AND connection_id=?)"
            ),
            "{text}"
        );
    }

    #[test]
    fn records_and_sync_states_cascade_from_connections() {
        let sql = full_migrations_sql();
        for table in ["sm_records", "sm_sync_states", "sm_connection_routes"] {
            let at = sql
                .find(&format!("CREATE TABLE IF NOT EXISTS {table}"))
                .unwrap();
            let end = at + sql[at..].find(';').unwrap();
            assert!(
                sql[at..end].contains("REFERENCES sm_connections (id) ON DELETE CASCADE"),
                "{table}"
            );
        }
    }

    #[test]
    fn each_change_parameter_is_its_column() {
        let columns: Vec<&str> = CONNECTION_COLUMNS.split(", ").collect();
        assert_eq!(columns.len(), 22);
        for (column, n) in rows::CHANGE_COLUMNS {
            assert_eq!(columns[usize::from(n) - 1], column);
        }
        for (n, column) in [
            (1, "id"),
            (14, "created_at"),
            (16, "last_fetched_at"),
            (21, "version"),
        ] {
            assert_eq!(columns[n - 1], column);
        }
    }

    /// The `EXPLAIN QUERY PLAN` lines of the connection list SQL of `filter`.
    fn list_plan(filter: &ConnectionFilter) -> Vec<String> {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(&full_migrations_sql()).unwrap();
        let (sql, args) = connection_list_sql("prod", filter);
        let mut stmt = c.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        stmt.query_map(rusqlite::params_from_iter(args), |r| r.get::<_, String>(3))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    }

    #[test]
    fn the_connection_list_of_an_integration_reads_the_index_order() {
        let plan = list_plan(&ConnectionFilter {
            provider_config_key: Some("crm".into()),
            ..ConnectionFilter::default()
        });
        assert!(
            plan.iter()
                .any(|l| l.contains("USING INDEX sm_connections_list")),
            "{plan:?}"
        );
        assert!(!plan.iter().any(|l| l.contains("TEMP B-TREE")), "{plan:?}");
    }

    #[test]
    fn the_connection_list_of_an_environment_reads_the_index_order() {
        let plan = list_plan(&ConnectionFilter::default());
        assert!(
            plan.iter()
                .any(|l| l.contains("USING INDEX sm_connections_env_list")),
            "{plan:?}"
        );
        assert!(!plan.iter().any(|l| l.contains("TEMP B-TREE")), "{plan:?}");
    }

    /// Each page of `GET /records` starts at its cursor in the index. A
    /// search with only `connection=? AND model=?` reads all rows before
    /// the cursor again for each page.
    #[test]
    fn a_page_of_records_starts_at_its_cursor() {
        let cursor = Some(Cursor {
            updated_at_us: 5,
            id: Uuid::nil(),
        });
        for (cursor, modified_after_us, bound) in [
            (None, None, ""),
            (cursor, None, " AND (updated_at,id)>(?,?)"),
            // The later start of the two is the bound.
            (cursor, Some(5), " AND (updated_at,id)>(?,?)"),
            (cursor, Some(6), " AND updated_at>?"),
            (None, Some(6), " AND updated_at>?"),
        ] {
            let query = RecordQuery {
                model: "m".to_owned(),
                cursor,
                modified_after_us,
                limit: 100,
                ..RecordQuery::default()
            };
            let c = Connection::open_in_memory().unwrap();
            c.execute_batch(&full_migrations_sql()).unwrap();
            let (sql, args) = record_list_sql(Uuid::nil(), &query);
            let plan: Vec<String> = c
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap()
                .query_map(
                    rusqlite::params_from_iter(
                        args.iter().map(|a| a.as_ref() as &dyn rusqlite::ToSql),
                    ),
                    |r| r.get(3),
                )
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            assert_eq!(
                plan,
                [format!(
                    "SEARCH sm_records USING INDEX sm_records_cursor \
                     (connection=? AND model=?{bound})"
                )],
                "{modified_after_us:?}"
            );
        }
    }

    /// The grants of an end user come from their own index, in the order of
    /// the list: no read of the other grants of the environment, no sort.
    #[test]
    fn the_grant_list_of_an_end_user_reads_its_index() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(&full_migrations_sql()).unwrap();
        let plan: Vec<String> = c
            .prepare(&format!("EXPLAIN QUERY PLAN {}", end_user_grants_sql()))
            .unwrap()
            .query_map(["prod", "user-1"], |r| r.get(3))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            plan,
            ["SEARCH sm_grants USING INDEX sm_grants_end_user (environment=? AND end_user_id=?)"]
        );
    }

    /// A read of grants by id reads the ids first, then each grant with the
    /// primary key: no read of the other grants of the environment.
    #[test]
    fn the_grants_by_id_read_the_primary_key() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(&full_migrations_sql()).unwrap();
        let plan: Vec<String> = c
            .prepare(&format!("EXPLAIN QUERY PLAN {}", grants_by_id_sql()))
            .unwrap()
            .query_map(["prod", "[]"], |r| r.get(3))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            plan,
            [
                "SCAN json_each VIRTUAL TABLE INDEX 1:",
                "SEARCH sm_grants USING INDEX sqlite_autoindex_sm_grants_1 (id=?)",
            ]
        );
    }

    #[test]
    fn uuid_text_order_is_byte_order() {
        let mut ids: Vec<Uuid> = (0..64).map(|_| Uuid::new_v4()).collect();
        ids.push(Uuid::nil());
        ids.push(Uuid::max());
        let mut by_bytes = ids.clone();
        by_bytes.sort_unstable();
        let mut by_text = ids;
        by_text.sort_unstable_by_key(Uuid::to_string);
        assert_eq!(by_bytes, by_text);
    }

    #[test]
    fn a_time_out_of_range_is_an_error() {
        assert!(time_of(0, i64::MAX).is_err());
        assert!(time_of(0, 0).is_ok());
    }

    #[test]
    fn prepare_sets_the_busy_timeout_and_foreign_keys() {
        let c = Connection::open_in_memory().unwrap();
        c.busy_timeout(Duration::ZERO).unwrap();
        c.pragma_update(None, "foreign_keys", false).unwrap();
        prepare(&c).unwrap();
        let ms: i64 = c
            .pragma_query_value(None, "busy_timeout", |r| r.get(0))
            .unwrap();
        assert_eq!(u128::try_from(ms).unwrap(), BUSY_TIMEOUT.as_millis());
        let on: bool = c
            .pragma_query_value(None, "foreign_keys", |r| r.get(0))
            .unwrap();
        assert!(on);
    }

    #[test]
    fn prepare_refuses_a_connection_in_a_transaction() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch("BEGIN").unwrap();
        let err = prepare(&c).unwrap_err();
        assert!(matches!(err, Error::Store(m) if m.contains("in a transaction")));
    }
}
