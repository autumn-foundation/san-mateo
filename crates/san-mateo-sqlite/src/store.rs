//! The store on `rusqlite` (feature `store`).

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rusqlite::config::DbConfig;
use rusqlite::types::{ToSql, Type};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params};
use san_mateo::records::{
    Change, Cursor, LastAction, RecordQuery, RecordState, classify_delete, classify_upsert,
    next_write_time,
};
use san_mateo::store::{
    ApiKeyRow, ApprovalMode, ApprovalState, ConnectSessionRow, ConnectionFilter, ConnectionRow,
    EnvironmentStateRow, GrantActor, GrantApprovalRow, GrantCallRow, GrantCharge, GrantRow,
    GrantWindowRow, IntegrationRow, McpAuthDecision, McpAuthRequestRow, McpRefreshFamilyRow,
    McpRefreshRotation, OAuthSessionRow, RecordRow, RecordWrite, SealedChange, SealedColumn,
    SealedValue, Store, SyncStateRow, Upserted, charge_window, check_records, unknown_grant_call,
};
use san_mateo::{Error, Result};
use uuid::Uuid;

/// The `rusqlite` crate that this crate uses. Make the connections for
/// [`SqliteStore::with_connector`] with it. A new major version of
/// `rusqlite` is a breaking change of this crate.
pub use rusqlite;

use crate::rows::{self, ConnectionDb, SessionData, SyncData};
use crate::schema::MIGRATIONS;
#[cfg(test)]
use crate::schema::full_migrations_sql;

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

/// Maps a database error. The message stays in the store error, which the
/// API does not show to callers.
fn db(e: impl std::fmt::Display) -> Error {
    Error::Store(format!("sqlite: {e}"))
}

fn unknown_connection(id: Uuid) -> Error {
    Error::UnknownConnection(id.to_string())
}

/// The columns of `sm_connections`, in the order of [`read_connection`].
const CONNECTION_COLUMNS: &str = "id, environment, provider_config_key, connection_id, provider, \
     credentials, credentials_expires_at, connection_config, metadata, tags, end_user, \
     end_user_id, webhook_url_override, created_at, updated_at, last_fetched_at, \
     last_refresh_success, last_refresh_failure, refresh_attempts, refresh_exhausted, version, \
     refreshable";

/// The columns of `sm_records`, in the order of [`read_record`].
const RECORD_COLUMNS: &str =
    "id, external_id, data, data_hash, created_at, updated_at, deleted_at, pruned_at";

/// The columns of `sm_oauth_sessions`, in the order of [`read_oauth`].
const OAUTH_COLUMNS: &str = "state_hash, environment, provider_config_key, connection_id, \
     connect_session_id, code_verifier, connection_config, redirect_uri, created_at, expires_at";

/// The columns of `sm_connect_sessions`, in the order of [`read_session`].
const SESSION_COLUMNS: &str = "id, environment, token_hash, data, created_at, expires_at";

/// The columns of `sm_integrations`, in the order of [`read_integration`].
const INTEGRATION_COLUMNS: &str = "environment, unique_key, provider, display_name, client_id, \
     client_secret, scopes, custom, created_at, updated_at, webhook_secret, \
     allow_unverified_webhooks";

/// Returns a time as microseconds since the Unix epoch.
const fn us(t: DateTime<Utc>) -> i64 {
    t.timestamp_micros()
}

fn conversion(
    idx: usize,
    ty: Type,
    e: impl std::error::Error + Send + Sync + 'static,
) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(idx, ty, Box::new(e))
}

/// A stored time is out of the range of [`DateTime`].
#[derive(Debug)]
struct TimeOutOfRange;

impl std::fmt::Display for TimeOutOfRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a stored time is out of range")
    }
}

impl std::error::Error for TimeOutOfRange {}

fn time_of(idx: usize, v: i64) -> rusqlite::Result<DateTime<Utc>> {
    DateTime::<Utc>::from_timestamp_micros(v)
        .ok_or_else(|| conversion(idx, Type::Integer, TimeOutOfRange))
}

fn get_time(row: &Row<'_>, idx: usize) -> rusqlite::Result<DateTime<Utc>> {
    time_of(idx, row.get(idx)?)
}

fn get_opt_time(row: &Row<'_>, idx: usize) -> rusqlite::Result<Option<DateTime<Utc>>> {
    row.get::<_, Option<i64>>(idx)?
        .map(|v| time_of(idx, v))
        .transpose()
}

fn uuid_of(idx: usize, v: &str) -> rusqlite::Result<Uuid> {
    Uuid::parse_str(v).map_err(|e| conversion(idx, Type::Text, e))
}

fn get_uuid(row: &Row<'_>, idx: usize) -> rusqlite::Result<Uuid> {
    uuid_of(idx, &row.get::<_, String>(idx)?)
}

fn get_json<T: serde::de::DeserializeOwned>(row: &Row<'_>, idx: usize) -> rusqlite::Result<T> {
    let text: String = row.get(idx)?;
    serde_json::from_str(&text).map_err(|e| conversion(idx, Type::Text, e))
}

fn get_opt_json<T: serde::de::DeserializeOwned>(
    row: &Row<'_>,
    idx: usize,
) -> rusqlite::Result<Option<T>> {
    row.get::<_, Option<String>>(idx)?
        .map(|text| serde_json::from_str(&text).map_err(|e| conversion(idx, Type::Text, e)))
        .transpose()
}

fn read_integration(r: &Row<'_>) -> rusqlite::Result<IntegrationRow> {
    Ok(IntegrationRow {
        environment: r.get(0)?,
        unique_key: r.get(1)?,
        provider: r.get(2)?,
        display_name: r.get(3)?,
        client_id: r.get(4)?,
        client_secret: r.get(5)?,
        scopes: get_json(r, 6)?,
        custom: get_json(r, 7)?,
        created_at: get_time(r, 8)?,
        updated_at: get_time(r, 9)?,
        webhook_secret: r.get(10)?,
        allow_unverified_webhooks: r.get(11)?,
    })
}

fn read_connection(r: &Row<'_>) -> rusqlite::Result<ConnectionRow> {
    Ok(ConnectionRow {
        id: get_uuid(r, 0)?,
        environment: r.get(1)?,
        provider_config_key: r.get(2)?,
        connection_id: r.get(3)?,
        provider: r.get(4)?,
        credentials: r.get(5)?,
        credentials_expires_at: get_opt_time(r, 6)?,
        connection_config: get_json(r, 7)?,
        metadata: get_json(r, 8)?,
        tags: get_json(r, 9)?,
        end_user: get_opt_json(r, 10)?,
        // Column 11 is `end_user_id`, a copy of `end_user.id` for the filter.
        webhook_url_override: r.get(12)?,
        created_at: get_time(r, 13)?,
        updated_at: get_time(r, 14)?,
        last_fetched_at: get_opt_time(r, 15)?,
        last_refresh_success: get_opt_time(r, 16)?,
        last_refresh_failure: get_opt_time(r, 17)?,
        refresh_attempts: r.get(18)?,
        refresh_exhausted: r.get(19)?,
        version: r.get(20)?,
        refreshable: r.get(21)?,
    })
}

fn read_session(r: &Row<'_>) -> rusqlite::Result<ConnectSessionRow> {
    let d: SessionData = get_json(r, 3)?;
    Ok(d.into_row(
        get_uuid(r, 0)?,
        r.get(1)?,
        r.get(2)?,
        get_time(r, 4)?,
        get_time(r, 5)?,
    ))
}

fn read_oauth(r: &Row<'_>) -> rusqlite::Result<OAuthSessionRow> {
    Ok(OAuthSessionRow {
        state_hash: r.get(0)?,
        environment: r.get(1)?,
        provider_config_key: r.get(2)?,
        connection_id: r.get(3)?,
        connect_session_id: r
            .get::<_, Option<String>>(4)?
            .map(|v| uuid_of(4, &v))
            .transpose()?,
        code_verifier: r.get(5)?,
        connection_config: get_json(r, 6)?,
        redirect_uri: r.get(7)?,
        created_at: get_time(r, 8)?,
        expires_at: get_time(r, 9)?,
    })
}

fn read_record(r: &Row<'_>) -> rusqlite::Result<RecordRow> {
    Ok(RecordRow {
        id: get_uuid(r, 0)?,
        external_id: r.get(1)?,
        data: r.get(2)?,
        data_hash: r.get(3)?,
        created_at: get_time(r, 4)?,
        updated_at: get_time(r, 5)?,
        deleted_at: get_opt_time(r, 6)?,
        pruned_at: get_opt_time(r, 7)?,
    })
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

    /// Applies the migrations that are not applied yet. Returns the versions
    /// that it applied. The write lock makes concurrent calls safe, also
    /// from two processes.
    ///
    /// # Errors
    ///
    /// [`san_mateo::Error::Store`] when a migration fails.
    pub async fn migrate(&self) -> Result<Vec<&'static str>> {
        self.write(|c| {
            let tx = write_tx(c)?;
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS sm_schema_migrations \
                 (version TEXT PRIMARY KEY NOT NULL, applied_at INTEGER NOT NULL) STRICT",
            )?;
            let applied: Vec<String> = tx
                .prepare("SELECT version FROM sm_schema_migrations")?
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            let mut done = Vec::new();
            for (version, sql) in MIGRATIONS {
                if applied.iter().any(|a| a == version) {
                    continue;
                }
                tx.execute_batch(sql)?;
                tx.execute(
                    "INSERT INTO sm_schema_migrations (version, applied_at) VALUES (?1, ?2)",
                    params![version, us(Utc::now())],
                )?;
                done.push(*version);
            }
            tx.commit()?;
            Ok(done)
        })
        .await
    }
}

/// The SQL and the parameters of `list_connections`.
fn connection_list_sql(env: &str, filter: &ConnectionFilter) -> (String, Vec<String>) {
    let mut args: Vec<String> = Vec::new();
    let mut sql = if let Some((key, value)) = &filter.connection_config {
        // Webhook routing: the route table gives the few connections
        // with the value (ADR 0037). `CROSS JOIN` makes SQLite read the
        // route table first, through `sm_connection_routes_lookup`.
        args.push(key.clone());
        args.push(value.clone());
        format!(
            "SELECT {CONNECTION_COLUMNS} FROM sm_connection_routes AS r \
             CROSS JOIN sm_connections ON sm_connections.id = r.connection \
             WHERE r.key = ? AND r.value = ? AND environment = ?"
        )
    } else if filter.end_user_id.is_some() && filter.connection_id.is_none() {
        // An end user has few connections. Without `INDEXED BY`, SQLite
        // takes a list index for the `ORDER BY` and reads each connection
        // of the integration or of the environment. The sort of the few
        // rows of the end user costs less.
        format!(
            "SELECT {CONNECTION_COLUMNS} FROM sm_connections \
             INDEXED BY sm_connections_end_user WHERE environment = ?"
        )
    } else {
        format!("SELECT {CONNECTION_COLUMNS} FROM sm_connections WHERE environment = ?")
    };
    args.push(env.to_owned());
    for (column, value) in [
        ("provider_config_key", &filter.provider_config_key),
        ("connection_id", &filter.connection_id),
        ("end_user_id", &filter.end_user_id),
    ] {
        if let Some(v) = value {
            // `column` is fixed text, so this SQL has no caller input.
            sql.push_str(" AND ");
            sql.push_str(column);
            sql.push_str(" = ?");
            args.push(v.clone());
        }
    }
    if let Some((key, value)) = &filter.connection_config {
        // The exact check of each row. The route table holds the same
        // values, so it refuses no row that the route table gives.
        // `json_each` reads the top-level keys, so a dot in the key is
        // not a path. Only text and numbers match.
        sql.push_str(
            " AND EXISTS (SELECT 1 FROM json_each(sm_connections.connection_config) AS j \
             WHERE j.key = ? AND j.type IN ('text', 'integer', 'real') \
             AND CAST(j.value AS TEXT) = ?)",
        );
        args.push(key.clone());
        args.push(value.clone());
    }
    sql.push_str(" ORDER BY created_at, id");
    (sql, args)
}

/// The SQL and the parameters of `list_records`.
fn record_list_sql(connection: Uuid, query: &RecordQuery) -> (String, Vec<Box<dyn ToSql + Send>>) {
    let mut sql =
        format!("SELECT {RECORD_COLUMNS} FROM sm_records WHERE connection = ? AND model = ?");
    let mut args: Vec<Box<dyn ToSql + Send>> = vec![
        Box::new(connection.to_string()),
        Box::new(query.model.clone()),
    ];
    // One start bound, so that `sm_records_cursor` starts at the page: the
    // later of the two starts includes the other one. With both in the SQL,
    // SQLite uses one of them, possibly the earlier. The row value is a bound
    // of the index; `updated_at > ? OR (updated_at = ? AND id > ?)` is not.
    let cursor = query.cursor.filter(|cur| {
        query
            .modified_after_us
            .is_none_or(|t| cur.updated_at_us >= t)
    });
    if let Some(cur) = cursor {
        sql.push_str(" AND (updated_at, id) > (?, ?)");
        args.push(Box::new(cur.updated_at_us));
        args.push(Box::new(cur.id.to_string()));
    } else if let Some(t) = query.modified_after_us {
        sql.push_str(" AND updated_at >= ?");
        args.push(Box::new(t));
    }
    if !query.external_ids.is_empty() {
        let marks = vec!["?"; query.external_ids.len()].join(", ");
        sql.push_str(" AND external_id IN (");
        sql.push_str(&marks);
        sql.push(')');
        for e in &query.external_ids {
            args.push(Box::new(e.clone()));
        }
    }
    if !query.filter.is_empty() {
        // The parts are fixed text, so this SQL has no caller input.
        let parts: Vec<&str> = query
            .filter
            .iter()
            .map(|a| match a {
                LastAction::Deleted => "(deleted_at IS NOT NULL)",
                LastAction::Added => "(deleted_at IS NULL AND created_at = updated_at)",
                LastAction::Updated => "(deleted_at IS NULL AND created_at <> updated_at)",
            })
            .collect();
        sql.push_str(" AND (");
        sql.push_str(&parts.join(" OR "));
        sql.push(')');
    }
    sql.push_str(" ORDER BY updated_at, id LIMIT ?");
    args.push(Box::new(i64::from(query.limit) + 1));
    (sql, args)
}

/// Returns `true` when the connection exists.
fn connection_exists(c: &Connection, id: Uuid) -> rusqlite::Result<bool> {
    c.query_row(
        "SELECT 1 FROM sm_connections WHERE id = ?1",
        [id.to_string()],
        |_| Ok(()),
    )
    .optional()
    .map(|f| f.is_some())
}

/// Deletes connections and their records, sync states and routes. The foreign keys
/// do the same. These statements make the rule clear in the code.
fn delete_connections(c: &Connection, ids: &[String]) -> rusqlite::Result<()> {
    for id in ids {
        c.execute("DELETE FROM sm_records WHERE connection = ?1", [id])?;
        c.execute("DELETE FROM sm_sync_states WHERE connection = ?1", [id])?;
        c.execute(
            "DELETE FROM sm_connection_routes WHERE connection = ?1",
            [id],
        )?;
        c.execute("DELETE FROM sm_connections WHERE id = ?1", [id])?;
    }
    Ok(())
}

fn select_connection_by_key(
    c: &Connection,
    env: &str,
    key: &str,
    cid: &str,
) -> rusqlite::Result<Option<ConnectionRow>> {
    c.query_row(
        &format!(
            "SELECT {CONNECTION_COLUMNS} FROM sm_connections \
             WHERE environment = ?1 AND provider_config_key = ?2 AND connection_id = ?3"
        ),
        params![env, key, cid],
        read_connection,
    )
    .optional()
}

/// Returns the write time of a record batch. See [`next_write_time`].
fn write_time(
    c: &Connection,
    connection: &str,
    model: &str,
    now: DateTime<Utc>,
) -> rusqlite::Result<DateTime<Utc>> {
    let newest: Option<i64> = c.query_row(
        "SELECT max(updated_at) FROM sm_records WHERE connection = ?1 AND model = ?2",
        params![connection, model],
        |r| r.get(0),
    )?;
    let newest = newest.map(|v| time_of(0, v)).transpose()?;
    Ok(next_write_time(now, newest))
}

/// Reads the state of a record. The value is `(state, pruned)`: `pruned`
/// is `true` when `prune_records` emptied the data of the record.
fn record_state(
    c: &Connection,
    connection: &str,
    model: &str,
    id: &str,
) -> rusqlite::Result<Option<(RecordState, bool)>> {
    c.query_row(
        "SELECT data_hash, deleted_at, data = '' FROM sm_records \
         WHERE connection = ?1 AND model = ?2 AND id = ?3",
        params![connection, model, id],
        |r| {
            Ok((
                RecordState {
                    data_hash: r.get(0)?,
                    deleted: r.get::<_, Option<i64>>(1)?.is_some(),
                },
                r.get(2)?,
            ))
        },
    )
    .optional()
}

/// The states of the records of a batch, by id. The value is
/// `(state, pruned)`, as in [`record_state`].
type RecordStates = HashMap<String, (RecordState, bool)>;

/// Reads the states of the records with the ids `ids` in one statement.
/// A record that does not exist has no entry. The ids are one time each
/// in `ids`: the caller reads a batch with a repeated id one record at a
/// time, so that each write sees the write before it.
fn record_states(
    c: &Connection,
    connection: &str,
    model: &str,
    ids: &[String],
) -> rusqlite::Result<RecordStates> {
    let ids = serde_json::to_string(ids).map_err(|e| conversion(2, Type::Text, e))?;
    // `CROSS JOIN` keeps `json_each` as the outer loop: one primary key
    // search for each id.
    let mut stmt = c.prepare(
        "SELECT r.id, r.data_hash, r.deleted_at, r.data = '' \
         FROM json_each(?3) AS j CROSS JOIN sm_records AS r \
         WHERE r.connection = ?1 AND r.model = ?2 AND r.id = j.value",
    )?;
    stmt.query_map(params![connection, model, ids], |r| {
        Ok((
            r.get(0)?,
            (
                RecordState {
                    data_hash: r.get(1)?,
                    deleted: r.get::<_, Option<i64>>(2)?.is_some(),
                },
                r.get(3)?,
            ),
        ))
    })?
    .collect()
}

/// `true` when an id occurs more than one time in `ids`.
fn repeats<'a>(ids: impl IntoIterator<Item = &'a String>) -> bool {
    let mut seen = HashSet::new();
    ids.into_iter().any(|id| !seen.insert(id))
}

/// Writes one record. Returns its change. The caller holds the write lock.
fn upsert_record(
    c: &Connection,
    connection: &str,
    model: &str,
    w: &RecordWrite,
    at: i64,
) -> rusqlite::Result<Change> {
    let id = w.id.to_string();
    let state = record_state(c, connection, model, &id)?;
    write_record(c, connection, model, w, &id, state, at)
}

/// Writes one record with its stored state `state`. Returns its change.
/// The caller holds the write lock.
fn write_record(
    c: &Connection,
    connection: &str,
    model: &str,
    w: &RecordWrite,
    id: &str,
    state: Option<(RecordState, bool)>,
    at: i64,
) -> rusqlite::Result<Change> {
    let change = classify_upsert(state.as_ref().map(|(s, _)| s), &w.data_hash);
    match (change, state) {
        (Change::Added, None) => {
            c.execute(
                "INSERT INTO sm_records \
                 (connection, model, id, external_id, data, data_hash, created_at, updated_at, deleted_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, NULL)",
                params![connection, model, id, w.external_id, w.data, w.data_hash, at],
            )?;
        }
        // A record that comes back after a delete is new again.
        (Change::Added, Some(_)) => {
            c.execute(
                "UPDATE sm_records SET external_id = ?4, data = ?5, data_hash = ?6, \
                 created_at = ?7, updated_at = ?7, deleted_at = NULL, pruned_at = NULL \
                 WHERE connection = ?1 AND model = ?2 AND id = ?3",
                params![
                    connection,
                    model,
                    id,
                    w.external_id,
                    w.data,
                    w.data_hash,
                    at
                ],
            )?;
        }
        (Change::Updated, _) => {
            c.execute(
                "UPDATE sm_records SET data = ?4, data_hash = ?5, updated_at = ?6, pruned_at = NULL \
                 WHERE connection = ?1 AND model = ?2 AND id = ?3",
                params![connection, model, id, w.data, w.data_hash, at],
            )?;
        }
        // Pruned data comes back. The time does not change. A record that
        // is not pruned needs no write.
        (Change::Unchanged, Some((_, true))) => {
            c.execute(
                "UPDATE sm_records SET data = ?4, pruned_at = NULL \
                 WHERE connection = ?1 AND model = ?2 AND id = ?3 AND data = ''",
                params![connection, model, id, w.data],
            )?;
        }
        _ => {}
    }
    Ok(change)
}

/// The change of a stored sync state at the end of a run: the new state,
/// with the stored `paused`, `frequency_override_ms` and `checkpoint`. These
/// fields have their own writes. The same as in the Postgres store. A row
/// from before `frequency_override_ms` and `checkpoint` has no key for them:
/// `json(NULL)` is NULL, and `json_set` writes a JSON `null` for it.
const SYNC_STATE_RUN: &str = "json_set(excluded.data, \
     '$.paused', json(COALESCE(sm_sync_states.data -> '$.paused', 'false')), \
     '$.frequency_override_ms', json(sm_sync_states.data -> '$.frequency_override_ms'), \
     '$.checkpoint', json(sm_sync_states.data -> '$.checkpoint'))";

/// The change of a stored sync state for a pause: only `paused`.
const SYNC_STATE_PAUSED: &str =
    "json_set(sm_sync_states.data, '$.paused', json(excluded.data -> '$.paused'))";

/// The change of a stored sync state for a frequency: only
/// `frequency_override_ms`.
const SYNC_STATE_FREQUENCY: &str = "json_set(sm_sync_states.data, \
     '$.frequency_override_ms', json(excluded.data -> '$.frequency_override_ms'))";

/// The change of a stored sync state for a checkpoint: only `checkpoint`.
const SYNC_STATE_CHECKPOINT: &str =
    "json_set(sm_sync_states.data, '$.checkpoint', json(excluded.data -> '$.checkpoint'))";

/// Adds a sync state, or changes the stored one with `update` (one of the
/// `SYNC_STATE_*` expressions). Returns `false` when the connection does not
/// exist.
///
/// It is one statement, so it needs no transaction: no read of the stored
/// state and no check of the connection before the write.
fn write_sync_state(c: &Connection, row: &SyncStateRow, update: &str) -> rusqlite::Result<bool> {
    let text =
        serde_json::to_string(&SyncData::of(row)).map_err(|e| conversion(0, Type::Text, e))?;
    // `WHERE` in the `SELECT` also removes the parse ambiguity of an upsert
    // after `INSERT ... SELECT`.
    let n = c.execute(
        &format!(
            "INSERT INTO sm_sync_states (connection, sync_name, data) \
             SELECT ?1, ?2, ?3 WHERE EXISTS (SELECT 1 FROM sm_connections WHERE id = ?1) \
             ON CONFLICT (connection, sync_name) DO UPDATE SET data = {update}"
        ),
        params![row.connection.to_string(), row.sync_name, text],
    )?;
    Ok(n == 1)
}

#[async_trait]
impl Store for SqliteStore {
    async fn insert_integration(&self, row: IntegrationRow) -> Result<()> {
        row.check_text()?;
        let (scopes, custom) = (rows::json(&row.scopes)?, rows::json(&row.custom)?);
        let key = row.unique_key.clone();
        let n = self
            .write(move |c| {
                c.execute(
                    &format!(
                        "INSERT INTO sm_integrations ({INTEGRATION_COLUMNS}) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) \
                         ON CONFLICT DO NOTHING"
                    ),
                    params![
                        row.environment,
                        row.unique_key,
                        row.provider,
                        row.display_name,
                        row.client_id,
                        row.client_secret,
                        scopes,
                        custom,
                        us(row.created_at),
                        us(row.updated_at),
                        row.webhook_secret,
                        row.allow_unverified_webhooks,
                    ],
                )
            })
            .await?;
        if n == 0 {
            return Err(Error::Conflict(format!("integration {key} exists")));
        }
        Ok(())
    }

    async fn update_integration(&self, row: IntegrationRow) -> Result<bool> {
        row.check_text()?;
        let (scopes, custom) = (rows::json(&row.scopes)?, rows::json(&row.custom)?);
        let n = self
            .write(move |c| {
                c.execute(
                    "UPDATE sm_integrations SET provider = ?3, display_name = ?4, client_id = ?5, \
                     client_secret = ?6, scopes = ?7, custom = ?8, created_at = ?9, updated_at = ?10, \
                     webhook_secret = ?11, allow_unverified_webhooks = ?12 \
                     WHERE environment = ?1 AND unique_key = ?2",
                    params![
                        row.environment,
                        row.unique_key,
                        row.provider,
                        row.display_name,
                        row.client_id,
                        row.client_secret,
                        scopes,
                        custom,
                        us(row.created_at),
                        us(row.updated_at),
                        row.webhook_secret,
                        row.allow_unverified_webhooks,
                    ],
                )
            })
            .await?;
        Ok(n > 0)
    }

    async fn get_integration(&self, env: &str, key: &str) -> Result<Option<IntegrationRow>> {
        let (env, key) = (env.to_owned(), key.to_owned());
        self.read(move |c| {
            c.query_row(
                &format!(
                    "SELECT {INTEGRATION_COLUMNS} FROM sm_integrations \
                     WHERE environment = ?1 AND unique_key = ?2"
                ),
                params![env, key],
                read_integration,
            )
            .optional()
        })
        .await
    }

    async fn list_integrations(&self, env: &str) -> Result<Vec<IntegrationRow>> {
        let env = env.to_owned();
        self.read(move |c| {
            c.prepare(&format!(
                "SELECT {INTEGRATION_COLUMNS} FROM sm_integrations \
                 WHERE environment = ?1 ORDER BY unique_key"
            ))?
            .query_map([env], read_integration)?
            .collect()
        })
        .await
    }

    async fn delete_integration(&self, env: &str, key: &str) -> Result<bool> {
        let (env, key) = (env.to_owned(), key.to_owned());
        self.write(move |c| {
            let tx = write_tx(c)?;
            let n = tx.execute(
                "DELETE FROM sm_integrations WHERE environment = ?1 AND unique_key = ?2",
                params![env, key],
            )?;
            if n == 0 {
                return Ok(false);
            }
            let ids: Vec<String> = tx
                .prepare(
                    "SELECT id FROM sm_connections \
                     WHERE environment = ?1 AND provider_config_key = ?2",
                )?
                .query_map(params![env, key], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            delete_connections(&tx, &ids)?;
            tx.commit()?;
            Ok(true)
        })
        .await
    }

    async fn upsert_connection(&self, row: ConnectionRow) -> Result<Upserted> {
        row.check_text()?;
        let new = ConnectionDb::from_row(&row)?;
        self.write(move |c| {
            let tx = write_tx(c)?;
            // The write lock holds from here to the commit, so this check
            // and the write see the same row.
            let created = select_connection_by_key(
                &tx,
                &new.environment,
                &new.provider_config_key,
                &new.connection_id,
            )?
            .is_none();
            // A replace keeps `id`, `created_at` and `last_fetched_at`, and
            // adds one to `version`.
            let stored = tx.query_row(
                &format!(
                    "INSERT INTO sm_connections ({CONNECTION_COLUMNS}) VALUES \
                     (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, \
                     ?17, ?18, ?19, ?20, ?21, ?22) \
                     ON CONFLICT (environment, provider_config_key, connection_id) DO UPDATE \
                     SET {}, version = sm_connections.version + 1 \
                     RETURNING {CONNECTION_COLUMNS}",
                    rows::connection_change(true)
                ),
                new.params().as_slice(),
                read_connection,
            )?;
            tx.commit()?;
            Ok(Upserted {
                row: stored,
                created,
            })
        })
        .await
    }

    async fn get_connection(
        &self,
        env: &str,
        key: &str,
        connection_id: &str,
    ) -> Result<Option<ConnectionRow>> {
        let (env, key, cid) = (env.to_owned(), key.to_owned(), connection_id.to_owned());
        self.read(move |c| select_connection_by_key(c, &env, &key, &cid))
            .await
    }

    async fn list_connections(
        &self,
        env: &str,
        filter: &ConnectionFilter,
    ) -> Result<Vec<ConnectionRow>> {
        let (sql, args) = connection_list_sql(env, filter);
        self.read(move |c| {
            c.prepare(&sql)?
                .query_map(rusqlite::params_from_iter(args), read_connection)?
                .collect()
        })
        .await
    }

    async fn list_connection_keys(
        &self,
        env: &str,
        integration: &str,
    ) -> Result<Vec<(Uuid, String)>> {
        let (env, integration) = (env.to_owned(), integration.to_owned());
        self.read(move |c| {
            // `sm_connections_list` gives the rows in the order of the
            // list. The statement reads only the two key columns.
            c.prepare(
                "SELECT id, connection_id FROM sm_connections \
                 WHERE environment = ?1 AND provider_config_key = ?2 \
                 ORDER BY created_at, id",
            )?
            .query_map(params![env, integration], |r| {
                Ok((get_uuid(r, 0)?, r.get(1)?))
            })?
            .collect()
        })
        .await
    }

    async fn get_connections(&self, env: &str, ids: &[Uuid]) -> Result<Vec<ConnectionRow>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let env = env.to_owned();
        // A repeated id gives one row: the join below gives a row for each
        // entry of the array.
        let mut ids: Vec<String> = ids.iter().map(Uuid::to_string).collect();
        ids.sort_unstable();
        ids.dedup();
        let ids = rows::json(&ids)?;
        self.read(move |c| {
            // `CROSS JOIN` makes SQLite read the JSON array first, then
            // each id with the primary key. With `id IN (...)` it reads all
            // connections of the environment. The subquery gives only
            // `want`, so `id` is the column of `sm_connections`.
            c.prepare(&format!(
                "SELECT {CONNECTION_COLUMNS} FROM \
                 (SELECT value AS want FROM json_each(?2)) AS j \
                 CROSS JOIN sm_connections ON sm_connections.id = j.want \
                 WHERE environment = ?1"
            ))?
            .query_map(params![env, ids], read_connection)?
            .collect()
        })
        .await
    }

    async fn update_connection(&self, row: &ConnectionRow) -> Result<Option<ConnectionRow>> {
        row.check_text()?;
        let new = ConnectionDb::from_row(row)?;
        self.write(move |c| {
            // `?21` is the version that the caller read. Parameters `?14`
            // (`created_at`) and `?16` (`last_fetched_at`) are not used: a
            // write keeps them.
            c.query_row(
                &format!(
                    "UPDATE sm_connections SET {}, version = ?21 + 1 \
                     WHERE id = ?1 AND version = ?21 RETURNING {CONNECTION_COLUMNS}",
                    rows::connection_change(false)
                ),
                new.params().as_slice(),
                read_connection,
            )
            .optional()
        })
        .await
    }

    async fn touch_connection(&self, id: Uuid, at: DateTime<Utc>) -> Result<()> {
        self.write(move |c| {
            c.execute(
                "UPDATE sm_connections SET last_fetched_at = ?2 WHERE id = ?1",
                params![id.to_string(), us(at)],
            )
        })
        .await?;
        Ok(())
    }

    async fn delete_connection(
        &self,
        env: &str,
        key: &str,
        connection_id: &str,
    ) -> Result<Option<ConnectionRow>> {
        let (env, key, cid) = (env.to_owned(), key.to_owned(), connection_id.to_owned());
        self.write(move |c| {
            let tx = write_tx(c)?;
            let found = select_connection_by_key(&tx, &env, &key, &cid)?;
            if let Some(r) = &found {
                delete_connections(&tx, &[r.id.to_string()])?;
            }
            tx.commit()?;
            Ok(found)
        })
        .await
    }

    async fn connections_expiring_before(
        &self,
        before: DateTime<Utc>,
        after: Option<(DateTime<Utc>, Uuid)>,
        limit: usize,
    ) -> Result<Vec<ConnectionRow>> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        self.read(move |c| {
            let base = format!(
                "SELECT {CONNECTION_COLUMNS} FROM sm_connections \
                 WHERE refreshable = 1 AND refresh_exhausted = 0 \
                 AND credentials_expires_at < ?1"
            );
            let order = "ORDER BY credentials_expires_at, id LIMIT ?2";
            if let Some((t, id)) = after {
                c.prepare(&format!(
                    "{base} AND (credentials_expires_at > ?3 \
                     OR (credentials_expires_at = ?3 AND id > ?4)) {order}"
                ))?
                .query_map(
                    params![us(before), limit, us(t), id.to_string()],
                    read_connection,
                )?
                .collect()
            } else {
                c.prepare(&format!("{base} {order}"))?
                    .query_map(params![us(before), limit], read_connection)?
                    .collect()
            }
        })
        .await
    }

    async fn try_lease(
        &self,
        name: &str,
        owner: &str,
        now: DateTime<Utc>,
        ttl_ms: u64,
    ) -> Result<bool> {
        let ttl = chrono::Duration::milliseconds(i64::try_from(ttl_ms).unwrap_or(i64::MAX));
        let until = now
            .checked_add_signed(ttl)
            .unwrap_or(DateTime::<Utc>::MAX_UTC);
        let (name, owner) = (name.to_owned(), owner.to_owned());
        self.write(move |c| {
            c.query_row(
                "INSERT INTO sm_leases (name, owner, until) VALUES (?1, ?2, ?3) \
                 ON CONFLICT (name) DO UPDATE SET owner = excluded.owner, until = excluded.until \
                 WHERE sm_leases.owner = excluded.owner OR sm_leases.until <= ?4 \
                 RETURNING name",
                params![name, owner, us(until), us(now)],
                |_| Ok(()),
            )
            .optional()
            .map(|got| got.is_some())
        })
        .await
    }

    async fn release_lease(&self, name: &str, owner: &str) -> Result<()> {
        let (name, owner) = (name.to_owned(), owner.to_owned());
        self.write(move |c| {
            c.execute(
                "DELETE FROM sm_leases WHERE name = ?1 AND owner = ?2",
                params![name, owner],
            )
        })
        .await?;
        Ok(())
    }

    async fn insert_connect_session(&self, row: ConnectSessionRow) -> Result<()> {
        row.check_text()?;
        let data = rows::json(&SessionData::of(&row))?;
        self.write(move |c| {
            c.execute(
                &format!(
                    "INSERT INTO sm_connect_sessions ({SESSION_COLUMNS}) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)"
                ),
                params![
                    row.id.to_string(),
                    row.environment,
                    row.token_hash,
                    data,
                    us(row.created_at),
                    us(row.expires_at),
                ],
            )
        })
        .await?;
        Ok(())
    }

    async fn get_connect_session(&self, token_hash: &str) -> Result<Option<ConnectSessionRow>> {
        let token_hash = token_hash.to_owned();
        self.read(move |c| {
            c.query_row(
                &format!("SELECT {SESSION_COLUMNS} FROM sm_connect_sessions WHERE token_hash = ?1"),
                [token_hash],
                read_session,
            )
            .optional()
        })
        .await
    }

    async fn get_connect_session_by_id(&self, id: Uuid) -> Result<Option<ConnectSessionRow>> {
        self.read(move |c| {
            c.query_row(
                &format!("SELECT {SESSION_COLUMNS} FROM sm_connect_sessions WHERE id = ?1"),
                [id.to_string()],
                read_session,
            )
            .optional()
        })
        .await
    }

    async fn delete_connect_session(&self, id: Uuid) -> Result<bool> {
        let n = self
            .write(move |c| {
                c.execute(
                    "DELETE FROM sm_connect_sessions WHERE id = ?1",
                    [id.to_string()],
                )
            })
            .await?;
        Ok(n > 0)
    }

    async fn insert_oauth_session(&self, row: OAuthSessionRow) -> Result<()> {
        row.check_text()?;
        let config = rows::json(&row.connection_config)?;
        self.write(move |c| {
            c.execute(
                &format!(
                    "INSERT INTO sm_oauth_sessions ({OAUTH_COLUMNS}) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)"
                ),
                params![
                    row.state_hash,
                    row.environment,
                    row.provider_config_key,
                    row.connection_id,
                    row.connect_session_id.map(|id| id.to_string()),
                    row.code_verifier,
                    config,
                    row.redirect_uri,
                    us(row.created_at),
                    us(row.expires_at),
                ],
            )
        })
        .await?;
        Ok(())
    }

    async fn take_oauth_session(&self, state_hash: &str) -> Result<Option<OAuthSessionRow>> {
        let state_hash = state_hash.to_owned();
        self.write(move |c| {
            c.query_row(
                &format!(
                    "DELETE FROM sm_oauth_sessions WHERE state_hash = ?1 RETURNING {OAUTH_COLUMNS}"
                ),
                [state_hash],
                read_oauth,
            )
            .optional()
        })
        .await
    }

    async fn insert_mcp_auth_request(&self, row: McpAuthRequestRow) -> Result<()> {
        row.check_text()?;
        let approval = row.approval.as_ref().map(rows::json).transpose()?;
        let n = self
            .write(move |c| {
                c.execute(
                    &format!(
                        "INSERT INTO sm_mcp_auth_requests ({MCP_AUTH_COLUMNS}) VALUES (?1, ?2, \
                         ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17) \
                         ON CONFLICT DO NOTHING"
                    ),
                    params![
                        row.id.to_string(),
                        row.environment,
                        row.client_id,
                        row.client_name,
                        row.redirect_uri,
                        row.code_challenge,
                        row.resource,
                        row.scope,
                        row.state,
                        us(row.created_at),
                        us(row.expires_at),
                        row.decided_at.map(us),
                        approval,
                        row.code_hash,
                        row.code_expires_at.map(us),
                        row.code_used_at.map(us),
                        row.client_refresh,
                    ],
                )
            })
            .await?;
        if n == 0 {
            return Err(Error::Conflict("the sign-in exists".to_owned()));
        }
        Ok(())
    }

    async fn get_mcp_auth_request(&self, env: &str, id: Uuid) -> Result<Option<McpAuthRequestRow>> {
        let env = env.to_owned();
        self.read(move |c| {
            c.query_row(
                &format!(
                    "SELECT {MCP_AUTH_COLUMNS} FROM sm_mcp_auth_requests \
                     WHERE id = ?1 AND environment = ?2"
                ),
                params![id.to_string(), env],
                read_mcp_auth,
            )
            .optional()
        })
        .await
    }

    async fn decide_mcp_auth_request(
        &self,
        env: &str,
        id: Uuid,
        decision: McpAuthDecision,
        at: DateTime<Utc>,
    ) -> Result<bool> {
        decision.check_text()?;
        let env = env.to_owned();
        let approval = decision.approval.as_ref().map(rows::json).transpose()?;
        let n = self
            .write(move |c| {
                c.execute(
                    "UPDATE sm_mcp_auth_requests SET decided_at = ?3, approval = ?4, \
                     code_hash = ?5, code_expires_at = ?6 \
                     WHERE id = ?1 AND environment = ?2 AND decided_at IS NULL \
                     AND expires_at > ?3",
                    params![
                        id.to_string(),
                        env,
                        us(at),
                        approval,
                        decision.code_hash,
                        decision.code_expires_at.map(us),
                    ],
                )
            })
            .await?;
        Ok(n > 0)
    }

    async fn take_mcp_auth_code(
        &self,
        code_hash: &str,
        at: DateTime<Utc>,
    ) -> Result<Option<McpAuthRequestRow>> {
        let hash = code_hash.to_owned();
        self.write(move |c| {
            c.query_row(
                &format!(
                    "UPDATE sm_mcp_auth_requests SET code_used_at = ?2 \
                     WHERE code_hash = ?1 AND code_used_at IS NULL AND code_expires_at > ?2 \
                     RETURNING {MCP_AUTH_COLUMNS}"
                ),
                params![hash, us(at)],
                read_mcp_auth,
            )
            .optional()
        })
        .await
    }

    async fn insert_mcp_refresh_family(
        &self,
        row: McpRefreshFamilyRow,
        token_hash: &str,
    ) -> Result<()> {
        row.check_text()?;
        let approval = rows::json(&row.approval)?;
        let hash = token_hash.to_owned();
        let done = self
            .write(move |c| {
                let tx = write_tx(c)?;
                let a = tx.execute(
                    &format!(
                        "INSERT INTO sm_mcp_refresh_families ({FAMILY_COLUMNS}) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
                         ON CONFLICT DO NOTHING"
                    ),
                    params![
                        row.id.to_string(),
                        row.environment,
                        row.client_id,
                        row.client_name,
                        row.resource,
                        approval,
                        row.access_id.map(|a| a.to_string()),
                        us(row.created_at),
                        us(row.expires_at),
                        row.revoked_at.map(us),
                        row.dpop_jkt,
                    ],
                )?;
                let b = tx.execute(
                    "INSERT INTO sm_mcp_refresh_tokens (token_hash, family_id, created_at) \
                     VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING",
                    params![hash, row.id.to_string(), us(row.created_at)],
                )?;
                if a == 0 || b == 0 {
                    // The transaction rolls back when it drops.
                    return Ok(false);
                }
                tx.commit()?;
                Ok(true)
            })
            .await?;
        if done {
            Ok(())
        } else {
            Err(Error::Conflict(
                "the refresh token family exists".to_owned(),
            ))
        }
    }

    async fn rotate_mcp_refresh_token(
        &self,
        env: &str,
        old_hash: &str,
        new_hash: &str,
        at: DateTime<Utc>,
    ) -> Result<McpRefreshRotation> {
        let (env, old_hash, new_hash) = (env.to_owned(), old_hash.to_owned(), new_hash.to_owned());
        self.write(move |c| {
            let tx = write_tx(c)?;
            let found: Option<(String, Option<i64>)> = tx
                .query_row(
                    "SELECT family_id, used_at FROM sm_mcp_refresh_tokens WHERE token_hash = ?1",
                    [&old_hash],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((family, used)) = found else {
                return Ok(McpRefreshRotation::Unknown);
            };
            let fam = tx
                .query_row(
                    &format!(
                        "SELECT {FAMILY_COLUMNS} FROM sm_mcp_refresh_families \
                         WHERE id = ?1 AND environment = ?2"
                    ),
                    params![family, env],
                    read_family,
                )
                .optional()?;
            let Some(mut row) = fam else {
                return Ok(McpRefreshRotation::Unknown);
            };
            // Clone class "MCP refresh rotation" (ADR 0018). The same decision is in
            // `MemoryStore`, `PgStore` and `SqliteStore`: a used token revokes its
            // family first, then a revoked or expired family gives `Unknown`, then a
            // current token rotates. Change all three together. The conformance case
            // `mcp_refresh_rotation_checks_reuse_first` fails if they drift.
            if used.is_some() {
                if row.revoked_at.is_none() {
                    tx.execute(
                        "UPDATE sm_mcp_refresh_families SET revoked_at = ?2 WHERE id = ?1",
                        params![family, us(at)],
                    )?;
                    tx.commit()?;
                    row.revoked_at = Some(at);
                }
                return Ok(McpRefreshRotation::Reused(row));
            }
            if row.revoked_at.is_some() || row.expires_at <= at {
                return Ok(McpRefreshRotation::Unknown);
            }
            tx.execute(
                "UPDATE sm_mcp_refresh_tokens SET used_at = ?2 WHERE token_hash = ?1",
                params![old_hash, us(at)],
            )?;
            tx.execute(
                "INSERT INTO sm_mcp_refresh_tokens (token_hash, family_id, created_at) \
                 VALUES (?1, ?2, ?3)",
                params![new_hash, family, us(at)],
            )?;
            tx.commit()?;
            Ok(McpRefreshRotation::Rotated(row))
        })
        .await
    }

    async fn set_mcp_refresh_access(&self, family: Uuid, access_id: Uuid) -> Result<()> {
        self.write(move |c| {
            c.execute(
                "UPDATE sm_mcp_refresh_families SET access_id = ?2 WHERE id = ?1",
                params![family.to_string(), access_id.to_string()],
            )
        })
        .await?;
        Ok(())
    }

    async fn revoke_mcp_refresh_family(
        &self,
        env: &str,
        token_hash: &str,
        at: DateTime<Utc>,
    ) -> Result<Option<McpRefreshFamilyRow>> {
        let (env, hash) = (env.to_owned(), token_hash.to_owned());
        self.write(move |c| {
            c.query_row(
                &format!(
                    "UPDATE sm_mcp_refresh_families SET revoked_at = ?3 \
                     WHERE id IN (SELECT family_id FROM sm_mcp_refresh_tokens \
                     WHERE token_hash = ?1) AND environment = ?2 AND revoked_at IS NULL \
                     RETURNING {FAMILY_COLUMNS}"
                ),
                params![hash, env, us(at)],
                read_family,
            )
            .optional()
        })
        .await
    }

    async fn use_assertion(
        &self,
        key_hash: &str,
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<bool> {
        let key_hash = key_hash.to_owned();
        let n = self
            .write(move |c| {
                // One statement: a kept use wins, an expired use is replaced.
                c.execute(
                    "INSERT INTO sm_assertion_uses (key_hash, expires_at) VALUES (?1, ?2) \
                     ON CONFLICT (key_hash) DO UPDATE SET expires_at = excluded.expires_at \
                     WHERE sm_assertion_uses.expires_at <= ?3",
                    params![key_hash, us(expires_at), us(now)],
                )
            })
            .await?;
        Ok(n == 1)
    }

    async fn purge_expired(&self, now: DateTime<Utc>) -> Result<u64> {
        let n = self
            .write(move |c| {
                let tx = write_tx(c)?;
                let now = us(now);
                let a = tx.execute(
                    "DELETE FROM sm_connect_sessions WHERE expires_at <= ?1",
                    [now],
                )?;
                let b = tx.execute(
                    "DELETE FROM sm_oauth_sessions WHERE expires_at <= ?1",
                    [now],
                )?;
                let d = tx.execute(
                    "DELETE FROM sm_mcp_auth_requests WHERE expires_at <= ?1 \
                     AND (code_expires_at IS NULL OR code_expires_at <= ?1)",
                    [now],
                )?;
                // The tokens of a family go with it (`ON DELETE CASCADE`).
                let e = tx.execute(
                    "DELETE FROM sm_mcp_refresh_families WHERE expires_at <= ?1",
                    [now],
                )?;
                tx.execute("DELETE FROM sm_leases WHERE until <= ?1", [now])?;
                tx.execute(
                    "DELETE FROM sm_assertion_uses WHERE expires_at <= ?1",
                    [now],
                )?;
                tx.commit()?;
                Ok(a + b + d + e)
            })
            .await?;
        Ok(u64::try_from(n).unwrap_or(u64::MAX))
    }

    async fn upsert_records(
        &self,
        connection: Uuid,
        model: &str,
        rows: Vec<RecordWrite>,
        now: DateTime<Utc>,
    ) -> Result<Vec<(String, Change)>> {
        check_records(model, &rows)?;
        let model = model.to_owned();
        self.write(move |c| {
            let tx = write_tx(c)?;
            if !connection_exists(&tx, connection)? {
                return Ok(None);
            }
            let conn = connection.to_string();
            let at = us(write_time(&tx, &conn, &model, now)?);
            let ids: Vec<String> = rows.iter().map(|w| w.id.to_string()).collect();
            let mut done = Vec::with_capacity(rows.len());
            if repeats(&ids) {
                // A later write of an id sees the earlier one: one at a time.
                for w in &rows {
                    let change = upsert_record(&tx, &conn, &model, w, at)?;
                    done.push((w.external_id.clone(), change));
                }
            } else {
                let mut states = record_states(&tx, &conn, &model, &ids)?;
                for (w, id) in rows.iter().zip(&ids) {
                    let state = states.remove(id);
                    let change = write_record(&tx, &conn, &model, w, id, state, at)?;
                    done.push((w.external_id.clone(), change));
                }
            }
            tx.commit()?;
            Ok(Some(done))
        })
        .await?
        .ok_or_else(|| unknown_connection(connection))
    }

    async fn delete_records(
        &self,
        connection: Uuid,
        model: &str,
        ids: Vec<(Uuid, String)>,
        now: DateTime<Utc>,
    ) -> Result<Vec<(String, Change)>> {
        let model = model.to_owned();
        self.write(move |c| {
            let tx = write_tx(c)?;
            if !connection_exists(&tx, connection)? {
                return Ok(None);
            }
            let conn = connection.to_string();
            let at = us(write_time(&tx, &conn, &model, now)?);
            let keys: Vec<String> = ids.iter().map(|(id, _)| id.to_string()).collect();
            // A later delete of an id sees the earlier one: one at a time.
            let mut states = if repeats(&keys) {
                None
            } else {
                Some(record_states(&tx, &conn, &model, &keys)?)
            };
            let mut done = Vec::with_capacity(ids.len());
            for ((_, external), id) in ids.into_iter().zip(keys) {
                let state = match states.as_mut() {
                    Some(states) => states.remove(&id),
                    None => record_state(&tx, &conn, &model, &id)?,
                };
                let change = classify_delete(state.as_ref().map(|(s, _)| s));
                if change == Change::Deleted {
                    tx.execute(
                        "UPDATE sm_records SET deleted_at = ?4, updated_at = ?4 \
                         WHERE connection = ?1 AND model = ?2 AND id = ?3",
                        params![conn, model, id, at],
                    )?;
                }
                done.push((external, change));
            }
            tx.commit()?;
            Ok(Some(done))
        })
        .await?
        .ok_or_else(|| unknown_connection(connection))
    }

    async fn prune_records(
        &self,
        connection: Uuid,
        model: &str,
        until: Cursor,
        limit: u32,
        now: DateTime<Utc>,
    ) -> Result<(u64, bool)> {
        let model = model.to_owned();
        self.write(move |c| {
            let tx = write_tx(c)?;
            if !connection_exists(&tx, connection)? {
                return Ok(None);
            }
            let conn = connection.to_string();
            let id = until.id.to_string();
            // The same `(updated_at, id)` order as `list_records`. One record
            // more than `limit` tells that some are left.
            let mut due = tx
                .prepare(
                    "SELECT rowid FROM sm_records \
                     WHERE connection = ?1 AND model = ?2 AND data <> '' \
                     AND (updated_at < ?3 OR (updated_at = ?3 AND id <= ?4)) \
                     ORDER BY updated_at, id LIMIT ?5",
                )?
                .query_map(
                    params![conn, model, until.updated_at_us, id, i64::from(limit) + 1],
                    |r| r.get::<_, i64>(0),
                )?
                .collect::<Result<Vec<_>, _>>()?;
            let more = due.len() > limit as usize;
            due.truncate(limit as usize);
            if !due.is_empty() {
                tx.execute(
                    "UPDATE sm_records SET data = '', pruned_at = ?2 \
                     WHERE rowid IN (SELECT value FROM json_each(?1))",
                    params![serde_json::json!(due).to_string(), us(now)],
                )?;
            }
            tx.commit()?;
            Ok(Some((u64::try_from(due.len()).unwrap_or(u64::MAX), more)))
        })
        .await?
        .ok_or_else(|| unknown_connection(connection))
    }

    async fn purge_records(&self, connection: Uuid, model: &str) -> Result<u64> {
        let model = model.to_owned();
        self.write(move |c| {
            let tx = write_tx(c)?;
            if !connection_exists(&tx, connection)? {
                return Ok(None);
            }
            let n = tx.execute(
                "DELETE FROM sm_records WHERE connection = ?1 AND model = ?2",
                params![connection.to_string(), model],
            )?;
            tx.commit()?;
            Ok(Some(u64::try_from(n).unwrap_or(u64::MAX)))
        })
        .await?
        .ok_or_else(|| unknown_connection(connection))
    }

    async fn list_records(&self, connection: Uuid, query: &RecordQuery) -> Result<Vec<RecordRow>> {
        let (sql, args) = record_list_sql(connection, query);
        self.read(move |c| {
            c.prepare(&sql)?
                .query_map(
                    rusqlite::params_from_iter(args.iter().map(|a| a.as_ref() as &dyn ToSql)),
                    read_record,
                )?
                .collect()
        })
        .await
    }

    async fn put_sync_state(&self, row: SyncStateRow) -> Result<()> {
        row.check_text()?;
        let id = row.connection;
        let written = self
            .write(move |c| {
                // `paused`, `frequency_override_ms` and `checkpoint` have
                // their own writes: keep the stored values.
                write_sync_state(c, &row, SYNC_STATE_RUN)
            })
            .await?;
        if written {
            Ok(())
        } else {
            Err(unknown_connection(id))
        }
    }

    async fn set_sync_paused(&self, row: SyncStateRow) -> Result<()> {
        row.check_text()?;
        let id = row.connection;
        let written = self
            .write(move |c| write_sync_state(c, &row, SYNC_STATE_PAUSED))
            .await?;
        if written {
            Ok(())
        } else {
            Err(unknown_connection(id))
        }
    }

    async fn set_sync_frequency(&self, row: SyncStateRow) -> Result<()> {
        row.check_text()?;
        let id = row.connection;
        let written = self
            .write(move |c| write_sync_state(c, &row, SYNC_STATE_FREQUENCY))
            .await?;
        if written {
            Ok(())
        } else {
            Err(unknown_connection(id))
        }
    }

    async fn set_sync_checkpoint(&self, row: SyncStateRow) -> Result<()> {
        row.check_text()?;
        let id = row.connection;
        let written = self
            .write(move |c| write_sync_state(c, &row, SYNC_STATE_CHECKPOINT))
            .await?;
        if written {
            Ok(())
        } else {
            Err(unknown_connection(id))
        }
    }

    async fn get_sync_state(
        &self,
        connection: Uuid,
        sync_name: &str,
    ) -> Result<Option<SyncStateRow>> {
        let name = sync_name.to_owned();
        self.read(move |c| {
            c.query_row(
                "SELECT data FROM sm_sync_states WHERE connection = ?1 AND sync_name = ?2",
                params![connection.to_string(), name],
                |r| get_json::<SyncData>(r, 0),
            )
            .optional()
            .map(|d| d.map(|d| d.into_row(connection, name)))
        })
        .await
    }

    async fn list_sync_states(&self, connection: Uuid) -> Result<Vec<SyncStateRow>> {
        self.read(move |c| {
            c.prepare(
                "SELECT sync_name, data FROM sm_sync_states \
                 WHERE connection = ?1 ORDER BY sync_name",
            )?
            .query_map([connection.to_string()], |r| {
                let name: String = r.get(0)?;
                let d: SyncData = get_json(r, 1)?;
                Ok(d.into_row(connection, name))
            })?
            .collect()
        })
        .await
    }

    async fn list_integration_sync_states(
        &self,
        env: &str,
        integration: &str,
        sync_name: &str,
    ) -> Result<Vec<SyncStateRow>> {
        let (env, integration, name) =
            (env.to_owned(), integration.to_owned(), sync_name.to_owned());
        self.read(move |c| {
            // The key index of `sm_connections` finds the connections. The
            // primary key of `sm_sync_states` finds the state of each one.
            c.prepare(
                "SELECT s.connection, s.data FROM sm_connections AS c \
                 JOIN sm_sync_states AS s ON s.connection = c.id AND s.sync_name = ?3 \
                 WHERE c.environment = ?1 AND c.provider_config_key = ?2",
            )?
            .query_map(params![env, integration, name], |r| {
                let d: SyncData = get_json(r, 1)?;
                Ok(d.into_row(get_uuid(r, 0)?, name.clone()))
            })?
            .collect()
        })
        .await
    }
    async fn insert_api_key(&self, row: ApiKeyRow) -> Result<()> {
        row.check_text()?;
        let scopes = rows::json(&row.scopes)?;
        let name = row.display_name.clone();
        let n = self
            .write(move |c| {
                c.execute(
                    "INSERT INTO sm_api_keys (id, environment, display_name, key_hash, scopes, \
                     created_at, last_used_at, expires_at, dpop_jkt) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) ON CONFLICT DO NOTHING",
                    params![
                        row.id.to_string(),
                        row.environment,
                        row.display_name,
                        row.key_hash,
                        scopes,
                        us(row.created_at),
                        row.last_used_at.map(us),
                        row.expires_at.map(us),
                        row.dpop_jkt,
                    ],
                )
            })
            .await?;
        if n == 0 {
            return Err(Error::Conflict(format!("API key {name} exists")));
        }
        Ok(())
    }

    async fn list_api_keys(&self, env: &str) -> Result<Vec<ApiKeyRow>> {
        let env = env.to_owned();
        self.read(move |c| {
            c.prepare(&format!(
                "SELECT {API_KEY_COLUMNS} FROM sm_api_keys WHERE environment = ?1 \
                 ORDER BY created_at, id"
            ))?
            .query_map([env], read_api_key)?
            .collect()
        })
        .await
    }

    async fn get_api_key_by_hash(&self, key_hash: &str) -> Result<Option<ApiKeyRow>> {
        let hash = key_hash.to_owned();
        self.read(move |c| {
            c.query_row(
                &format!("SELECT {API_KEY_COLUMNS} FROM sm_api_keys WHERE key_hash = ?1"),
                [hash],
                read_api_key,
            )
            .optional()
        })
        .await
    }

    async fn delete_api_key(&self, env: &str, id: Uuid) -> Result<bool> {
        let env = env.to_owned();
        let n = self
            .write(move |c| {
                c.execute(
                    "DELETE FROM sm_api_keys WHERE environment = ?1 AND id = ?2",
                    params![env, id.to_string()],
                )
            })
            .await?;
        Ok(n > 0)
    }

    async fn touch_api_key(&self, id: Uuid, at: DateTime<Utc>) -> Result<()> {
        self.write(move |c| {
            c.execute(
                "UPDATE sm_api_keys SET last_used_at = ?2 WHERE id = ?1",
                params![id.to_string(), us(at)],
            )
        })
        .await?;
        Ok(())
    }

    async fn insert_grant(&self, row: GrantRow) -> Result<()> {
        row.check_text()?;
        let integrations = rows::json(&row.integrations)?;
        let id = row.id;
        let parent = row.parent_id;
        let outcome = self
            .write(move |c| {
                let tx = write_tx(c)?;
                if let Some(parent) = row.parent_id {
                    let found: Option<i64> = tx
                        .query_row(
                            "SELECT 1 FROM sm_grants WHERE id = ?1 AND environment = ?2",
                            params![parent.to_string(), row.environment],
                            |r| r.get(0),
                        )
                        .optional()?;
                    if found.is_none() {
                        return Ok(GrantInsert::UnknownParent);
                    }
                }
                let n = tx.execute(
                    "INSERT INTO sm_grants (id, environment, parent_id, display_name, \
                     end_user_id, token_hash, integrations, expires_at, max_uses, uses, \
                     created_at, revoked_at, last_used_at, require_purpose, require_dpop, \
                     dpop_jkt, actor_issuer, actor_subject, approval) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, \
                     ?16, ?17, ?18, ?19) \
                     ON CONFLICT DO NOTHING",
                    params![
                        row.id.to_string(),
                        row.environment,
                        row.parent_id.map(|p| p.to_string()),
                        row.display_name,
                        row.end_user_id,
                        row.token_hash,
                        integrations,
                        us(row.expires_at),
                        row.max_uses.map(count),
                        count(row.uses),
                        us(row.created_at),
                        row.revoked_at.map(us),
                        row.last_used_at.map(us),
                        row.require_purpose,
                        row.require_dpop,
                        row.dpop_jkt,
                        row.actor.as_ref().map(|a| a.issuer.clone()),
                        row.actor.as_ref().map(|a| a.subject.clone()),
                        row.approval.as_str(),
                    ],
                )?;
                tx.commit()?;
                Ok(if n == 0 {
                    GrantInsert::Conflict
                } else {
                    GrantInsert::Done
                })
            })
            .await?;
        match outcome {
            GrantInsert::Done => Ok(()),
            GrantInsert::Conflict => Err(Error::Conflict(format!("grant {id} exists"))),
            GrantInsert::UnknownParent => Err(Error::UnknownGrant(
                parent.map(|p| p.to_string()).unwrap_or_default(),
            )),
        }
    }

    async fn get_grant(&self, env: &str, id: Uuid) -> Result<Option<GrantRow>> {
        let env = env.to_owned();
        self.read(move |c| {
            c.query_row(
                &format!(
                    "SELECT {GRANT_COLUMNS} FROM sm_grants WHERE id = ?1 AND environment = ?2"
                ),
                params![id.to_string(), env],
                read_grant,
            )
            .optional()
        })
        .await
    }

    async fn get_grants(&self, env: &str, ids: &[Uuid]) -> Result<Vec<GrantRow>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let env = env.to_owned();
        // A repeated id gives one row, as in `get_connections`.
        let mut ids: Vec<String> = ids.iter().map(Uuid::to_string).collect();
        ids.sort_unstable();
        ids.dedup();
        let ids = rows::json(&ids)?;
        self.read(move |c| {
            c.prepare(&grants_by_id_sql())?
                .query_map(params![env, ids], read_grant)?
                .collect()
        })
        .await
    }

    async fn get_grant_by_hash(&self, token_hash: &str) -> Result<Option<GrantRow>> {
        let hash = token_hash.to_owned();
        self.read(move |c| {
            c.query_row(
                &format!("SELECT {GRANT_COLUMNS} FROM sm_grants WHERE token_hash = ?1"),
                [hash],
                read_grant,
            )
            .optional()
        })
        .await
    }

    async fn list_grants(&self, env: &str) -> Result<Vec<GrantRow>> {
        let env = env.to_owned();
        self.read(move |c| {
            c.prepare(&format!(
                "SELECT {GRANT_COLUMNS} FROM sm_grants WHERE environment = ?1 \
                 ORDER BY created_at, id"
            ))?
            .query_map([env], read_grant)?
            .collect()
        })
        .await
    }

    async fn list_end_user_grants(&self, env: &str, end_user_id: &str) -> Result<Vec<GrantRow>> {
        let (env, end_user) = (env.to_owned(), end_user_id.to_owned());
        self.read(move |c| {
            c.prepare(&end_user_grants_sql())?
                .query_map(params![env, end_user], read_grant)?
                .collect()
        })
        .await
    }

    async fn revoke_grant(&self, env: &str, id: Uuid, at: DateTime<Utc>) -> Result<bool> {
        let env = env.to_owned();
        let n = self
            .write(move |c| {
                c.execute(
                    "UPDATE sm_grants SET revoked_at = COALESCE(revoked_at, ?3) \
                     WHERE id = ?1 AND environment = ?2",
                    params![id.to_string(), env, us(at)],
                )
            })
            .await?;
        Ok(n > 0)
    }

    async fn bind_grant_key(&self, env: &str, id: Uuid, jkt: &str) -> Result<bool> {
        let env = env.to_owned();
        let jkt = jkt.to_owned();
        let n = self
            .write(move |c| {
                c.execute(
                    "UPDATE sm_grants SET dpop_jkt = ?3 \
                     WHERE id = ?1 AND environment = ?2 AND require_dpop = 1 \
                     AND dpop_jkt IS NULL",
                    params![id.to_string(), env, jkt],
                )
            })
            .await?;
        Ok(n > 0)
    }

    async fn charge_grants(&self, charges: &[GrantCharge], at: DateTime<Utc>) -> Result<bool> {
        let charges = charges.to_vec();
        self.write(move |c| {
            let tx = write_tx(c)?;
            for charge in &charges {
                let id = charge.id.to_string();
                let n = tx.execute(
                    "UPDATE sm_grants SET uses = uses + 1, last_used_at = ?2 \
                     WHERE id = ?1 AND revoked_at IS NULL \
                     AND (max_uses IS NULL OR uses < max_uses)",
                    params![id, us(at)],
                )?;
                if n == 0 {
                    // Dropping the transaction rolls back the charges so far.
                    return Ok(false);
                }
                let Some(rate) = &charge.rate else {
                    continue;
                };
                let row = tx
                    .query_row(
                        "SELECT window_start, uses FROM sm_grant_windows \
                         WHERE grant_id = ?1 AND integration = ?2",
                        params![id, rate.integration],
                        |r| {
                            let uses: i64 = r.get(1)?;
                            Ok(GrantWindowRow {
                                grant_id: charge.id,
                                integration: rate.integration.clone(),
                                window_start: get_time(r, 0)?,
                                uses: u64::try_from(uses).unwrap_or(0),
                            })
                        },
                    )
                    .optional()?;
                // The kernel decides. The write transaction holds the grant
                // row, so no other charge moves the window in between.
                let Some((start, uses)) = charge_window(row.as_ref(), rate.window, at) else {
                    return Ok(false);
                };
                tx.execute(
                    "INSERT INTO sm_grant_windows (grant_id, integration, window_start, uses) \
                     VALUES (?1, ?2, ?3, ?4) ON CONFLICT (grant_id, integration) \
                     DO UPDATE SET window_start = excluded.window_start, uses = excluded.uses",
                    params![id, rate.integration, us(start), count(uses)],
                )?;
            }
            tx.commit()?;
            Ok(true)
        })
        .await
    }

    async fn list_grant_windows(&self, ids: &[Uuid]) -> Result<Vec<GrantWindowRow>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let args: Vec<String> = ids.iter().map(Uuid::to_string).collect();
        let marks = (1..=args.len())
            .map(|i| format!("?{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        self.read(move |c| {
            c.prepare(&format!(
                "SELECT grant_id, integration, window_start, uses FROM sm_grant_windows \
                 WHERE grant_id IN ({marks}) ORDER BY grant_id, integration"
            ))?
            .query_map(rusqlite::params_from_iter(args), |r| {
                let uses: i64 = r.get(3)?;
                Ok(GrantWindowRow {
                    grant_id: get_uuid(r, 0)?,
                    integration: r.get(1)?,
                    window_start: get_time(r, 2)?,
                    uses: u64::try_from(uses).unwrap_or(0),
                })
            })?
            .collect()
        })
        .await
    }

    async fn park_grant_approval(&self, row: GrantApprovalRow) -> Result<GrantApprovalRow> {
        row.check_text()?;
        self.write(move |c| {
            let tx = write_tx(c)?;
            let found: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM sm_grants WHERE id = ?1 AND environment = ?2",
                    params![row.grant_id.to_string(), row.environment],
                    |r| r.get(0),
                )
                .optional()?;
            if found.is_none() {
                return Ok(Err(Error::UnknownGrant(row.grant_id.to_string())));
            }
            // The transaction has the write lock, so no equal call adds
            // a request between this read and the insert.
            let live = tx
                .query_row(
                    &format!(
                        "SELECT {GRANT_APPROVAL_COLUMNS} FROM sm_grant_approvals \
                         WHERE environment = ?1 AND grant_id = ?2 AND call_hash = ?3 \
                         AND used_at IS NULL AND expires_at > ?4 \
                         ORDER BY created_at DESC, id DESC LIMIT 1"
                    ),
                    params![
                        row.environment,
                        row.grant_id.to_string(),
                        row.call_hash,
                        us(row.created_at)
                    ],
                    read_grant_approval,
                )
                .optional()?;
            if let Some(live) = live {
                return Ok(Ok(live));
            }
            let n = tx.execute(
                "INSERT INTO sm_grant_approvals (id, environment, grant_id, integration, \
                 method, path, call_hash, goal, intent, state, created_at, expires_at, \
                 decided_at, used_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14) \
                 ON CONFLICT DO NOTHING",
                params![
                    row.id.to_string(),
                    row.environment,
                    row.grant_id.to_string(),
                    row.integration,
                    row.method,
                    row.path,
                    row.call_hash,
                    row.goal,
                    row.intent,
                    row.state.as_str(),
                    us(row.created_at),
                    us(row.expires_at),
                    row.decided_at.map(us),
                    row.used_at.map(us),
                ],
            )?;
            tx.commit()?;
            Ok(if n == 0 {
                Err(Error::Conflict(format!("approval {} exists", row.id)))
            } else {
                Ok(row)
            })
        })
        .await?
    }

    async fn get_grant_approval(&self, env: &str, id: Uuid) -> Result<Option<GrantApprovalRow>> {
        let env = env.to_owned();
        self.read(move |c| {
            c.query_row(
                &format!(
                    "SELECT {GRANT_APPROVAL_COLUMNS} FROM sm_grant_approvals \
                     WHERE id = ?1 AND environment = ?2"
                ),
                params![id.to_string(), env],
                read_grant_approval,
            )
            .optional()
        })
        .await
    }

    async fn find_grant_approval(
        &self,
        env: &str,
        grant_id: Uuid,
        call_hash: &str,
    ) -> Result<Option<GrantApprovalRow>> {
        let (env, hash) = (env.to_owned(), call_hash.to_owned());
        self.read(move |c| {
            c.query_row(
                &format!(
                    "SELECT {GRANT_APPROVAL_COLUMNS} FROM sm_grant_approvals \
                     WHERE environment = ?1 AND grant_id = ?2 AND call_hash = ?3 \
                     ORDER BY created_at DESC, id DESC LIMIT 1"
                ),
                params![env, grant_id.to_string(), hash],
                read_grant_approval,
            )
            .optional()
        })
        .await
    }

    async fn list_grant_approvals(
        &self,
        env: &str,
        state: Option<ApprovalState>,
        since: Option<DateTime<Utc>>,
        limit: u32,
    ) -> Result<Vec<GrantApprovalRow>> {
        let env = env.to_owned();
        let state = state.map(ApprovalState::as_str);
        // No start: the earliest time. With `?3 IS NULL OR created_at >= ?3`
        // SQLite has no bound for the index, and reads each older row.
        let since = us(since.unwrap_or(DateTime::<Utc>::MIN_UTC));
        self.read(move |c| {
            c.prepare(&format!(
                "SELECT {GRANT_APPROVAL_COLUMNS} FROM sm_grant_approvals \
                 WHERE environment = ?1 AND (?2 IS NULL OR state = ?2) \
                 AND created_at >= ?3 ORDER BY created_at DESC, id DESC LIMIT ?4"
            ))?
            .query_map(params![env, state, since, limit], read_grant_approval)?
            .collect()
        })
        .await
    }

    async fn decide_grant_approval(
        &self,
        env: &str,
        id: Uuid,
        state: ApprovalState,
        at: DateTime<Utc>,
        until: DateTime<Utc>,
    ) -> Result<bool> {
        let env = env.to_owned();
        let n = self
            .write(move |c| {
                c.execute(
                    "UPDATE sm_grant_approvals SET state = ?3, decided_at = ?4, expires_at = ?5 \
                     WHERE id = ?1 AND environment = ?2 AND state = 'pending' AND expires_at > ?4",
                    params![id.to_string(), env, state.as_str(), us(at), us(until)],
                )
            })
            .await?;
        Ok(n > 0)
    }

    async fn use_grant_approval(&self, env: &str, id: Uuid, at: DateTime<Utc>) -> Result<bool> {
        let env = env.to_owned();
        let n = self
            .write(move |c| {
                c.execute(
                    "UPDATE sm_grant_approvals SET used_at = ?3 \
                     WHERE id = ?1 AND environment = ?2 AND state = 'approved' \
                     AND used_at IS NULL AND expires_at > ?3",
                    params![id.to_string(), env, us(at)],
                )
            })
            .await?;
        Ok(n > 0)
    }

    async fn insert_grant_call(&self, row: GrantCallRow) -> Result<()> {
        row.check_text()?;
        // SQLite has one writer at a time, so the rows commit in the order
        // of `seq`. No code deletes a row, so `MAX(seq)` never goes back.
        self.write(move |c| {
            c.execute(
                "INSERT INTO sm_grant_calls (id, environment, grant_id, integration, \
                 connection_id, method, path, status, verdict, at, goal, intent, seq) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, \
                 (SELECT COALESCE(MAX(seq), 0) + 1 FROM sm_grant_calls WHERE environment = ?2))",
                params![
                    row.id.to_string(),
                    row.environment,
                    row.grant_id.to_string(),
                    row.integration,
                    row.connection_id,
                    row.method,
                    row.path,
                    row.status,
                    row.verdict,
                    us(row.at),
                    row.goal,
                    row.intent,
                ],
            )
        })
        .await?;
        Ok(())
    }

    async fn list_grant_calls(
        &self,
        env: &str,
        grant_id: Uuid,
        limit: u32,
    ) -> Result<Vec<GrantCallRow>> {
        let env = env.to_owned();
        self.read(move |c| {
            c.prepare(&format!(
                "SELECT {GRANT_CALL_COLUMNS} FROM sm_grant_calls \
                 WHERE environment = ?1 AND grant_id = ?2 ORDER BY at DESC, id DESC LIMIT ?3"
            ))?
            .query_map(params![env, grant_id.to_string(), limit], read_grant_call)?
            .collect()
        })
        .await
    }

    async fn list_environment_grant_calls(
        &self,
        env: &str,
        after: Option<Uuid>,
        limit: u32,
    ) -> Result<Vec<GrantCallRow>> {
        // No cursor: the first row of all. `seq` starts at 1.
        let seq: i64 = if let Some(id) = after {
            let env = env.to_owned();
            self.read(move |c| {
                c.query_row(
                    "SELECT seq FROM sm_grant_calls WHERE id = ?1 AND environment = ?2",
                    params![id.to_string(), env],
                    |r| r.get(0),
                )
                .optional()
            })
            .await?
            .ok_or_else(unknown_grant_call)?
        } else {
            0
        };
        let env = env.to_owned();
        self.read(move |c| {
            c.prepare(&format!(
                "SELECT {GRANT_CALL_COLUMNS} FROM sm_grant_calls \
                 WHERE environment = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3"
            ))?
            .query_map(params![env, seq, limit], read_grant_call)?
            .collect()
        })
        .await
    }

    async fn get_environment_state(&self, env: &str) -> Result<Option<EnvironmentStateRow>> {
        let env = env.to_owned();
        self.read(move |c| {
            c.query_row(
                "SELECT environment, webhook_signing_key, updated_at \
                 FROM sm_environment_states WHERE environment = ?1",
                [env],
                |r| {
                    Ok(EnvironmentStateRow {
                        environment: r.get(0)?,
                        webhook_signing_key: r.get(1)?,
                        updated_at: get_time(r, 2)?,
                    })
                },
            )
            .optional()
        })
        .await
    }

    async fn put_environment_state(&self, row: EnvironmentStateRow) -> Result<()> {
        self.write(move |c| {
            c.execute(
                "INSERT INTO sm_environment_states (environment, webhook_signing_key, updated_at) \
                 VALUES (?1, ?2, ?3) ON CONFLICT (environment) DO UPDATE SET \
                 webhook_signing_key = excluded.webhook_signing_key, \
                 updated_at = excluded.updated_at",
                params![row.environment, row.webhook_signing_key, us(row.updated_at)],
            )
        })
        .await?;
        Ok(())
    }

    async fn count_sealed(&self, column: SealedColumn) -> Result<Vec<(String, u64)>> {
        let SealedSql { table, value, .. } = sealed_sql(column);
        // `sm1.` has 4 characters, and a key id has at most 32.
        let sql = format!(
            "SELECT CASE WHEN substr({value}, 1, 4) = 'sm1.' \
             THEN substr({value}, 5, instr(substr({value}, 5, 33), '.') - 1) \
             ELSE '' END AS key_id, COUNT(*) FROM {table} \
             WHERE {value} <> '' GROUP BY key_id"
        );
        self.read(move |c| {
            c.prepare(&sql)?
                .query_map(params![], |r| {
                    Ok((r.get(0)?, u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0)))
                })?
                .collect()
        })
        .await
    }

    async fn list_sealed(
        &self,
        column: SealedColumn,
        skip: &str,
        after: Option<&[String]>,
        limit: u32,
    ) -> Result<Vec<SealedValue>> {
        let SealedSql {
            table, key, value, ..
        } = sealed_sql(column);
        let columns = key.join(", ");
        let mut args: Vec<Box<dyn ToSql + Send>> =
            vec![Box::new(skip.to_owned()), Box::new(skip.to_owned())];
        let mut page = String::new();
        if let Some(after) = after {
            let marks = vec!["?"; key.len()].join(", ");
            page = format!("AND ({columns}) > ({marks})");
            for part in after {
                args.push(Box::new(part.clone()));
            }
        }
        let sql = format!(
            "SELECT {value}, {columns} FROM {table} \
             WHERE {value} <> '' AND substr({value}, 1, length(?)) <> ? {page} \
             ORDER BY {columns} LIMIT ?"
        );
        args.push(Box::new(i64::from(limit)));
        self.read(move |c| {
            c.prepare(&sql)?
                .query_map(
                    rusqlite::params_from_iter(args.iter().map(|a| a.as_ref() as &dyn ToSql)),
                    |r| {
                        Ok(SealedValue {
                            sealed: r.get(0)?,
                            row: (1..=key.len())
                                .map(|i| r.get(i))
                                .collect::<Result<_, _>>()?,
                        })
                    },
                )?
                .collect()
        })
        .await
    }

    async fn replace_sealed(
        &self,
        column: SealedColumn,
        changes: Vec<SealedChange>,
    ) -> Result<u64> {
        let SealedSql {
            table,
            key,
            value,
            set,
        } = sealed_sql(column);
        let columns = key.join(", ");
        let marks = vec!["?"; key.len()].join(", ");
        let sql =
            format!("UPDATE {table} SET {set} WHERE {value} = ?2 AND ({columns}) = ({marks})");
        self.write(move |c| {
            let tx = write_tx(c)?;
            let mut n = 0;
            for change in &changes {
                let args = [&change.to, &change.from].into_iter().chain(&change.row);
                n += tx.execute(&sql, rusqlite::params_from_iter(args))?;
            }
            tx.commit()?;
            Ok(u64::try_from(n).unwrap_or(u64::MAX))
        })
        .await
    }
}

/// Where the values of a sealed column are.
struct SealedSql {
    table: &'static str,
    /// The columns of the row key, in the order of the parts.
    key: &'static [&'static str],
    /// Reads the value.
    value: &'static str,
    /// Writes the value `?1`.
    set: &'static str,
}

const fn sealed_sql(column: SealedColumn) -> SealedSql {
    match column {
        SealedColumn::ClientSecret => SealedSql {
            table: "sm_integrations",
            key: &["environment", "unique_key"],
            value: "client_secret",
            set: "client_secret = ?1",
        },
        SealedColumn::InboundWebhookSecret => SealedSql {
            table: "sm_integrations",
            key: &["environment", "unique_key"],
            value: "webhook_secret",
            set: "webhook_secret = ?1",
        },
        SealedColumn::WebhookSigningKey => SealedSql {
            table: "sm_environment_states",
            key: &["environment"],
            value: "webhook_signing_key",
            set: "webhook_signing_key = ?1",
        },
        SealedColumn::Credentials => SealedSql {
            table: "sm_connections",
            key: &["environment", "provider_config_key", "connection_id"],
            value: "credentials",
            set: "credentials = ?1",
        },
        SealedColumn::Checkpoint => SealedSql {
            table: "sm_sync_states",
            key: &["connection", "sync_name"],
            value: "json_extract(data, '$.checkpoint')",
            set: "data = json_set(data, '$.checkpoint', ?1)",
        },
        SealedColumn::Record => SealedSql {
            table: "sm_records",
            key: &["connection", "model", "id"],
            value: "data",
            set: "data = ?1",
        },
        SealedColumn::PkceVerifier => SealedSql {
            table: "sm_oauth_sessions",
            key: &["state_hash"],
            value: "code_verifier",
            set: "code_verifier = ?1",
        },
    }
}

const GRANT_COLUMNS: &str = "id, environment, parent_id, display_name, end_user_id, token_hash, \
     integrations, expires_at, max_uses, uses, created_at, revoked_at, last_used_at, \
     require_purpose, require_dpop, dpop_jkt, actor_issuer, actor_subject, approval";

const GRANT_APPROVAL_COLUMNS: &str = "id, environment, grant_id, integration, method, path, \
     call_hash, goal, intent, state, created_at, expires_at, decided_at, used_at";

fn read_grant_approval(r: &Row<'_>) -> rusqlite::Result<GrantApprovalRow> {
    let state: String = r.get(9)?;
    Ok(GrantApprovalRow {
        id: get_uuid(r, 0)?,
        environment: r.get(1)?,
        grant_id: get_uuid(r, 2)?,
        integration: r.get(3)?,
        method: r.get(4)?,
        path: r.get(5)?,
        call_hash: r.get(6)?,
        goal: r.get(7)?,
        intent: r.get(8)?,
        state: ApprovalState::parse(&state).ok_or_else(|| {
            conversion(
                9,
                Type::Text,
                std::io::Error::other("unknown approval state"),
            )
        })?,
        created_at: get_time(r, 10)?,
        expires_at: get_time(r, 11)?,
        decided_at: get_opt_time(r, 12)?,
        used_at: get_opt_time(r, 13)?,
    })
}

const GRANT_CALL_COLUMNS: &str = "id, environment, grant_id, integration, connection_id, method, \
     path, status, verdict, at, goal, intent";

fn read_grant_call(r: &Row<'_>) -> rusqlite::Result<GrantCallRow> {
    Ok(GrantCallRow {
        id: get_uuid(r, 0)?,
        environment: r.get(1)?,
        grant_id: get_uuid(r, 2)?,
        integration: r.get(3)?,
        connection_id: r.get(4)?,
        method: r.get(5)?,
        path: r.get(6)?,
        status: r.get(7)?,
        verdict: r.get(8)?,
        at: get_time(r, 9)?,
        goal: r.get(10)?,
        intent: r.get(11)?,
    })
}

/// The result of a grant insert inside its transaction.
enum GrantInsert {
    Done,
    Conflict,
    UnknownParent,
}

/// A count as SQLite stores it. A count past `i64::MAX` saturates.
fn count(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// The grants of an environment with the ids of a JSON array. `CROSS JOIN`
/// makes SQLite read the array first, then each id with the primary key.
fn grants_by_id_sql() -> String {
    format!(
        "SELECT {GRANT_COLUMNS} FROM \
         (SELECT value AS want FROM json_each(?2)) AS j \
         CROSS JOIN sm_grants ON sm_grants.id = j.want \
         WHERE environment = ?1"
    )
}

/// The SQL of the grants of an end user. `sm_grants_end_user` gives the rows
/// in this order.
fn end_user_grants_sql() -> String {
    format!(
        "SELECT {GRANT_COLUMNS} FROM sm_grants WHERE environment = ?1 \
         AND end_user_id = ?2 ORDER BY created_at, id"
    )
}

fn read_grant(r: &Row<'_>) -> rusqlite::Result<GrantRow> {
    let parent: Option<String> = r.get(2)?;
    let parent_id = parent
        .map(|p| {
            Uuid::parse_str(&p).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    2,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })
        })
        .transpose()?;
    let max_uses: Option<i64> = r.get(8)?;
    let uses: i64 = r.get(9)?;
    Ok(GrantRow {
        id: get_uuid(r, 0)?,
        environment: r.get(1)?,
        parent_id,
        display_name: r.get(3)?,
        end_user_id: r.get(4)?,
        token_hash: r.get(5)?,
        integrations: get_json(r, 6)?,
        expires_at: get_time(r, 7)?,
        max_uses: max_uses.map(|n| u64::try_from(n).unwrap_or(0)),
        uses: u64::try_from(uses).unwrap_or(0),
        created_at: get_time(r, 10)?,
        revoked_at: get_opt_time(r, 11)?,
        last_used_at: get_opt_time(r, 12)?,
        require_purpose: r.get(13)?,
        require_dpop: r.get(14)?,
        dpop_jkt: r.get(15)?,
        actor: read_actor(r.get(16)?, r.get(17)?),
        approval: {
            let mode: String = r.get(18)?;
            ApprovalMode::parse(&mode).ok_or_else(|| {
                conversion(
                    18,
                    Type::Text,
                    std::io::Error::other("unknown approval mode"),
                )
            })?
        },
    })
}

/// The actor of a grant from its two columns. Both are set, or neither.
fn read_actor(issuer: Option<String>, subject: Option<String>) -> Option<GrantActor> {
    match (issuer, subject) {
        (Some(issuer), Some(subject)) => Some(GrantActor { issuer, subject }),
        _ => None,
    }
}

const API_KEY_COLUMNS: &str = "id, environment, display_name, key_hash, scopes, created_at, last_used_at, expires_at, \
     dpop_jkt";

fn read_api_key(r: &Row<'_>) -> rusqlite::Result<ApiKeyRow> {
    Ok(ApiKeyRow {
        id: get_uuid(r, 0)?,
        environment: r.get(1)?,
        display_name: r.get(2)?,
        key_hash: r.get(3)?,
        scopes: get_json(r, 4)?,
        created_at: get_time(r, 5)?,
        last_used_at: get_opt_time(r, 6)?,
        expires_at: get_opt_time(r, 7)?,
        dpop_jkt: r.get(8)?,
    })
}

const MCP_AUTH_COLUMNS: &str = "id, environment, client_id, client_name, redirect_uri, \
     code_challenge, resource, scope, state, created_at, expires_at, decided_at, approval, \
     code_hash, code_expires_at, code_used_at, client_refresh";

fn read_mcp_auth(r: &Row<'_>) -> rusqlite::Result<McpAuthRequestRow> {
    Ok(McpAuthRequestRow {
        id: get_uuid(r, 0)?,
        environment: r.get(1)?,
        client_id: r.get(2)?,
        client_name: r.get(3)?,
        redirect_uri: r.get(4)?,
        code_challenge: r.get(5)?,
        resource: r.get(6)?,
        scope: r.get(7)?,
        state: r.get(8)?,
        created_at: get_time(r, 9)?,
        expires_at: get_time(r, 10)?,
        decided_at: get_opt_time(r, 11)?,
        approval: get_opt_json(r, 12)?,
        code_hash: r.get(13)?,
        code_expires_at: get_opt_time(r, 14)?,
        code_used_at: get_opt_time(r, 15)?,
        client_refresh: r.get(16)?,
    })
}

const FAMILY_COLUMNS: &str = "id, environment, client_id, client_name, resource, approval, \
     access_id, created_at, expires_at, revoked_at, dpop_jkt";

fn read_family(r: &Row<'_>) -> rusqlite::Result<McpRefreshFamilyRow> {
    let access: Option<String> = r.get(6)?;
    Ok(McpRefreshFamilyRow {
        id: get_uuid(r, 0)?,
        environment: r.get(1)?,
        client_id: r.get(2)?,
        client_name: r.get(3)?,
        resource: r.get(4)?,
        approval: get_json(r, 5)?,
        access_id: access.map(|a| uuid_of(6, &a)).transpose()?,
        created_at: get_time(r, 7)?,
        expires_at: get_time(r, 8)?,
        revoked_at: get_opt_time(r, 9)?,
        dpop_jkt: r.get(10)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
                    rusqlite::params_from_iter(args.iter().map(|a| a.as_ref() as &dyn ToSql)),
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
