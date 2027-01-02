//! A Postgres store for San Mateo, with diesel-async and embedded migrations.
//!
//! The pool type is the same as in autumn-web 0.8 and autumn-harvest 0.7, so
//! an app can share one pool.
//!
//! ```no_run
//! use std::sync::Arc;
//! use san_mateo_postgres::PgStore;
//!
//! # async fn demo() -> san_mateo::Result<()> {
//! let store = PgStore::connect("postgres://sm:sm@localhost/sm", 8)?;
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
//! [`PgStore::connect`] makes a pool with no TLS. For TLS, build a pool with
//! a TLS connection setup and use [`PgStore::new`].

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use deadpool::managed::{Hook, HookError};
use diesel::prelude::*;
use diesel::sql_types::{Bool, Nullable, Record, Text, Timestamptz, Uuid as SqlUuid};
use diesel_async::pooled_connection::{
    AsyncDieselConnectionManager, ManagerConfig, PoolError, PoolableConnection as _,
    RecyclingMethod,
};
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use san_mateo::records::{
    Change, Cursor, LastAction, RecordQuery, RecordState, classify_delete, classify_upsert,
    next_write_time,
};
use san_mateo::store::{
    ApiKeyRow, ApprovalState, ConnectSessionRow, ConnectionFilter, ConnectionRow,
    EnvironmentStateRow, GrantApprovalRow, GrantCallRow, GrantCharge, GrantRow, GrantWindowRow,
    IntegrationRow, McpAuthDecision, McpAuthRequestRow, McpRefreshFamilyRow, McpRefreshRotation,
    OAuthSessionRow, RecordRow, RecordWrite, SealedChange, SealedColumn, SealedValue, Store,
    SyncStateRow, Upserted, charge_window, check_records, unknown_grant_call,
};
use san_mateo::{Error, Result};
use serde_json::Value;
use uuid::Uuid;

mod rows;
mod schema;

use std::time::Duration;

use rows::RecordDb;
use san_mateo::policy;

/// The idle time after which [`PgStore::connect`] checks a pool connection
/// with a query before it gives it out (`policy::POOL_CHECK_IDLE_MS`).
pub const POOL_CHECK_IDLE: Duration = Duration::from_millis(policy::POOL_CHECK_IDLE_MS);

/// The diesel-async pool type. It is the same as `autumn_harvest::DbPool`.
pub type Pool = diesel_async::pooled_connection::deadpool::Pool<diesel_async::AsyncPgConnection>;

/// The embedded migrations: (version, SQL), in order.
pub const MIGRATIONS: &[(&str, &str)] = &[
    (
        "20261013000000_san_mateo_init",
        include_str!("../migrations/20261013000000_san_mateo_init/up.sql"),
    ),
    (
        "20261206120000_record_pruned_at",
        include_str!("../migrations/20261206120000_record_pruned_at/up.sql"),
    ),
    (
        "20261206130000_integration_webhooks",
        include_str!("../migrations/20261206130000_integration_webhooks/up.sql"),
    ),
    (
        "20261206140000_api_keys",
        include_str!("../migrations/20261206140000_api_keys/up.sql"),
    ),
    (
        "20261206150000_grants",
        include_str!("../migrations/20261206150000_grants/up.sql"),
    ),
    (
        "20261207014123_mcp_auth",
        include_str!("../migrations/20261207014123_mcp_auth/up.sql"),
    ),
    (
        "20261207141434_mcp_refresh",
        include_str!("../migrations/20261207141434_mcp_refresh/up.sql"),
    ),
    (
        "20261207201012_assertion_uses",
        include_str!("../migrations/20261207201012_assertion_uses/up.sql"),
    ),
    (
        "20261208014003_grant_call_audit_index",
        include_str!("../migrations/20261208014003_grant_call_audit_index/up.sql"),
    ),
    (
        "20261208162600_grant_call_purpose",
        include_str!("../migrations/20261208162600_grant_call_purpose/up.sql"),
    ),
    (
        "20261212120000_connection_routes",
        include_str!("../migrations/20261212120000_connection_routes/up.sql"),
    ),
    (
        "20261213120000_connection_list_index",
        include_str!("../migrations/20261213120000_connection_list_index/up.sql"),
    ),
    (
        "20261214120000_connection_env_list_index",
        include_str!("../migrations/20261214120000_connection_env_list_index/up.sql"),
    ),
    (
        "20261220053551_grant_actor",
        include_str!("../migrations/20261220053551_grant_actor/up.sql"),
    ),
    (
        "20261220053945_grant_windows",
        include_str!("../migrations/20261220053945_grant_windows/up.sql"),
    ),
    (
        "20261220054540_grant_approvals",
        include_str!("../migrations/20261220054540_grant_approvals/up.sql"),
    ),
    (
        "20261220054626_dpop",
        include_str!("../migrations/20261220054626_dpop/up.sql"),
    ),
    (
        "20261224013728_grant_call_seq",
        include_str!("../migrations/20261224013728_grant_call_seq/up.sql"),
    ),
    (
        "20261224080000_grant_end_user_index",
        include_str!("../migrations/20261224080000_grant_end_user_index/up.sql"),
    ),
    (
        "20261226220000_connection_refreshable",
        include_str!("../migrations/20261226220000_connection_refreshable/up.sql"),
    ),
];

/// Returns all migrations as one SQL text. Tests and tools can run it.
#[must_use]
pub fn full_migrations_sql() -> String {
    MIGRATIONS
        .iter()
        .map(|(_, sql)| *sql)
        .collect::<Vec<_>>()
        .join("\n")
}

/// A San Mateo store in Postgres.
#[derive(Clone)]
pub struct PgStore {
    pool: Pool,
}

impl std::fmt::Debug for PgStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgStore").finish_non_exhaustive()
    }
}

/// Maps a database error. The message stays in the store error, which the
/// API does not show to callers.
fn db(e: impl std::fmt::Display) -> Error {
    Error::Store(format!("postgres: {e}"))
}

/// Returns `true` when a text has U+0000. Postgres refuses such a parameter,
/// also in a lookup. No row can have the text, so a lookup does not send
/// it: the answer is that nothing matches.
fn never_stored<T: AsRef<str>>(texts: impl IntoIterator<Item = T>) -> bool {
    texts.into_iter().any(|t| t.as_ref().contains('\0'))
}

fn from_micros(us: i64) -> Result<DateTime<Utc>> {
    DateTime::<Utc>::from_timestamp_micros(us)
        .ok_or_else(|| Error::Invalid("a time is out of range".to_owned()))
}

// `ROW(a, b) > ROW($1, $2)`. A typed operator, not an SQL literal: diesel
// prepares a query with an SQL literal again on each call.
diesel::infix_operator!(RowAfter, " > ", backend: diesel::pg::Pg);

/// The advisory lock key of the migration runner.
const MIGRATION_LOCK: i64 = 0x5341_4e4d_4154_454f;

/// One row of the lease statement. Diesel reads the column; the code only
/// counts the rows.
#[derive(QueryableByName)]
struct LeaseName {
    #[diesel(sql_type = Text)]
    #[allow(dead_code)]
    name: String,
}

impl PgStore {
    /// Makes a store on a pool.
    #[must_use]
    pub const fn new(pool: Pool) -> Self {
        Self { pool }
    }

    /// Makes a pool with no TLS and a store on it.
    ///
    /// The pool sends a check query to a connection before it gives it out
    /// only when the connection was idle for [`POOL_CHECK_IDLE`] or longer
    /// (`policy::pool_check_due`). A busy connection goes out with no extra
    /// round trip (issue 91).
    ///
    /// # Errors
    ///
    /// [`san_mateo::Error::Store`] when the URL is not a Postgres URL or the
    /// pool does not build.
    pub fn connect(database_url: &str, max_size: usize) -> Result<Self> {
        Self::connect_with_idle_check(database_url, max_size, POOL_CHECK_IDLE)
    }

    /// Makes a pool with no TLS and a store on it, with the idle time
    /// after which the pool checks a connection with a query before it
    /// gives it out. `Duration::ZERO` checks each connection, each time.
    ///
    /// Without a check, a connection that the server closed fails one store
    /// call. Diesel then marks it broken and the pool does not give it out
    /// again.
    ///
    /// # Errors
    ///
    /// [`san_mateo::Error::Store`] when the URL is not a Postgres URL or the
    /// pool does not build.
    pub fn connect_with_idle_check(
        database_url: &str,
        max_size: usize,
        idle_check: Duration,
    ) -> Result<Self> {
        let parsed =
            url::Url::parse(database_url).map_err(|_| db("the database URL is not valid"))?;
        if !matches!(parsed.scheme(), "postgres" | "postgresql") {
            return Err(db("the database URL must use postgres://"));
        }
        // `Fast` checks only for a broken connection or an open
        // transaction. The hook adds the check query for an idle connection.
        let mut config = ManagerConfig::<AsyncPgConnection>::default();
        config.recycling_method = RecyclingMethod::Fast;
        let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new_with_config(
            database_url,
            config,
        );
        let limit_ms = u64::try_from(idle_check.as_millis()).unwrap_or(u64::MAX);
        let pool = Pool::builder(manager)
            .max_size(max_size.max(1))
            .pre_recycle(Hook::async_fn(
                move |conn: &mut AsyncPgConnection, metrics| {
                    let idle_ms =
                        u64::try_from(metrics.last_used().as_millis()).unwrap_or(u64::MAX);
                    Box::pin(async move {
                        if policy::pool_check_due(idle_ms, limit_ms) {
                            // An error drops the connection, and the pool
                            // gives out another one or opens a new one.
                            conn.ping(&RecyclingMethod::Verified)
                                .await
                                .map_err(|e| HookError::Backend(PoolError::QueryError(e)))?;
                        }
                        Ok(())
                    })
                },
            ))
            .build()
            .map_err(db)?;
        Ok(Self { pool })
    }

    /// Returns the pool.
    #[must_use]
    pub const fn pool(&self) -> &Pool {
        &self.pool
    }

    async fn conn(
        &self,
    ) -> Result<deadpool::managed::Object<AsyncDieselConnectionManager<AsyncPgConnection>>> {
        self.pool.get().await.map_err(db)
    }

    /// Returns `true` when [`PgStore::migrate`] ran on the database, also
    /// when it ran in an older version. `false` means that the search path
    /// of the connection has no San Mateo tables. It writes nothing.
    ///
    /// # Errors
    ///
    /// [`san_mateo::Error::Store`] when the database gives an error.
    pub async fn is_migrated(&self) -> Result<bool> {
        let mut conn = self.conn().await?;
        diesel::select(diesel::dsl::sql::<diesel::sql_types::Bool>(
            "to_regclass('sm_schema_migrations') IS NOT NULL",
        ))
        .get_result(&mut conn)
        .await
        .map_err(db)
    }

    /// Applies the migrations that are not applied yet. Returns the versions
    /// that it applied. An advisory lock makes concurrent calls safe.
    ///
    /// # Errors
    ///
    /// [`san_mateo::Error::Store`] when a migration fails.
    pub async fn migrate(&self) -> Result<Vec<&'static str>> {
        use schema::sm_schema_migrations::dsl as m;
        let mut conn = self.conn().await?;
        conn.transaction(async |c| {
            c.batch_execute(&format!("SELECT pg_advisory_xact_lock({MIGRATION_LOCK})")).await?;
            c.batch_execute(
                "CREATE TABLE IF NOT EXISTS sm_schema_migrations (version TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())",
            )
            .await?;
            let applied: Vec<String> = m::sm_schema_migrations.select(m::version).load(c).await?;
            let mut done = Vec::new();
            for (version, sql) in MIGRATIONS {
                if applied.iter().any(|a| a == version) {
                    continue;
                }
                c.batch_execute(sql).await?;
                diesel::insert_into(m::sm_schema_migrations)
                    .values(m::version.eq(*version))
                    .execute(c)
                    .await?;
                done.push(*version);
            }
            Ok::<_, diesel::result::Error>(done)
        })
        .await
        .map_err(db)
    }
}

impl PgStore {
    /// Adds a sync state, or sets the stored data to `update` (SQL over
    /// `sm_sync_states.data` and `EXCLUDED.data`). `update` is fixed text.
    ///
    /// The write is one statement, with no transaction and no row lock on
    /// the connection. The foreign key of `sm_sync_states` refuses a state
    /// for an unknown connection, and also locks the connection row during
    /// an insert, so a delete of the connection cannot run at the same
    /// time. An update does not change the key, so it reads no connection.
    async fn write_sync_state(&self, row: &SyncStateRow, update: &str) -> Result<()> {
        let data = rows::sync_data(row)?;
        let sql = format!(
            "INSERT INTO sm_sync_states (connection, sync_name, data) VALUES ($1, $2, $3) \
             ON CONFLICT (connection, sync_name) DO UPDATE SET data = {update}"
        );
        let mut c = self.conn().await?;
        match diesel::sql_query(&sql)
            .bind::<diesel::sql_types::Uuid, _>(row.connection)
            .bind::<Text, _>(&row.sync_name)
            .bind::<diesel::sql_types::Jsonb, _>(&data)
            .execute(&mut c)
            .await
        {
            Ok(_) => Ok(()),
            Err(diesel::result::Error::DatabaseError(
                diesel::result::DatabaseErrorKind::ForeignKeyViolation,
                _,
            )) => Err(unknown_connection(row.connection)),
            Err(e) => Err(db(e)),
        }
    }
}

/// The change of a stored sync state for a pause: only `paused`.
const SYNC_STATE_PAUSED: &str =
    "jsonb_set(sm_sync_states.data, '{paused}', EXCLUDED.data -> 'paused')";

/// The rows of one statement of [`PgStore::set_syncs_paused`].
///
/// Postgres reuses the space of an old row version only after its
/// transaction ends. The states of connections that are near each other in
/// the list are in the same page. A statement that changes all rows of a page
/// finds no space in it: each update then goes to another page and writes new
/// index entries, and the table grows. So a statement takes rows that are far
/// from each other in the list, and not many of them
/// (`docs/perf/ledger/sync-pause-after/write-cost.md`).
const PAUSE_ROWS: usize = 50;

/// Sets `paused` of sync states with one statement: all of them or none. The
/// states are different.
async fn pause_syncs(c: &mut AsyncPgConnection, states: &[&SyncStateRow]) -> Result<()> {
    use schema::sm_connections::dsl as cn;
    let ids: Vec<Uuid> = states.iter().map(|r| r.connection).collect();
    let names: Vec<&str> = states.iter().map(|r| r.sync_name.as_str()).collect();
    let data = states
        .iter()
        .map(|r| rows::sync_data(r))
        .collect::<Result<Vec<Value>>>()?;
    let written = diesel::sql_query(format!(
        "INSERT INTO sm_sync_states (connection, sync_name, data) \
         SELECT u.connection, u.sync_name, u.data \
         FROM unnest($1, $2, $3) AS u (connection, sync_name, data) \
         ON CONFLICT (connection, sync_name) DO UPDATE SET data = {SYNC_STATE_PAUSED}"
    ))
    .bind::<UuidArray, _>(&ids)
    .bind::<TextArray, _>(&names)
    .bind::<diesel::sql_types::Array<diesel::sql_types::Jsonb>, _>(&data)
    .execute(c)
    .await;
    match written {
        Ok(_) => Ok(()),
        Err(
            e @ diesel::result::Error::DatabaseError(
                diesel::result::DatabaseErrorKind::ForeignKeyViolation,
                _,
            ),
        ) => {
            let known: Vec<Uuid> = cn::sm_connections
                .filter(cn::id.eq_any(&ids))
                .select(cn::id)
                .load(c)
                .await
                .map_err(db)?;
            Err(ids
                .into_iter()
                .find(|id| !known.contains(id))
                .map_or_else(|| db(e), unknown_connection))
        }
        Err(e) => Err(db(e)),
    }
}

/// Deletes connections and their records and sync states, in one transaction.
async fn delete_connections(c: &mut AsyncPgConnection, ids: &[Uuid]) -> diesel::QueryResult<()> {
    use schema::{sm_connections, sm_records, sm_sync_states};
    if ids.is_empty() {
        return Ok(());
    }
    diesel::delete(sm_records::table.filter(sm_records::connection.eq_any(ids)))
        .execute(c)
        .await?;
    diesel::delete(sm_sync_states::table.filter(sm_sync_states::connection.eq_any(ids)))
        .execute(c)
        .await?;
    diesel::delete(sm_connections::table.filter(sm_connections::id.eq_any(ids)))
        .execute(c)
        .await?;
    Ok(())
}

/// Returns `true` when the connection exists, and locks its row against a
/// delete until the transaction ends. The foreign keys give the same rule;
/// this check also gives a clear error.
async fn lock_connection(c: &mut AsyncPgConnection, id: Uuid) -> diesel::QueryResult<bool> {
    use schema::sm_connections::dsl as cn;
    let found: Option<Uuid> = cn::sm_connections
        .filter(cn::id.eq(id))
        .select(cn::id)
        .for_key_share()
        .first(c)
        .await
        .optional()?;
    Ok(found.is_some())
}

/// Locks the records of (connection, model) until the transaction ends, so
/// batches of one model run one after the other. Returns the write time of
/// the batch (see [`next_write_time`]).
async fn lock_records(
    c: &mut AsyncPgConnection,
    connection: Uuid,
    model: &str,
    now: DateTime<Utc>,
) -> diesel::QueryResult<DateTime<Utc>> {
    use schema::sm_records::dsl as r;
    diesel::sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind::<Text, _>(format!("sm_records:{connection}:{model}"))
        .execute(c)
        .await?;
    let newest: Option<DateTime<Utc>> = r::sm_records
        .filter(r::connection.eq(connection))
        .filter(r::model.eq(model))
        .select(diesel::dsl::max(r::updated_at))
        .first(c)
        .await?;
    Ok(next_write_time(now, newest))
}

/// Returns the positions of `ids` in id order. Rows are locked in this
/// order, so two batches cannot wait for each other.
fn id_order(ids: impl Iterator<Item = Uuid>) -> Vec<usize> {
    let mut order: Vec<(Uuid, usize)> = ids.enumerate().map(|(i, id)| (id, i)).collect();
    order.sort_unstable();
    order.into_iter().map(|(_, i)| i).collect()
}

/// Puts results back in input order.
fn in_input_order(order: &[usize], done: Vec<(String, Change)>) -> Vec<(String, Change)> {
    let mut out: Vec<Option<(String, Change)>> = vec![None; done.len()];
    for (&i, d) in order.iter().zip(done) {
        if let Some(slot) = out.get_mut(i) {
            *slot = Some(d);
        }
    }
    out.into_iter().flatten().collect()
}

fn unknown_connection(id: Uuid) -> Error {
    Error::UnknownConnection(id.to_string())
}

/// Reads the state of a record and locks its row.
async fn record_state(
    c: &mut AsyncPgConnection,
    connection: Uuid,
    model: &str,
    id: Uuid,
) -> diesel::QueryResult<Option<RecordState>> {
    use schema::sm_records::dsl as r;
    let found: Option<(String, Option<DateTime<Utc>>)> = r::sm_records
        .filter(r::connection.eq(connection))
        .filter(r::model.eq(model))
        .filter(r::id.eq(id))
        .select((r::data_hash, r::deleted_at))
        .for_update()
        .first(c)
        .await
        .optional()?;
    Ok(found.map(|(data_hash, deleted_at)| RecordState {
        data_hash,
        deleted: deleted_at.is_some(),
    }))
}

/// Writes one record in a transaction. Returns its change.
async fn upsert_record(
    c: &mut AsyncPgConnection,
    connection: Uuid,
    model: &str,
    w: &RecordWrite,
    now: DateTime<Utc>,
) -> diesel::QueryResult<Change> {
    use schema::sm_records::dsl as r;
    let target = r::sm_records
        .filter(r::connection.eq(connection))
        .filter(r::model.eq(model))
        .filter(r::id.eq(w.id));
    // Two tries: a concurrent insert of the same record can win the first.
    for _ in 0..2 {
        let state = record_state(c, connection, model, w.id).await?;
        let change = classify_upsert(state.as_ref(), &w.data_hash);
        match (change, state) {
            (Change::Added, None) => {
                let row = RecordDb {
                    connection,
                    model: model.to_owned(),
                    id: w.id,
                    external_id: w.external_id.clone(),
                    data: w.data.clone(),
                    data_hash: w.data_hash.clone(),
                    created_at: now,
                    updated_at: now,
                    deleted_at: None,
                    pruned_at: None,
                };
                let n = diesel::insert_into(r::sm_records)
                    .values(&row)
                    .on_conflict_do_nothing()
                    .execute(c)
                    .await?;
                if n == 1 {
                    return Ok(Change::Added);
                }
            }
            (Change::Added, Some(_)) => {
                diesel::update(target)
                    .set((
                        r::external_id.eq(&w.external_id),
                        r::data.eq(&w.data),
                        r::data_hash.eq(&w.data_hash),
                        r::created_at.eq(now),
                        r::updated_at.eq(now),
                        r::deleted_at.eq(None::<DateTime<Utc>>),
                        r::pruned_at.eq(None::<DateTime<Utc>>),
                    ))
                    .execute(c)
                    .await?;
                return Ok(Change::Added);
            }
            (Change::Updated, _) => {
                diesel::update(target)
                    .set((
                        r::data.eq(&w.data),
                        r::data_hash.eq(&w.data_hash),
                        r::updated_at.eq(now),
                        r::pruned_at.eq(None::<DateTime<Utc>>),
                    ))
                    .execute(c)
                    .await?;
                return Ok(Change::Updated);
            }
            // Pruned data comes back. The time does not change.
            (Change::Unchanged, _) => {
                diesel::update(target.filter(r::data.eq("")))
                    .set((r::data.eq(&w.data), r::pruned_at.eq(None::<DateTime<Utc>>)))
                    .execute(c)
                    .await?;
                return Ok(Change::Unchanged);
            }
            (other, _) => return Ok(other),
        }
    }
    Err(diesel::result::Error::RollbackTransaction)
}

/// The stored state of one record of a batch.
#[derive(QueryableByName)]
struct BatchState {
    #[diesel(sql_type = diesel::sql_types::Uuid)]
    id: Uuid,
    #[diesel(sql_type = Text)]
    data_hash: String,
    #[diesel(sql_type = Bool)]
    deleted: bool,
    #[diesel(sql_type = Bool)]
    pruned: bool,
}

/// The id of a row that a batch statement wrote.
#[derive(QueryableByName)]
struct WrittenId {
    #[diesel(sql_type = diesel::sql_types::Uuid)]
    id: Uuid,
}

/// The place of a row that a prune empties.
#[derive(QueryableByName)]
struct DueRow {
    #[diesel(sql_type = Text)]
    tid: String,
}

type UuidArray = diesel::sql_types::Array<diesel::sql_types::Uuid>;
type TextArray = diesel::sql_types::Array<Text>;

/// Returns `true` when an id occurs more than one time. `order` is the id
/// order of `ids`.
fn repeats(order: &[usize], ids: &[Uuid]) -> bool {
    order
        .windows(2)
        .any(|w| matches!((ids.get(w[0]), ids.get(w[1])), (Some(a), Some(b)) if a == b))
}

/// Reads the states of the records of a batch in one statement, and locks
/// their rows in id order. The value is `(state, pruned)`.
async fn record_states(
    c: &mut AsyncPgConnection,
    connection: Uuid,
    model: &str,
    ids: &[Uuid],
) -> diesel::QueryResult<std::collections::HashMap<Uuid, (RecordState, bool)>> {
    let rows: Vec<BatchState> = diesel::sql_query(
        "SELECT id, data_hash, deleted_at IS NOT NULL AS deleted, data = '' AS pruned \
         FROM sm_records WHERE connection = $1 AND model = $2 AND id = ANY($3) \
         ORDER BY id FOR UPDATE",
    )
    .bind::<diesel::sql_types::Uuid, _>(connection)
    .bind::<Text, _>(model)
    .bind::<UuidArray, _>(ids)
    .load(c)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            (
                r.id,
                (
                    RecordState {
                        data_hash: r.data_hash,
                        deleted: r.deleted,
                    },
                    r.pruned,
                ),
            )
        })
        .collect())
}

/// The writes of one record batch, by statement.
#[derive(Default)]
struct BatchWrites<'a> {
    /// New records.
    insert: Vec<&'a RecordWrite>,
    /// Deleted records that come back: new again.
    revive: Vec<&'a RecordWrite>,
    /// Records with new data.
    update: Vec<&'a RecordWrite>,
    /// Pruned records with the same data: the data comes back.
    restore: Vec<&'a RecordWrite>,
}

fn column<'a, T>(rows: &[&'a RecordWrite], f: impl Fn(&'a RecordWrite) -> T) -> Vec<T> {
    rows.iter().map(|w| f(w)).collect()
}

/// Writes a record batch with one statement for each class of change.
/// Each id occurs one time. The caller holds the row locks
/// ([`record_states`]) and the batch lock ([`lock_records`]). Returns the
/// ids that the insert did not write.
async fn write_batch(
    c: &mut AsyncPgConnection,
    connection: Uuid,
    model: &str,
    w: &BatchWrites<'_>,
    at: DateTime<Utc>,
) -> diesel::QueryResult<Vec<Uuid>> {
    let mut lost = Vec::new();
    if !w.insert.is_empty() {
        let ids = column(&w.insert, |r| r.id);
        let written: Vec<WrittenId> = diesel::sql_query(
            "INSERT INTO sm_records (connection, model, id, external_id, data, data_hash, \
             created_at, updated_at, deleted_at, pruned_at) \
             SELECT $1, $2, u.id, u.external_id, u.data, u.data_hash, $3, $3, NULL, NULL \
             FROM unnest($4, $5, $6, $7) AS u (id, external_id, data, data_hash) \
             ON CONFLICT DO NOTHING RETURNING id",
        )
        .bind::<diesel::sql_types::Uuid, _>(connection)
        .bind::<Text, _>(model)
        .bind::<Timestamptz, _>(at)
        .bind::<UuidArray, _>(&ids)
        .bind::<TextArray, _>(column(&w.insert, |r| r.external_id.as_str()))
        .bind::<TextArray, _>(column(&w.insert, |r| r.data.as_str()))
        .bind::<TextArray, _>(column(&w.insert, |r| r.data_hash.as_str()))
        .load(c)
        .await?;
        if written.len() != ids.len() {
            let written: std::collections::HashSet<Uuid> =
                written.into_iter().map(|r| r.id).collect();
            lost = ids.into_iter().filter(|id| !written.contains(id)).collect();
        }
    }
    if !w.revive.is_empty() {
        diesel::sql_query(
            "UPDATE sm_records AS r SET external_id = u.external_id, data = u.data, \
             data_hash = u.data_hash, created_at = $3, updated_at = $3, deleted_at = NULL, \
             pruned_at = NULL \
             FROM unnest($4, $5, $6, $7) AS u (id, external_id, data, data_hash) \
             WHERE r.connection = $1 AND r.model = $2 AND r.id = u.id",
        )
        .bind::<diesel::sql_types::Uuid, _>(connection)
        .bind::<Text, _>(model)
        .bind::<Timestamptz, _>(at)
        .bind::<UuidArray, _>(column(&w.revive, |r| r.id))
        .bind::<TextArray, _>(column(&w.revive, |r| r.external_id.as_str()))
        .bind::<TextArray, _>(column(&w.revive, |r| r.data.as_str()))
        .bind::<TextArray, _>(column(&w.revive, |r| r.data_hash.as_str()))
        .execute(c)
        .await?;
    }
    if !w.update.is_empty() {
        diesel::sql_query(
            "UPDATE sm_records AS r SET data = u.data, data_hash = u.data_hash, \
             updated_at = $3, pruned_at = NULL \
             FROM unnest($4, $5, $6) AS u (id, data, data_hash) \
             WHERE r.connection = $1 AND r.model = $2 AND r.id = u.id",
        )
        .bind::<diesel::sql_types::Uuid, _>(connection)
        .bind::<Text, _>(model)
        .bind::<Timestamptz, _>(at)
        .bind::<UuidArray, _>(column(&w.update, |r| r.id))
        .bind::<TextArray, _>(column(&w.update, |r| r.data.as_str()))
        .bind::<TextArray, _>(column(&w.update, |r| r.data_hash.as_str()))
        .execute(c)
        .await?;
    }
    if !w.restore.is_empty() {
        // Pruned data comes back. The time does not change.
        diesel::sql_query(
            "UPDATE sm_records AS r SET data = u.data, pruned_at = NULL \
             FROM unnest($3, $4) AS u (id, data) \
             WHERE r.connection = $1 AND r.model = $2 AND r.id = u.id AND r.data = ''",
        )
        .bind::<diesel::sql_types::Uuid, _>(connection)
        .bind::<Text, _>(model)
        .bind::<UuidArray, _>(column(&w.restore, |r| r.id))
        .bind::<TextArray, _>(column(&w.restore, |r| r.data.as_str()))
        .execute(c)
        .await?;
    }
    Ok(lost)
}

#[async_trait]
impl Store for PgStore {
    async fn insert_integration(&self, row: IntegrationRow) -> Result<()> {
        use schema::sm_integrations::dsl as i;
        row.check_text()?;
        let mut c = self.conn().await?;
        let n = diesel::insert_into(i::sm_integrations)
            .values(rows::IntegrationDb::from_row(&row)?)
            .on_conflict_do_nothing()
            .execute(&mut c)
            .await
            .map_err(db)?;
        if n == 0 {
            return Err(Error::Conflict(format!(
                "integration {} exists",
                row.unique_key
            )));
        }
        Ok(())
    }

    async fn update_integration(&self, row: IntegrationRow) -> Result<bool> {
        use schema::sm_integrations::dsl as i;
        row.check_text()?;
        let mut c = self.conn().await?;
        let n = diesel::update(
            i::sm_integrations
                .filter(i::environment.eq(&row.environment))
                .filter(i::unique_key.eq(&row.unique_key)),
        )
        .set(rows::IntegrationDb::from_row(&row)?)
        .execute(&mut c)
        .await
        .map_err(db)?;
        Ok(n > 0)
    }

    async fn get_integration(&self, env: &str, key: &str) -> Result<Option<IntegrationRow>> {
        use schema::sm_integrations::dsl as i;
        if never_stored([key]) {
            return Ok(None);
        }
        let mut c = self.conn().await?;
        i::sm_integrations
            .filter(i::environment.eq(env))
            .filter(i::unique_key.eq(key))
            .select(rows::IntegrationDb::as_select())
            .first(&mut c)
            .await
            .optional()
            .map_err(db)?
            .map(rows::IntegrationDb::into_row)
            .transpose()
    }

    async fn list_integrations(&self, env: &str) -> Result<Vec<IntegrationRow>> {
        use schema::sm_integrations::dsl as i;
        let mut c = self.conn().await?;
        let rows: Vec<rows::IntegrationDb> = i::sm_integrations
            .filter(i::environment.eq(env))
            .order(i::unique_key.asc())
            .select(rows::IntegrationDb::as_select())
            .load(&mut c)
            .await
            .map_err(db)?;
        rows.into_iter()
            .map(rows::IntegrationDb::into_row)
            .collect()
    }

    async fn delete_integration(&self, env: &str, key: &str) -> Result<bool> {
        use schema::{sm_connections::dsl as cn, sm_integrations::dsl as i};
        if never_stored([key]) {
            return Ok(false);
        }
        let mut c = self.conn().await?;
        let (env, key) = (env.to_owned(), key.to_owned());
        c.transaction(async |c| {
            let n = diesel::delete(
                i::sm_integrations
                    .filter(i::environment.eq(&env))
                    .filter(i::unique_key.eq(&key)),
            )
            .execute(c)
            .await?;
            if n == 0 {
                return Ok(false);
            }
            let ids: Vec<Uuid> = cn::sm_connections
                .filter(cn::environment.eq(&env))
                .filter(cn::provider_config_key.eq(&key))
                .select(cn::id)
                .load(c)
                .await?;
            delete_connections(c, &ids).await?;
            Ok::<_, diesel::result::Error>(true)
        })
        .await
        .map_err(db)
    }

    async fn upsert_connection(&self, row: ConnectionRow) -> Result<Upserted> {
        use schema::sm_connections::dsl as cn;
        row.check_text()?;
        let new = rows::ConnectionDb::from_row(&row)?;
        let mut c = self.conn().await?;
        // Two tries: a concurrent delete can remove the row between the steps.
        for _ in 0..2 {
            let inserted: Option<rows::ConnectionDb> = diesel::insert_into(cn::sm_connections)
                .values(&new)
                .on_conflict((cn::environment, cn::provider_config_key, cn::connection_id))
                .do_nothing()
                .returning(rows::ConnectionDb::as_returning())
                .get_result(&mut c)
                .await
                .optional()
                .map_err(db)?;
            if let Some(r) = inserted {
                return Ok(Upserted {
                    row: r.into_row()?,
                    created: true,
                });
            }
            let updated: Option<rows::ConnectionDb> = diesel::update(
                cn::sm_connections
                    .filter(cn::environment.eq(&new.environment))
                    .filter(cn::provider_config_key.eq(&new.provider_config_key))
                    .filter(cn::connection_id.eq(&new.connection_id)),
            )
            .set((new.change(), cn::version.eq(cn::version + 1)))
            .returning(rows::ConnectionDb::as_returning())
            .get_result(&mut c)
            .await
            .optional()
            .map_err(db)?;
            if let Some(r) = updated {
                return Ok(Upserted {
                    row: r.into_row()?,
                    created: false,
                });
            }
        }
        Err(Error::Store(
            "the connection changed during an upsert".to_owned(),
        ))
    }

    async fn get_connection(
        &self,
        env: &str,
        key: &str,
        connection_id: &str,
    ) -> Result<Option<ConnectionRow>> {
        use schema::sm_connections::dsl as cn;
        if never_stored([key, connection_id]) {
            return Ok(None);
        }
        let mut c = self.conn().await?;
        cn::sm_connections
            .filter(cn::environment.eq(env))
            .filter(cn::provider_config_key.eq(key))
            .filter(cn::connection_id.eq(connection_id))
            .select(rows::ConnectionDb::as_select())
            .first(&mut c)
            .await
            .optional()
            .map_err(db)?
            .map(rows::ConnectionDb::into_row)
            .transpose()
    }

    async fn list_connections(
        &self,
        env: &str,
        filter: &ConnectionFilter,
    ) -> Result<Vec<ConnectionRow>> {
        let config = filter.connection_config.as_ref();
        if never_stored(
            [
                &filter.provider_config_key,
                &filter.connection_id,
                &filter.end_user_id,
            ]
            .into_iter()
            .flatten()
            .chain(config.into_iter().flat_map(|(key, value)| [key, value])),
        ) {
            return Ok(Vec::new());
        }
        let mut c = self.conn().await?;
        let rows = load_connections(&mut c, env, filter).await.map_err(db)?;
        rows.into_iter().map(rows::ConnectionDb::into_row).collect()
    }

    async fn list_connection_keys(
        &self,
        env: &str,
        integration: &str,
    ) -> Result<Vec<(Uuid, String)>> {
        use schema::sm_connections::dsl as cn;
        if never_stored([integration]) {
            return Ok(Vec::new());
        }
        let mut c = self.conn().await?;
        // The order of `load_connections`. The statement reads only the
        // two key columns.
        cn::sm_connections
            .filter(cn::environment.eq(env))
            .filter(cn::provider_config_key.eq(integration))
            .order((cn::created_at, cn::id))
            .select((cn::id, cn::connection_id))
            .load(&mut c)
            .await
            .map_err(db)
    }

    async fn get_connections(&self, env: &str, ids: &[Uuid]) -> Result<Vec<ConnectionRow>> {
        use schema::sm_connections::dsl as cn;
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut c = self.conn().await?;
        // The primary key finds each id.
        cn::sm_connections
            .filter(cn::environment.eq(env))
            .filter(cn::id.eq_any(ids))
            .select(rows::ConnectionDb::as_select())
            .load(&mut c)
            .await
            .map_err(db)?
            .into_iter()
            .map(rows::ConnectionDb::into_row)
            .collect()
    }

    async fn update_connection(&self, row: &ConnectionRow) -> Result<Option<ConnectionRow>> {
        use schema::sm_connections::dsl as cn;
        row.check_text()?;
        let new = rows::ConnectionDb::from_row(row)?;
        let mut c = self.conn().await?;
        diesel::update(
            cn::sm_connections
                .filter(cn::id.eq(row.id))
                .filter(cn::version.eq(row.version)),
        )
        .set((new.change(), cn::version.eq(row.version + 1)))
        .returning(rows::ConnectionDb::as_returning())
        .get_result(&mut c)
        .await
        .optional()
        .map_err(db)?
        .map(rows::ConnectionDb::into_row)
        .transpose()
    }

    async fn touch_connection(&self, id: Uuid, at: DateTime<Utc>) -> Result<()> {
        use schema::sm_connections::dsl as cn;
        let mut c = self.conn().await?;
        diesel::update(cn::sm_connections.filter(cn::id.eq(id)))
            .set(cn::last_fetched_at.eq(Some(at)))
            .execute(&mut c)
            .await
            .map_err(db)?;
        Ok(())
    }

    async fn delete_connection(
        &self,
        env: &str,
        key: &str,
        connection_id: &str,
    ) -> Result<Option<ConnectionRow>> {
        use schema::sm_connections::dsl as cn;
        if never_stored([key, connection_id]) {
            return Ok(None);
        }
        let mut c = self.conn().await?;
        let (env, key, cid) = (env.to_owned(), key.to_owned(), connection_id.to_owned());
        let found = c
            .transaction(async |c| {
                let found: Option<rows::ConnectionDb> = cn::sm_connections
                    .filter(cn::environment.eq(&env))
                    .filter(cn::provider_config_key.eq(&key))
                    .filter(cn::connection_id.eq(&cid))
                    .select(rows::ConnectionDb::as_select())
                    .for_update()
                    .first(c)
                    .await
                    .optional()?;
                if let Some(r) = &found {
                    delete_connections(c, &[r.id]).await?;
                }
                Ok::<_, diesel::result::Error>(found)
            })
            .await
            .map_err(db)?;
        found.map(rows::ConnectionDb::into_row).transpose()
    }

    async fn connections_expiring_before(
        &self,
        before: DateTime<Utc>,
        after: Option<(DateTime<Utc>, Uuid)>,
        limit: usize,
    ) -> Result<Vec<ConnectionRow>> {
        use schema::sm_connections::dsl as cn;
        let mut c = self.conn().await?;
        let mut q = cn::sm_connections
            // No parameter here: the text must have the predicate of the
            // partial index.
            .filter(cn::refreshable)
            .filter(cn::refresh_exhausted.eq(false))
            .filter(cn::credentials_expires_at.lt(before))
            .into_boxed();
        if let Some((t, id)) = after {
            // A row comparison is a bound of `sm_connections_expiry`: the
            // page starts at the cursor. With `expiry > $1 OR (expiry = $1
            // AND id > $2)`, Postgres reads each row before the cursor and
            // filters it.
            type Key = Record<(Nullable<Timestamptz>, SqlUuid)>;
            q = q.filter(RowAfter::new(
                (cn::credentials_expires_at, cn::id).into_sql::<Key>(),
                (t, id).into_sql::<Key>(),
            ));
        }
        let rows: Vec<rows::ConnectionDb> = q
            .order((cn::credentials_expires_at.asc(), cn::id.asc()))
            .limit(i64::try_from(limit).unwrap_or(i64::MAX))
            .select(rows::ConnectionDb::as_select())
            .load(&mut c)
            .await
            .map_err(db)?;
        rows.into_iter().map(rows::ConnectionDb::into_row).collect()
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
        let mut c = self.conn().await?;
        let got: Vec<LeaseName> = diesel::sql_query(
            "INSERT INTO sm_leases (name, owner, until) VALUES ($1, $2, $3) \
             ON CONFLICT (name) DO UPDATE SET owner = EXCLUDED.owner, until = EXCLUDED.until \
             WHERE sm_leases.owner = EXCLUDED.owner OR sm_leases.until <= $4 \
             RETURNING name",
        )
        .bind::<Text, _>(name)
        .bind::<Text, _>(owner)
        .bind::<Timestamptz, _>(until)
        .bind::<Timestamptz, _>(now)
        .load(&mut c)
        .await
        .map_err(db)?;
        Ok(!got.is_empty())
    }

    async fn release_lease(&self, name: &str, owner: &str) -> Result<()> {
        use schema::sm_leases::dsl as l;
        let mut c = self.conn().await?;
        diesel::delete(
            l::sm_leases
                .filter(l::name.eq(name))
                .filter(l::owner.eq(owner)),
        )
        .execute(&mut c)
        .await
        .map_err(db)?;
        Ok(())
    }

    async fn insert_connect_session(&self, row: ConnectSessionRow) -> Result<()> {
        use schema::sm_connect_sessions::dsl as s;
        row.check_text()?;
        let mut c = self.conn().await?;
        diesel::insert_into(s::sm_connect_sessions)
            .values(rows::SessionDb::from_row(&row)?)
            .execute(&mut c)
            .await
            .map_err(db)?;
        Ok(())
    }

    async fn get_connect_session(&self, token_hash: &str) -> Result<Option<ConnectSessionRow>> {
        use schema::sm_connect_sessions::dsl as s;
        let mut c = self.conn().await?;
        s::sm_connect_sessions
            .filter(s::token_hash.eq(token_hash))
            .select(rows::SessionDb::as_select())
            .first(&mut c)
            .await
            .optional()
            .map_err(db)?
            .map(rows::SessionDb::into_row)
            .transpose()
    }

    async fn get_connect_session_by_id(&self, id: Uuid) -> Result<Option<ConnectSessionRow>> {
        use schema::sm_connect_sessions::dsl as s;
        let mut c = self.conn().await?;
        s::sm_connect_sessions
            .filter(s::id.eq(id))
            .select(rows::SessionDb::as_select())
            .first(&mut c)
            .await
            .optional()
            .map_err(db)?
            .map(rows::SessionDb::into_row)
            .transpose()
    }

    async fn delete_connect_session(&self, id: Uuid) -> Result<bool> {
        use schema::sm_connect_sessions::dsl as s;
        let mut c = self.conn().await?;
        let n = diesel::delete(s::sm_connect_sessions.filter(s::id.eq(id)))
            .execute(&mut c)
            .await
            .map_err(db)?;
        Ok(n > 0)
    }

    async fn insert_oauth_session(&self, row: OAuthSessionRow) -> Result<()> {
        use schema::sm_oauth_sessions::dsl as o;
        row.check_text()?;
        let mut c = self.conn().await?;
        diesel::insert_into(o::sm_oauth_sessions)
            .values(rows::OAuthDb::from_row(row))
            .execute(&mut c)
            .await
            .map_err(db)?;
        Ok(())
    }

    async fn take_oauth_session(&self, state_hash: &str) -> Result<Option<OAuthSessionRow>> {
        use schema::sm_oauth_sessions::dsl as o;
        let mut c = self.conn().await?;
        let row: Option<rows::OAuthDb> =
            diesel::delete(o::sm_oauth_sessions.filter(o::state_hash.eq(state_hash)))
                .returning(rows::OAuthDb::as_returning())
                .get_result(&mut c)
                .await
                .optional()
                .map_err(db)?;
        Ok(row.map(rows::OAuthDb::into_row))
    }

    async fn insert_mcp_auth_request(&self, row: McpAuthRequestRow) -> Result<()> {
        use schema::sm_mcp_auth_requests::dsl as m;
        row.check_text()?;
        let mut c = self.conn().await?;
        let n = diesel::insert_into(m::sm_mcp_auth_requests)
            .values(rows::McpAuthDb::from_row(row))
            .on_conflict_do_nothing()
            .execute(&mut c)
            .await
            .map_err(db)?;
        if n == 0 {
            return Err(Error::Conflict("the sign-in exists".to_owned()));
        }
        Ok(())
    }

    async fn get_mcp_auth_request(&self, env: &str, id: Uuid) -> Result<Option<McpAuthRequestRow>> {
        use schema::sm_mcp_auth_requests::dsl as m;
        let mut c = self.conn().await?;
        let row: Option<rows::McpAuthDb> = m::sm_mcp_auth_requests
            .filter(m::id.eq(id))
            .filter(m::environment.eq(env))
            .select(rows::McpAuthDb::as_select())
            .first(&mut c)
            .await
            .optional()
            .map_err(db)?;
        Ok(row.map(rows::McpAuthDb::into_row))
    }

    async fn decide_mcp_auth_request(
        &self,
        env: &str,
        id: Uuid,
        decision: McpAuthDecision,
        at: DateTime<Utc>,
    ) -> Result<bool> {
        use schema::sm_mcp_auth_requests::dsl as m;
        decision.check_text()?;
        let mut c = self.conn().await?;
        let n = diesel::update(
            m::sm_mcp_auth_requests
                .filter(m::id.eq(id))
                .filter(m::environment.eq(env))
                .filter(m::decided_at.is_null())
                .filter(m::expires_at.gt(at)),
        )
        .set((
            m::decided_at.eq(Some(at)),
            m::approval.eq(decision.approval),
            m::code_hash.eq(decision.code_hash),
            m::code_expires_at.eq(decision.code_expires_at),
        ))
        .execute(&mut c)
        .await
        .map_err(db)?;
        Ok(n > 0)
    }

    async fn take_mcp_auth_code(
        &self,
        code_hash: &str,
        at: DateTime<Utc>,
    ) -> Result<Option<McpAuthRequestRow>> {
        use schema::sm_mcp_auth_requests::dsl as m;
        let mut c = self.conn().await?;
        let row: Option<rows::McpAuthDb> = diesel::update(
            m::sm_mcp_auth_requests
                .filter(m::code_hash.eq(code_hash))
                .filter(m::code_used_at.is_null())
                .filter(m::code_expires_at.gt(at)),
        )
        .set(m::code_used_at.eq(Some(at)))
        .returning(rows::McpAuthDb::as_returning())
        .get_result(&mut c)
        .await
        .optional()
        .map_err(db)?;
        Ok(row.map(rows::McpAuthDb::into_row))
    }

    async fn insert_mcp_refresh_family(
        &self,
        row: McpRefreshFamilyRow,
        token_hash: &str,
    ) -> Result<()> {
        use schema::{sm_mcp_refresh_families::dsl as f, sm_mcp_refresh_tokens::dsl as t};
        row.check_text()?;
        let created = row.created_at;
        let id = row.id;
        let value = rows::McpRefreshFamilyDb::from_row(row);
        let hash = token_hash.to_owned();
        let mut c = self.conn().await?;
        let done = c
            .transaction(async |c| {
                let a = diesel::insert_into(f::sm_mcp_refresh_families)
                    .values(&value)
                    .on_conflict_do_nothing()
                    .execute(c)
                    .await?;
                let b = diesel::insert_into(t::sm_mcp_refresh_tokens)
                    .values((
                        t::token_hash.eq(&hash),
                        t::family_id.eq(id),
                        t::created_at.eq(created),
                    ))
                    .on_conflict_do_nothing()
                    .execute(c)
                    .await?;
                if a == 0 || b == 0 {
                    return Err(diesel::result::Error::RollbackTransaction);
                }
                Ok::<_, diesel::result::Error>(())
            })
            .await;
        match done {
            Ok(()) => Ok(()),
            Err(diesel::result::Error::RollbackTransaction) => Err(Error::Conflict(
                "the refresh token family exists".to_owned(),
            )),
            Err(e) => Err(db(e)),
        }
    }

    async fn rotate_mcp_refresh_token(
        &self,
        env: &str,
        old_hash: &str,
        new_hash: &str,
        at: DateTime<Utc>,
    ) -> Result<McpRefreshRotation> {
        use schema::{sm_mcp_refresh_families::dsl as f, sm_mcp_refresh_tokens::dsl as t};
        let (env, old_hash, new_hash) = (env.to_owned(), old_hash.to_owned(), new_hash.to_owned());
        let mut c = self.conn().await?;
        c.transaction(async |c| {
            let found: Option<(Uuid, Option<DateTime<Utc>>)> = t::sm_mcp_refresh_tokens
                .filter(t::token_hash.eq(&old_hash))
                .select((t::family_id, t::used_at))
                .for_update()
                .first(c)
                .await
                .optional()?;
            let Some((family, used)) = found else {
                return Ok(McpRefreshRotation::Unknown);
            };
            let fam: Option<rows::McpRefreshFamilyDb> = f::sm_mcp_refresh_families
                .filter(f::id.eq(family))
                .filter(f::environment.eq(&env))
                .select(rows::McpRefreshFamilyDb::as_select())
                .for_update()
                .first(c)
                .await
                .optional()?;
            let Some(fam) = fam else {
                return Ok(McpRefreshRotation::Unknown);
            };
            let mut row = fam.into_row();
            // Clone class "MCP refresh rotation" (ADR 0018). The same decision is in
            // `MemoryStore`, `PgStore` and `SqliteStore`: a used token revokes its
            // family first, then a revoked or expired family gives `Unknown`, then a
            // current token rotates. Change all three together. The conformance case
            // `mcp_refresh_rotation_checks_reuse_first` fails if they drift.
            if used.is_some() {
                if row.revoked_at.is_none() {
                    diesel::update(f::sm_mcp_refresh_families.filter(f::id.eq(family)))
                        .set(f::revoked_at.eq(Some(at)))
                        .execute(c)
                        .await?;
                    row.revoked_at = Some(at);
                }
                return Ok(McpRefreshRotation::Reused(row));
            }
            if row.revoked_at.is_some() || row.expires_at <= at {
                return Ok(McpRefreshRotation::Unknown);
            }
            diesel::update(t::sm_mcp_refresh_tokens.filter(t::token_hash.eq(&old_hash)))
                .set(t::used_at.eq(Some(at)))
                .execute(c)
                .await?;
            diesel::insert_into(t::sm_mcp_refresh_tokens)
                .values((
                    t::token_hash.eq(&new_hash),
                    t::family_id.eq(family),
                    t::created_at.eq(at),
                ))
                .execute(c)
                .await?;
            Ok::<_, diesel::result::Error>(McpRefreshRotation::Rotated(row))
        })
        .await
        .map_err(db)
    }

    async fn set_mcp_refresh_access(&self, family: Uuid, access_id: Uuid) -> Result<()> {
        use schema::sm_mcp_refresh_families::dsl as f;
        let mut c = self.conn().await?;
        diesel::update(f::sm_mcp_refresh_families.filter(f::id.eq(family)))
            .set(f::access_id.eq(Some(access_id)))
            .execute(&mut c)
            .await
            .map_err(db)?;
        Ok(())
    }

    async fn revoke_mcp_refresh_family(
        &self,
        env: &str,
        token_hash: &str,
        at: DateTime<Utc>,
    ) -> Result<Option<McpRefreshFamilyRow>> {
        use schema::{sm_mcp_refresh_families::dsl as f, sm_mcp_refresh_tokens::dsl as t};
        let mut c = self.conn().await?;
        let family = t::sm_mcp_refresh_tokens
            .filter(t::token_hash.eq(token_hash))
            .select(t::family_id);
        let row: Option<rows::McpRefreshFamilyDb> = diesel::update(
            f::sm_mcp_refresh_families
                .filter(f::id.eq_any(family))
                .filter(f::environment.eq(env))
                .filter(f::revoked_at.is_null()),
        )
        .set(f::revoked_at.eq(Some(at)))
        .returning(rows::McpRefreshFamilyDb::as_returning())
        .get_result(&mut c)
        .await
        .optional()
        .map_err(db)?;
        Ok(row.map(rows::McpRefreshFamilyDb::into_row))
    }

    async fn use_assertion(
        &self,
        key_hash: &str,
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<bool> {
        use diesel::sql_types::{Text, Timestamptz};
        let mut c = self.conn().await?;
        // One statement: a kept use wins, an expired use is replaced.
        let n = diesel::sql_query(
            "INSERT INTO sm_assertion_uses (key_hash, expires_at) VALUES ($1, $2) \
             ON CONFLICT (key_hash) DO UPDATE SET expires_at = EXCLUDED.expires_at \
             WHERE sm_assertion_uses.expires_at <= $3",
        )
        .bind::<Text, _>(key_hash)
        .bind::<Timestamptz, _>(expires_at)
        .bind::<Timestamptz, _>(now)
        .execute(&mut c)
        .await
        .map_err(db)?;
        Ok(n == 1)
    }

    async fn purge_expired(&self, now: DateTime<Utc>) -> Result<u64> {
        use schema::{
            sm_assertion_uses::dsl as u, sm_connect_sessions::dsl as s, sm_leases::dsl as l,
            sm_mcp_auth_requests::dsl as m, sm_mcp_refresh_families::dsl as f,
            sm_oauth_sessions::dsl as o,
        };
        let mut c = self.conn().await?;
        let a = diesel::delete(s::sm_connect_sessions.filter(s::expires_at.le(now)))
            .execute(&mut c)
            .await
            .map_err(db)?;
        let b = diesel::delete(o::sm_oauth_sessions.filter(o::expires_at.le(now)))
            .execute(&mut c)
            .await
            .map_err(db)?;
        let d = diesel::delete(
            m::sm_mcp_auth_requests
                .filter(m::expires_at.le(now))
                .filter(m::code_expires_at.is_null().or(m::code_expires_at.le(now))),
        )
        .execute(&mut c)
        .await
        .map_err(db)?;
        let families = diesel::delete(f::sm_mcp_refresh_families.filter(f::expires_at.le(now)))
            .execute(&mut c)
            .await
            .map_err(db)?;
        diesel::delete(l::sm_leases.filter(l::until.le(now)))
            .execute(&mut c)
            .await
            .map_err(db)?;
        diesel::delete(u::sm_assertion_uses.filter(u::expires_at.le(now)))
            .execute(&mut c)
            .await
            .map_err(db)?;
        Ok(u64::try_from(a + b + d + families).unwrap_or(u64::MAX))
    }

    async fn upsert_records(
        &self,
        connection: Uuid,
        model: &str,
        rows: Vec<RecordWrite>,
        now: DateTime<Utc>,
    ) -> Result<Vec<(String, Change)>> {
        check_records(model, &rows)?;
        let mut c = self.conn().await?;
        let model = model.to_owned();
        let order = id_order(rows.iter().map(|w| w.id));
        c.transaction(async |c| {
            if !lock_connection(c, connection).await? {
                return Ok(None);
            }
            let at = lock_records(c, connection, &model, now).await?;
            let ids: Vec<Uuid> = rows.iter().map(|w| w.id).collect();
            let mut done = Vec::with_capacity(rows.len());
            if repeats(&order, &ids) {
                // A later write of an id sees the earlier one: one at a time.
                for w in order.iter().filter_map(|&i| rows.get(i)) {
                    done.push((
                        w.external_id.clone(),
                        upsert_record(c, connection, &model, w, at).await?,
                    ));
                }
                return Ok(Some(in_input_order(&order, done)));
            }
            let states = record_states(c, connection, &model, &ids).await?;
            let mut writes = BatchWrites::default();
            for w in order.iter().filter_map(|&i| rows.get(i)) {
                let state = states.get(&w.id);
                let change = classify_upsert(state.map(|(s, _)| s), &w.data_hash);
                match (change, state) {
                    (Change::Added, None) => writes.insert.push(w),
                    (Change::Added, Some(_)) => writes.revive.push(w),
                    (Change::Updated, _) => writes.update.push(w),
                    (Change::Unchanged, Some((_, true))) => writes.restore.push(w),
                    _ => {}
                }
                done.push((w.external_id.clone(), change));
            }
            let lost = write_batch(c, connection, &model, &writes, at).await?;
            // A concurrent insert of the same record won: write it one at a
            // time, as `upsert_record` does.
            for w in writes.insert.iter().filter(|w| lost.contains(&w.id)) {
                let change = upsert_record(c, connection, &model, w, at).await?;
                let pos = order
                    .iter()
                    .position(|&i| rows.get(i).is_some_and(|r| r.id == w.id));
                if let Some(slot) = pos.and_then(|p| done.get_mut(p)) {
                    slot.1 = change;
                }
            }
            Ok::<_, diesel::result::Error>(Some(in_input_order(&order, done)))
        })
        .await
        .map_err(db)?
        .ok_or_else(|| unknown_connection(connection))
    }

    async fn delete_records(
        &self,
        connection: Uuid,
        model: &str,
        ids: Vec<(Uuid, String)>,
        now: DateTime<Utc>,
    ) -> Result<Vec<(String, Change)>> {
        use schema::sm_records::dsl as r;
        if never_stored([model]) {
            return Ok(ids.into_iter().map(|(_, e)| (e, Change::Ignored)).collect());
        }
        let mut c = self.conn().await?;
        let model = model.to_owned();
        let order = id_order(ids.iter().map(|(id, _)| *id));
        c.transaction(async |c| {
            if !lock_connection(c, connection).await? {
                return Ok(None);
            }
            let at = lock_records(c, connection, &model, now).await?;
            let keys: Vec<Uuid> = ids.iter().map(|(id, _)| *id).collect();
            let mut done = Vec::with_capacity(ids.len());
            if !repeats(&order, &keys) {
                let states = record_states(c, connection, &model, &keys).await?;
                let mut gone = Vec::new();
                for (id, external) in order.iter().filter_map(|&i| ids.get(i)) {
                    let change = classify_delete(states.get(id).map(|(s, _)| s));
                    if change == Change::Deleted {
                        gone.push(*id);
                    }
                    done.push((external.clone(), change));
                }
                if !gone.is_empty() {
                    diesel::update(
                        r::sm_records
                            .filter(r::connection.eq(connection))
                            .filter(r::model.eq(&model))
                            .filter(r::id.eq_any(&gone)),
                    )
                    .set((r::deleted_at.eq(Some(at)), r::updated_at.eq(at)))
                    .execute(c)
                    .await?;
                }
                return Ok(Some(in_input_order(&order, done)));
            }
            // A later delete of an id sees the earlier one: one at a time.
            for (id, external) in order.iter().filter_map(|&i| ids.get(i)) {
                let state = record_state(c, connection, &model, *id).await?;
                let change = classify_delete(state.as_ref());
                if change == Change::Deleted {
                    diesel::update(
                        r::sm_records
                            .filter(r::connection.eq(connection))
                            .filter(r::model.eq(&model))
                            .filter(r::id.eq(*id)),
                    )
                    .set((r::deleted_at.eq(Some(at)), r::updated_at.eq(at)))
                    .execute(c)
                    .await?;
                }
                done.push((external.clone(), change));
            }
            Ok::<_, diesel::result::Error>(Some(in_input_order(&order, done)))
        })
        .await
        .map_err(db)?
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
        use diesel::sql_types::{BigInt, Uuid as SqlUuid};
        if never_stored([model]) {
            return Ok((0, false));
        }
        let ts = from_micros(until.updated_at_us)?;
        let mut c = self.conn().await?;
        let model = model.to_owned();
        c.transaction(async |c| {
            if !lock_connection(c, connection).await? {
                return Ok(None);
            }
            // The same `(updated_at, id)` order as `list_records`. One record
            // more than `limit` tells that some are left.
            let mut due: Vec<DueRow> = diesel::sql_query(
                "SELECT ctid::text AS tid FROM sm_records \
                 WHERE connection = $1 AND model = $2 AND data <> '' \
                 AND (updated_at < $3 OR (updated_at = $3 AND id <= $4)) \
                 ORDER BY updated_at, id LIMIT $5 FOR UPDATE",
            )
            .bind::<SqlUuid, _>(connection)
            .bind::<Text, _>(&model)
            .bind::<Timestamptz, _>(ts)
            .bind::<SqlUuid, _>(until.id)
            .bind::<BigInt, _>(i64::from(limit) + 1)
            .load(c)
            .await?;
            let more = due.len() > limit as usize;
            due.truncate(limit as usize);
            if !due.is_empty() {
                // The lock keeps each row at its `ctid` until the commit.
                // This must be a second statement: when another transaction
                // changed a row while the read waited for its lock, only a
                // new snapshot sees the row at its new `ctid`.
                let tids: Vec<String> = due.iter().map(|r| r.tid.clone()).collect();
                diesel::sql_query(
                    "UPDATE sm_records SET data = '', pruned_at = $2 \
                     WHERE ctid = ANY($1::tid[])",
                )
                .bind::<TextArray, _>(tids)
                .bind::<Timestamptz, _>(now)
                .execute(c)
                .await?;
            }
            Ok::<_, diesel::result::Error>(Some((due.len() as u64, more)))
        })
        .await
        .map_err(db)?
        .ok_or_else(|| unknown_connection(connection))
    }

    async fn purge_records(&self, connection: Uuid, model: &str) -> Result<u64> {
        use schema::sm_records::dsl as r;
        if never_stored([model]) {
            return Ok(0);
        }
        let mut c = self.conn().await?;
        let model = model.to_owned();
        c.transaction(async |c| {
            if !lock_connection(c, connection).await? {
                return Ok(None);
            }
            let n = diesel::delete(
                r::sm_records
                    .filter(r::connection.eq(connection))
                    .filter(r::model.eq(&model)),
            )
            .execute(c)
            .await?;
            Ok::<_, diesel::result::Error>(Some(u64::try_from(n).unwrap_or(u64::MAX)))
        })
        .await
        .map_err(db)?
        .ok_or_else(|| unknown_connection(connection))
    }

    async fn list_records(&self, connection: Uuid, query: &RecordQuery) -> Result<Vec<RecordRow>> {
        use schema::sm_records::dsl as r;
        type Key = Record<(Timestamptz, SqlUuid)>;
        // An empty list of ids selects each record. So only a list that
        // had no other id stops here.
        let ids: Vec<&String> = query
            .external_ids
            .iter()
            .filter(|id| !never_stored([id]))
            .collect();
        if never_stored([&query.model]) || (ids.is_empty() && !query.external_ids.is_empty()) {
            return Ok(Vec::new());
        }
        let mut q = r::sm_records
            .filter(r::connection.eq(connection))
            .filter(r::model.eq(&query.model))
            .into_boxed();
        if let Some(cur) = query.cursor {
            let ts = from_micros(cur.updated_at_us)?;
            // A row comparison is a bound of `sm_records_cursor`: the page
            // starts at the cursor. With `updated_at > $1 OR (updated_at =
            // $1 AND id > $2)`, Postgres reads each row before the cursor
            // and filters it.
            q = q.filter(RowAfter::new(
                (r::updated_at, r::id).into_sql::<Key>(),
                (ts, cur.id).into_sql::<Key>(),
            ));
        }
        if let Some(us) = query.modified_after_us {
            q = q.filter(r::updated_at.ge(from_micros(us)?));
        }
        if !ids.is_empty() {
            q = q.filter(r::external_id.eq_any(ids));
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
            // The parentheses keep the `OR` inside the filter. Without them,
            // `AND` binds first and the query leaves the connection.
            q = q.filter(diesel::dsl::sql::<Bool>(&format!(
                "({})",
                parts.join(" OR ")
            )));
        }
        let mut c = self.conn().await?;
        let rows: Vec<rows::RecordDb> = q
            .order((r::updated_at.asc(), r::id.asc()))
            .limit(i64::from(query.limit) + 1)
            .select(rows::RecordDb::as_select())
            .load(&mut c)
            .await
            .map_err(db)?;
        Ok(rows.into_iter().map(rows::RecordDb::into_row).collect())
    }

    async fn put_sync_state(&self, row: SyncStateRow) -> Result<()> {
        row.check_text()?;
        // `paused`, `frequency_override_ms` and `checkpoint` have their own
        // writes: keep the stored values.
        self.write_sync_state(
            &row,
            "EXCLUDED.data || jsonb_build_object(\
             'paused', COALESCE(sm_sync_states.data -> 'paused', 'false'::jsonb), \
             'frequency_override_ms', \
             COALESCE(sm_sync_states.data -> 'frequency_override_ms', 'null'::jsonb), \
             'checkpoint', COALESCE(sm_sync_states.data -> 'checkpoint', 'null'::jsonb))",
        )
        .await
    }

    async fn set_sync_paused(&self, row: SyncStateRow) -> Result<()> {
        row.check_text()?;
        self.write_sync_state(&row, SYNC_STATE_PAUSED).await
    }

    async fn set_syncs_paused(&self, rows: Vec<SyncStateRow>) -> Result<()> {
        // One statement cannot change a row two times: a repeated state
        // keeps its first row, with the last `paused`.
        let mut states: Vec<SyncStateRow> = Vec::with_capacity(rows.len());
        let mut places = std::collections::HashMap::new();
        for row in rows {
            row.check_text()?;
            let place = *places
                .entry((row.connection, row.sync_name.clone()))
                .or_insert(states.len());
            match states.get_mut(place) {
                Some(first) => first.paused = row.paused,
                None => states.push(row),
            }
        }
        let mut c = self.conn().await?;
        let step = states.len().div_ceil(PAUSE_ROWS);
        for first in 0..step {
            let mut batch: Vec<&SyncStateRow> = states.iter().skip(first).step_by(step).collect();
            // One lock order: two pauses do not wait for each other in a
            // circle.
            batch.sort_unstable_by_key(|r| (r.connection, r.sync_name.as_str()));
            pause_syncs(&mut c, &batch).await?;
        }
        Ok(())
    }

    async fn set_sync_frequency(&self, row: SyncStateRow) -> Result<()> {
        row.check_text()?;
        self.write_sync_state(
            &row,
            "jsonb_set(sm_sync_states.data, '{frequency_override_ms}', \
             EXCLUDED.data -> 'frequency_override_ms')",
        )
        .await
    }

    async fn set_sync_checkpoint(&self, row: SyncStateRow) -> Result<()> {
        row.check_text()?;
        self.write_sync_state(
            &row,
            "jsonb_set(sm_sync_states.data, '{checkpoint}', EXCLUDED.data -> 'checkpoint')",
        )
        .await
    }

    async fn get_sync_state(
        &self,
        connection: Uuid,
        sync_name: &str,
    ) -> Result<Option<SyncStateRow>> {
        use schema::sm_sync_states::dsl as s;
        if never_stored([sync_name]) {
            return Ok(None);
        }
        let mut c = self.conn().await?;
        let found: Option<Value> = s::sm_sync_states
            .filter(s::connection.eq(connection))
            .filter(s::sync_name.eq(sync_name))
            .select(s::data)
            .first(&mut c)
            .await
            .optional()
            .map_err(db)?;
        found
            .map(|d| rows::sync_row(connection, sync_name.to_owned(), d))
            .transpose()
    }

    async fn list_sync_states(&self, connection: Uuid) -> Result<Vec<SyncStateRow>> {
        use schema::sm_sync_states::dsl as s;
        let mut c = self.conn().await?;
        let found: Vec<(String, Value)> = s::sm_sync_states
            .filter(s::connection.eq(connection))
            .order(s::sync_name.asc())
            .select((s::sync_name, s::data))
            .load(&mut c)
            .await
            .map_err(db)?;
        found
            .into_iter()
            .map(|(n, d)| rows::sync_row(connection, n, d))
            .collect()
    }

    async fn list_integration_sync_states(
        &self,
        env: &str,
        integration: &str,
        sync_name: &str,
    ) -> Result<Vec<SyncStateRow>> {
        use schema::sm_connections::dsl as cn;
        use schema::sm_sync_states::dsl as s;
        if never_stored([integration, sync_name]) {
            return Ok(Vec::new());
        }
        let mut c = self.conn().await?;
        // One statement for all connections. The planner selects the join:
        // for a large integration it hashes the two tables
        // (`docs/perf/ledger/after`).
        let found: Vec<(Uuid, Value)> = s::sm_sync_states
            .inner_join(cn::sm_connections)
            .filter(cn::environment.eq(env))
            .filter(cn::provider_config_key.eq(integration))
            .filter(s::sync_name.eq(sync_name))
            .select((s::connection, s::data))
            .load(&mut c)
            .await
            .map_err(db)?;
        found
            .into_iter()
            .map(|(id, d)| rows::sync_row(id, sync_name.to_owned(), d))
            .collect()
    }
    async fn insert_api_key(&self, row: ApiKeyRow) -> Result<()> {
        use schema::sm_api_keys::dsl as k;
        row.check_text()?;
        let mut c = self.conn().await?;
        let n = diesel::insert_into(k::sm_api_keys)
            .values(rows::ApiKeyDb::from_row(&row)?)
            .on_conflict_do_nothing()
            .execute(&mut c)
            .await
            .map_err(db)?;
        if n == 0 {
            return Err(Error::Conflict(format!(
                "API key {} exists",
                row.display_name
            )));
        }
        Ok(())
    }

    async fn list_api_keys(&self, env: &str) -> Result<Vec<ApiKeyRow>> {
        use schema::sm_api_keys::dsl as k;
        let mut c = self.conn().await?;
        let rows: Vec<rows::ApiKeyDb> = k::sm_api_keys
            .filter(k::environment.eq(env))
            .order((k::created_at.asc(), k::id.asc()))
            .select(rows::ApiKeyDb::as_select())
            .load(&mut c)
            .await
            .map_err(db)?;
        rows.into_iter().map(rows::ApiKeyDb::into_row).collect()
    }

    async fn get_api_key_by_hash(&self, key_hash: &str) -> Result<Option<ApiKeyRow>> {
        use schema::sm_api_keys::dsl as k;
        let mut c = self.conn().await?;
        k::sm_api_keys
            .filter(k::key_hash.eq(key_hash))
            .select(rows::ApiKeyDb::as_select())
            .first(&mut c)
            .await
            .optional()
            .map_err(db)?
            .map(rows::ApiKeyDb::into_row)
            .transpose()
    }

    async fn delete_api_key(&self, env: &str, id: Uuid) -> Result<bool> {
        use schema::sm_api_keys::dsl as k;
        let mut c = self.conn().await?;
        let n = diesel::delete(
            k::sm_api_keys
                .filter(k::environment.eq(env))
                .filter(k::id.eq(id)),
        )
        .execute(&mut c)
        .await
        .map_err(db)?;
        Ok(n > 0)
    }

    async fn touch_api_key(&self, id: Uuid, at: DateTime<Utc>) -> Result<()> {
        use schema::sm_api_keys::dsl as k;
        let mut c = self.conn().await?;
        diesel::update(k::sm_api_keys.filter(k::id.eq(id)))
            .set(k::last_used_at.eq(Some(at)))
            .execute(&mut c)
            .await
            .map_err(db)?;
        Ok(())
    }

    async fn insert_grant(&self, row: GrantRow) -> Result<()> {
        use schema::sm_grants::dsl as g;
        row.check_text()?;
        let value = rows::GrantDb::from_row(&row)?;
        let (env, parent) = (row.environment.clone(), row.parent_id);
        let mut c = self.conn().await?;
        let outcome = c
            .transaction(async |c| {
                if let Some(parent) = parent {
                    let found: Option<Uuid> = g::sm_grants
                        .filter(g::id.eq(parent))
                        .filter(g::environment.eq(&env))
                        .select(g::id)
                        .first(c)
                        .await
                        .optional()?;
                    if found.is_none() {
                        return Ok(Some(Error::UnknownGrant(parent.to_string())));
                    }
                }
                let n = diesel::insert_into(g::sm_grants)
                    .values(&value)
                    .on_conflict_do_nothing()
                    .execute(c)
                    .await?;
                Ok::<_, diesel::result::Error>(
                    (n == 0).then(|| Error::Conflict(format!("grant {} exists", value.id))),
                )
            })
            .await
            .map_err(db)?;
        outcome.map_or(Ok(()), Err)
    }

    async fn get_grant(&self, env: &str, id: Uuid) -> Result<Option<GrantRow>> {
        use schema::sm_grants::dsl as g;
        let mut c = self.conn().await?;
        g::sm_grants
            .filter(g::id.eq(id))
            .filter(g::environment.eq(env))
            .select(rows::GrantDb::as_select())
            .first(&mut c)
            .await
            .optional()
            .map_err(db)?
            .map(rows::GrantDb::into_row)
            .transpose()
    }

    async fn get_grants(&self, env: &str, ids: &[Uuid]) -> Result<Vec<GrantRow>> {
        use schema::sm_grants::dsl as g;
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut c = self.conn().await?;
        // The primary key finds each id.
        g::sm_grants
            .filter(g::environment.eq(env))
            .filter(g::id.eq_any(ids))
            .select(rows::GrantDb::as_select())
            .load(&mut c)
            .await
            .map_err(db)?
            .into_iter()
            .map(rows::GrantDb::into_row)
            .collect()
    }

    async fn get_grant_by_hash(&self, token_hash: &str) -> Result<Option<GrantRow>> {
        use schema::sm_grants::dsl as g;
        let mut c = self.conn().await?;
        g::sm_grants
            .filter(g::token_hash.eq(token_hash))
            .select(rows::GrantDb::as_select())
            .first(&mut c)
            .await
            .optional()
            .map_err(db)?
            .map(rows::GrantDb::into_row)
            .transpose()
    }

    async fn list_grants(&self, env: &str) -> Result<Vec<GrantRow>> {
        use schema::sm_grants::dsl as g;
        let mut c = self.conn().await?;
        let rows: Vec<rows::GrantDb> = g::sm_grants
            .filter(g::environment.eq(env))
            .order((g::created_at.asc(), g::id.asc()))
            .select(rows::GrantDb::as_select())
            .load(&mut c)
            .await
            .map_err(db)?;
        rows.into_iter().map(rows::GrantDb::into_row).collect()
    }

    async fn list_end_user_grants(&self, env: &str, end_user_id: &str) -> Result<Vec<GrantRow>> {
        use schema::sm_grants::dsl as g;
        if never_stored([end_user_id]) {
            return Ok(Vec::new());
        }
        let mut c = self.conn().await?;
        let rows: Vec<rows::GrantDb> = g::sm_grants
            .filter(g::environment.eq(env))
            .filter(g::end_user_id.eq(end_user_id))
            .order((g::created_at.asc(), g::id.asc()))
            .select(rows::GrantDb::as_select())
            .load(&mut c)
            .await
            .map_err(db)?;
        rows.into_iter().map(rows::GrantDb::into_row).collect()
    }

    async fn revoke_grant(&self, env: &str, id: Uuid, at: DateTime<Utc>) -> Result<bool> {
        use diesel::dsl::sql;
        use diesel::sql_types::Nullable;
        use schema::sm_grants::dsl as g;
        let mut c = self.conn().await?;
        let n = diesel::update(
            g::sm_grants
                .filter(g::id.eq(id))
                .filter(g::environment.eq(env)),
        )
        .set(
            g::revoked_at.eq(sql::<Nullable<diesel::sql_types::Timestamptz>>(
                "COALESCE(revoked_at, ",
            )
            .bind::<diesel::sql_types::Timestamptz, _>(at)
            .sql(")")),
        )
        .execute(&mut c)
        .await
        .map_err(db)?;
        Ok(n > 0)
    }

    async fn bind_grant_key(&self, env: &str, id: Uuid, jkt: &str) -> Result<bool> {
        use schema::sm_grants::dsl as g;
        let mut c = self.conn().await?;
        let n = diesel::update(
            g::sm_grants
                .filter(g::id.eq(id))
                .filter(g::environment.eq(env))
                .filter(g::require_dpop.eq(true))
                .filter(g::dpop_jkt.is_null()),
        )
        .set(g::dpop_jkt.eq(Some(jkt)))
        .execute(&mut c)
        .await
        .map_err(db)?;
        Ok(n > 0)
    }

    async fn charge_grants(&self, charges: &[GrantCharge], at: DateTime<Utc>) -> Result<bool> {
        use schema::sm_grant_windows::dsl as w;
        use schema::sm_grants::dsl as g;
        let list = charges.to_vec();
        let mut c = self.conn().await?;
        let outcome = c
            .transaction(async |c| {
                for charge in &list {
                    let n = diesel::update(
                        g::sm_grants
                            .filter(g::id.eq(charge.id))
                            .filter(g::revoked_at.is_null())
                            .filter(
                                g::max_uses
                                    .is_null()
                                    .or(g::uses.lt(g::max_uses.assume_not_null())),
                            ),
                    )
                    .set((g::uses.eq(g::uses + 1), g::last_used_at.eq(Some(at))))
                    .execute(c)
                    .await?;
                    if n == 0 {
                        return Err(diesel::result::Error::RollbackTransaction);
                    }
                    let Some(rate) = &charge.rate else {
                        continue;
                    };
                    // The update above holds the grant row until the commit,
                    // so no other charge moves this window in between.
                    let row: Option<(DateTime<Utc>, i64)> = w::sm_grant_windows
                        .filter(w::grant_id.eq(charge.id))
                        .filter(w::integration.eq(&rate.integration))
                        .select((w::window_start, w::uses))
                        .first(c)
                        .await
                        .optional()?;
                    let row = row.map(|(window_start, uses)| GrantWindowRow {
                        grant_id: charge.id,
                        integration: rate.integration.clone(),
                        window_start,
                        uses: u64::try_from(uses).unwrap_or(0),
                    });
                    let Some((start, uses)) = charge_window(row.as_ref(), rate.window, at) else {
                        return Err(diesel::result::Error::RollbackTransaction);
                    };
                    let uses = i64::try_from(uses).unwrap_or(i64::MAX);
                    diesel::insert_into(w::sm_grant_windows)
                        .values((
                            w::grant_id.eq(charge.id),
                            w::integration.eq(&rate.integration),
                            w::window_start.eq(start),
                            w::uses.eq(uses),
                        ))
                        .on_conflict((w::grant_id, w::integration))
                        .do_update()
                        .set((w::window_start.eq(start), w::uses.eq(uses)))
                        .execute(c)
                        .await?;
                }
                Ok::<_, diesel::result::Error>(())
            })
            .await;
        match outcome {
            Ok(()) => Ok(true),
            Err(diesel::result::Error::RollbackTransaction) => Ok(false),
            Err(e) => Err(db(e)),
        }
    }

    async fn list_grant_windows(&self, ids: &[Uuid]) -> Result<Vec<GrantWindowRow>> {
        use schema::sm_grant_windows::dsl as w;
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut c = self.conn().await?;
        let rows: Vec<(Uuid, String, DateTime<Utc>, i64)> = w::sm_grant_windows
            .filter(w::grant_id.eq_any(ids))
            .order((w::grant_id, w::integration))
            .select((w::grant_id, w::integration, w::window_start, w::uses))
            .load(&mut c)
            .await
            .map_err(db)?;
        Ok(rows
            .into_iter()
            .map(
                |(grant_id, integration, window_start, uses)| GrantWindowRow {
                    grant_id,
                    integration,
                    window_start,
                    uses: u64::try_from(uses).unwrap_or(0),
                },
            )
            .collect())
    }

    async fn park_grant_approval(&self, row: GrantApprovalRow) -> Result<GrantApprovalRow> {
        use schema::sm_grant_approvals::dsl as a;
        use schema::sm_grants::dsl as g;
        row.check_text()?;
        let value = rows::GrantApprovalDb::from_row(&row);
        let mut c = self.conn().await?;
        c.transaction(async |c| {
            // The lock on the grant row makes equal calls wait here. The
            // next statement then sees the request of the call that won.
            // This lock does not block an insert that refers to the grant.
            let found: Option<Uuid> = g::sm_grants
                .filter(g::id.eq(value.grant_id))
                .filter(g::environment.eq(&value.environment))
                .select(g::id)
                .for_no_key_update()
                .first(c)
                .await
                .optional()?;
            if found.is_none() {
                return Ok(Err(Error::UnknownGrant(value.grant_id.to_string())));
            }
            let live: Option<rows::GrantApprovalDb> = a::sm_grant_approvals
                .filter(a::environment.eq(&value.environment))
                .filter(a::grant_id.eq(value.grant_id))
                .filter(a::call_hash.eq(&value.call_hash))
                .filter(a::used_at.is_null())
                .filter(a::expires_at.gt(value.created_at))
                .order((a::created_at.desc(), a::id.desc()))
                .select(rows::GrantApprovalDb::as_select())
                .first(c)
                .await
                .optional()?;
            if let Some(live) = live {
                return Ok(live.into_row());
            }
            let n = diesel::insert_into(a::sm_grant_approvals)
                .values(&value)
                .on_conflict_do_nothing()
                .execute(c)
                .await?;
            Ok::<_, diesel::result::Error>(if n == 0 {
                Err(Error::Conflict(format!("approval {} exists", value.id)))
            } else {
                Ok(row)
            })
        })
        .await
        .map_err(db)?
    }

    async fn get_grant_approval(&self, env: &str, id: Uuid) -> Result<Option<GrantApprovalRow>> {
        use schema::sm_grant_approvals::dsl as a;
        let mut c = self.conn().await?;
        a::sm_grant_approvals
            .filter(a::id.eq(id))
            .filter(a::environment.eq(env))
            .select(rows::GrantApprovalDb::as_select())
            .first(&mut c)
            .await
            .optional()
            .map_err(db)?
            .map(rows::GrantApprovalDb::into_row)
            .transpose()
    }

    async fn find_grant_approval(
        &self,
        env: &str,
        grant_id: Uuid,
        call_hash: &str,
    ) -> Result<Option<GrantApprovalRow>> {
        use schema::sm_grant_approvals::dsl as a;
        let mut c = self.conn().await?;
        a::sm_grant_approvals
            .filter(a::environment.eq(env))
            .filter(a::grant_id.eq(grant_id))
            .filter(a::call_hash.eq(call_hash))
            .order((a::created_at.desc(), a::id.desc()))
            .select(rows::GrantApprovalDb::as_select())
            .first(&mut c)
            .await
            .optional()
            .map_err(db)?
            .map(rows::GrantApprovalDb::into_row)
            .transpose()
    }

    async fn list_grant_approvals(
        &self,
        env: &str,
        state: Option<ApprovalState>,
        since: Option<DateTime<Utc>>,
        limit: u32,
    ) -> Result<Vec<GrantApprovalRow>> {
        use schema::sm_grant_approvals::dsl as a;
        let mut c = self.conn().await?;
        let mut q = a::sm_grant_approvals
            .filter(a::environment.eq(env))
            .into_boxed();
        if let Some(state) = state {
            q = q.filter(a::state.eq(state.as_str()));
        }
        if let Some(since) = since {
            q = q.filter(a::created_at.ge(since));
        }
        let rows: Vec<rows::GrantApprovalDb> = q
            .order((a::created_at.desc(), a::id.desc()))
            .limit(i64::from(limit))
            .select(rows::GrantApprovalDb::as_select())
            .load(&mut c)
            .await
            .map_err(db)?;
        rows.into_iter()
            .map(rows::GrantApprovalDb::into_row)
            .collect()
    }

    async fn decide_grant_approval(
        &self,
        env: &str,
        id: Uuid,
        state: ApprovalState,
        at: DateTime<Utc>,
        until: DateTime<Utc>,
    ) -> Result<bool> {
        use schema::sm_grant_approvals::dsl as a;
        let mut c = self.conn().await?;
        let n = diesel::update(
            a::sm_grant_approvals
                .filter(a::id.eq(id))
                .filter(a::environment.eq(env))
                .filter(a::state.eq(ApprovalState::Pending.as_str()))
                .filter(a::expires_at.gt(at)),
        )
        .set((
            a::state.eq(state.as_str()),
            a::decided_at.eq(Some(at)),
            a::expires_at.eq(until),
        ))
        .execute(&mut c)
        .await
        .map_err(db)?;
        Ok(n > 0)
    }

    async fn use_grant_approval(&self, env: &str, id: Uuid, at: DateTime<Utc>) -> Result<bool> {
        use schema::sm_grant_approvals::dsl as a;
        let mut c = self.conn().await?;
        let n = diesel::update(
            a::sm_grant_approvals
                .filter(a::id.eq(id))
                .filter(a::environment.eq(env))
                .filter(a::state.eq(ApprovalState::Approved.as_str()))
                .filter(a::used_at.is_null())
                .filter(a::expires_at.gt(at)),
        )
        .set(a::used_at.eq(Some(at)))
        .execute(&mut c)
        .await
        .map_err(db)?;
        Ok(n > 0)
    }

    async fn insert_grant_call(&self, row: GrantCallRow) -> Result<()> {
        use schema::sm_grant_calls::dsl as k;
        row.check_text()?;
        let mut c = self.conn().await?;
        diesel::insert_into(k::sm_grant_calls)
            .values(rows::GrantCallDb::from_row(&row))
            .execute(&mut c)
            .await
            .map_err(db)?;
        Ok(())
    }

    async fn list_grant_calls(
        &self,
        env: &str,
        grant_id: Uuid,
        limit: u32,
    ) -> Result<Vec<GrantCallRow>> {
        use schema::sm_grant_calls::dsl as k;
        let mut c = self.conn().await?;
        let rows: Vec<rows::GrantCallDb> = k::sm_grant_calls
            .filter(k::environment.eq(env))
            .filter(k::grant_id.eq(grant_id))
            .order((k::at.desc(), k::id.desc()))
            .limit(i64::from(limit))
            .select(rows::GrantCallDb::as_select())
            .load(&mut c)
            .await
            .map_err(db)?;
        Ok(rows.into_iter().map(rows::GrantCallDb::into_row).collect())
    }

    async fn list_environment_grant_calls(
        &self,
        env: &str,
        after: Option<Uuid>,
        limit: u32,
    ) -> Result<Vec<GrantCallRow>> {
        use schema::sm_grant_calls::dsl as k;
        let mut c = self.conn().await?;
        let mut query = k::sm_grant_calls
            .filter(k::environment.eq(env))
            .order(k::seq.asc())
            .limit(i64::from(limit))
            .select(rows::GrantCallDb::as_select())
            .into_boxed();
        if let Some(id) = after {
            let seq: i64 = k::sm_grant_calls
                .filter(k::environment.eq(env))
                .filter(k::id.eq(id))
                .select(k::seq)
                .first(&mut c)
                .await
                .optional()
                .map_err(db)?
                .ok_or_else(unknown_grant_call)?;
            query = query.filter(k::seq.gt(seq));
        }
        let rows: Vec<rows::GrantCallDb> = query.load(&mut c).await.map_err(db)?;
        Ok(rows.into_iter().map(rows::GrantCallDb::into_row).collect())
    }

    async fn list_newest_environment_grant_calls(
        &self,
        env: &str,
        limit: u32,
    ) -> Result<Vec<GrantCallRow>> {
        use schema::sm_grant_calls::dsl as k;
        let mut c = self.conn().await?;
        let rows: Vec<rows::GrantCallDb> = k::sm_grant_calls
            .filter(k::environment.eq(env))
            .order(k::seq.desc())
            .limit(i64::from(limit))
            .select(rows::GrantCallDb::as_select())
            .load(&mut c)
            .await
            .map_err(db)?;
        Ok(rows.into_iter().map(rows::GrantCallDb::into_row).collect())
    }

    async fn get_environment_state(&self, env: &str) -> Result<Option<EnvironmentStateRow>> {
        use schema::sm_environment_states::dsl as e;
        let mut c = self.conn().await?;
        Ok(e::sm_environment_states
            .filter(e::environment.eq(env))
            .select(rows::EnvironmentStateDb::as_select())
            .first(&mut c)
            .await
            .optional()
            .map_err(db)?
            .map(rows::EnvironmentStateDb::into_row))
    }

    async fn put_environment_state(&self, row: EnvironmentStateRow) -> Result<()> {
        use schema::sm_environment_states::dsl as e;
        let mut c = self.conn().await?;
        let new = rows::EnvironmentStateDb::from_row(&row);
        diesel::insert_into(e::sm_environment_states)
            .values(&new)
            .on_conflict(e::environment)
            .do_update()
            .set((
                e::webhook_signing_key.eq(&new.webhook_signing_key),
                e::updated_at.eq(new.updated_at),
            ))
            .execute(&mut c)
            .await
            .map_err(db)?;
        Ok(())
    }

    async fn count_sealed(&self, column: SealedColumn) -> Result<Vec<(String, u64)>> {
        let SealedSql { table, value, .. } = sealed_sql(column);
        let mut c = self.conn().await?;
        // `sm1.` has 4 characters, and a key id has at most 32. Postgres
        // keeps a large value in chunks outside the row: `left` reads only
        // the first one. One expression, so it reads each value one time.
        let rows: Vec<SealedCount> = diesel::sql_query(format!(
            "SELECT coalesce(substring(left({value}, 37) from '^sm1[.]([^.]*)'), '') \
             AS key_id, COUNT(*) AS n FROM {table} WHERE {value} <> '' GROUP BY 1"
        ))
        .load(&mut c)
        .await
        .map_err(db)?;
        Ok(rows
            .into_iter()
            .map(|r| (r.key_id, u64::try_from(r.n).unwrap_or(0)))
            .collect())
    }

    async fn list_sealed(
        &self,
        column: SealedColumn,
        skip: &str,
        after: Option<&[String]>,
        limit: u32,
    ) -> Result<Vec<SealedValue>> {
        let source = sealed_sql(column);
        let (table, value, columns) = (source.table, source.value, source.columns());
        let texts: Vec<String> = source
            .key
            .iter()
            .map(|k| format!("{}::text", k.0))
            .collect();
        let texts = texts.join(", ");
        // `$3` is an empty array on the first page, and no part reads it.
        let page = after.map_or_else(
            || "cardinality($3) = 0".to_owned(),
            |_| format!("({columns}) > ({})", source.parts(3)),
        );
        let mut c = self.conn().await?;
        let rows: Vec<SealedDb> = diesel::sql_query(format!(
            "SELECT ARRAY[{texts}] AS parts, {value} AS sealed FROM {table} \
             WHERE {value} <> '' AND left({value}, length($1)) <> $1 AND {page} \
             ORDER BY {columns} LIMIT $2"
        ))
        .bind::<Text, _>(skip)
        .bind::<diesel::sql_types::BigInt, _>(i64::from(limit))
        .bind::<TextArray, _>(after.unwrap_or_default())
        .load(&mut c)
        .await
        .map_err(db)?;
        Ok(rows
            .into_iter()
            .map(|r| SealedValue {
                row: r.parts,
                sealed: r.sealed,
            })
            .collect())
    }

    async fn replace_sealed(
        &self,
        column: SealedColumn,
        changes: Vec<SealedChange>,
    ) -> Result<u64> {
        let source = sealed_sql(column);
        let sql = format!(
            "UPDATE {} SET {} WHERE {} = $2 AND ({}) = ({})",
            source.table,
            source.set,
            source.value,
            source.columns(),
            source.parts(3)
        );
        let mut c = self.conn().await?;
        let mut n = 0;
        // One transaction for each change: it holds one row lock at a time,
        // so it cannot deadlock with a record batch.
        for change in &changes {
            n += diesel::sql_query(&sql)
                .bind::<Text, _>(&change.to)
                .bind::<Text, _>(&change.from)
                .bind::<TextArray, _>(&change.row)
                .execute(&mut c)
                .await
                .map_err(db)?;
        }
        Ok(u64::try_from(n).unwrap_or(u64::MAX))
    }
}

/// Where the values of a sealed column are.
struct SealedSql {
    table: &'static str,
    /// The columns of the row key, in the order of the parts, with their
    /// types.
    key: &'static [(&'static str, &'static str)],
    /// Reads the value.
    value: &'static str,
    /// Writes the value `$1`.
    set: &'static str,
}

const fn sealed_sql(column: SealedColumn) -> SealedSql {
    match column {
        SealedColumn::ClientSecret => SealedSql {
            table: "sm_integrations",
            key: &[("environment", "text"), ("unique_key", "text")],
            value: "client_secret",
            set: "client_secret = $1",
        },
        SealedColumn::InboundWebhookSecret => SealedSql {
            table: "sm_integrations",
            key: &[("environment", "text"), ("unique_key", "text")],
            value: "webhook_secret",
            set: "webhook_secret = $1",
        },
        SealedColumn::WebhookSigningKey => SealedSql {
            table: "sm_environment_states",
            key: &[("environment", "text")],
            value: "webhook_signing_key",
            set: "webhook_signing_key = $1",
        },
        SealedColumn::Credentials => SealedSql {
            table: "sm_connections",
            key: &[
                ("environment", "text"),
                ("provider_config_key", "text"),
                ("connection_id", "text"),
            ],
            value: "credentials",
            set: "credentials = $1",
        },
        SealedColumn::Checkpoint => SealedSql {
            table: "sm_sync_states",
            key: &[("connection", "uuid"), ("sync_name", "text")],
            value: "(data ->> 'checkpoint')",
            set: "data = jsonb_set(data, '{checkpoint}', to_jsonb($1))",
        },
        SealedColumn::Record => SealedSql {
            table: "sm_records",
            key: &[("connection", "uuid"), ("model", "text"), ("id", "uuid")],
            value: "data",
            set: "data = $1",
        },
        SealedColumn::PkceVerifier => SealedSql {
            table: "sm_oauth_sessions",
            key: &[("state_hash", "text")],
            value: "code_verifier",
            set: "code_verifier = $1",
        },
    }
}

impl SealedSql {
    /// The columns of the row key as an SQL list.
    fn columns(&self) -> String {
        self.key.iter().map(|k| k.0).collect::<Vec<_>>().join(", ")
    }

    /// The parts of a row key in the text array parameter `$n`, as an SQL
    /// list with the types of the columns. So the index of the key works.
    fn parts(&self, n: u8) -> String {
        self.key
            .iter()
            .enumerate()
            .map(|(i, (_, ty))| format!("(${n}[{}])::{ty}", i + 1))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// The number of sealed values with one key id.
#[derive(QueryableByName)]
struct SealedCount {
    #[diesel(sql_type = Text)]
    key_id: String,
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    n: i64,
}

/// One sealed value and its row key.
#[derive(QueryableByName)]
struct SealedDb {
    #[diesel(sql_type = TextArray)]
    parts: Vec<String>,
    #[diesel(sql_type = Text)]
    sealed: String,
}

/// The connections of `env` that `filter` selects, in the order
/// `(created_at, id)`.
async fn load_connections(
    c: &mut AsyncPgConnection,
    env: &str,
    filter: &ConnectionFilter,
) -> diesel::QueryResult<Vec<rows::ConnectionDb>> {
    use schema::sm_connections::dsl as cn;
    let mut q = cn::sm_connections
        .filter(cn::environment.eq(env))
        .into_boxed();
    if let Some(k) = &filter.provider_config_key {
        q = q.filter(cn::provider_config_key.eq(k));
    }
    if let Some(id) = &filter.connection_id {
        q = q.filter(cn::connection_id.eq(id));
    }
    if let Some(u) = &filter.end_user_id {
        q = q.filter(cn::end_user_id.eq(u));
    }
    if let Some((key, value)) = &filter.connection_config {
        use diesel::sql_types::{Bool, Text};
        // Webhook routing: the route table gives the few connections with
        // the value (ADR 0037), through `sm_connection_routes_lookup` on the
        // first 200 characters. The full text must also be the same.
        q = q.filter(
            diesel::dsl::sql::<Bool>(
                "sm_connections.id IN (SELECT r.connection FROM sm_connection_routes AS r \
                 WHERE left(r.key, 200) = left(",
            )
            .bind::<Text, _>(key.clone())
            .sql(", 200) AND left(r.value, 200) = left(")
            .bind::<Text, _>(value.clone())
            .sql(", 200) AND r.key = ")
            .bind::<Text, _>(key.clone())
            .sql(" AND r.value = ")
            .bind::<Text, _>(value.clone())
            .sql(")"),
        );
        // The exact check of each row. The route table holds the same
        // values, so it refuses no row that the route table gives.
        // `->` reads one top-level key, so a dot in the key is not a
        // path. Only strings and numbers match.
        q = q.filter(
            diesel::dsl::sql::<Bool>("jsonb_typeof(connection_config -> ")
                .bind::<Text, _>(key.clone())
                .sql(") IN ('string', 'number') AND connection_config ->> ")
                .bind::<Text, _>(key.clone())
                .sql(" = ")
                .bind::<Text, _>(value.clone()),
        );
    }
    q.order((cn::created_at.asc(), cn::id.asc()))
        .select(rows::ConnectionDb::as_select())
        .load(c)
        .await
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

    #[test]
    fn records_and_sync_states_cascade_from_connections() {
        let sql = full_migrations_sql();
        for table in ["sm_records", "sm_sync_states", "sm_connection_routes"] {
            let at = sql
                .find(&format!("CREATE TABLE IF NOT EXISTS {table}"))
                .unwrap();
            let end = at + sql[at..].find(");").unwrap();
            assert!(
                sql[at..end].contains("REFERENCES sm_connections (id) ON DELETE CASCADE"),
                "{table}"
            );
        }
    }

    #[test]
    fn connect_rejects_a_bad_url() {
        assert!(PgStore::connect("not a url", 2).is_err());
    }

    /// The webhook routing lookup reads only the matching rows through the
    /// route table, not all connections of the integration. The count comes from `pg_stat_xact_user_tables` (this
    /// transaction only), so other tests do not change it.
    #[tokio::test]
    async fn the_config_lookup_reads_only_the_matching_rows() {
        use diesel::sql_types::BigInt;
        #[derive(QueryableByName)]
        struct Read {
            #[diesel(sql_type = BigInt)]
            n: i64,
        }
        let Ok(url) = std::env::var("SAN_MATEO_TEST_DATABASE_URL") else {
            eprintln!("SAN_MATEO_TEST_DATABASE_URL is not set: Postgres tests do nothing");
            return;
        };
        let store = PgStore::connect(&url, 2).unwrap();
        store.migrate().await.unwrap();
        let env = format!("env-{}", Uuid::new_v4().simple());
        let mut c = store.pool().get().await.unwrap();
        diesel::sql_query(
            "INSERT INTO sm_connections (id, environment, provider_config_key, connection_id, \
             provider, credentials, connection_config, metadata, tags, created_at, updated_at) \
             SELECT gen_random_uuid(), $1, 'hooks', 'c' || n, 'hooks', 'sm1.k.x', \
             CASE WHEN n % 10 = 0 THEN '{}'::jsonb \
             ELSE jsonb_build_object('installation_id', 40000000 + n) END, \
             '{}', '{}', now(), now() FROM generate_series(1, 3000) AS n",
        )
        .bind::<Text, _>(&env)
        .execute(&mut c)
        .await
        .unwrap();
        c.batch_execute("ANALYZE sm_connections, sm_connection_routes")
            .await
            .unwrap();
        let filter = ConnectionFilter {
            provider_config_key: Some("hooks".to_owned()),
            connection_config: Some(("installation_id".to_owned(), "40000077".to_owned())),
            ..ConnectionFilter::default()
        };
        let (rows, read) = c
            .transaction(async |c| {
                // The counter can also hold work of this connection that is
                // not sent to the statistics yet (a `CREATE INDEX` of the
                // migration): use the change.
                let rows_read = "SELECT (COALESCE(seq_tup_read, 0) + COALESCE(idx_tup_fetch, 0))::bigint \
                     AS n FROM pg_stat_xact_user_tables WHERE relname = 'sm_connections'";
                let before: Read = diesel::sql_query(rows_read).get_result(c).await?;
                let rows = load_connections(c, &env, &filter).await?;
                let after: Read = diesel::sql_query(rows_read).get_result(c).await?;
                Ok::<_, diesel::result::Error>((rows, after.n - before.n))
            })
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].connection_id, "c77");
        // Installation 40000077 is in this environment and can be in the
        // environments of other tests: a few rows, not 3,000.
        assert!(read <= 10, "the lookup read {read} connection rows");
    }
}
