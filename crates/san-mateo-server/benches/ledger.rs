//! The database profile of `cargo xtask ledger`.
//!
//! It fills a store with a production-shaped fixture, then runs these
//! workloads through the public entry points and counts the database work:
//!
//! - `tick`: one tick of the background loops (refresh sweep, sync
//!   scheduler, session purge), as `SanMateo::start_background` runs it each
//!   30 seconds.
//! - `sync_status`: `GET /sync/status` for the largest integration, through
//!   the router.
//! - `proxy`: `GET /proxy/contacts` through the router: an app reads five
//!   pages, one each second, for each of 20 connections of four
//!   integrations (100 calls).
//! - `connections`: `GET /connections` (the list) and `GET /connection/{id}`
//!   for 20 connections, through the router.
//! - `records`: `SanMateo::save_records` and `SanMateo::delete_records`,
//!   one batch of each for 20 connections, as a sync run sends them. Each
//!   connection has 400 records before: 40 are deleted and 10 are pruned.
//!   The save batch has 100 records (10 pruned and the same, 50 the same,
//!   25 changed, 10 deleted and back, 5 new). The delete batch has 20 (10
//!   live, 5 deleted, 5 unknown).
//! - `webhooks`: `SanMateo::receive_webhook`, as `POST /webhook/{env}/{key}`
//!   calls it, for the three largest API key integrations. Each integration
//!   gets 20 webhooks for known installations and 4 for unknown
//!   installations (72 webhooks). The provider finds the connections by the
//!   `installation_id` value in their connection config.
//! - `imports`: `SanMateo::import_connection` for 40 new API key
//!   connections and 40 known ones (new credentials), as a migration from
//!   another system does it. It shows the write cost of the
//!   `sm_connections` indexes.
//! - The reads with a `(time, id)` cursor: record pages, record prunes and
//!   the audit export. See `ledger/cursor_reads.rs`.
//! - `grants`: grant calls, `GET /grant`, `POST /grant/check` and the
//!   connection list of an end user.
//! - `grant reads` and `security events`: the reads of the grants of an end
//!   user (`ledger/grant_reads.rs`).
//! - `refresh sweep`: one hour of refresh ticks, with expired tokens that
//!   have no refresh token (`ledger/refresh_sweep.rs`).
//! - `approval inbox` and `approval flow`: the approval page of an app and
//!   ten held calls (`ledger/approvals.rs`).
//! - `keys` and `reseal`: the end of an encryption key rotation, with
//!   records of up to 100 KB (`ledger/key_rotation.rs`).
//! - `agent sessions`: the MCP messages of an agent with a grant, from the
//!   session start to three provider calls (`ledger/agent_sessions.rs`).
//! - `sync pause` and `sync start`: an operator pauses the syncs of the
//!   largest integration and starts them again (`ledger/sync_pause.rs`).
//!
//! The counters do not use the clock:
//!
//! - SQLite: statements, VM steps, full-scan steps, sorts and
//!   automatic-index rows of each statement (`sqlite3_stmt_status`, read in
//!   the `SQLITE_TRACE_PROFILE` callback).
//! - Postgres: calls, shared buffers (hit + read) and rows of each statement
//!   (`pg_stat_statements`), and `EXPLAIN (ANALYZE, BUFFERS)` plans.
//!
//! Each workload also gives a digest of its result, so a change to a store
//! can show that the result did not change.
//!
//! Arguments: `--store sqlite|postgres|all`, `--sizes 500,2000,8000`,
//! `--out DIR`. Without `--bench` (as `cargo test --all-targets` runs it),
//! it does one small SQLite run. Postgres needs `SAN_MATEO_LEDGER_DATABASE_URL`. The bench
//! deletes all data in that database, so give it a database of its own.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::significant_drop_tightening,
    missing_docs
)]

use std::sync::LazyLock;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, TimeZone, Utc};
use diesel::QueryableByName;
use diesel::sql_types::{BigInt, Text};
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use san_mateo::clock::{ManualClock, SeqEntropy};
use san_mateo::credentials::OAuth2Credentials;
use san_mateo::store::{SyncCounts, SyncStateRow, SyncStatus};
use san_mateo::transport::{HttpRequest, HttpResponse, HttpTransport, TransportError};
use san_mateo::{
    Catalog, Credentials, EndUser, EnvironmentConfig, GrantSpec, ImportConnection, KeyRing,
    NewIntegration, Registry, SanMateo, Secret, Store, SyncContext, SyncFunction, SyncSpec,
};
use san_mateo_postgres::PgStore;
use san_mateo_sqlite::SqliteStore;
use san_mateo_sqlite::rusqlite::trace::{TraceEvent, TraceEventCodes};
use san_mateo_sqlite::rusqlite::{self, Connection, StatementStatus};
use serde_json::{Map, json};
use tower::ServiceExt as _;

#[path = "ledger/agent_sessions.rs"]
mod agent_sessions;
#[path = "ledger/approvals.rs"]
mod approvals;
#[path = "ledger/cursor_reads.rs"]
mod cursor_reads;
#[path = "ledger/grant_reads.rs"]
mod grant_reads;
#[path = "ledger/key_rotation.rs"]
mod key_rotation;
#[path = "ledger/refresh_sweep.rs"]
mod refresh_sweep;
#[path = "ledger/sync_pause.rs"]
mod sync_pause;

const PROD: &str = "prod";
const DEV: &str = "dev";
const PROD_SECRET: &str = "sk_ledger_prod_0123456789";
const DEV_SECRET: &str = "sk_ledger_dev_0123456789";
/// Integrations in each environment.
const INTEGRATIONS: usize = 12;
/// Integrations with syncs: the three largest.
const SYNCED: usize = 3;
/// The `dev` environment has this part of the `prod` connections.
const DEV_SHARE: f64 = 0.1;
/// The environments of the fixture: `prod` and `dev`.
const ENVIRONMENTS: u64 = 2;

const CATALOG: &str = r"
crm:
    display_name: Ledger CRM
    auth_mode: OAUTH2
    authorization_url: https://auth.crm.example.com/authorize
    token_url: https://auth.crm.example.com/token
    proxy:
        base_url: https://api.crm.example.com
keyed:
    display_name: Ledger Keyed
    auth_mode: API_KEY
    proxy:
        base_url: https://api.keyed.example.com
        headers:
            x-api-key: ${apiKey}
    inbound_webhook:
        routing:
            - pointer: /installation/id
              connection_config: installation_id
        event_type:
            header: x-hook-event
";

/// The syncs of each synced integration: name, frequency, auto start.
const SYNCS: [(&str, u64, bool); 3] = [
    ("contacts", 3_600, true),
    ("deals", 900, true),
    ("events", 86_400, false),
];

fn t0() -> DateTime<Utc> {
    Utc.timestamp_opt(1_780_000_000, 0).unwrap()
}

/// A seeded random source (`SplitMix64`), so each run makes the same data.
struct Rng(u64);

impl Rng {
    const fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A number in `0..n`.
    const fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    /// `true` with `percent` percent.
    const fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

/// FNV-1a 64: a stable digest of a result.
fn digest(bytes: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{h:016x}")
}

fn key(i: usize) -> String {
    format!("app-{i:02}")
}

/// The connections of each integration: a Zipf share of `total`.
fn shares(total: usize) -> Vec<usize> {
    let h: f64 = (1..=INTEGRATIONS).map(|k| 1.0 / k as f64).sum();
    (1..=INTEGRATIONS)
        .map(|k| ((total as f64) / (k as f64) / h).round().max(1.0) as usize)
        .collect()
}

struct Noop(SyncSpec);

#[async_trait]
impl SyncFunction for Noop {
    fn spec(&self) -> SyncSpec {
        self.0.clone()
    }
    async fn run(&self, _ctx: &SyncContext) -> san_mateo::Result<()> {
        Ok(())
    }
}

fn registry() -> Registry {
    let mut r = Registry::new();
    for i in 0..SYNCED {
        for (name, secs, auto) in SYNCS {
            r = r.sync(Noop(SyncSpec {
                name: name.to_owned(),
                integration: key(i),
                models: vec![format!("{name}-model")],
                frequency: Duration::from_secs(secs),
                auto_start: auto,
            }));
        }
    }
    r
}

/// The fake provider API. It gives the same small reply to each call.
struct Upstream;

#[async_trait]
impl HttpTransport for Upstream {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        if let Some(token) = refresh_sweep::token_reply(request.url.as_str()) {
            return Ok(HttpResponse::json(200, &token));
        }
        Ok(HttpResponse::json(
            200,
            &json!({"results": [{"id": "c-1"}], "next": null}),
        ))
    }
}

/// A process on `store`. With `rotated`, its active key is `k2`, and it
/// still opens the values of `k1`.
fn service(
    store: Arc<dyn Store>,
    clock: Arc<ManualClock>,
    idp: &grant_reads::Idp,
    rotated: bool,
) -> SanMateo {
    let mut ring = KeyRing::new("k1", *TEST_KEY).unwrap();
    if rotated {
        ring = ring
            .with_key("k2", *NEXT_KEY)
            .unwrap()
            .activate("k2")
            .unwrap();
    }
    let mut prod = EnvironmentConfig::new(PROD, PROD_SECRET);
    prod.signal_issuers = vec![idp.issuer()];
    prod.grant_connect_url = Some("https://app.example.com/connect".to_owned());
    SanMateo::builder()
        .server_url("https://sm.example.com")
        .environment(prod)
        .environment(EnvironmentConfig::new(DEV, DEV_SECRET))
        .catalog(Catalog::from_yaml_str(CATALOG).unwrap())
        .store(store)
        .key_ring(ring)
        .transport(Arc::new(Upstream))
        .clock(clock)
        .entropy(Arc::new(SeqEntropy::default()))
        .registry(registry())
        .build()
        .unwrap()
}

/// The fixture facts that the report states.
#[derive(Default)]
struct Fixture {
    connections: BTreeMap<String, usize>,
    sync_states: usize,
    paused: usize,
    due: usize,
    end_user_null: usize,
    /// `prod` API key connections with an `installation_id`.
    installations: usize,
}

/// Fills the store. `total` is the number of `prod` connections.
async fn seed(san: &SanMateo, clock: &ManualClock, total: usize) -> Fixture {
    let mut rng = Rng(0x5eed_1ed6_e000 + total as u64);
    let mut fx = Fixture::default();
    let start = t0() - chrono::Duration::days(365);
    clock.set(start);
    for (env, scale) in [(PROD, 1.0), (DEV, DEV_SHARE)] {
        for i in 0..INTEGRATIONS {
            let oauth = i % 2 == 0;
            san.create_integration(
                env,
                NewIntegration {
                    unique_key: key(i),
                    provider: if oauth { "crm" } else { "keyed" }.to_owned(),
                    client_id: oauth.then(|| format!("client-{i}")),
                    client_secret: oauth.then(|| Secret::new(format!("secret-{i}"))),
                    // The API key provider routes webhooks with no signature.
                    allow_unverified_webhooks: !oauth,
                    ..NewIntegration::default()
                },
            )
            .await
            .unwrap();
        }
        let counts = shares(((total as f64) * scale).round() as usize);
        // Connections come in over a year, in a mixed order of integrations.
        let mut order: Vec<usize> = counts
            .iter()
            .enumerate()
            .flat_map(|(i, n)| std::iter::repeat_n(i, *n))
            .collect();
        for k in (1..order.len()).rev() {
            order.swap(k, rng.below(k as u64 + 1) as usize);
        }
        let step = chrono::Duration::seconds(365 * 86_400 / order.len().max(1) as i64);
        for (n, i) in order.into_iter().enumerate() {
            clock.advance(step);
            let oauth = i % 2 == 0;
            let credentials = if oauth {
                Credentials::OAuth2(OAuth2Credentials {
                    access_token: Secret::new(format!("at-{env}-{n}")),
                    refresh_token: Some(Secret::new(format!("rt-{env}-{n}"))),
                    // Far after the sweep window: the sweep reads and
                    // refreshes nothing, as in most ticks.
                    expires_at: Some(t0() + chrono::Duration::hours(2 + rng.below(22) as i64)),
                    raw: json!({}),
                })
            } else {
                Credentials::ApiKey {
                    api_key: Secret::new(format!("key-{env}-{n}")),
                }
            };
            let end_user = if rng.chance(60) {
                Some(EndUser {
                    id: format!("user-{}", rng.below(5_000)),
                    email: rng.chance(70).then(|| format!("u{n}@example.com")),
                    ..EndUser::default()
                })
            } else {
                if env == PROD {
                    fx.end_user_null += 1;
                }
                None
            };
            let mut metadata = Map::new();
            if rng.chance(50) {
                metadata.insert("plan".into(), json!(["free", "team", "pro"][n % 3]));
            }
            // Most API key connections have an installation id, as a JSON
            // number. Some have no connection config.
            let mut connection_config = Map::new();
            if !oauth && rng.chance(90) {
                connection_config.insert("installation_id".into(), json!(installation(n)));
                if env == PROD {
                    fx.installations += 1;
                }
            }
            let conn = san
                .import_connection(
                    env,
                    ImportConnection {
                        connection_id: Some(format!("acct-{n:06}")),
                        provider_config_key: key(i),
                        credentials,
                        connection_config,
                        metadata,
                        tags: BTreeMap::new(),
                        end_user,
                        webhook_url_override: None,
                    },
                )
                .await
                .unwrap();
            if env == PROD {
                *fx.connections.entry(key(i)).or_default() += 1;
            }
            if i < SYNCED {
                seed_sync_states(san, &mut rng, &mut fx, env, conn.id).await;
            }
        }
    }
    clock.set(t0());
    fx
}

async fn seed_sync_states(
    san: &SanMateo,
    rng: &mut Rng,
    fx: &mut Fixture,
    env: &str,
    connection: uuid::Uuid,
) {
    let store = san.store();
    for (name, secs, auto) in SYNCS {
        // A manual sync that nobody started has no state.
        if !auto && rng.chance(10) {
            continue;
        }
        let freq = secs as i64;
        // About 1 % of the auto syncs are due at `t0`: a 30 s tick of an
        // hourly sync finds 30 / 3600 = 0.8 % of them due.
        let due = auto && rng.chance(1);
        let ago = if due {
            freq + 1 + rng.below(60) as i64
        } else {
            rng.below((freq * 9 / 10) as u64) as i64 + 30
        };
        let started = t0() - chrono::Duration::seconds(ago);
        let failed = rng.chance(4);
        store
            .put_sync_state(SyncStateRow {
                connection,
                sync_name: name.to_owned(),
                status: if failed {
                    SyncStatus::Error
                } else {
                    SyncStatus::Success
                },
                frequency_ms: secs * 1_000,
                paused: false,
                last_started_at: Some(started),
                last_finished_at: Some(started + chrono::Duration::seconds(5)),
                last_success_at: (!failed).then_some(started),
                last_error: failed.then(|| "upstream answered 503".to_owned()),
                last_counts: SyncCounts {
                    added: rng.below(50),
                    updated: rng.below(500),
                    deleted: rng.below(5),
                },
                frequency_override_ms: None,
                checkpoint: None,
            })
            .await
            .unwrap();
        let paused = rng.chance(5);
        if paused {
            let row = SyncStateRow {
                paused: true,
                ..store
                    .get_sync_state(connection, name)
                    .await
                    .unwrap()
                    .unwrap()
            };
            store.set_sync_paused(row).await.unwrap();
        }
        if env == PROD {
            fx.sync_states += 1;
            fx.paused += usize::from(paused);
            fx.due += usize::from(due && !paused);
        }
    }
}

/// The counters of one statement text.
#[derive(Default, Clone)]
struct Stat {
    calls: u64,
    /// SQLite VM steps, or Postgres shared buffers (hit + read).
    cost: u64,
    full_scan: u64,
    sort: u64,
    autoindex: u64,
    /// Postgres WAL bytes. SQLite: zero.
    wal_bytes: u64,
}

type Profile = BTreeMap<String, Stat>;

/// The SQLite profile. `None`: do not count.
static SQLITE_PROFILE: Mutex<Option<Profile>> = Mutex::new(None);

fn squash(sql: &str) -> String {
    sql.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn sqlite_trace(event: TraceEvent<'_>) {
    if let TraceEvent::Profile(stmt, _) = event {
        let mut guard = SQLITE_PROFILE.lock().unwrap();
        if let Some(profile) = guard.as_mut() {
            let s = profile.entry(squash(&stmt.sql())).or_default();
            let get = |st| u64::try_from(stmt.get_status(st)).unwrap_or(0);
            s.calls += 1;
            s.cost += get(StatementStatus::VmStep);
            s.full_scan += get(StatementStatus::FullscanStep);
            s.sort += get(StatementStatus::Sort);
            s.autoindex += get(StatementStatus::AutoIndex);
        }
    }
}

fn sqlite_open(path: &Path) -> rusqlite::Result<Connection> {
    let mut c = Connection::open(path)?;
    c.trace_v2(
        TraceEventCodes::SQLITE_TRACE_PROFILE,
        Some(sqlite_trace as fn(TraceEvent<'_>)),
    )?;
    Ok(c)
}

#[derive(QueryableByName)]
struct PgStat {
    #[diesel(sql_type = Text)]
    query: String,
    #[diesel(sql_type = BigInt)]
    calls: i64,
    #[diesel(sql_type = BigInt)]
    blocks: i64,
    #[diesel(sql_type = BigInt)]
    wal_bytes: i64,
}

#[derive(QueryableByName)]
struct PlanLine {
    #[diesel(sql_type = Text)]
    #[diesel(column_name = "QUERY PLAN")]
    line: String,
}

#[derive(QueryableByName)]
struct EndUserId {
    #[diesel(sql_type = Text)]
    end_user_id: String,
}

/// The store under test, with its counters.
enum Probe {
    Sqlite { path: PathBuf },
    Postgres { url: String },
}

impl Probe {
    const fn name(&self) -> &'static str {
        match self {
            Self::Sqlite { .. } => "sqlite",
            Self::Postgres { .. } => "postgres",
        }
    }

    async fn reset(&self) {
        match self {
            Self::Sqlite { .. } => *SQLITE_PROFILE.lock().unwrap() = Some(Profile::new()),
            Self::Postgres { url } => {
                let mut c = AsyncPgConnection::establish(url).await.unwrap();
                c.batch_execute("SELECT pg_stat_statements_reset()")
                    .await
                    .unwrap();
            }
        }
    }

    async fn take(&self) -> Profile {
        match self {
            Self::Sqlite { .. } => SQLITE_PROFILE.lock().unwrap().take().unwrap_or_default(),
            Self::Postgres { url } => {
                let mut c = AsyncPgConnection::establish(url).await.unwrap();
                let rows: Vec<PgStat> = diesel::sql_query(
                    "SELECT query, calls::bigint AS calls, \
                     (shared_blks_hit + shared_blks_read)::bigint AS blocks, \
                     wal_bytes::bigint AS wal_bytes \
                     FROM pg_stat_statements \
                     WHERE dbid = (SELECT oid FROM pg_database WHERE datname = current_database()) \
                     AND query NOT LIKE '%pg_stat_statements%'",
                )
                .load(&mut c)
                .await
                .unwrap();
                rows.into_iter()
                    .map(|r| {
                        (
                            squash(&r.query),
                            Stat {
                                calls: r.calls as u64,
                                cost: r.blocks as u64,
                                wal_bytes: r.wal_bytes as u64,
                                ..Stat::default()
                            },
                        )
                    })
                    .collect()
            }
        }
    }

    /// Updates the planner statistics on Postgres, as autovacuum does
    /// after a large write. Without it, the plans use the statistics of
    /// an empty table.
    async fn analyze(&self) {
        if let Self::Postgres { url } = self {
            let mut c = AsyncPgConnection::establish(url).await.unwrap();
            c.batch_execute("ANALYZE").await.unwrap();
        }
    }

    /// The plans of the statements that the workloads repeat.
    async fn plans(&self, sample: uuid::Uuid) -> String {
        let id = sample.to_string();
        let mut out = String::new();
        match self {
            Self::Sqlite { path } => {
                let c = Connection::open(path).unwrap();
                for (label, sql) in [
                    (
                        "get_sync_state",
                        format!(
                            "SELECT data FROM sm_sync_states WHERE connection = '{id}' \
                             AND sync_name = 'contacts'"
                        ),
                    ),
                    (
                        "list_connections by integration",
                        format!(
                            "SELECT id FROM sm_connections WHERE environment = '{PROD}' \
                             AND provider_config_key = 'app-00' ORDER BY created_at, id"
                        ),
                    ),
                    (
                        "list_connections by environment",
                        format!(
                            "SELECT id FROM sm_connections WHERE environment = '{PROD}' \
                             ORDER BY created_at, id"
                        ),
                    ),
                    (
                        "list_connection_keys",
                        format!(
                            "SELECT id, connection_id FROM sm_connections \
                             WHERE environment = '{PROD}' AND provider_config_key = 'app-00' \
                             ORDER BY created_at, id"
                        ),
                    ),
                    (
                        "list_connections by integration and end user (grant calls)",
                        format!(
                            "SELECT id FROM sm_connections \
                             INDEXED BY sm_connections_end_user WHERE environment = '{PROD}' \
                             AND provider_config_key = 'app-00' AND end_user_id = 'user-1' \
                             ORDER BY created_at, id"
                        ),
                    ),
                    (
                        "list_connections by end user (GET /connections?endUserId)",
                        format!(
                            "SELECT id FROM sm_connections \
                             INDEXED BY sm_connections_end_user WHERE environment = '{PROD}' \
                             AND end_user_id = 'user-1' ORDER BY created_at, id"
                        ),
                    ),
                    (
                        "get_connections (due rows of the tick)",
                        format!(
                            "SELECT id FROM (SELECT value AS want FROM json_each('[\"{id}\"]')) AS j \
                             CROSS JOIN sm_connections ON sm_connections.id = j.want \
                             WHERE environment = '{PROD}'"
                        ),
                    ),
                    (
                        "list_integration_sync_states",
                        format!(
                            "SELECT s.connection, s.data FROM sm_connections AS c \
                             JOIN sm_sync_states AS s ON s.connection = c.id \
                             AND s.sync_name = 'contacts' \
                             WHERE c.environment = '{PROD}' AND c.provider_config_key = 'app-00'"
                        ),
                    ),
                    (
                        "list_connections by connection config (webhooks)",
                        format!(
                            "SELECT sm_connections.id FROM sm_connection_routes AS r \
                             CROSS JOIN sm_connections ON sm_connections.id = r.connection \
                             WHERE r.key = 'installation_id' AND r.value = '{v}' \
                             AND environment = '{PROD}' AND provider_config_key = 'app-01' \
                             AND EXISTS (SELECT 1 FROM json_each(sm_connections.connection_config) AS j \
                             WHERE j.key = 'installation_id' AND j.type IN ('text', 'integer', 'real') \
                             AND CAST(j.value AS TEXT) = '{v}') ORDER BY created_at, id",
                            v = installation(1)
                        ),
                    ),
                ] {
                    writeln!(out, "-- {label}").unwrap();
                    let mut q = c.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
                    let lines = q
                        .query_map([], |r| r.get::<_, String>(3))
                        .unwrap()
                        .collect::<rusqlite::Result<Vec<_>>>()
                        .unwrap();
                    for l in lines {
                        writeln!(out, "{l}").unwrap();
                    }
                }
            }
            Self::Postgres { url } => {
                let mut c = AsyncPgConnection::establish(url).await.unwrap();
                c.batch_execute("ANALYZE").await.unwrap();
                for (label, sql) in [
                    (
                        "get_sync_state",
                        format!(
                            "SELECT data FROM sm_sync_states WHERE connection = '{id}' \
                             AND sync_name = 'contacts' LIMIT 1"
                        ),
                    ),
                    (
                        "list_connections by integration",
                        format!(
                            "SELECT * FROM sm_connections WHERE environment = '{PROD}' \
                             AND provider_config_key = 'app-00' ORDER BY created_at, id"
                        ),
                    ),
                    (
                        "list_connections by environment",
                        format!(
                            "SELECT * FROM sm_connections WHERE environment = '{PROD}' \
                             ORDER BY created_at, id"
                        ),
                    ),
                    (
                        "list_connection_keys",
                        format!(
                            "SELECT id, connection_id FROM sm_connections \
                             WHERE environment = '{PROD}' AND provider_config_key = 'app-00' \
                             ORDER BY created_at, id"
                        ),
                    ),
                    (
                        "list_connections by integration and end user (grant calls)",
                        format!(
                            "SELECT * FROM sm_connections WHERE environment = '{PROD}' \
                             AND provider_config_key = 'app-00' AND end_user_id = 'user-1' \
                             ORDER BY created_at, id"
                        ),
                    ),
                    (
                        "list_connections by end user (GET /connections?endUserId)",
                        format!(
                            "SELECT * FROM sm_connections WHERE environment = '{PROD}' \
                             AND end_user_id = 'user-1' ORDER BY created_at, id"
                        ),
                    ),
                    (
                        "list_integration_sync_states",
                        format!(
                            "SELECT s.connection, s.data FROM sm_sync_states AS s \
                             INNER JOIN sm_connections AS c ON s.connection = c.id \
                             WHERE c.environment = '{PROD}' AND c.provider_config_key = 'app-00' \
                             AND s.sync_name = 'contacts'"
                        ),
                    ),
                    (
                        "list_connections by connection config (webhooks)",
                        format!(
                            "SELECT * FROM sm_connections WHERE environment = '{PROD}' \
                             AND provider_config_key = 'app-01' \
                             AND sm_connections.id IN (SELECT r.connection FROM sm_connection_routes AS r \
                             WHERE left(r.key, 200) = left('installation_id', 200) \
                             AND left(r.value, 200) = left('{v}', 200) \
                             AND r.key = 'installation_id' AND r.value = '{v}') \
                             AND jsonb_typeof(connection_config -> 'installation_id') \
                             IN ('string', 'number') \
                             AND connection_config ->> 'installation_id' = '{v}' \
                             ORDER BY created_at, id",
                            v = installation(1)
                        ),
                    ),
                ] {
                    writeln!(out, "-- {label}").unwrap();
                    let lines: Vec<PlanLine> = diesel::sql_query(format!(
                        "EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF, SUMMARY OFF) {sql}"
                    ))
                    .load(&mut c)
                    .await
                    .unwrap();
                    for l in lines {
                        writeln!(out, "{}", l.line).unwrap();
                    }
                }
            }
        }
        out
    }

    /// The plan of one statement text of a profile, with its parameters
    /// open: `EXPLAIN QUERY PLAN`, or `EXPLAIN (GENERIC_PLAN)`.
    async fn plan_of(&self, sql: &str) -> String {
        match self {
            Self::Sqlite { path } => {
                let c = Connection::open(path).unwrap();
                let mut q = c.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
                let mut rows = q.raw_query();
                let mut out = String::new();
                while let Some(r) = rows.next().unwrap() {
                    writeln!(out, "{}", r.get::<_, String>(3).unwrap()).unwrap();
                }
                out
            }
            Self::Postgres { url } => {
                let mut c = AsyncPgConnection::establish(url).await.unwrap();
                // `EXPLAIN` of a text with open parameters does not go
                // through the extended protocol, so a function sends it.
                c.batch_execute(
                    "CREATE FUNCTION pg_temp.plan_of(q text) RETURNS SETOF text \
                     LANGUAGE plpgsql AS $f$ BEGIN RETURN QUERY EXECUTE \
                     'EXPLAIN (GENERIC_PLAN, COSTS OFF) ' || q; END $f$",
                )
                .await
                .unwrap();
                let lines: Vec<PlanLine> =
                    diesel::sql_query("SELECT l AS \"QUERY PLAN\" FROM pg_temp.plan_of($1) AS l")
                        .bind::<Text, _>(sql)
                        .load(&mut c)
                        .await
                        .unwrap();
                lines.into_iter().fold(String::new(), |mut out, l| {
                    writeln!(out, "{}", l.line).unwrap();
                    out
                })
            }
        }
    }
}

impl Probe {
    /// The plan of the grant list of the end user with the most grants.
    async fn grant_plans(&self) -> String {
        let user = format!(
            "(SELECT end_user_id FROM sm_grants WHERE environment = '{PROD}' \
             GROUP BY end_user_id ORDER BY count(*) DESC, end_user_id LIMIT 1)"
        );
        let mut out = String::new();
        for (label, filter) in [
            ("list_grants", String::new()),
            ("list_end_user_grants", format!("AND end_user_id = {user}")),
        ] {
            writeln!(out, "-- {label}").unwrap();
            let sql = format!(
                "SELECT id, end_user_id, integrations FROM sm_grants \
                 WHERE environment = '{PROD}' {filter} ORDER BY created_at, id"
            );
            match self {
                Self::Sqlite { path } => {
                    let c = Connection::open(path).unwrap();
                    let who: String = c
                        .query_row(&format!("SELECT {user}"), [], |r| r.get(0))
                        .unwrap();
                    let sql = sql.replace(&user, &format!("'{who}'"));
                    let mut q = c.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
                    for l in q.query_map([], |r| r.get::<_, String>(3)).unwrap() {
                        writeln!(out, "{}", l.unwrap()).unwrap();
                    }
                }
                Self::Postgres { url } => {
                    let mut c = AsyncPgConnection::establish(url).await.unwrap();
                    let who: Vec<EndUserId> =
                        diesel::sql_query(user.trim_start_matches('(').trim_end_matches(')'))
                            .load(&mut c)
                            .await
                            .unwrap();
                    let sql = sql.replace(&user, &format!("'{}'", who[0].end_user_id));
                    let lines: Vec<PlanLine> = diesel::sql_query(format!(
                        "EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF, SUMMARY OFF) {sql}"
                    ))
                    .load(&mut c)
                    .await
                    .unwrap();
                    for l in lines {
                        writeln!(out, "{}", l.line).unwrap();
                    }
                }
            }
        }
        out
    }
}

/// The store, empty and migrated.
async fn open(probe: &Probe) -> Arc<dyn Store> {
    match probe {
        Probe::Sqlite { path } => {
            for suffix in ["", "-wal", "-shm"] {
                let mut p = path.clone().into_os_string();
                p.push(suffix);
                let _ = std::fs::remove_file(p);
            }
            let p = path.clone();
            let store = SqliteStore::with_connector(move || sqlite_open(&p));
            store.migrate().await.unwrap();
            Arc::new(store)
        }
        Probe::Postgres { url } => {
            let mut c = AsyncPgConnection::establish(url).await.unwrap();
            c.batch_execute(
                "DROP SCHEMA public CASCADE; CREATE SCHEMA public; \
                 CREATE EXTENSION IF NOT EXISTS pg_stat_statements",
            )
            .await
            .unwrap();
            let store = PgStore::connect(url, 4).unwrap();
            store.migrate().await.unwrap();
            Arc::new(store)
        }
    }
}

struct Measured {
    profile: Profile,
    digest: String,
    note: String,
}

async fn tick(san: &SanMateo) -> (String, String) {
    let refresh = san
        .refresh_due(Duration::from_secs(30 * 60), 100)
        .await
        .unwrap();
    let mut runs: Vec<String> = san
        .run_due_syncs()
        .await
        .unwrap()
        .into_iter()
        .map(|r| {
            format!(
                "{}/{}/{}/{}",
                r.connection.provider_config_key,
                r.connection.connection_id,
                r.sync_name,
                r.success
            )
        })
        .collect();
    let purged = san.store().purge_expired(t0()).await.unwrap();
    runs.sort();
    let text = format!(
        "refreshed={} failed={} skipped={} purged={purged}\n{}",
        refresh.refreshed,
        refresh.failed,
        refresh.skipped,
        runs.join("\n")
    );
    let note = format!(
        "syncs run: {}; refreshed: {}; purged: {purged}",
        runs.len(),
        refresh.refreshed
    );
    (digest(text.as_bytes()), note)
}

async fn sync_status(san: &SanMateo) -> (String, String) {
    let req = http::Request::get("/sync/status?provider_config_key=app-00")
        .header("authorization", format!("Bearer {PROD_SECRET}"))
        .body(axum::body::Body::empty())
        .unwrap();
    let res = san_mateo::api::router(san.clone())
        .oneshot(req)
        .await
        .unwrap();
    assert_eq!(res.status(), 200, "GET /sync/status failed");
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let n = v["syncs"].as_array().map_or(0, Vec::len);
    (digest(&body), format!("entries: {n}"))
}

/// The connections that the request workloads call: five of each of the
/// first four integrations (two OAuth 2, two API key), in a fixed order.
async fn callers(san: &SanMateo) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for i in 0..4 {
        let conns = san
            .store()
            .list_connections(
                PROD,
                &san_mateo::store::ConnectionFilter {
                    provider_config_key: Some(key(i)),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let step = (conns.len() / 5).max(1);
        for c in conns.iter().step_by(step).take(5) {
            out.push((key(i), c.connection_id.clone()));
        }
    }
    out
}

async fn call(san: &SanMateo, req: http::Request<axum::body::Body>) -> (u16, axum::body::Bytes) {
    let res = san_mateo::api::router(san.clone())
        .oneshot(req)
        .await
        .unwrap();
    let status = res.status().as_u16();
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, body)
}

/// Pages that the app reads for each connection in the `proxy` workload.
const PAGES: usize = 5;

async fn proxy(
    san: &SanMateo,
    clock: &ManualClock,
    targets: &[(String, String)],
) -> (String, String) {
    let mut all = Vec::new();
    for (key, conn) in targets {
        for page in 0..PAGES {
            clock.advance(chrono::Duration::seconds(1));
            let req = http::Request::get(format!("/proxy/contacts?page={page}"))
                .header("authorization", format!("Bearer {PROD_SECRET}"))
                .header("connection-id", conn)
                .header("provider-config-key", key)
                .body(axum::body::Body::empty())
                .unwrap();
            let (status, body) = call(san, req).await;
            assert_eq!(status, 200, "GET /proxy failed");
            all.extend_from_slice(&body);
        }
    }
    (digest(&all), format!("requests: {}", targets.len() * PAGES))
}

async fn connections(san: &SanMateo, targets: &[(String, String)]) -> (String, String) {
    let req = http::Request::get("/connections")
        .header("authorization", format!("Bearer {PROD_SECRET}"))
        .body(axum::body::Body::empty())
        .unwrap();
    let (status, first) = call(san, req).await;
    assert_eq!(status, 200, "GET /connections failed");
    let v: serde_json::Value = serde_json::from_slice(&first).unwrap();
    let listed = v["connections"].as_array().map_or(0, Vec::len);
    let mut all = first.to_vec();
    for (key, conn) in targets {
        let req = http::Request::get(format!("/connection/{conn}?provider_config_key={key}"))
            .header("authorization", format!("Bearer {PROD_SECRET}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let (status, body) = call(san, req).await;
        assert_eq!(status, 200, "GET /connection failed");
        all.extend_from_slice(&body);
    }
    (
        digest(&all),
        format!("listed: {listed}; reads: {}", targets.len()),
    )
}

/// Grants in the `grants` workload: five end users with a connection in
/// each of the first four integrations.
const GRANTS_PER_INTEGRATION: usize = 5;
/// Proxy calls of each grant holder in the `grants` workload.
const GRANT_CALLS: usize = 3;

/// The grants that the `grants` workload calls, with their tokens. Each is
/// a root grant for an end user who has a connection in the integration,
/// picked at even steps through the list of the integration. The workload
/// does not measure this setup.
async fn grant_targets(san: &SanMateo) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for i in 0..4 {
        let conns = san
            .store()
            .list_connections(
                PROD,
                &san_mateo::store::ConnectionFilter {
                    provider_config_key: Some(key(i)),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let users: Vec<String> = conns
            .iter()
            .filter(|c| !c.refresh_exhausted)
            .filter_map(|c| c.end_user.as_ref().map(|u| u.id.clone()))
            .collect();
        let step = (users.len() / GRANTS_PER_INTEGRATION).max(1);
        for user in users.into_iter().step_by(step).take(GRANTS_PER_INTEGRATION) {
            let created = san
                .create_grant(
                    PROD,
                    GrantSpec {
                        display_name: format!("agent for {user}"),
                        end_user_id: user.clone(),
                        integrations: vec![san_mateo::store::GrantIntegration::new(key(i), false)],
                        expires_in_ms: 86_400_000,
                        max_uses: None,
                        require_purpose: false,
                        approval: san_mateo::store::ApprovalMode::None,
                        require_dpop: false,
                        dpop_jkt: None,
                    },
                )
                .await
                .unwrap();
            out.push((key(i), user, created.token.expose().to_owned()));
        }
    }
    out
}

/// The agent workload of a grant holder, then the app view of its end
/// user. For each grant: `GET /grant`, `POST /grant/check`, then
/// `GRANT_CALLS` calls of `GET /grant/proxy/{key}/contacts`. Then
/// `GET /connections?endUserId=...` with the API key for each end user.
async fn grants(
    san: &SanMateo,
    clock: &ManualClock,
    targets: &[(String, String, String)],
) -> (String, String) {
    let mut all = Vec::new();
    for (key, _, token) in targets {
        let bearer = format!("Bearer {token}");
        let req = http::Request::get("/grant")
            .header("authorization", &bearer)
            .body(axum::body::Body::empty())
            .unwrap();
        let (status, body) = call(san, req).await;
        assert_eq!(status, 200, "GET /grant failed");
        all.extend_from_slice(&body);
        let req = http::Request::post("/grant/check")
            .header("authorization", &bearer)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                json!({"integration": key, "method": "GET"}).to_string(),
            ))
            .unwrap();
        let (status, body) = call(san, req).await;
        assert_eq!(status, 200, "POST /grant/check failed");
        all.extend_from_slice(&body);
        for page in 0..GRANT_CALLS {
            clock.advance(chrono::Duration::seconds(1));
            let req = http::Request::get(format!("/grant/proxy/{key}/contacts?page={page}"))
                .header("authorization", &bearer)
                .body(axum::body::Body::empty())
                .unwrap();
            let (status, body) = call(san, req).await;
            assert_eq!(status, 200, "GET /grant/proxy failed");
            all.extend_from_slice(&body);
        }
    }
    for (_, user, _) in targets {
        let req = http::Request::get(format!("/connections?endUserId={user}"))
            .header("authorization", format!("Bearer {PROD_SECRET}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let (status, body) = call(san, req).await;
        assert_eq!(status, 200, "GET /connections?endUserId failed");
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(
            v["connections"].as_array().is_some_and(|a| !a.is_empty()),
            "the end user has no connection"
        );
        all.extend_from_slice(&body);
    }
    (
        digest(&all),
        format!(
            "grants: {}; grant calls: {}; end-user lists: {}",
            targets.len(),
            targets.len() * GRANT_CALLS,
            targets.len()
        ),
    )
}

/// The cost and the calls of the connection lists of an end user: the
/// statements on `sm_connections` with an `end_user_id = ?` filter.
fn end_user_lists(profile: &Profile) -> (u64, u64) {
    profile
        .iter()
        .filter(|(sql, _)| {
            // Postgres statements have quoted names.
            let sql = sql.replace('"', "");
            sql.contains("FROM sm_connections") && sql.contains("end_user_id = ")
        })
        .fold((0, 0), |(calls, cost), (_, s)| {
            (calls + s.calls, cost + s.cost)
        })
}

/// The installation id of the connection with seed number `n`.
const fn installation(n: usize) -> u64 {
    40_000_000 + n as u64
}

/// Webhooks of the `webhooks` workload for each integration: for known
/// installations and for unknown installations.
const HOOKS_KNOWN: usize = 20;
const HOOKS_UNKNOWN: usize = 4;
/// The integrations of the `webhooks` workload: the three largest API key
/// integrations.
const HOOK_INTEGRATIONS: [usize; 3] = [1, 3, 5];

/// The installation ids that the `webhooks` workload sends, for each
/// integration, in a fixed order.
async fn hook_targets(san: &SanMateo) -> Vec<(String, Vec<u64>)> {
    let mut out = Vec::new();
    for i in HOOK_INTEGRATIONS {
        let conns = san
            .store()
            .list_connections(
                PROD,
                &san_mateo::store::ConnectionFilter {
                    provider_config_key: Some(key(i)),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let known: Vec<u64> = conns
            .iter()
            .filter_map(|c| c.connection_config.get("installation_id")?.as_u64())
            .collect();
        let step = (known.len() / HOOKS_KNOWN).max(1);
        let mut ids: Vec<u64> = known
            .iter()
            .step_by(step)
            .take(HOOKS_KNOWN)
            .copied()
            .collect();
        ids.extend((0..HOOKS_UNKNOWN).map(|k| 1_000 + k as u64));
        out.push((key(i), ids));
    }
    out
}

async fn webhooks(san: &SanMateo, targets: &[(String, Vec<u64>)]) -> (String, String) {
    let mut text = String::new();
    let (mut sent, mut matched) = (0, 0);
    for (key, ids) in targets {
        for id in ids {
            let request = san_mateo::InboundRequest {
                headers: [("x-hook-event".to_owned(), "push".to_owned())].into(),
                query: BTreeMap::new(),
                body: serde_json::to_vec(&json!({"installation": {"id": id}, "action": "push"}))
                    .unwrap(),
            };
            let reply = san.receive_webhook(PROD, key, request).await.unwrap();
            let san_mateo::InboundReply::Accepted(report) = reply else {
                panic!("a webhook got a challenge reply");
            };
            sent += 1;
            matched += report.connections.len();
            writeln!(
                text,
                "{key} {id} {:?} {:?} {} {}",
                report.connections, report.event_type, report.unverified, report.handlers
            )
            .unwrap();
        }
    }
    // The forward events go out in tasks: wait for them, so that their
    // statements are in the profile on each run.
    san.flush().await;
    (
        digest(text.as_bytes()),
        format!("webhooks: {sent}; connections found: {matched}"),
    )
}

/// New and replaced connections of the `imports` workload.
const IMPORTS: usize = 40;

async fn imports(san: &SanMateo, clock: &ManualClock) -> (String, String) {
    let known = san
        .store()
        .list_connections(
            PROD,
            &san_mateo::store::ConnectionFilter {
                provider_config_key: Some(key(1)),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let step = (known.len() / IMPORTS).max(1);
    let mut ids: Vec<(String, Map<String, serde_json::Value>)> = known
        .iter()
        .step_by(step)
        .take(IMPORTS)
        .map(|c| {
            (
                c.connection_id.clone(),
                c.connection_config.as_object().cloned().unwrap_or_default(),
            )
        })
        .collect();
    let replaced = ids.len();
    for k in 0..IMPORTS {
        let mut config = Map::new();
        config.insert("installation_id".into(), json!(90_000_000 + k as u64));
        ids.push((format!("import-{k:03}"), config));
    }
    let mut text = String::new();
    for (n, (id, connection_config)) in ids.into_iter().enumerate() {
        clock.advance(chrono::Duration::seconds(1));
        let conn = san
            .import_connection(
                PROD,
                ImportConnection {
                    connection_id: Some(id),
                    provider_config_key: key(1),
                    credentials: Credentials::ApiKey {
                        api_key: Secret::new(format!("imported-{n}")),
                    },
                    connection_config,
                    metadata: Map::new(),
                    tags: BTreeMap::new(),
                    end_user: None,
                    webhook_url_override: None,
                },
            )
            .await
            .unwrap();
        writeln!(
            text,
            "{} {} {}",
            conn.connection_id, conn.id, conn.created_at
        )
        .unwrap();
    }
    (
        digest(text.as_bytes()),
        format!("imports: {IMPORTS} new, {replaced} replaced"),
    )
}

/// The model of the `records` workload.
const MODEL: &str = "contacts-model";
/// Records of each connection before the `records` workload.
const SEEDED: usize = 400;
/// Record batches of the `records` workload: a save and a delete batch for
/// each of 20 connections.
const RECORD_BATCHES: u64 = 40;

fn record(n: usize, version: u32) -> serde_json::Value {
    json!({"id": format!("r-{n:04}"), "name": format!("Contact {n}"), "email": format!("c{n}@example.com"), "v": version})
}

fn records(range: std::ops::Range<usize>, version: u32) -> Vec<serde_json::Value> {
    range.map(|n| record(n, version)).collect()
}

/// Gives each target connection [`SEEDED`] records: 40 deleted, the oldest
/// 10 pruned.
async fn seed_records(san: &SanMateo, clock: &ManualClock, targets: &[(String, String)]) {
    for (key, conn) in targets {
        let k = san_mateo::ConnectionKey::new(key, conn);
        for start in (0..SEEDED).step_by(100) {
            clock.advance(chrono::Duration::seconds(1));
            san.save_records(PROD, &k, MODEL, records(start..start + 100, 0))
                .await
                .unwrap();
        }
        clock.advance(chrono::Duration::seconds(1));
        san.delete_records(PROD, &k, MODEL, records(SEEDED - 40..SEEDED, 0))
            .await
            .unwrap();
        let page = san
            .list_records(
                PROD,
                &k,
                san_mateo::RecordsRequest {
                    model: MODEL.to_owned(),
                    limit: Some(10),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let cursor = page.next_cursor.unwrap();
        san.prune_records(PROD, &k, MODEL, &cursor, None)
            .await
            .unwrap();
    }
}

/// One save batch and one delete batch for each target connection.
async fn write_records(
    san: &SanMateo,
    clock: &ManualClock,
    targets: &[(String, String)],
) -> (String, String) {
    let mut out = String::new();
    for (key, conn) in targets {
        let k = san_mateo::ConnectionKey::new(key, conn);
        clock.advance(chrono::Duration::seconds(1));
        let mut batch = records(0..60, 0);
        batch.extend(records(60..85, 1));
        batch.extend(records(SEEDED - 40..SEEDED - 30, 0));
        batch.extend(records(SEEDED..SEEDED + 5, 0));
        let saved = san.save_records(PROD, &k, MODEL, batch).await.unwrap();
        clock.advance(chrono::Duration::seconds(1));
        let mut gone = records(85..95, 0);
        gone.extend(records(SEEDED - 30..SEEDED - 25, 0));
        gone.extend(records(SEEDED + 100..SEEDED + 105, 0));
        let deleted = san.delete_records(PROD, &k, MODEL, gone).await.unwrap();
        writeln!(out, "{key}/{conn} save {saved:?} delete {deleted:?}").unwrap();
    }
    (
        digest(out.as_bytes()),
        format!(
            "save batches: {n} x 100; delete batches: {n} x 20",
            n = targets.len()
        ),
    )
}

/// A digest of all records of the target connections, with their data and
/// metadata, in cursor order.
async fn record_state(san: &SanMateo, targets: &[(String, String)]) -> String {
    let mut out = Vec::new();
    for (key, conn) in targets {
        let k = san_mateo::ConnectionKey::new(key, conn);
        let page = san
            .list_records(
                PROD,
                &k,
                san_mateo::RecordsRequest {
                    model: MODEL.to_owned(),
                    limit: Some(10_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(page.next_cursor.is_none() || page.records.len() < 10_000);
        out.extend_from_slice(&serde_json::to_vec(&page.records).unwrap());
    }
    digest(&out)
}

/// Profiles one workload. The background tasks of the service (webhook
/// events, refreshes, syncs) end before the counters reset and before the
/// profile is taken: the profile holds all the work of the workload and no
/// work of an earlier step.
async fn measure<F, Fut>(probe: &Probe, san: &SanMateo, f: F) -> Measured
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = (String, String)>,
{
    san.flush().await;
    probe.reset().await;
    let (digest, note) = f().await;
    san.flush().await;
    let profile = probe.take().await;
    Measured {
        profile,
        digest,
        note,
    }
}

fn render(title: &str, m: &Measured, unit: &str) -> String {
    let mut out = String::new();
    let calls: u64 = m.profile.values().map(|s| s.calls).sum();
    let cost: u64 = m.profile.values().map(|s| s.cost).sum();
    let pct = |a: u64, b: u64| {
        if b == 0 {
            0.0
        } else {
            a as f64 * 100.0 / b as f64
        }
    };
    writeln!(out, "## {title}").unwrap();
    writeln!(out, "result digest: {}  ({})", m.digest, m.note).unwrap();
    let wal: u64 = m.profile.values().map(|s| s.wal_bytes).sum();
    writeln!(
        out,
        "statements: {calls}  {unit}: {cost}  distinct texts: {}  wal bytes: {wal}",
        m.profile.len()
    )
    .unwrap();
    let mut rows: Vec<(&String, &Stat)> = m.profile.iter().collect();
    for (label, by_calls) in [("by " /* cost */, false), ("by calls", true)] {
        rows.sort_by(|a, b| {
            let (x, y) = if by_calls {
                (a.1.calls, b.1.calls)
            } else {
                (a.1.cost, b.1.cost)
            };
            y.cmp(&x).then_with(|| a.0.cmp(b.0))
        });
        let label = if by_calls {
            label.to_owned()
        } else {
            format!("{label}{unit}")
        };
        writeln!(out, "\ntop 10 {label}:").unwrap();
        writeln!(
            out,
            "{:>8} {:>6} {:>10} {:>6} {:>8} {:>5} {:>6}  statement",
            "calls", "calls%", unit, "cost%", "fullscan", "sort", "autoix"
        )
        .unwrap();
        for (sql, s) in rows.iter().take(10) {
            let mut text: String = sql.chars().take(150).collect();
            if sql.len() > 150 {
                text.push_str(" ...");
            }
            writeln!(
                out,
                "{:>8} {:>5.1}% {:>10} {:>5.1}% {:>8} {:>5} {:>6}  {text}",
                s.calls,
                pct(s.calls, calls),
                s.cost,
                pct(s.cost, cost),
                s.full_scan,
                s.sort,
                s.autoindex,
            )
            .unwrap();
        }
    }
    let flagged: Vec<_> = m
        .profile
        .iter()
        .filter(|(_, s)| s.full_scan + s.sort + s.autoindex > 0)
        .collect();
    writeln!(
        out,
        "\nstatements with full scans, sorts or automatic indexes:"
    )
    .unwrap();
    if flagged.is_empty() {
        writeln!(out, "(none)").unwrap();
    }
    for (sql, s) in flagged {
        let text: String = sql.chars().take(150).collect();
        writeln!(
            out,
            "fullscan={} sort={} autoindex={} calls={}  {text}",
            s.full_scan, s.sort, s.autoindex, s.calls
        )
        .unwrap();
    }
    out
}

/// The reads of the sync scheduler in one tick.
#[derive(Debug, PartialEq, Eq)]
struct TickReads {
    /// `list_connections` statements for one integration.
    connection_lists: u64,
    /// `get_integration` statements.
    integration_reads: u64,
    /// Lists of one integration that read the full connection rows (the
    /// credentials column), not only the keys.
    full_row_lists: u64,
}

/// Counts the calls of the statements that read the state of records
/// (`data_hash`) before a write, in the SQL text of both stores.
fn record_reads(profile: &Profile) -> u64 {
    profile
        .iter()
        .filter(|(sql, _)| {
            let sql = sql.replace('"', "").to_lowercase();
            sql.starts_with("select") && sql.contains("data_hash") && sql.contains("sm_records")
        })
        .map(|(_, s)| s.calls)
        .sum()
}

/// Counts the calls of the statement that puts back the data of a pruned
/// record, in the SQL text of both stores.
fn record_restores(profile: &Profile) -> u64 {
    profile
        .iter()
        .filter(|(sql, _)| {
            let sql = sql.replace('"', "").to_lowercase();
            sql.starts_with("update sm_records")
                && sql.contains("pruned_at = null")
                && sql.ends_with("data = ''")
        })
        .map(|(_, s)| s.calls)
        .sum()
}

/// Counts the reads of the rotated webhook signing key
/// (`sm_environment_states`) in a profile, in the SQL text of both stores.
/// The fixture sets no webhook URL: no event goes out.
fn key_reads(profile: &Profile) -> u64 {
    profile
        .iter()
        .filter(|(sql, _)| {
            let sql = sql.replace('"', "").to_lowercase();
            sql.starts_with("select") && sql.contains("from sm_environment_states")
        })
        .map(|(_, s)| s.calls)
        .sum()
}

/// Counts the `UPDATE` statements on `sm_connections` in a profile.
fn connection_writes(profile: &Profile) -> u64 {
    profile
        .iter()
        .filter(|(sql, _)| {
            sql.replace('"', "")
                .to_lowercase()
                .starts_with("update sm_connections")
        })
        .map(|(_, s)| s.calls)
        .sum()
}

/// The statements of the tick for its sync runs.
struct TickWork {
    /// All statements of the tick, with no `PRAGMA` (SQLite sends
    /// `PRAGMA foreign_keys=1` for each store operation).
    statements: u64,
    /// The checks that a connection exists before a write: the SQLite
    /// `SELECT 1 FROM sm_connections WHERE id = ?1`, and the Postgres lock
    /// of the connection row (`FOR KEY SHARE`). In the tick, only a sync
    /// state write can send one.
    connection_checks: u64,
    /// The transactions (`BEGIN`).
    transactions: u64,
    /// The sync runs: one lease for each run.
    runs: u64,
}

/// Counts the statements, the connection checks, the transactions and the
/// sync runs of the tick in a profile, in the SQL text of both stores.
fn tick_work(profile: &Profile) -> TickWork {
    let mut work = TickWork {
        statements: 0,
        connection_checks: 0,
        transactions: 0,
        runs: 0,
    };
    for (sql, s) in profile {
        let t = sql.replace('"', "").to_lowercase();
        if t.starts_with("pragma") {
            continue;
        }
        work.statements += s.calls;
        if t.starts_with("insert into sm_leases") {
            work.runs += s.calls;
        }
        if t.starts_with("begin") {
            work.transactions += s.calls;
        }
        if t.starts_with("select 1 from sm_connections where id")
            || (t.starts_with("select sm_connections.id from sm_connections")
                && t.contains("for key share"))
        {
            work.connection_checks += s.calls;
        }
    }
    work
}

/// Counts the scheduler reads in a profile. It reads the SQL text of both
/// stores (SQLite text, and diesel text with quoted names).
fn tick_reads(profile: &Profile) -> TickReads {
    let mut reads = TickReads {
        connection_lists: 0,
        integration_reads: 0,
        full_row_lists: 0,
    };
    for (sql, s) in profile {
        let t = sql.replace('"', "").to_lowercase();
        if !t.starts_with("select") {
            continue;
        }
        if t.contains("from sm_connections where")
            && t.contains("provider_config_key = ")
            && t.contains("order by")
        {
            reads.connection_lists += s.calls;
            if t.contains("credentials") {
                reads.full_row_lists += s.calls;
            }
        }
        if t.contains("from sm_integrations where") && t.contains("unique_key = ") {
            reads.integration_reads += s.calls;
        }
    }
    reads
}

/// The counters of one run that the checks in `main` use.
struct Counts {
    reads: TickReads,
    work: TickWork,
    proxy_writes: u64,
    record_stmts: u64,
    record_reads: u64,
    restores: u64,
    hook_cost: u64,
    record_pages: cursor_reads::Reads,
    audit_pages: cursor_reads::Reads,
    /// The grant reads of the audit export.
    audit_grants: cursor_reads::Reads,
    /// The reads that tell whether a prune left more records.
    prune_more: cursor_reads::Reads,
    /// The writes of the small prunes: 20 records for each call.
    prune_writes: cursor_reads::Reads,
    /// The webhook signing key reads of all workloads.
    key_reads: u64,
    /// The reads of all grants of the environment.
    grant_lists: u64,
    /// The VM steps or the buffers of the `grant reads` workload.
    grant_cost: u64,
    /// The pages of the refresh sweep: statements and cost.
    sweep_pages: (u64, u64),
    /// The refresh sweep: reads of one connection, their cost, and the
    /// writes of new tokens.
    sweep_rows: (u64, u64, u64),
    /// The lists of the `approval inbox` workload: statements and cost.
    inbox_lists: (u64, u64),
    /// The record counts of `san-mateo keys`: statements and cost.
    rotation_reads: (u64, u64),
    /// The records that these counts read.
    sealed_records: u64,
    /// The connection lists of the `agent sessions` workload.
    session_lists: u64,
    /// The writes of a pause and a start of the syncs of an integration:
    /// statements and cost.
    pause_writes: (u64, u64),
    /// The sync states that each of the two changes.
    pause_states: usize,
}

async fn run_one(probe: &Probe, total: usize) -> (String, Counts) {
    let store = open(probe).await;
    let clock = Arc::new(ManualClock::new(t0()));
    let idp = grant_reads::Idp::new();
    let san = service(store.clone(), clock.clone(), &idp, false);
    let fx = seed(&san, &clock, total).await;
    let sample = san
        .store()
        .list_connections(
            PROD,
            &san_mateo::store::ConnectionFilter {
                provider_config_key: Some(key(0)),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let plans = probe.plans(sample[0].id).await;
    let unit = match probe {
        Probe::Sqlite { .. } => "vm_steps",
        Probe::Postgres { .. } => "buffers",
    };
    let tick_m = measure(probe, &san, || tick(&san)).await;
    let reads = tick_reads(&tick_m.profile);
    let work = tick_work(&tick_m.profile);
    // The tick changed the state of the due syncs: measure the status after
    // it, in the same way on each run.
    let status_m = measure(probe, &san, || sync_status(&san)).await;
    let targets = callers(&san).await;
    let proxy_m = measure(probe, &san, || proxy(&san, &clock, &targets)).await;
    let proxy_writes = connection_writes(&proxy_m.profile);
    // The reads come later than the proxy calls, in the same way on each run.
    clock.advance(chrono::Duration::minutes(5));
    let conns_m = measure(probe, &san, || connections(&san, &targets)).await;
    seed_records(&san, &clock, &targets).await;
    probe.analyze().await;
    clock.advance(chrono::Duration::minutes(5));
    let records_m = measure(probe, &san, || write_records(&san, &clock, &targets)).await;
    let records_after = record_state(&san, &targets).await;
    let record_stmts: u64 = records_m.profile.values().map(|s| s.calls).sum();
    let restores = record_restores(&records_m.profile);
    let record_reads = record_reads(&records_m.profile);
    let hooks = hook_targets(&san).await;
    let hooks_m = measure(probe, &san, || webhooks(&san, &hooks)).await;
    let imports_m = measure(probe, &san, || imports(&san, &clock)).await;
    let hook_cost: u64 = hooks_m.profile.values().map(|s| s.cost).sum();
    let grant_targets = grant_targets(&san).await;
    let grants_m = measure(probe, &san, || grants(&san, &clock, &grant_targets)).await;
    let (end_user_calls, end_user_cost) = end_user_lists(&grants_m.profile);
    // The grants come late, so that they change no workload before them.
    let grants = grant_reads::seed(&san, &clock, total).await;
    probe.analyze().await;
    let grant_reads_m = measure(probe, &san, || grant_reads::reads(&san, &grants)).await;
    let events_m = measure(probe, &san, || {
        grant_reads::events(&san, &clock, &idp, &grants)
    })
    .await;
    let grants_after = grant_reads::state(&san).await;
    let grant_lists = grant_reads::environment_lists(&grant_reads_m.profile)
        + grant_reads::environment_lists(&events_m.profile);
    let grant_plans = probe.grant_plans().await;
    let sweep_note = refresh_sweep::seed(&san, total).await;
    probe.analyze().await;
    let sweep_m = measure(probe, &san, || refresh_sweep::sweep(&san, &clock)).await;
    let sweep_state = refresh_sweep::state(&san).await;
    let sweep_pages = refresh_sweep::pages(&sweep_m.profile);
    let sweep_rows = refresh_sweep::row_reads(&sweep_m.profile);
    let sweep_plan = refresh_sweep::plan(probe, &sweep_m.profile).await;
    let cursor = cursor_reads::run(probe, &san, &clock, total, unit).await;
    let approvals = approvals::run(probe, &san, &clock, total, unit).await;
    let agents = agent_sessions::run(probe, &san, &clock, unit).await;
    let rotated = service(store, clock.clone(), &idp, true);
    let rotation = key_rotation::run(probe, &san, &rotated, &clock, total, unit).await;
    let pause = sync_pause::run(probe, &san, unit).await;
    let all = [
        ("tick", &tick_m),
        ("sync status", &status_m),
        ("proxy", &proxy_m),
        ("connections", &conns_m),
        ("records", &records_m),
        ("webhooks", &hooks_m),
        ("imports", &imports_m),
        ("grants", &grants_m),
        ("grant reads", &grant_reads_m),
        ("security events", &events_m),
        ("refresh sweep", &sweep_m),
    ];
    let key_reads: u64 = all.iter().map(|(_, m)| self::key_reads(&m.profile)).sum();
    let key_line = all
        .iter()
        .map(|(name, m)| format!("{name} {}", self::key_reads(&m.profile)))
        .collect::<Vec<_>>()
        .join(", ");
    let mut out = String::new();
    writeln!(
        out,
        "# Ledger profile: {} store, {total} prod connections",
        probe.name()
    )
    .unwrap();
    writeln!(
        out,
        "fixture: prod connections by integration {:?}; dev env {}% of prod; \
         prod sync states {} (paused {}, due {}); prod end_user NULL {}; \
         prod API key connections with an installation_id {}",
        fx.connections,
        (DEV_SHARE * 100.0) as u32,
        fx.sync_states,
        fx.paused,
        fx.due,
        fx.end_user_null,
        fx.installations
    )
    .unwrap();
    writeln!(out, "\n## plans\n{plans}").unwrap();
    out.push_str(&render("workload tick", &tick_m, unit));
    writeln!(
        out,
        "\nscheduler reads: connection lists {} (full rows {}), integration reads {}",
        reads.connection_lists, reads.full_row_lists, reads.integration_reads
    )
    .unwrap();
    writeln!(
        out,
        "tick statements (no PRAGMA): {}; connection checks: {}; transactions: {} \
         (for {} sync runs)",
        work.statements, work.connection_checks, work.transactions, work.runs
    )
    .unwrap();
    out.push('\n');
    out.push_str(&render(
        "workload GET /sync/status?provider_config_key=app-00",
        &status_m,
        unit,
    ));
    out.push('\n');
    out.push_str(&render(
        "workload GET /proxy/contacts: 5 pages x 20 connections (4 integrations)",
        &proxy_m,
        unit,
    ));
    writeln!(
        out,
        "\nproxy connection writes: {proxy_writes} for {} calls",
        targets.len() * PAGES
    )
    .unwrap();
    out.push('\n');
    out.push_str(&render(
        "workload GET /connections + GET /connection/{id} x20",
        &conns_m,
        unit,
    ));
    out.push('\n');
    out.push_str(&render(
        "workload records: save 100 + delete 20, for 20 connections",
        &records_m,
        unit,
    ));
    writeln!(
        out,
        "\nrecord state digest after the workload: {records_after}\n\
         record statements: {record_stmts} for {} batches",
        targets.len() * 2
    )
    .unwrap();
    out.push('\n');
    out.push_str(&render(
        "workload webhooks: 3 API key integrations x (20 known + 4 unknown installations)",
        &hooks_m,
        unit,
    ));
    out.push('\n');
    out.push_str(&render(
        "workload imports: 40 new + up to 40 replaced API key connections",
        &imports_m,
        unit,
    ));
    out.push('\n');
    out.push_str(&render(
        "workload grants: 20 grants x (GET /grant + POST /grant/check + 3 grant proxy calls) \
         + GET /connections?endUserId x20",
        &grants_m,
        unit,
    ));
    writeln!(
        out,
        "\nend-user connection lists: {end_user_calls} statements, {end_user_cost} {unit}"
    )
    .unwrap();
    out.push('\n');
    writeln!(
        out,
        "grant fixture: {}\n\n## grant plans\n{grant_plans}",
        grants.note
    )
    .unwrap();
    out.push_str(&render(
        "workload grant reads: 20 holders x (tree + runway), 5 grants x (tree + runway + fit)",
        &grant_reads_m,
        unit,
    ));
    out.push('\n');
    out.push_str(&render(
        "workload security events: session revoked for 5 end users",
        &events_m,
        unit,
    ));
    writeln!(
        out,
        "\ngrant state digest after the workload: {grants_after}\n\
         reads of all grants of the environment: {grant_lists} for {} requests and {} events",
        grant_reads::REQUESTS,
        grant_reads::EVENTS
    )
    .unwrap();
    out.push('\n');
    out.push_str(&render(
        "workload refresh sweep: 120 ticks of 30 s",
        &sweep_m,
        unit,
    ));
    writeln!(
        out,
        "\nsweep fixture: {sweep_note}\n\
         connection state digest after the workload: {sweep_state}\n\
         sweep pages: {} statements, {} {unit}\n\
         connection reads by key: {} statements, {} {unit}, for {} refreshes\n\n\
         ## plan of a sweep page with a cursor\n{sweep_plan}",
        sweep_pages.0, sweep_pages.1, sweep_rows.0, sweep_rows.1, sweep_rows.2
    )
    .unwrap();
    out.push_str(&cursor.report);
    out.push_str(&approvals.report);
    out.push('\n');
    out.push_str(&agents.report);
    out.push('\n');
    out.push_str(&rotation.report);
    out.push_str(&pause.report);
    writeln!(
        out,
        "\n## webhook signing key reads (no webhook URL set)\n{key_line}; all workloads {key_reads}"
    )
    .unwrap();
    let counts = Counts {
        reads,
        work,
        proxy_writes,
        record_stmts,
        record_reads,
        restores,
        hook_cost,
        record_pages: cursor.records,
        audit_pages: cursor.audit,
        audit_grants: cursor.audit_grants,
        prune_more: cursor.prune_more,
        prune_writes: cursor.prune_writes,
        key_reads,
        grant_lists,
        grant_cost: grant_reads_m.profile.values().map(|s| s.cost).sum(),
        sweep_pages,
        sweep_rows,
        inbox_lists: approvals.inbox,
        rotation_reads: rotation.counts,
        sealed_records: rotation.records,
        session_lists: agents.lists,
        pause_writes: pause.writes,
        pause_states: pause.states,
    };
    (out, counts)
}

struct Args {
    /// `true` when `cargo test` runs this file (no `--bench`).
    check: bool,
    stores: Vec<String>,
    sizes: Vec<usize>,
    out: PathBuf,
}

fn args() -> Args {
    let mut a = Args {
        check: false,
        stores: vec!["sqlite".into(), "postgres".into()],
        sizes: vec![500, 2_000, 8_000],
        out: PathBuf::from("target/ledger"),
    };
    // `cargo bench` gives `--bench`. Without it, `cargo test --all-targets`
    // runs this file as a test: then do a quick SQLite run into a temporary
    // directory.
    if !std::env::args().any(|a| a == "--bench") {
        a.check = true;
        a.stores = vec!["sqlite".into()];
        a.sizes = vec![60];
        a.out = std::env::temp_dir().join(format!("san-mateo-ledger-{}", std::process::id()));
    }
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--store" => match it.next().as_deref() {
                Some("all") | None => {}
                Some(s) => a.stores = vec![s.to_owned()],
            },
            "--sizes" => {
                a.sizes = it
                    .next()
                    .unwrap_or_default()
                    .split(',')
                    .map(|s| s.trim().parse().expect("--sizes takes numbers"))
                    .collect();
            }
            "--out" => a.out = PathBuf::from(it.next().expect("--out takes a directory")),
            // `cargo bench` adds `--bench`.
            _ => {}
        }
    }
    a
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let args = args();
    std::fs::create_dir_all(&args.out).unwrap();
    for store in &args.stores {
        let probe = match store.as_str() {
            "sqlite" => Probe::Sqlite {
                path: args.out.join("ledger.db"),
            },
            "postgres" => {
                let Ok(url) = std::env::var("SAN_MATEO_LEDGER_DATABASE_URL") else {
                    panic!("set SAN_MATEO_LEDGER_DATABASE_URL to profile the Postgres store");
                };
                Probe::Postgres { url }
            }
            other => panic!("unknown store {other}: use sqlite, postgres or all"),
        };
        for &size in &args.sizes {
            let (report, counts) = run_one(&probe, size).await;
            let Counts {
                reads,
                work,
                proxy_writes,
                record_stmts,
                record_reads,
                restores,
                hook_cost,
                record_pages,
                audit_pages,
                audit_grants,
                prune_more,
                prune_writes,
                key_reads,
                grant_lists,
                grant_cost,
                sweep_pages,
                sweep_rows,
                inbox_lists,
                rotation_reads,
                sealed_records,
                session_lists,
                pause_writes,
                pause_states,
            } = counts;
            // Write the profile before the checks: a failed check also shows
            // the profile.
            let file = args.out.join(format!("{}-{size}.txt", probe.name()));
            std::fs::write(&file, &report).unwrap();
            println!("{report}");
            println!("wrote {}", file.display());
            // A read of one grant tree, or of the grants of one end user,
            // does not read all grants of the environment.
            assert_eq!(
                grant_lists,
                0,
                "{} read all grants of the environment {grant_lists} times",
                probe.name()
            );
            // The index gives the grants of the end user, so the cost of a
            // request does not grow with the grants of the environment.
            let limit = match probe {
                Probe::Sqlite { .. } => 2_500,
                Probe::Postgres { .. } => 100,
            } * grant_reads::REQUESTS as u64;
            assert!(
                grant_cost <= limit,
                "{} used {grant_cost} for {} grant reads, the limit is {limit}",
                probe.name(),
                grant_reads::REQUESTS
            );
            // In both stores, a sync state write is one upsert: no
            // transaction, no check of the connection and no read before
            // it. The foreign key refuses an unknown connection.
            assert_eq!(
                work.connection_checks, 0,
                "the tick checked a connection before a sync state write"
            );
            assert!(
                work.transactions <= 1,
                "the tick started {} transactions for {} sync runs",
                work.transactions,
                work.runs
            );
            // The fixture sets no webhook URL: no event goes out, and no
            // event reads the rotated webhook signing key.
            assert_eq!(
                key_reads,
                0,
                "{} read the webhook signing key for events that go nowhere",
                probe.name()
            );
            // Each store reads the states of the records of a batch with one
            // statement, not one statement for each record.
            assert!(
                record_reads <= RECORD_BATCHES,
                "{} sent {record_reads} record state reads for {RECORD_BATCHES} record batches",
                probe.name()
            );
            // A page costs the rows of the page, at each place of the
            // cursor: not the rows before the cursor.
            let limit = match probe {
                Probe::Sqlite { .. } => 2_000,
                Probe::Postgres { .. } => 130,
            };
            assert!(
                record_pages.cost <= record_pages.calls * limit,
                "{}: {} record pages cost {}",
                probe.name(),
                record_pages.calls,
                record_pages.cost
            );
            // A prune reads one record more than its limit to tell if some
            // are left. So a second read, when there is one, must not cost
            // the pruned records.
            assert!(
                prune_more.cost <= prune_more.calls * 40,
                "{}: {} reads for more records to prune cost {}",
                probe.name(),
                prune_more.calls,
                prune_more.cost
            );
            // The write of a small prune costs its 20 records: not the
            // other records of the table.
            let limit = match probe {
                Probe::Sqlite { .. } => 700,
                Probe::Postgres { .. } => 400,
            };
            assert!(
                prune_writes.cost <= prune_writes.calls * limit,
                "{}: {} small prune writes cost {}",
                probe.name(),
                prune_writes.calls,
                prune_writes.cost
            );
            // A page of the audit export reads its grants, then the grants
            // above them, with one statement for each level of a chain: not
            // one statement for each grant.
            let levels = san_mateo::MAX_GRANT_DEPTH as u64 + 1;
            assert!(
                audit_grants.calls <= audit_pages.calls * levels,
                "{}: {} grant reads for {} audit pages",
                probe.name(),
                audit_grants.calls,
                audit_pages.calls
            );
            // Of the messages of an agent session, only `grant_get` and the
            // `proxy` calls read the connections of the end user, with one
            // statement for all integrations of the grant.
            assert!(
                session_lists <= agent_sessions::LISTS,
                "{} read the connections of an end user {session_lists} times in {} agent \
                 sessions, the limit is {}",
                probe.name(),
                agent_sessions::SESSIONS,
                agent_sessions::LISTS
            );
            // A page of the refresh sweep costs its own rows (up to 100),
            // not the rows before its cursor.
            let page_limit = match probe {
                Probe::Sqlite { .. } => 4_000,
                Probe::Postgres { .. } => 150,
            };
            assert!(
                sweep_pages.1 <= sweep_pages.0 * page_limit,
                "{}: {} pages of the refresh sweep cost {}",
                probe.name(),
                sweep_pages.0,
                sweep_pages.1
            );
            // A refresh reads the connection before the lease and under the
            // lease. The write of the new token uses the second read.
            assert!(
                sweep_rows.2 > 0 && sweep_rows.0 <= sweep_rows.2 * 2,
                "{}: {} connection reads for {} refreshes",
                probe.name(),
                sweep_rows.0,
                sweep_rows.2
            );
            // A poll of the pending approval requests reads the requests
            // that can still be pending, not all requests of the year.
            let poll_limit = match probe {
                Probe::Sqlite { .. } => 200,
                Probe::Postgres { .. } => 20,
            };
            assert!(
                inbox_lists.1 <= inbox_lists.0 * poll_limit,
                "{}: {} polls of the pending approval requests cost {}",
                probe.name(),
                inbox_lists.0,
                inbox_lists.1
            );
            // A pause of the syncs of an integration writes its states in
            // batches: not one statement for each connection and sync.
            let batches = 2 * (pause_states as u64).div_ceil(50);
            assert!(
                pause_writes.0 <= batches,
                "{} sent {} statements to pause and start {pause_states} syncs, \
                 the limit is {batches}",
                probe.name(),
                pause_writes.0
            );
            if matches!(probe, Probe::Postgres { .. }) {
                assert!(
                    audit_pages.cost <= audit_pages.calls * 1_200,
                    "Postgres read {} buffers for {} audit pages",
                    audit_pages.cost,
                    audit_pages.calls
                );
                // The key id is at the start of a sealed value. A count by
                // key reads the pages of the rows and the first chunk of
                // each large value (about 38 % of the documents), not the
                // full values.
                let limit = sealed_records / 8 + (size as u64) * 2 * 14 / 10;
                assert!(
                    rotation_reads.1 <= limit,
                    "Postgres read {} buffers to count {sealed_records} records by key, \
                     the limit is {limit}",
                    rotation_reads.1
                );
                // The webhook routing reads the route table: a few buffers
                // for each webhook at each size, not all connections of the
                // integration.
                let hooks = (HOOK_INTEGRATIONS.len() * (HOOKS_KNOWN + HOOKS_UNKNOWN)) as u64;
                assert!(
                    hook_cost <= hooks * 20,
                    "Postgres read {hook_cost} buffers for {hooks} webhooks"
                );
                // Postgres reads and writes a record batch with a fixed
                // count of statements, not some for each record.
                assert!(
                    record_stmts <= RECORD_BATCHES * 13,
                    "Postgres sent {record_stmts} statements for {RECORD_BATCHES} record batches"
                );
            }
            if matches!(probe, Probe::Sqlite { .. }) {
                // The same on SQLite, in VM steps.
                let hooks = (HOOK_INTEGRATIONS.len() * (HOOKS_KNOWN + HOOKS_UNKNOWN)) as u64;
                assert!(
                    hook_cost <= hooks * 400,
                    "SQLite ran {hook_cost} VM steps for {hooks} webhooks"
                );
                // SQLite puts back the data of a record only when the data
                // is pruned: 10 records of each save batch, not each record
                // with the same data.
                let pruned = RECORD_BATCHES / 2 * 10;
                assert!(
                    restores <= pruned,
                    "SQLite sent {restores} restore statements for {pruned} pruned records"
                );
            }
            if args.check {
                // The scheduler reads each synced integration and its
                // connections one time in each environment, not one time
                // for each auto-start sync. The lists read only the keys:
                // the full rows come in one read of the due connections.
                let once = SYNCED as u64 * ENVIRONMENTS;
                assert_eq!(
                    reads,
                    TickReads {
                        connection_lists: once,
                        integration_reads: once,
                        full_row_lists: 0,
                    },
                    "the sync scheduler reads an integration more than one time, \
                     or reads the full rows of all its connections"
                );
                // The pages of one connection come in one minute: the
                // proxy writes the read time one time for each connection.
                assert!(
                    proxy_writes <= 20,
                    "the proxy wrote the read time {proxy_writes} times for 20 connections"
                );
            }
        }
    }
}

/// The key ring key of the tests in this file, random for each process.
/// `CodeQL` (`rust/hard-coded-cryptographic-value`) reports a key in the
/// source, also in a test.
static TEST_KEY: LazyLock<[u8; 32]> = LazyLock::new(rand::random);

/// The key after the rotation of the `keys` and `reseal` workloads.
static NEXT_KEY: LazyLock<[u8; 32]> = LazyLock::new(rand::random);
