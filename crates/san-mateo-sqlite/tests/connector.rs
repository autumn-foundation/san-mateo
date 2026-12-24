//! `SqliteStore::with_connector`: a store that gets a new connection for
//! each operation. These tests use a "replicator" connection that holds the
//! file open, as in a replicated fleet file.

#![expect(clippy::unwrap_used, reason = "a test fails loudly on a bad result")]

use std::sync::LazyLock;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use std::time::Instant;

use san_mateo::store::{RecordWrite, Store};
use san_mateo_sqlite::SqliteStore;
use san_mateo_sqlite::rusqlite::{self, Connection};

mod common;

use common::{db_path, fleet_connect, make_wal, new_connection, new_env, row, t, wal_path};

/// The default `wal_autocheckpoint` of SQLite, in pages.
const DEFAULT_AUTOCHECKPOINT: u64 = 1000;

/// Opens the replicator connection: WAL mode, no automatic checkpoint.
fn replicator(path: &Path) -> Connection {
    make_wal(path);
    let c = Connection::open(path).unwrap();
    c.pragma_update(None, "wal_autocheckpoint", 0).unwrap();
    // A connection holds the WAL open only after its first read.
    c.query_row("SELECT count(*) FROM sqlite_schema", [], |r| {
        r.get::<_, i64>(0)
    })
    .unwrap();
    c
}

/// Returns a factory on `path` that counts its calls in `calls`.
fn counting(
    path: PathBuf,
    calls: &Arc<AtomicUsize>,
) -> impl Fn() -> rusqlite::Result<Connection> + Send + Sync + 'static {
    let calls = Arc::clone(calls);
    let connect = fleet_connect(path);
    move || {
        calls.fetch_add(1, Ordering::SeqCst);
        connect()
    }
}

/// Returns the number of frames in the WAL file of `path`.
fn wal_frames(c: &Connection, path: &Path) -> u64 {
    let page: i64 = c
        .pragma_query_value(None, "page_size", |r| r.get(0))
        .unwrap();
    let page = u64::try_from(page).unwrap();
    let len = std::fs::metadata(wal_path(path)).map_or(0, |m| m.len());
    // A WAL file has a 32-byte header. Each frame has a 24-byte header and
    // one page.
    len.saturating_sub(32) / (page + 24)
}

/// Writes more pages than the default automatic checkpoint limit.
async fn write_many_pages(s: &SqliteStore) {
    let conn = new_connection(s).await;
    let big = "x".repeat(3000);
    for b in 0..40 {
        let rows = (0..20)
            .map(|i| {
                let ext = format!("big-{b}-{i}");
                RecordWrite {
                    id: san_mateo::records::record_id(conn, "m", &ext),
                    external_id: ext,
                    data: format!("sm1.k.{big}"),
                    data_hash: "h".into(),
                }
            })
            .collect();
        s.upsert_records(conn, "m", rows, t(b)).await.unwrap();
    }
}

/// Runs `migrate`, the conformance suite and [`write_many_pages`] on a
/// store from `connect`, with a replicator open. Returns `true` when the
/// main file changed, that is, when a checkpoint ran.
async fn main_file_changes<F>(connect: impl FnOnce(PathBuf) -> F) -> bool
where
    F: Fn() -> rusqlite::Result<Connection> + Send + Sync + 'static,
{
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let rep = replicator(&path);
    let before = std::fs::read(&path).unwrap();
    let s = SqliteStore::with_connector(connect(path.clone()));
    s.migrate().await.unwrap();
    san_mateo::store::conformance::run_all(|| {
        let s = s.clone();
        async move { Arc::new(s) as Arc<dyn Store> }
    })
    .await;
    write_many_pages(&s).await;
    let after = std::fs::read(&path).unwrap();
    let n: i64 = rep
        .query_row(
            "SELECT count(*) FROM sm_records WHERE external_id LIKE 'big-%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(n, 800);
    if before == after {
        // No checkpoint ran, so all writes are still in the WAL. The default
        // limit would have run one.
        let frames = wal_frames(&rep, &path);
        assert!(frames > DEFAULT_AUTOCHECKPOINT, "{frames} frames");
    }
    before != after
}

#[tokio::test]
async fn the_store_never_checkpoints_a_wal_with_autocheckpoint_off() {
    assert!(!main_file_changes(fleet_connect).await);
}

#[tokio::test]
async fn a_store_with_the_default_autocheckpoint_does_checkpoint() {
    // The control case: the same writes with the default pragma change the
    // main file. So the test above can see a checkpoint.
    let connect = |path: PathBuf| move || Connection::open(&path);
    assert!(main_file_changes(connect).await);
}

#[tokio::test]
async fn the_constructor_opens_no_connection() {
    let dir = tempfile::tempdir().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let _s = SqliteStore::with_connector(counting(db_path(&dir), &calls));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(!db_path(&dir).exists());
}

#[tokio::test]
async fn each_operation_and_migrate_open_one_connection() {
    let dir = tempfile::tempdir().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    make_wal(&db_path(&dir));
    let s = SqliteStore::with_connector(counting(db_path(&dir), &calls));
    s.migrate().await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let env = new_env();
    s.upsert_connection(row(&env, "c1")).await.unwrap();
    s.get_connection(&env, "gh", "c1").await.unwrap().unwrap();
    s.list_integrations(&env).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    // A clone shares the factory.
    s.clone().get_integration(&env, "gh").await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 5);
}

#[tokio::test(flavor = "current_thread")]
async fn the_factory_runs_on_the_blocking_pool() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    make_wal(&path);
    let threads = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&threads);
    let connect = fleet_connect(path);
    let s = SqliteStore::with_connector(move || {
        seen.lock().unwrap().push(std::thread::current().id());
        connect()
    });
    s.migrate().await.unwrap();
    s.list_integrations("dev").await.unwrap();
    // The runtime of this test has one thread, the test thread.
    let me = std::thread::current().id();
    let threads = threads.lock().unwrap().clone();
    assert_eq!(threads.len(), 2);
    assert!(threads.iter().all(|id| *id != me));
}

#[tokio::test]
async fn the_store_holds_no_connection_between_operations() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let rep = replicator(&path);
    let s = SqliteStore::with_connector(fleet_connect(path.clone()));
    s.migrate().await.unwrap();
    new_connection(&s).await;
    assert!(wal_path(&path).exists());
    // The replicator closes. It is the last connection, so SQLite
    // checkpoints and deletes the WAL file.
    drop(rep);
    assert!(!wal_path(&path).exists());
    // The store still works after that.
    new_connection(&s).await;
}

#[tokio::test]
async fn an_open_store_holds_its_connection() {
    // The control case: the store of `open` keeps its connection, so the
    // replicator is not the last to close.
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let rep = replicator(&path);
    let s = SqliteStore::open(&path).unwrap();
    s.migrate().await.unwrap();
    drop(rep);
    assert!(wal_path(&path).exists());
    drop(s);
    assert!(!wal_path(&path).exists());
}

#[tokio::test]
async fn the_store_sets_the_busy_timeout_on_each_connection() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let rep = replicator(&path);
    let p = path.clone();
    let connect = move || {
        let c = Connection::open(&p)?;
        c.busy_timeout(Duration::ZERO)?;
        Ok(c)
    };
    // With no wait, a connection from this factory fails on a locked file.
    let raw = connect().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&calls);
    let s = SqliteStore::with_connector(move || {
        seen.fetch_add(1, Ordering::SeqCst);
        connect()
    });
    s.migrate().await.unwrap();
    rep.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert!(raw.execute_batch("BEGIN IMMEDIATE").is_err());
    drop(raw);
    let write = tokio::spawn({
        let s = s.clone();
        async move { new_connection(&s).await }
    });
    // Wait until the write has its connection, then a little more.
    while calls.load(Ordering::SeqCst) < 2 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    // The store waits for the lock.
    assert!(!write.is_finished());
    rep.execute_batch("COMMIT").unwrap();
    write.await.unwrap();
}

#[tokio::test]
async fn a_connection_in_a_transaction_is_refused() {
    // `PRAGMA foreign_keys` has no effect in a transaction, so the store
    // does not use the connection.
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    make_wal(&path);
    let s = SqliteStore::with_connector(move || {
        let c = Connection::open(&path)?;
        c.execute_batch("BEGIN")?;
        Ok(c)
    });
    let err = s.migrate().await.unwrap_err();
    assert!(
        matches!(&err, san_mateo::Error::Store(m) if m == "sqlite: the connection is in a transaction"),
        "{err:?}"
    );
}

#[tokio::test]
async fn a_factory_can_refuse_a_connection() {
    // The factory refuses a connection when the app has no fleet lease.
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    make_wal(&path);
    let lease = Arc::new(AtomicBool::new(false));
    let held = Arc::clone(&lease);
    let connect = fleet_connect(path);
    let s = SqliteStore::with_connector(move || {
        if held.load(Ordering::SeqCst) {
            connect()
        } else {
            Err(rusqlite::Error::InvalidPath("no fleet lease".into()))
        }
    });
    let err = s.migrate().await.unwrap_err();
    assert!(
        matches!(&err, san_mateo::Error::Store(m) if m.contains("no fleet lease")),
        "{err:?}"
    );
    lease.store(true, Ordering::SeqCst);
    s.migrate().await.unwrap();
}

#[tokio::test]
async fn a_factory_panic_is_a_store_error() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    make_wal(&path);
    let first = Arc::new(AtomicBool::new(true));
    let connect = fleet_connect(path);
    let s = SqliteStore::with_connector(move || {
        assert!(!first.swap(false, Ordering::SeqCst), "the factory panics");
        connect()
    });
    let err = s.migrate().await.unwrap_err();
    assert!(matches!(err, san_mateo::Error::Store(_)), "{err:?}");
    // The next operation gets a good connection.
    s.migrate().await.unwrap();
    assert!(s.list_integrations("dev").await.unwrap().is_empty());
}

/// A factory on `path` that waits in each call until `gate` opens, for up
/// to 5 s. It counts its calls in `calls`.
fn gated(
    path: PathBuf,
    calls: &Arc<AtomicUsize>,
    gate: &Arc<AtomicBool>,
) -> impl Fn() -> rusqlite::Result<Connection> + Send + Sync + 'static {
    let (calls, gate) = (Arc::clone(calls), Arc::clone(gate));
    let connect = fleet_connect(path);
    move || {
        calls.fetch_add(1, Ordering::SeqCst);
        let end = Instant::now() + Duration::from_secs(5);
        while !gate.load(Ordering::SeqCst) && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(5));
        }
        connect()
    }
}

#[tokio::test]
async fn the_factory_sees_the_pragmas_of_the_app_and_foreign_keys_on() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    make_wal(&path);
    SqliteStore::with_connector(fleet_connect(path.clone()))
        .migrate()
        .await
        .unwrap();
    // A temporary trigger reads the pragmas of the connection at each
    // insert. It fails the insert when the store changed them.
    let s = SqliteStore::with_connector(move || {
        let c = Connection::open(&path)?;
        c.execute_batch(
            "PRAGMA foreign_keys = OFF; PRAGMA synchronous = NORMAL; \
             PRAGMA wal_autocheckpoint = 0; \
             CREATE TEMP TRIGGER probe BEFORE INSERT ON main.sm_connections \
             WHEN (SELECT foreign_keys FROM pragma_foreign_keys) <> 1 \
               OR (SELECT synchronous FROM pragma_synchronous) <> 1 \
             BEGIN SELECT RAISE(ABORT, 'a pragma is wrong'); END;",
        )?;
        Ok(c)
    });
    new_connection(&s).await;
}

#[tokio::test]
async fn the_store_keeps_the_journal_mode_of_the_app() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let p = path.clone();
    let s = SqliteStore::with_connector(move || Connection::open(&p));
    s.migrate().await.unwrap();
    new_connection(&s).await;
    let c = Connection::open(&path).unwrap();
    let mode: String = c
        .pragma_query_value(None, "journal_mode", |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "delete");
}

#[tokio::test]
async fn operations_of_one_store_run_at_the_same_time() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    make_wal(&path);
    let s = SqliteStore::with_connector(fleet_connect(path.clone()));
    s.migrate().await.unwrap();
    // Each call waits until two calls are in the factory. One mutex for
    // the store would stop the second call, and the first would time out.
    let calls = Arc::new(AtomicUsize::new(0));
    let both = Arc::new(AtomicBool::new(false));
    let (seen, open) = (Arc::clone(&calls), Arc::clone(&both));
    let connect = fleet_connect(path);
    let s2 = SqliteStore::with_connector(move || {
        if seen.fetch_add(1, Ordering::SeqCst) + 1 == 2 {
            open.store(true, Ordering::SeqCst);
        }
        let end = Instant::now() + Duration::from_secs(5);
        while !open.load(Ordering::SeqCst) && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(5));
        }
        connect()
    });
    let start = Instant::now();
    let (a, b) = tokio::join!(s2.list_integrations("a"), s2.list_integrations("b"));
    a.unwrap();
    b.unwrap();
    assert!(both.load(Ordering::SeqCst));
    assert!(start.elapsed() < Duration::from_secs(4));
}

#[tokio::test]
async fn wait_idle_waits_for_an_operation_whose_future_was_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let rep = replicator(&path);
    let calls = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(AtomicBool::new(true));
    let s = SqliteStore::with_connector(gated(path.clone(), &calls, &gate));
    s.migrate().await.unwrap();
    gate.store(false, Ordering::SeqCst);
    let op = tokio::spawn({
        let s = s.clone();
        async move { new_connection(&s).await }
    });
    while calls.load(Ordering::SeqCst) < 2 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // The caller drops the operation. It still runs on the blocking pool.
    op.abort();
    assert!(op.await.unwrap_err().is_cancelled());
    let early = tokio::time::timeout(Duration::from_millis(200), s.wait_idle()).await;
    assert!(early.is_err(), "wait_idle returned while an operation ran");
    gate.store(true, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(5), s.wait_idle())
        .await
        .unwrap();
    // No store connection is open now, so the replicator closes last.
    drop(rep);
    assert!(!wal_path(&path).exists());
}

#[tokio::test]
async fn wait_idle_returns_at_once_when_no_operation_runs() {
    let s = SqliteStore::open_in_memory().unwrap();
    tokio::time::timeout(Duration::from_secs(1), s.wait_idle())
        .await
        .unwrap();
}

#[tokio::test]
async fn a_store_connection_that_closes_last_does_not_checkpoint() {
    // No replicator is open, for example at startup. Each store connection
    // is then the last to close. It must not fold the WAL into the file.
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    make_wal(&path);
    let before = std::fs::read(&path).unwrap();
    let s = SqliteStore::with_connector(fleet_connect(path.clone()));
    s.migrate().await.unwrap();
    new_connection(&s).await;
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(wal_path(&path).exists());
}

#[tokio::test]
async fn many_concurrent_writes_do_not_time_out() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    make_wal(&path);
    let s = SqliteStore::with_connector(fleet_connect(path));
    s.migrate().await.unwrap();
    let env = new_env();
    let ups = (0..200).map(|i| {
        let s = s.clone();
        let r = row(&env, &format!("c{i}"));
        async move { s.upsert_connection(r).await }
    });
    let results = futures::future::join_all(ups).await;
    let failed: Vec<_> = results.iter().filter_map(|r| r.as_ref().err()).collect();
    assert!(
        failed.is_empty(),
        "{} failed: {:?}",
        failed.len(),
        failed.first()
    );
}

#[tokio::test]
async fn an_in_memory_connection_is_refused() {
    // Each in-memory connection is a new, empty database.
    let s = SqliteStore::with_connector(Connection::open_in_memory);
    let err = s.migrate().await.unwrap_err();
    assert!(
        matches!(&err, san_mateo::Error::Store(m) if m == "sqlite: the connection has no database file"),
        "{err:?}"
    );
}

#[tokio::test]
async fn writes_of_one_store_wait_for_each_other() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    make_wal(&path);
    SqliteStore::with_connector(fleet_connect(path.clone()))
        .migrate()
        .await
        .unwrap();
    // The factory counts the calls that are in it at one time.
    let inside = Arc::new(AtomicUsize::new(0));
    let most = Arc::new(AtomicUsize::new(0));
    let (now, max) = (Arc::clone(&inside), Arc::clone(&most));
    let connect = fleet_connect(path);
    let s = SqliteStore::with_connector(move || {
        let n = now.fetch_add(1, Ordering::SeqCst) + 1;
        max.fetch_max(n, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(20));
        now.fetch_sub(1, Ordering::SeqCst);
        connect()
    });
    let env = new_env();
    let ups = (0..8).map(|i| {
        let s = s.clone();
        let r = row(&env, &format!("c{i}"));
        async move { s.upsert_connection(r).await.unwrap() }
    });
    futures::future::join_all(ups).await;
    assert_eq!(most.load(Ordering::SeqCst), 1);
}

/// A sync that does nothing. Its runs are not part of these counts.
struct Idle(&'static str, bool);

#[async_trait::async_trait]
impl san_mateo::SyncFunction for Idle {
    fn spec(&self) -> san_mateo::SyncSpec {
        san_mateo::SyncSpec {
            name: self.0.to_owned(),
            integration: "gh".to_owned(),
            models: vec!["m".to_owned()],
            frequency: Duration::from_secs(3_600),
            auto_start: self.1,
        }
    }
    async fn run(&self, _ctx: &san_mateo::SyncContext) -> san_mateo::Result<()> {
        Ok(())
    }
}

/// Counts the store operations of `GET /sync/status` and of a scheduler
/// tick with no due sync, for an integration with `n` connections.
async fn sync_state_operations(n: usize) -> (usize, usize) {
    use san_mateo::clock::ManualClock;
    use san_mateo::store::IntegrationRow;

    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let calls = Arc::new(AtomicUsize::new(0));
    let s = SqliteStore::with_connector(counting(path, &calls));
    s.migrate().await.unwrap();
    let env = new_env();
    let catalog = san_mateo::Catalog::from_yaml_str(
        "github:\n  display_name: GitHub\n  auth_mode: API_KEY\n  proxy:\n    base_url: https://api.github.com\n",
    )
    .unwrap();
    let now = t(10_000);
    let san = san_mateo::SanMateo::builder()
        .server_url("https://sm.example.com")
        .environment(san_mateo::EnvironmentConfig::new(env.clone(), "sk_test"))
        .catalog(catalog)
        .store(Arc::new(s.clone()))
        .key_ring(san_mateo::KeyRing::new("k1", *TEST_KEY).unwrap())
        .transport(Arc::new(san_mateo::MemoryTransport::new()))
        .clock(Arc::new(ManualClock::new(now)))
        .registry(
            san_mateo::Registry::new()
                .sync(Idle("contacts", true))
                .sync(Idle("events", false)),
        )
        .build()
        .unwrap();
    s.insert_integration(IntegrationRow {
        environment: env.clone(),
        unique_key: "gh".to_owned(),
        provider: "github".to_owned(),
        display_name: None,
        client_id: None,
        client_secret: None,
        scopes: Vec::new(),
        custom: std::collections::BTreeMap::new(),
        webhook_secret: None,
        allow_unverified_webhooks: false,
        created_at: t(0),
        updated_at: t(0),
    })
    .await
    .unwrap();
    for i in 0..n {
        let id = s
            .upsert_connection(row(&env, &format!("c{i}")))
            .await
            .unwrap()
            .row
            .id;
        // The last run started a minute ago: no sync is due.
        let state = san_mateo::store::SyncStateRow {
            sync_name: "contacts".to_owned(),
            last_started_at: Some(now - chrono::Duration::minutes(1)),
            ..common::sync_state(id)
        };
        s.put_sync_state(state).await.unwrap();
    }
    calls.store(0, Ordering::SeqCst);
    let status = san.sync_status(&env, "gh", None, &[]).await.unwrap();
    assert_eq!(status.len(), 2 * n);
    let status_ops = calls.swap(0, Ordering::SeqCst);
    assert!(san.run_due_syncs().await.unwrap().is_empty());
    (status_ops, calls.load(Ordering::SeqCst))
}

#[tokio::test]
async fn sync_state_reads_do_not_grow_with_the_connections() {
    let small = sync_state_operations(2).await;
    let large = sync_state_operations(12).await;
    assert_eq!(
        small, large,
        "store operations (status, tick) for 2 and for 12 connections"
    );
}

/// The key ring key of the tests in this file, random for each process.
/// `CodeQL` (`rust/hard-coded-cryptographic-value`) reports a key in the
/// source, also in a test.
static TEST_KEY: LazyLock<[u8; 32]> = LazyLock::new(rand::random);
