//! `SqliteStore::with_connector`: a store that gets a new connection for
//! each operation. These tests use a "replicator" connection that holds the
//! file open, as in a replicated fleet file.

#![expect(clippy::unwrap_used, reason = "a test fails loudly on a bad result")]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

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
                let ext = format!("b{b}-{i}");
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

/// Runs [`write_many_pages`] on a store from `connect`, with a replicator
/// open. Returns `true` when the main file changed, that is, when a
/// checkpoint ran.
async fn main_file_changes<F>(connect: impl FnOnce(PathBuf) -> F) -> bool
where
    F: Fn() -> rusqlite::Result<Connection> + Send + Sync + 'static,
{
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let rep = replicator(&path);
    let s = SqliteStore::with_connector(connect(path.clone()));
    s.migrate().await.unwrap();
    // The replicator ships the migration and checkpoints it.
    let (busy, _, _): (i64, i64, i64) = rep
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .unwrap();
    assert_eq!(busy, 0);
    let before = std::fs::read(&path).unwrap();
    write_many_pages(&s).await;
    let after = std::fs::read(&path).unwrap();
    let n: i64 = rep
        .query_row("SELECT count(*) FROM sm_records", [], |r| r.get(0))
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

#[tokio::test]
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
    let s = SqliteStore::with_connector(connect);
    s.migrate().await.unwrap();
    rep.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert!(raw.execute_batch("BEGIN IMMEDIATE").is_err());
    drop(raw);
    let write = tokio::spawn({
        let s = s.clone();
        async move { new_connection(&s).await }
    });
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
        matches!(&err, san_mateo::Error::Store(m) if m.contains("in a transaction")),
        "{err:?}"
    );
}

#[tokio::test]
async fn a_factory_can_refuse_a_connection() {
    // For example, the app has no fleet lease.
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
