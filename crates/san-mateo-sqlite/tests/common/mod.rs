//! Helpers for the tests of `SqliteStore`.

#![allow(dead_code, reason = "each test file uses a part of these helpers")]
#![allow(clippy::unwrap_used, reason = "a test fails loudly on a bad result")]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, TimeZone, Utc};
use san_mateo::records::RecordQuery;
use san_mateo::store::{ConnectionRow, RecordWrite, Store, SyncCounts, SyncStateRow, SyncStatus};
use san_mateo_sqlite::SqliteStore;
use san_mateo_sqlite::rusqlite::{self, Connection};
use serde_json::json;
use tempfile::TempDir;
use uuid::Uuid;

/// The two ways to make a store on a file.
#[derive(Clone, Copy, Debug)]
pub enum Kind {
    /// `SqliteStore::open`: one connection for the life of the store.
    Open,
    /// `SqliteStore::with_connector`: one connection for each operation.
    Connector,
}

/// Makes one test for each [`Kind`] from `async fn name(kind: Kind)`.
#[allow(unused_macros, reason = "only some test files use it")]
macro_rules! on_each_kind {
    ($($name:ident),* $(,)?) => {$(
        mod $name {
            #[tokio::test]
            async fn open() {
                super::$name(super::Kind::Open).await;
            }

            #[tokio::test]
            async fn connector() {
                super::$name(super::Kind::Connector).await;
            }
        }
    )*};
}

/// Sets the file at `path` to WAL mode, as a fleet does.
pub fn make_wal(path: &Path) {
    let c = Connection::open(path).unwrap();
    let mode: String = c
        .pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
}

/// Returns a factory that opens `path` with the pragmas of a replicated
/// fleet file: only the replicator checkpoints.
pub fn fleet_connect(path: PathBuf) -> impl Fn() -> rusqlite::Result<Connection> + Send + Sync {
    move || {
        let c = Connection::open(&path)?;
        c.pragma_update(None, "wal_autocheckpoint", 0)?;
        Ok(c)
    }
}

/// Opens a store of `kind` on the file at `path`. It does not migrate.
pub fn open(kind: Kind, path: &Path) -> SqliteStore {
    match kind {
        Kind::Open => SqliteStore::open(path).unwrap(),
        Kind::Connector => {
            make_wal(path);
            SqliteStore::with_connector(fleet_connect(path.to_owned()))
        }
    }
}

/// Returns a migrated store of `kind` on a new file, and the directory that
/// holds it. The file is deleted when the directory drops.
pub async fn store(kind: Kind) -> (SqliteStore, TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let s = open(kind, &db_path(&dir));
    s.migrate().await.unwrap();
    (s, dir)
}

/// The path of the database file in `dir`.
pub fn db_path(dir: &TempDir) -> PathBuf {
    dir.path().join("sm.db")
}

/// The path of the WAL file of the database at `path`.
pub fn wal_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push("-wal");
    PathBuf::from(name)
}

pub fn t(secs: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(1_700_000_000 + secs, 0).unwrap()
}

pub fn row(env: &str, cid: &str) -> ConnectionRow {
    ConnectionRow {
        id: Uuid::new_v4(),
        environment: env.to_owned(),
        provider_config_key: "gh".to_owned(),
        connection_id: cid.to_owned(),
        provider: "github".to_owned(),
        credentials: "sm1.k.x".to_owned(),
        credentials_expires_at: None,
        connection_config: json!({}),
        metadata: json!({}),
        tags: BTreeMap::new(),
        end_user: None,
        webhook_url_override: None,
        created_at: t(0),
        updated_at: t(0),
        last_fetched_at: None,
        last_refresh_success: None,
        last_refresh_failure: None,
        refresh_attempts: 0,
        refresh_exhausted: false,
        version: 0,
        refreshable: true,
    }
}

pub fn new_env() -> String {
    format!("env-{}", Uuid::new_v4().simple())
}

/// Adds a connection in a new environment and returns its id.
pub async fn new_connection(s: &SqliteStore) -> Uuid {
    s.upsert_connection(row(&new_env(), "c1"))
        .await
        .unwrap()
        .row
        .id
}

pub fn writes(conn: Uuid, prefix: &str, n: usize, hash: &str) -> Vec<RecordWrite> {
    (0..n)
        .map(|i| {
            let ext = format!("{prefix}{i}");
            RecordWrite {
                id: san_mateo::records::record_id(conn, "m", &ext),
                external_id: ext.clone(),
                data: format!("sm1.k.{ext}.{hash}"),
                data_hash: hash.to_owned(),
            }
        })
        .collect()
}

pub fn all_records(limit: u32) -> RecordQuery {
    RecordQuery {
        model: "m".into(),
        limit,
        ..RecordQuery::default()
    }
}

pub fn sync_state(conn: Uuid) -> SyncStateRow {
    SyncStateRow {
        connection: conn,
        sync_name: "s".into(),
        status: SyncStatus::Success,
        frequency_ms: 60_000,
        paused: false,
        last_started_at: None,
        last_finished_at: None,
        last_success_at: None,
        last_error: None,
        last_counts: SyncCounts::default(),
        frequency_override_ms: None,
        checkpoint: None,
    }
}
