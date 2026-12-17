//! One app holds `san-mateo-sqlite` and `autumn-harvest-sqlite`.
//!
//! `san-mateo-sqlite` re-exports `rusqlite`, and
//! `SqliteStore::with_connector` takes its `Connection`. An app on Harvest
//! uses the `rusqlite` of `autumn-harvest-sqlite`, and `SqliteError` converts
//! from its `rusqlite::Error`. When the two crates use different `rusqlite`
//! versions, the graph still builds, but the app holds two `rusqlite` types.
//! This test does not compile then.

use san_mateo_sqlite::SqliteStore;
use san_mateo_sqlite::rusqlite::{self, Connection};

/// A `rusqlite` error of `san-mateo-sqlite` is the one that
/// `autumn-harvest-sqlite` converts.
fn to_harvest(error: rusqlite::Error) -> autumn_harvest_sqlite::SqliteError {
    error.into()
}

#[tokio::test]
async fn one_rusqlite_serves_san_mateo_and_harvest() {
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("app.db");

    let open = path.clone();
    let store = SqliteStore::with_connector(move || Connection::open(&open));
    store.migrate().await.expect("san mateo migrate");

    let conn = Connection::open(&path).expect("open");
    let error = conn
        .query_row("SELECT 1 FROM sm_connections LIMIT 1", [], |row| {
            row.get::<_, i64>(0)
        })
        .expect_err("no connection row");
    assert!(matches!(
        to_harvest(error),
        autumn_harvest_sqlite::SqliteError::Sqlite(rusqlite::Error::QueryReturnedNoRows)
    ));
}
