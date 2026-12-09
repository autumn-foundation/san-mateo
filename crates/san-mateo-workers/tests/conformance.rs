//! The store conformance suite on `DoStore`, with its statements on
//! `rusqlite` (`support`). `cargo xtask workers` runs the same suite in
//! a Durable Object.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use san_mateo::Store;

mod support;

#[tokio::test]
async fn do_store_passes_the_conformance_suite() {
    // The tests use unique ids, so they share one database, as in a
    // Durable Object.
    let store: Arc<dyn Store> = Arc::new(support::store().await);
    san_mateo::store::conformance::run_all(|| {
        let s = Arc::clone(&store);
        async move { s }
    })
    .await;
}

#[tokio::test]
async fn migrate_is_idempotent_and_records_each_version() {
    let s = support::store().await;
    assert!(s.migrate().await.unwrap().is_empty());
}

/// Counts the transactions that roll back.
struct Recording {
    inner: support::SqliteExec,
    rollbacks: std::sync::atomic::AtomicUsize,
}

impl san_mateo_workers::sql::Exec for Recording {
    fn exec(
        &self,
        sql: &str,
        params: &[san_mateo_workers::sql::Value],
    ) -> san_mateo_workers::sql::Result<Vec<Vec<san_mateo_workers::sql::Value>>> {
        self.inner.exec(sql, params)
    }

    fn exec_batch(&self, sql: &str) -> san_mateo_workers::sql::Result<()> {
        self.inner.exec_batch(sql)
    }

    fn transaction(
        &self,
        body: Box<dyn FnOnce() -> san_mateo_workers::sql::Result<()>>,
    ) -> san_mateo_workers::sql::Result<()> {
        let out = self.inner.transaction(body);
        if out.is_err() {
            self.rollbacks
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        out
    }
}

#[tokio::test]
async fn a_write_that_does_not_commit_rolls_back_and_keeps_its_value() {
    use std::sync::atomic::Ordering::SeqCst;

    let exec = Arc::new(Recording {
        inner: support::SqliteExec::open(),
        rollbacks: std::sync::atomic::AtomicUsize::new(0),
    });
    let store = san_mateo_workers::DoStore::new(exec.clone());
    store.migrate().await.unwrap();
    assert_eq!(exec.rollbacks.load(SeqCst), 0);
    // The delete opens a transaction, finds no row and returns before the
    // commit. The value comes back, and the transaction rolls back.
    assert!(!store.delete_integration("env", "missing").await.unwrap());
    assert_eq!(exec.rollbacks.load(SeqCst), 1);
}
