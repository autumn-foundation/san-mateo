//! [`DoStore`]: the store on an [`Exec`] (feature `exec`). The statements are
//! in the body, `store.rs`.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use san_mateo::Result;

// The names that the body of the store reads from its parent module.
use crate::exec as sql;
use DoStore as Db;
use sql::{Connection, Exec, write_tx};

/// The body of the store. `sqlite_store.rs` compiles the same file.
#[path = "store.rs"]
#[allow(
    clippy::duplicate_mod,
    reason = "one body for the two stores on SQLite (ADR 0036)"
)]
mod body;

use body::db;

/// A San Mateo store on the SQL storage of a Durable Object, or on any
/// other [`Exec`].
///
/// It has the tables and the statements of `SqliteStore`. Each operation
/// is synchronous on the [`Exec`]. Each write runs in one transaction.
#[derive(Clone)]
pub struct DoStore {
    exec: Arc<dyn Exec>,
}

impl std::fmt::Debug for DoStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DoStore").finish_non_exhaustive()
    }
}

/// The largest integer that a Durable Object takes as a parameter. A JS
/// number keeps an integer exactly only up to 2^53 - 1.
const JS_SAFE: i64 = (1 << 53) - 1;

/// Returns a time as microseconds since the Unix epoch.
///
/// A Durable Object refuses an integer past [`JS_SAFE`], so the value
/// saturates there. That bound is about the year 2255 (and 1685 below the
/// epoch). The saturation keeps the order of times, so a sentinel such as
/// `DateTime::MAX_UTC` or `i64::MIN` still sorts after or before each real
/// time. Two times past the bound compare as equal.
const fn us(t: DateTime<Utc>) -> i64 {
    let v = t.timestamp_micros();
    if v > JS_SAFE {
        JS_SAFE
    } else if v < -JS_SAFE {
        -JS_SAFE
    } else {
        v
    }
}

impl DoStore {
    /// Makes a store on `exec`. Call [`DoStore::migrate`] before the first
    /// use.
    #[must_use]
    pub fn new(exec: Arc<dyn Exec>) -> Self {
        Self { exec }
    }

    /// Runs `f`, one `SELECT` statement.
    #[expect(
        clippy::unused_async,
        reason = "the same shape as the writes of SqliteStore"
    )]
    async fn read<T, F>(&self, f: F) -> Result<T>
    where
        F: FnOnce(&mut Connection) -> sql::Result<T>,
    {
        let mut c = Connection::new(Arc::clone(&self.exec));
        f(&mut c).map_err(db)
    }

    /// Runs `f`, which can write, in one transaction. A transaction from
    /// [`write_tx`] that does not commit rolls back, and `f` still gives
    /// its value.
    #[expect(clippy::unused_async, reason = "the same shape as the reads")]
    async fn write<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> sql::Result<T> + Send + 'static,
    {
        let out = Arc::new(std::sync::Mutex::new(None));
        let slot = Arc::clone(&out);
        let exec = Arc::clone(&self.exec);
        let result = self.exec.transaction(Box::new(move || {
            let mut c = Connection::new(exec);
            let v = f(&mut c)?;
            let roll_back = c.must_roll_back();
            *slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(v);
            if roll_back {
                Err(sql::Error::Rollback)
            } else {
                Ok(())
            }
        }));
        let value = out
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        match (result, value) {
            (Ok(()) | Err(sql::Error::Rollback), Some(v)) => Ok(v),
            (Err(e), _) => Err(db(e)),
            (Ok(()), None) => Err(db("the write gave no value")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_saturates_in_the_js_safe_range() {
        assert_eq!(us(DateTime::<Utc>::MAX_UTC), JS_SAFE);
        assert_eq!(us(DateTime::<Utc>::MIN_UTC), -JS_SAFE);
        let now = Utc::now();
        assert_eq!(us(now), now.timestamp_micros());
        assert!(us(now) < us(DateTime::<Utc>::MAX_UTC));
    }
}
