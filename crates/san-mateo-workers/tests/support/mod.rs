//! An [`Exec`] on `rusqlite`, so the statements of `DoStore` run on the
//! host. A Durable Object runs the same SQLite.

use std::sync::{Arc, Mutex, PoisonError};

use rusqlite::Connection;
use rusqlite::types::{Value as RValue, ValueRef};
use san_mateo_workers::DoStore;
use san_mateo_workers::sql::{Error, Exec, Result, Value};

/// Runs statements on one in-memory database.
pub struct SqliteExec(Mutex<Connection>);

/// The largest integer that a JS number keeps exactly.
const JS_SAFE: u64 = (1 << 53) - 1;

#[expect(
    clippy::needless_pass_by_value,
    reason = "`map_err` passes the error by value"
)]
fn engine(e: rusqlite::Error) -> Error {
    Error::Engine(e.to_string())
}

impl SqliteExec {
    /// Opens a new database in memory, with foreign keys on, as in a
    /// Durable Object.
    pub fn open() -> Self {
        let c = Connection::open_in_memory().unwrap();
        c.pragma_update(None, "foreign_keys", true).unwrap();
        Self(Mutex::new(c))
    }

    fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn to_rusqlite(v: &Value) -> RValue {
    match v {
        Value::Null => RValue::Null,
        Value::Integer(i) => RValue::Integer(*i),
        Value::Real(f) => RValue::Real(*f),
        Value::Text(s) => RValue::Text(s.clone()),
        Value::Blob(b) => RValue::Blob(b.clone()),
    }
}

fn from_ref(v: ValueRef<'_>) -> Result<Value> {
    Ok(match v {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => Value::Integer(i),
        ValueRef::Real(f) => Value::Real(f),
        ValueRef::Text(t) => Value::Text(
            std::str::from_utf8(t)
                .map_err(|e| Error::Engine(e.to_string()))?
                .to_owned(),
        ),
        ValueRef::Blob(b) => Value::Blob(b.to_vec()),
    })
}

impl Exec for SqliteExec {
    fn exec(&self, sql: &str, params: &[Value]) -> Result<Vec<Vec<Value>>> {
        // A Durable Object takes only JS-safe integers. Refuse the rest
        // here too, so the host suite finds the same faults.
        if params
            .iter()
            .any(|v| matches!(v, Value::Integer(i) if i.unsigned_abs() > JS_SAFE))
        {
            return Err(san_mateo_workers::sql::Error::IntegerOutOfRange);
        }
        let c = self.conn();
        let mut st = c.prepare(sql).map_err(engine)?;
        let n = st.column_count();
        let values: Vec<RValue> = params.iter().map(to_rusqlite).collect();
        let mut rows = st
            .query(rusqlite::params_from_iter(values))
            .map_err(engine)?;
        let mut out = Vec::new();
        while let Some(r) = rows.next().map_err(engine)? {
            let mut row = Vec::with_capacity(n);
            for i in 0..n {
                row.push(from_ref(r.get_ref(i).map_err(engine)?)?);
            }
            out.push(row);
        }
        drop(rows);
        drop(st);
        drop(c);
        Ok(out)
    }

    fn exec_batch(&self, sql: &str) -> Result<()> {
        self.conn().execute_batch(sql).map_err(engine)
    }

    fn transaction(&self, body: Box<dyn FnOnce() -> Result<()>>) -> Result<()> {
        self.exec_batch("BEGIN IMMEDIATE")?;
        match body() {
            Ok(()) => self.exec_batch("COMMIT"),
            Err(e) => {
                self.exec_batch("ROLLBACK")?;
                Err(e)
            }
        }
    }
}

/// A migrated store on a new in-memory database.
pub async fn store() -> DoStore {
    let s = DoStore::new(Arc::new(SqliteExec::open()));
    s.migrate().await.unwrap();
    s
}
