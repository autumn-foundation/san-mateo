//! [`DoExec`]: the statements of a [`crate::DoStore`] on the SQL storage of
//! a Durable Object.

use js_sys::{Function, Reflect};
use wasm_bindgen::JsCast as _;
use wasm_bindgen::prelude::*;
use worker::send::SendWrapper;
use worker::{SqlStorage, SqlStorageValue, Storage};

use crate::sql::{Error, Exec, Result, Value};

/// Runs statements on `ctx.storage.sql`. Each write runs in
/// `ctx.storage.transactionSync`, so an error rolls it back.
#[derive(Debug)]
pub struct DoExec {
    sql: SqlStorage,
    /// The `DurableObjectStorage` of the object, for `transactionSync`.
    storage: SendWrapper<JsValue>,
}

impl DoExec {
    /// Makes an executor on the storage of a Durable Object. The class
    /// needs a `new_sqlite_classes` migration in `wrangler.toml`.
    #[must_use]
    pub fn new(storage: &Storage) -> Self {
        Self {
            sql: storage.sql(),
            storage: SendWrapper::new(AsRef::<JsValue>::as_ref(storage.as_raw()).clone()),
        }
    }
}

fn engine(e: impl std::fmt::Display) -> Error {
    Error::Engine(e.to_string())
}

/// Converts a parameter. An integer must be a safe JavaScript integer
/// (`|i| < 2^53`): a larger one would lose bits.
fn to_do(v: &Value) -> Result<SqlStorageValue> {
    Ok(match v {
        Value::Null => SqlStorageValue::Null,
        Value::Integer(i) => {
            SqlStorageValue::try_from_i64(*i).map_err(|_| Error::IntegerOutOfRange)?
        }
        Value::Real(f) => SqlStorageValue::Float(*f),
        Value::Text(s) => SqlStorageValue::String(s.clone()),
        Value::Blob(b) => SqlStorageValue::Blob(b.clone()),
    })
}

fn from_do(v: SqlStorageValue) -> Value {
    match v {
        SqlStorageValue::Null => Value::Null,
        SqlStorageValue::Boolean(b) => Value::Integer(i64::from(b)),
        SqlStorageValue::Integer(i) => Value::Integer(i),
        SqlStorageValue::Float(f) => Value::Real(f),
        SqlStorageValue::String(s) => Value::Text(s),
        SqlStorageValue::Blob(b) => Value::Blob(b),
    }
}

impl Exec for DoExec {
    fn exec(&self, sql: &str, params: &[Value]) -> Result<Vec<Vec<Value>>> {
        let bindings = params.iter().map(to_do).collect::<Result<Vec<_>>>()?;
        let cursor = self.sql.exec(sql, bindings).map_err(engine)?;
        cursor
            .raw()
            .map(|row| {
                row.map(|r| r.into_iter().map(from_do).collect())
                    .map_err(engine)
            })
            .collect()
    }

    fn exec_batch(&self, sql: &str) -> Result<()> {
        // `exec` runs each statement of a list. The cursor holds the rows of
        // the last one, and a drain runs it to its end.
        let cursor = self.sql.exec(sql, None).map_err(engine)?;
        for row in cursor.raw() {
            row.map_err(engine)?;
        }
        Ok(())
    }

    fn transaction(&self, body: Box<dyn FnOnce() -> Result<()>>) -> Result<()> {
        let failed = std::rc::Rc::new(std::cell::RefCell::new(None));
        let slot = std::rc::Rc::clone(&failed);
        let callback = Closure::once(move || -> std::result::Result<JsValue, JsValue> {
            match body() {
                Ok(()) => Ok(JsValue::UNDEFINED),
                Err(e) => {
                    // A throw rolls the transaction back. The error goes
                    // back to Rust through the slot.
                    *slot.borrow_mut() = Some(e);
                    Err(JsValue::from_str("san-mateo: rollback"))
                }
            }
        });
        let run = Reflect::get(&self.storage, &JsValue::from_str("transactionSync"))
            .map_err(|e| engine(format!("{e:?}")))?
            .dyn_into::<Function>()
            .map_err(|_| engine("storage.transactionSync is not a function"))?;
        let out = run.call1(&self.storage, callback.as_ref().unchecked_ref());
        drop(callback);
        if let Some(e) = failed.borrow_mut().take() {
            return Err(e);
        }
        out.map(drop).map_err(|e| engine(format!("{e:?}")))
    }
}
